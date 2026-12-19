//! Production in-memory caches owned by [`super::CatbirdMlsClient`].
//!
//! Parameterized directly on [`crate::sync_primitives`] so Shuttle concurrency
//! torture (`tests/shuttle_sync_and_circles_cas.rs`) exercises these exact
//! production structs with zero shadow copies.

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use crate::sync_primitives::{AtomicU64, Ordering, StdMutex as Mutex};

/// Error returned when a cache's internal synchronization primitive was poisoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLockPoisoned;

impl fmt::Display for CacheLockPoisoned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cache lock poisoned")
    }
}

impl std::error::Error for CacheLockPoisoned {}

/// Default TTL (`5 min`) for positive `I15` PDS Spaces capability probes.
pub const SPACES_PROBE_POSITIVE_TTL_MS: i64 = 5 * 60 * 1000;

/// Per-handle cache for positive `I15` PDS Spaces capability probes.
///
/// Only positive ("PDS supports Spaces") responses are cached; negative answers
/// and transport errors are never cached so a PDS that gains Spaces is observed
/// immediately.
pub struct SpacesProbeCache {
    slot: Mutex<Option<(String, i64)>>,
    clear_gen: AtomicU64,
}

impl Default for SpacesProbeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SpacesProbeCache {
    pub fn new() -> Self {
        Self {
            slot: Mutex::new(None),
            clear_gen: AtomicU64::new(0),
        }
    }

    /// Return a cached positive Spaces probe for `endpoint` if still within `ttl_ms`,
    /// otherwise invoke `probe(endpoint)` strictly outside the cache lock.
    pub fn get_or_probe<F, E>(
        &self,
        endpoint: &str,
        ttl_ms: i64,
        now_ms: impl Fn() -> i64,
        probe: F,
    ) -> Result<bool, E>
    where
        F: FnOnce(&str) -> Result<bool, E>,
    {
        let now_before = now_ms();
        let gen_before = {
            let guard = self.slot.lock();
            if let Ok(guard) = guard {
                if let Some((cached_endpoint, probed_at_ms)) = guard.as_ref() {
                    if cached_endpoint == endpoint
                        && now_before
                            .checked_sub(*probed_at_ms)
                            .is_some_and(|age| (0..ttl_ms).contains(&age))
                    {
                        return Ok(true);
                    }
                }
            }
            self.clear_gen.load(Ordering::Acquire)
        };
        let supported = probe(endpoint)?;
        if let Ok(mut guard) = self.slot.lock() {
            if self.clear_gen.load(Ordering::Acquire) == gen_before {
                let probed_at_after = now_ms();
                *guard = supported.then(|| (endpoint.to_owned(), probed_at_after));
            }
        }
        Ok(supported)
    }

    /// Forget the cached PDS Spaces probe so the next eligibility check asks the PDS again.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.slot.lock() {
            self.clear_gen.fetch_add(1, Ordering::AcqRel);
            *guard = None;
        }
    }

    /// Inspect current cached endpoint (test/diagnostics helper).
    pub fn peek_cached_endpoint(&self) -> Option<String> {
        self.slot
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(ep, _)| ep.clone()))
    }
}

/// How long a verified PDS device directory is reused (`I4`). Matches the 60-second window the
/// live-push path already allows for `authorized_device_keys`, so a revocation is still seen
/// within a minute.
pub const VERIFIED_DEVICE_DIRECTORY_TTL_MS: i64 = 60_000;

/// Per-handle cache of verified PDS device directories, keyed by DID.
///
/// Verifying one account's directory walks its repository (one signed record proof per
/// device plus the revocation inventory). Circle eligibility, archive writes and restores
/// all ask for the same accounts within seconds, so without reuse a single check fans out
/// into hundreds of public PDS requests and any one transport failure fails the whole
/// check. Only verified answers are stored; errors are never cached. `clear` (sign-out,
/// DB eviction) drops every entry and stops an in-flight read from storing its answer.
pub struct VerifiedDirectoryCache<V> {
    slots: Mutex<std::collections::HashMap<String, (i64, V)>>,
    clear_gen: AtomicU64,
}

impl<V: Clone> Default for VerifiedDirectoryCache<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: Clone> VerifiedDirectoryCache<V> {
    pub fn new() -> Self {
        Self {
            slots: Mutex::new(std::collections::HashMap::new()),
            clear_gen: AtomicU64::new(0),
        }
    }

    /// A directory for `did` verified less than [`VERIFIED_DEVICE_DIRECTORY_TTL_MS`] ago.
    /// A clock that moved backwards counts as expired.
    pub fn get(&self, did: &str, now_ms: i64) -> Option<V> {
        let guard = self.slots.lock().ok()?;
        let (verified_at_ms, value) = guard.get(did)?;
        now_ms
            .checked_sub(*verified_at_ms)
            .is_some_and(|age| (0..VERIFIED_DEVICE_DIRECTORY_TTL_MS).contains(&age))
            .then(|| value.clone())
    }

    /// The clear generation to pass to [`Self::insert`]; read it before fetching.
    pub fn generation(&self) -> u64 {
        self.clear_gen.load(Ordering::Acquire)
    }

    /// Store a freshly verified directory unless the cache was cleared since `generation`.
    pub fn insert(&self, did: &str, verified_at_ms: i64, generation: u64, value: V) {
        if let Ok(mut guard) = self.slots.lock() {
            if self.clear_gen.load(Ordering::Acquire) == generation {
                guard.insert(did.to_owned(), (verified_at_ms, value));
            }
        }
    }

    /// Forget `did`'s directory, for example after this account enrolled or revoked a
    /// device, and make every in-flight read drop its answer so none can store the
    /// directory as it was before the change. Returns whether a directory was stored.
    pub fn invalidate(&self, did: &str) -> bool {
        let Ok(mut guard) = self.slots.lock() else {
            return false;
        };
        self.clear_gen.fetch_add(1, Ordering::AcqRel);
        guard.remove(did).is_some()
    }

    /// Forget every directory and make in-flight reads drop their answers.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.slots.lock() {
            self.clear_gen.fetch_add(1, Ordering::AcqRel);
            guard.clear();
        }
    }
}

/// An enabled native archive session parked between operations (`B1`).
pub struct ParkedNativeSession<S, G> {
    pub session: S,
    pub gateway: G,
    pub did: String,
    pub device_id: String,
}

/// Shared monotonic timestamp mark tracking when the handle last reconciled
/// archive epochs with the mailbox (`B2`).
pub type SharedEpochSyncMark = Arc<Mutex<Option<Instant>>>;

struct NativeSessionInner<S, G> {
    parked: Option<ParkedNativeSession<S, G>>,
    epoch_sync_mark: SharedEpochSyncMark,
}

/// Per-handle cache of the active native Labyrinth session plus its epoch-sync mark.
///
/// The parked slot, eviction generation, and active `SharedEpochSyncMark` `Arc` are
/// synchronized together under one mutex so `take_for_checkout` always pairs its
/// `checkout_gen` with the exact `SharedEpochSyncMark` of that generation, and `evict`
/// atomically bumps `evict_gen`, clears the old mark, and swaps in a fresh detached
/// `Arc`. Any in-flight pre-eviction session that finishes `sync_epochs_healing_squats`
/// after `evict()` writes only to its detached pre-eviction `Arc` and can never mark
/// the post-eviction generation fresh.
pub struct NativeSessionCache<S, G> {
    inner: Mutex<NativeSessionInner<S, G>>,
    evict_gen: AtomicU64,
}

impl<S, G> Default for NativeSessionCache<S, G> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, G> NativeSessionCache<S, G> {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(NativeSessionInner {
                parked: None,
                epoch_sync_mark: Arc::new(Mutex::new(None)),
            }),
            evict_gen: AtomicU64::new(0),
        }
    }

    pub fn epoch_sync_mark(&self) -> SharedEpochSyncMark {
        self.inner
            .lock()
            .map(|g| Arc::clone(&g.epoch_sync_mark))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner().epoch_sync_mark))
    }

    /// Check out any currently parked session atomically alongside the current eviction
    /// generation and that generation's `SharedEpochSyncMark`.
    pub fn take_for_checkout(
        &self,
    ) -> Result<(Option<ParkedNativeSession<S, G>>, u64, SharedEpochSyncMark), CacheLockPoisoned>
    {
        let mut inner = self.inner.lock().map_err(|_| CacheLockPoisoned)?;
        let gen_at_checkout = self.evict_gen.load(Ordering::Acquire);
        let mark = Arc::clone(&inner.epoch_sync_mark);
        Ok((inner.parked.take(), gen_at_checkout, mark))
    }

    /// Park a session for reuse after a successful operation.
    ///
    /// Rejects parking if the operation failed, the client handle was closed
    /// (`prepare_for_background`), or an eviction (`evict` / `I7` DB hook)
    /// advanced `evict_gen` after `checkout_gen`.
    /// Returns `true` if parked, `false` if discarded.
    pub fn park(
        &self,
        entry: ParkedNativeSession<S, G>,
        checkout_gen: u64,
        succeeded: bool,
        handle_closed: bool,
    ) -> bool {
        if !succeeded || handle_closed {
            return false;
        }
        if let Ok(mut inner) = self.inner.lock() {
            if self.evict_gen.load(Ordering::Acquire) != checkout_gen {
                return false;
            }
            inner.parked = Some(entry);
            return true;
        }
        false
    }

    /// Explicit eviction (account data deleted, backup restarted, or restored).
    ///
    /// Atomically bumps `evict_gen`, drops any parked session, and clears+detaches
    /// the current `epoch_sync_mark` `Arc` so concurrent pre-eviction sessions
    /// cannot write a stale freshness timestamp into the post-eviction generation.
    pub fn evict(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            self.evict_gen.fetch_add(1, Ordering::AcqRel);
            inner.parked = None;
            if let Ok(mut old_val) = inner.epoch_sync_mark.lock() {
                *old_val = None;
            }
            inner.epoch_sync_mark = Arc::new(Mutex::new(None));
        }
    }

    /// Eviction triggered by `MlsAccountDb` cache-eviction hooks (`I7` external
    /// commit or `I9` `prepare_for_background`).
    pub fn evict_from_db_hook(&self) {
        self.evict();
    }

    pub fn has_parked_session(&self) -> bool {
        self.inner.lock().ok().is_some_and(|g| g.parked.is_some())
    }

    pub fn has_epoch_sync_mark(&self) -> bool {
        self.epoch_sync_mark()
            .lock()
            .ok()
            .is_some_and(|g| g.is_some())
    }
}

#[cfg(all(test, not(feature = "shuttle")))]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn spaces_probe_cache_discards_stale_in_flight_result_after_clear() {
        let cache = SpacesProbeCache::new();
        let now = Cell::new(1_000i64);
        let result = cache
            .get_or_probe(
                "https://pds.example",
                SPACES_PROBE_POSITIVE_TTL_MS,
                || now.get(),
                |_| -> Result<bool, ()> {
                    // Concurrent `clear()` lands while the PDS probe is in flight.
                    cache.clear();
                    now.set(1_050);
                    Ok(true)
                },
            )
            .unwrap();
        assert!(result);
        assert!(
            cache.peek_cached_endpoint().is_none(),
            "stale pre-clear positive probe must not populate cache after clear()"
        );
    }

    #[test]
    fn native_session_cache_rejects_stale_park_after_evict_and_clears_sync_mark() {
        let cache = NativeSessionCache::<u64, ()>::new();
        let (_, g0, _) = cache.take_for_checkout().unwrap();
        assert!(cache.park(
            ParkedNativeSession {
                session: 1,
                gateway: (),
                did: "did:plc:alice".to_owned(),
                device_id: "dev-1".to_owned(),
            },
            g0,
            true,
            false,
        ));
        *cache.epoch_sync_mark().lock().unwrap() = Some(Instant::now());

        let (entry, g1, in_flight_mark) = cache.take_for_checkout().unwrap();
        let entry = entry.expect("parked session");

        // DB eviction hook (`I7` / `prepare_for_background`) fires while session is checked out.
        cache.evict_from_db_hook();
        assert!(!cache.has_epoch_sync_mark());

        // Even if the in-flight pre-eviction session writes its detached mark after `evict()`,
        // the post-eviction generation's `epoch_sync_mark` MUST remain cleared.
        *in_flight_mark.lock().unwrap() = Some(Instant::now());
        assert!(!cache.has_epoch_sync_mark());

        // Returning the pre-eviction session must be rejected even if handle is still open.
        assert!(!cache.park(entry, g1, true, false));
        assert!(!cache.has_parked_session());

        // Returning any session when handle is closed must also be rejected.
        let (_, g2, _) = cache.take_for_checkout().unwrap();
        assert!(!cache.park(
            ParkedNativeSession {
                session: 2,
                gateway: (),
                did: "did:plc:alice".to_owned(),
                device_id: "dev-1".to_owned(),
            },
            g2,
            true,
            true,
        ));
        assert!(!cache.has_parked_session());
    }

    #[test]
    fn verified_directory_cache_expires_and_ignores_reads_from_before_a_clear() {
        let cache = VerifiedDirectoryCache::<u32>::new();
        let g0 = cache.generation();
        cache.insert("did:plc:a", 1_000, g0, 7);
        assert_eq!(cache.get("did:plc:a", 1_000), Some(7));
        assert_eq!(
            cache.get("did:plc:a", 1_000 + VERIFIED_DEVICE_DIRECTORY_TTL_MS - 1),
            Some(7)
        );
        assert_eq!(
            cache.get("did:plc:a", 1_000 + VERIFIED_DEVICE_DIRECTORY_TTL_MS),
            None
        );
        assert_eq!(cache.get("did:plc:a", 999), None, "clock moved backwards");
        assert_eq!(cache.get("did:plc:b", 1_000), None);

        // A read that started before sign-out or a DB eviction must not repopulate the cache.
        let stale = cache.generation();
        cache.clear();
        assert_eq!(cache.get("did:plc:a", 1_000), None);
        cache.insert("did:plc:a", 1_000, stale, 9);
        assert_eq!(cache.get("did:plc:a", 1_000), None);
        cache.insert("did:plc:a", 1_000, cache.generation(), 9);
        assert_eq!(cache.get("did:plc:a", 1_000), Some(9));
    }

    #[test]
    fn verified_directory_invalidate_drops_one_did_and_reads_from_before_it() {
        let cache = VerifiedDirectoryCache::<u32>::new();
        let g0 = cache.generation();
        cache.insert("did:plc:self", 1_000, g0, 1);
        cache.insert("did:plc:peer", 1_000, g0, 2);

        // A read of the account's own directory that began before an enrollment or revocation.
        let before_change = cache.generation();
        assert!(
            cache.invalidate("did:plc:self"),
            "a stored directory was dropped"
        );
        assert_eq!(cache.get("did:plc:self", 1_000), None);
        assert_eq!(
            cache.get("did:plc:peer", 1_000),
            Some(2),
            "other DIDs stay cached"
        );
        cache.insert("did:plc:self", 1_000, before_change, 3);
        assert_eq!(
            cache.get("did:plc:self", 1_000),
            None,
            "a read from before the change cannot store the old directory"
        );
        cache.insert("did:plc:self", 1_000, cache.generation(), 4);
        assert_eq!(cache.get("did:plc:self", 1_000), Some(4));
        assert!(!cache.invalidate("did:plc:absent"), "nothing was stored");
    }
}
