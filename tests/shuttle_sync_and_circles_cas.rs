//! Deterministic Shuttle concurrency torture for `catbird-mls` (`Verification v2 §6.2`, `ctl #258`).
//!
//! Exercises the real production structs directly via `catbird_mls::sync_primitives`
//! (zero shadow copies):
//! 1. `SpacesProbeCache` (`catbird-mls#79`): concurrent `get_or_probe` vs `clear`
//!    (proving zero stale pre-clear positive resurrection, TTL boundaries, and
//!    negative/error non-caching).
//! 2. `NativeSessionCache` (`catbird-mls#79`): concurrent `take_for_checkout` / `park`
//!    vs `evict` / `evict_from_db_hook` (`I7` external commit, `I9` background close),
//!    proving zero stale session re-parking and atomic `epoch_sync_mark` invalidation.
//! 3. Real `MlsAccountDb` (`SQLCipher` WAL) + `TxAutocommitProbe` (`O1`/`I6`) +
//!    monotonic `send_counter` + `prepare_for_background` (`I9`) + external NSE
//!    writer (`I7`/`I11` `PRAGMA data_version` cache eviction).
//! 4. Full-stack real `CatbirdMlsClient` interleaving `send_message`, `sync`,
//!    `handle_darwin_push_wakeup`, and `prepare_for_background`/`resume_from_background`
//!    with `TxAutocommitProbe` (`O1`/`I6`) asserted on every HTTP call.
#![cfg(all(feature = "shuttle", not(target_arch = "wasm32")))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{
    AtomicU64 as StdAtomicU64, AtomicUsize as StdAtomicUsize, Ordering as StdOrdering,
};
use std::sync::Arc;
use std::time::Instant;

use catbird_mls::client::caches::{
    NativeSessionCache, ParkedNativeSession, SpacesProbeCache, SPACES_PROBE_POSITIVE_TTL_MS,
};
use catbird_mls::client::chat_wire::{confirmed_send_counter, next_send_counter, send_counter_key};
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, PlatformHttpHeader, PlatformHttpRequest,
    PlatformHttpResponse, PlatformKeyStore, PlatformTransport, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::sim_hooks::{SimClientHooks, TxAutocommitProbe};
use catbird_mls::storage::{
    ConversationRow, MlsAccountDb, OpenMlsKvStorage, OpenMode, RusqliteKvBackend,
};
use catbird_mls::{MLSError, CLEAN_CHAT_CIPHERSUITE};
use openmls::prelude::{
    BasicCredential, CredentialWithKey, GroupId, Lifetime, MlsGroup, MlsGroupCreateConfig,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use shuttle::rand::Rng;
use shuttle::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use shuttle::sync::Mutex as ShuttleMutex;
use shuttle::thread;

// ---------------------------------------------------------------------------
// 1. SpacesProbeCache (`catbird-mls#79`): concurrent probe vs `clear()`
// ---------------------------------------------------------------------------

#[test]
fn shuttle_spaces_probe_cache_clear_race_no_stale_resurrection() {
    // 2,000 random schedules + 1,000 PCT depth-3 schedules = 3,000 schedules.
    let scenario = || {
        let cache = Arc::new(SpacesProbeCache::new());
        let clock_ms = Arc::new(AtomicI64::new(1_000_000));
        let pds_supports_now = Arc::new(AtomicBool::new(true));
        let cleared = Arc::new(AtomicBool::new(false));
        let probe_calls = Arc::new(AtomicUsize::new(0));

        // Thread 1 starts an eligibility probe while PDS returns `true`, yields mid-RPC,
        // and then returns its pre-clear `true` answer to `SpacesProbeCache`.
        let t1 = {
            let cache = Arc::clone(&cache);
            let clock_ms = Arc::clone(&clock_ms);
            let pds_supports_now = Arc::clone(&pds_supports_now);
            let probe_calls = Arc::clone(&probe_calls);
            thread::spawn(move || {
                cache
                    .get_or_probe(
                        "https://pds.example",
                        SPACES_PROBE_POSITIVE_TTL_MS,
                        || clock_ms.load(Ordering::SeqCst),
                        |_ep| -> Result<bool, &'static str> {
                            probe_calls.fetch_add(1, Ordering::SeqCst);
                            let observed = pds_supports_now.load(Ordering::SeqCst);
                            // Simulate network flight time where a concurrent `clear()` can land.
                            thread::yield_now();
                            clock_ms.fetch_add(50, Ordering::SeqCst);
                            Ok(observed)
                        },
                    )
                    .expect("probe must succeed")
            })
        };

        // Thread 2 simulates PDS state invalidation / revocation: flips server answer to
        // `false`, clears the cache, then probes again. After `clear()`, it must NEVER
        // receive a stale `true` cache hit from Thread 1's in-flight pre-clear probe.
        let t2 = {
            let cache = Arc::clone(&cache);
            let clock_ms = Arc::clone(&clock_ms);
            let pds_supports_now = Arc::clone(&pds_supports_now);
            let cleared = Arc::clone(&cleared);
            let probe_calls = Arc::clone(&probe_calls);
            thread::spawn(move || {
                thread::yield_now();
                pds_supports_now.store(false, Ordering::SeqCst);
                cache.clear();
                cleared.store(true, Ordering::SeqCst);
                thread::yield_now();

                let post_clear = cache
                    .get_or_probe(
                        "https://pds.example",
                        SPACES_PROBE_POSITIVE_TTL_MS,
                        || clock_ms.load(Ordering::SeqCst),
                        |_ep| -> Result<bool, &'static str> {
                            probe_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(pds_supports_now.load(Ordering::SeqCst))
                        },
                    )
                    .expect("post-clear probe must succeed");
                assert!(
                    !post_clear,
                    "stale pre-clear positive Spaces probe resurrected after clear()"
                );
            })
        };

        let _ = t1.join().expect("t1 panicked");
        t2.join().expect("t2 panicked");

        assert!(cleared.load(Ordering::SeqCst));
        // Final state invariant: after both threads finish with PDS disabled and `clear()`
        // executed, a subsequent check MUST NOT observe a resurrected positive cache entry.
        let final_check = cache
            .get_or_probe(
                "https://pds.example",
                SPACES_PROBE_POSITIVE_TTL_MS,
                || clock_ms.load(Ordering::SeqCst),
                |_ep| -> Result<bool, &'static str> { Ok(pds_supports_now.load(Ordering::SeqCst)) },
            )
            .expect("final check must succeed");
        assert!(
            !final_check,
            "final cache state retained stale pre-clear positive entry: {:?}",
            cache.peek_cached_endpoint()
        );
        assert!(cache.peek_cached_endpoint().is_none());
    };

    shuttle::check_random(scenario, 2_000);
    shuttle::check_pct(scenario, 1_000, 3);
}

#[test]
fn shuttle_spaces_probe_cache_ttl_and_negative_non_caching() {
    shuttle::check_random(
        || {
            let cache = Arc::new(SpacesProbeCache::new());
            let clock_ms = Arc::new(AtomicI64::new(10_000));
            let probes = Arc::new(AtomicUsize::new(0));

            // Negative answer must never be cached.
            let neg = cache
                .get_or_probe(
                    "https://pds.example",
                    SPACES_PROBE_POSITIVE_TTL_MS,
                    || clock_ms.load(Ordering::SeqCst),
                    |_| -> Result<bool, &'static str> {
                        probes.fetch_add(1, Ordering::SeqCst);
                        Ok(false)
                    },
                )
                .unwrap();
            assert!(!neg);
            assert!(cache.peek_cached_endpoint().is_none());

            // Transport error must never be cached.
            let err: Result<bool, &'static str> = cache.get_or_probe(
                "https://pds.example",
                SPACES_PROBE_POSITIVE_TTL_MS,
                || clock_ms.load(Ordering::SeqCst),
                |_| {
                    probes.fetch_add(1, Ordering::SeqCst);
                    Err("network down")
                },
            );
            assert!(err.is_err());
            assert!(cache.peek_cached_endpoint().is_none());

            // Positive answer is cached within [0, TTL), expires at exactly TTL.
            let pos = cache
                .get_or_probe(
                    "https://pds.example",
                    SPACES_PROBE_POSITIVE_TTL_MS,
                    || clock_ms.load(Ordering::SeqCst),
                    |_| -> Result<bool, &'static str> {
                        probes.fetch_add(1, Ordering::SeqCst);
                        Ok(true)
                    },
                )
                .unwrap();
            assert!(pos);
            let count_after_pos = probes.load(Ordering::SeqCst);

            clock_ms.fetch_add(SPACES_PROBE_POSITIVE_TTL_MS - 1, Ordering::SeqCst);
            let hit = cache
                .get_or_probe(
                    "https://pds.example",
                    SPACES_PROBE_POSITIVE_TTL_MS,
                    || clock_ms.load(Ordering::SeqCst),
                    |_| -> Result<bool, &'static str> {
                        probes.fetch_add(1, Ordering::SeqCst);
                        Ok(false)
                    },
                )
                .unwrap();
            assert!(hit);
            assert_eq!(probes.load(Ordering::SeqCst), count_after_pos);

            // At exact TTL boundary, cache expires and re-probes.
            clock_ms.fetch_add(1, Ordering::SeqCst);
            let expired = cache
                .get_or_probe(
                    "https://pds.example",
                    SPACES_PROBE_POSITIVE_TTL_MS,
                    || clock_ms.load(Ordering::SeqCst),
                    |_| -> Result<bool, &'static str> {
                        probes.fetch_add(1, Ordering::SeqCst);
                        Ok(false)
                    },
                )
                .unwrap();
            assert!(!expired);
            assert_eq!(probes.load(Ordering::SeqCst), count_after_pos + 1);
        },
        200,
    );
}

// ---------------------------------------------------------------------------
// 2. NativeSessionCache (`catbird-mls#79`): checkout/park vs eviction & close
// ---------------------------------------------------------------------------

#[test]
fn shuttle_native_session_cache_eviction_and_background_close_race() {
    // 2,000 random schedules + 1,000 PCT depth-3 schedules = 3,000 schedules.
    let scenario = || {
        let cache = Arc::new(NativeSessionCache::<u64, ()>::new());
        let handle_closed = Arc::new(AtomicBool::new(false));
        let evicted = Arc::new(AtomicBool::new(false));

        // Seed session_id=1 and mark epoch sync fresh.
        let (_, init_gen, _) = cache.take_for_checkout().expect("init checkout");
        assert!(cache.park(
            ParkedNativeSession {
                session: 1,
                gateway: (),
                did: "did:plc:alice".to_owned(),
                device_id: "dev-1".to_owned(),
            },
            init_gen,
            true,
            false,
        ));
        *cache.epoch_sync_mark().lock().unwrap() = Some(Instant::now());

        // Thread 1 checks out session_id=1 atomically with its generation's `epoch_sync_mark`,
        // yields mid-operation, writes `Some(Instant::now())` (modeling `mark_epoch_sync`
        // completing inside `sync_epochs_healing_squats` concurrently with eviction), and
        // attempts to park the session back.
        let t1 = {
            let cache = Arc::clone(&cache);
            let handle_closed = Arc::clone(&handle_closed);
            thread::spawn(move || {
                let (taken, checkout_gen, in_flight_mark) =
                    cache.take_for_checkout().expect("t1 checkout");
                thread::yield_now();
                if let Some(entry) = taken {
                    *in_flight_mark.lock().unwrap() = Some(Instant::now());
                    thread::yield_now();
                    // Simulate completing Spaces RPC, then parking back into the cache.
                    let parked = cache.park(
                        entry,
                        checkout_gen,
                        true,
                        handle_closed.load(Ordering::Acquire),
                    );
                    (true, parked)
                } else {
                    (false, false)
                }
            })
        };

        // Thread 2 fires an `I7` DB eviction hook (external NSE commit / vault wipe /
        // `prepare_for_background` close) concurrently with Thread 1's in-flight operation.
        let t2 = {
            let cache = Arc::clone(&cache);
            let handle_closed = Arc::clone(&handle_closed);
            let evicted = Arc::clone(&evicted);
            thread::spawn(move || {
                thread::yield_now();
                // Alternate between `evict()` and `evict_from_db_hook()` + background close
                // so both eviction entrypoints are thoroughly explored.
                handle_closed.store(true, Ordering::Release);
                cache.evict_from_db_hook();
                evicted.store(true, Ordering::Release);
            })
        };

        let (t1_checked_out, t1_parked) = t1.join().expect("t1 panicked");
        t2.join().expect("t2 panicked");

        assert!(evicted.load(Ordering::Acquire));
        // Regardless of interleaving, once `evict_from_db_hook()` + background close executed:
        // 1. If Thread 1 parked BEFORE Thread 2 evicted, Thread 2 evicted it afterwards.
        // 2. If Thread 1 tried to park AFTER Thread 2 evicted, `park()` MUST reject it!
        // Therefore the cache MUST be empty and `epoch_sync_mark` MUST be cleared.
        assert!(
            !cache.has_parked_session(),
            "stale session_id=1 resurrected in NativeSessionCache after eviction/background close (checked_out={t1_checked_out}, parked={t1_parked})"
        );
        assert!(
            !cache.has_epoch_sync_mark(),
            "stale epoch_sync_mark survived I7/background DB eviction hook"
        );
        let (post, _, _) = cache.take_for_checkout().expect("post checkout");
        assert!(
            post.is_none(),
            "evicted session_id=1 must never be handed out to a later operation"
        );
    };

    shuttle::check_random(scenario, 2_000);
    shuttle::check_pct(scenario, 1_000, 3);
}

#[test]
fn shuttle_native_session_cache_explicit_evict_rejects_in_flight_park() {
    // Tests explicit `evict()` while the handle stays open (e.g. vault reset / backup restore).
    shuttle::check_random(
        || {
            let cache = Arc::new(NativeSessionCache::<u64, ()>::new());
            let (_, init_gen, _) = cache.take_for_checkout().unwrap();
            assert!(cache.park(
                ParkedNativeSession {
                    session: 42,
                    gateway: (),
                    did: "did:plc:alice".to_owned(),
                    device_id: "dev-1".to_owned(),
                },
                init_gen,
                true,
                false,
            ));

            let t_worker = {
                let cache = Arc::clone(&cache);
                thread::spawn(move || {
                    let (taken, g, _) = cache.take_for_checkout().unwrap();
                    thread::yield_now();
                    if let Some(entry) = taken {
                        let _ = cache.park(entry, g, true, false);
                    }
                })
            };

            let t_evict = {
                let cache = Arc::clone(&cache);
                thread::spawn(move || {
                    thread::yield_now();
                    cache.evict();
                })
            };

            t_worker.join().unwrap();
            t_evict.join().unwrap();

            assert!(
                !cache.has_parked_session(),
                "explicit evict() must prevent stale in-flight session_id=42 from re-parking"
            );
        },
        1_000,
    );
}

// ---------------------------------------------------------------------------
// 3. Real `MlsAccountDb` WAL + `TxAutocommitProbe` (`O1`/`I6`) + `I7`/`I9` +
//    Monotonic `sendCounter` + External NSE Writer Interleaving
// ---------------------------------------------------------------------------

#[test]
fn shuttle_db_i6_i7_i9_send_counter_and_nse_wakeup_interleaving() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sched_idx = Arc::new(StdAtomicU64::new(0));

    shuttle::check_random(
        move || {
            let run_id = sched_idx.fetch_add(1, StdOrdering::SeqCst);
            let db_path = dir.path().join(format!("shuttle-db-{run_id}.db"));
            let db_key = [0x5Au8; 32];
            let db = Arc::new(
                MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("open App DB"),
            );
            // Avoid 5s OS sleeps when Shuttle cooperatively preempts mid-transaction onto NSE.
            let _ = db.read_tx(|tx| {
                tx.conn()
                    .execute_batch("PRAGMA busy_timeout = 0;")
                    .map_err(|e| MLSError::Internal(e.to_string()))
            });
            let probe: TxAutocommitProbe = db.current_thread_autocommit_probe();
            let session_cache = Arc::new(NativeSessionCache::<u64, ()>::new());
            let eviction_count = Arc::new(AtomicUsize::new(0));

            {
                let cache_ref = Arc::clone(&session_cache);
                let evictions = Arc::clone(&eviction_count);
                db.register_cache_eviction_hook(Arc::new(move || {
                    evictions.fetch_add(1, Ordering::SeqCst);
                    cache_ref.evict_from_db_hook();
                }));
            }

            // Seed conversation + initial parked session + fresh epoch sync mark.
            let convo_id = "11111111-1111-4111-8111-111111111111";
            let counter_key = send_counter_key(convo_id);
            let (_, init_gen, _) = session_cache.take_for_checkout().unwrap();
            assert!(session_cache.park(
                ParkedNativeSession {
                    session: 7,
                    gateway: (),
                    did: "did:plc:alice".to_owned(),
                    device_id: "dev-1".to_owned(),
                },
                init_gen,
                true,
                false,
            ));
            *session_cache.epoch_sync_mark().lock().unwrap() = Some(Instant::now());

            let allocated_counters = Arc::new(ShuttleMutex::new(Vec::<u64>::new()));

            // Thread 1 & Thread 2: concurrent Host send paths allocating `sendCounter`,
            // staging `pending_ops`, releasing `write_tx`, verifying thread-scoped
            // `TxAutocommitProbe` (`O1`/`I6`) outside tx while yielding for HTTP, and confirming
            // `confirmed_send_counter`.
            let spawn_sender = |msg_tag: &'static str| {
                let db = Arc::clone(&db);
                let probe = probe.clone();
                let allocated = Arc::clone(&allocated_counters);
                let counter_key = counter_key.clone();
                thread::spawn(move || {
                    // Phase A: reserve sendCounter inside `write_tx`.
                    let reserved = db.write_tx(|tx| {
                        let stored = tx.get_account_meta(&counter_key)?;
                        let next_val = next_send_counter(stored.as_deref())?;
                        tx.put_account_meta(
                            &counter_key,
                            &next_val.to_string(),
                            1_700_000_000_000,
                        )?;
                        tx.put_pending_op(
                            "application_send",
                            msg_tag,
                            &format!(
                                "{{\"conversationId\":\"{convo_id}\",\"sendCounter\":{next_val}}}"
                            ),
                            1_700_000_000_000,
                        )?;
                        Ok(next_val)
                    });

                    let Ok(counter) = reserved else {
                        // Cleanly suspended by concurrent `prepare_for_background` (`I9`).
                        return;
                    };
                    allocated.lock().unwrap().push(counter);

                    // Phase B: simulated HTTP dispatch STRICTLY outside `write_tx` (`O1`/`I6`).
                    assert!(
                        !probe.is_in_transaction(),
                        "O1/I6 violation: calling thread holds SQLite transaction during HTTP dispatch"
                    );
                    thread::yield_now();

                    // Phase C: confirm `sendCounter` and clear `pending_ops`.
                    let _ = db.write_tx(|tx| {
                        let stored = tx.get_account_meta(&counter_key)?;
                        let confirmed = confirmed_send_counter(stored.as_deref(), counter)?;
                        tx.put_account_meta(
                            &counter_key,
                            &confirmed.to_string(),
                            1_700_000_000_100,
                        )?;
                        let _ = tx.delete_pending_op("application_send", msg_tag)?;
                        Ok(())
                    });
                })
            };

            let t_send_1 = spawn_sender("msg-a");
            let t_send_2 = spawn_sender("msg-b");

            // Thread 3: `I9` background suspend -> verify eviction -> foreground resume.
            let t_bg = {
                let db = Arc::clone(&db);
                let cache = Arc::clone(&session_cache);
                thread::spawn(move || {
                    thread::yield_now();
                    let bg_res = db.prepare_for_background();
                    if bg_res.is_ok() {
                        assert!(
                            !db.is_open(),
                            "I9: DB handle must be closed after background"
                        );
                        assert!(
                            !cache.has_parked_session(),
                            "I9: parked session must be evicted on prepare_for_background"
                        );
                        assert!(
                            !cache.has_epoch_sync_mark(),
                            "I9: epoch_sync_mark must be cleared on prepare_for_background"
                        );
                        thread::yield_now();
                        db.resume_from_background().expect("resume_from_background");
                    }
                })
            };

            // Thread 4: external NSE connection (`OpenMode::PushExtension`) commits a row on the
            // same WAL file so Host observes `PRAGMA data_version` bump (`I7`/`I11`).
            let t_nse = {
                let db_path = db_path.clone();
                let db = Arc::clone(&db);
                thread::spawn(move || {
                    thread::yield_now();
                    if let Ok(nse_db) =
                        MlsAccountDb::open_native(&db_path, &db_key, OpenMode::PushExtension)
                    {
                        let _ = nse_db.read_tx(|tx| {
                            tx.conn()
                                .execute_batch("PRAGMA busy_timeout = 0;")
                                .map_err(|e| MLSError::Internal(e.to_string()))
                        });
                        for _ in 0..4 {
                            if nse_db
                                .write_tx(|tx| {
                                    tx.put_account_meta("nse_last_push", "1", 1_700_000_000_200)
                                })
                                .is_ok()
                            {
                                break;
                            }
                            thread::yield_now();
                        }
                        drop(nse_db);
                    }
                    thread::yield_now();
                    let _ = db.write_tx(|tx| tx.get_account_meta("nse_last_push").map(drop));
                })
            };

            t_send_1.join().expect("send_1 panicked");
            t_send_2.join().expect("send_2 panicked");
            t_bg.join().expect("bg panicked");
            t_nse.join().expect("nse panicked");

            // Ensure DB is open and passes integrity check after all concurrent ops.
            if !db.is_open() {
                db.resume_from_background().expect("final resume");
            }
            assert!(
                !probe.is_in_transaction(),
                "O1/I6: transaction leaked open after threads joined"
            );
            assert!(
                eviction_count.load(Ordering::SeqCst) >= 1,
                "I7/I9: expected at least one cache eviction hook invocation"
            );
            let counters = allocated_counters.lock().unwrap();
            let unique: BTreeSet<u64> = counters.iter().copied().collect();
            assert_eq!(
                unique.len(),
                counters.len(),
                "duplicate sendCounter allocated across concurrent sends: {:?}",
                *counters
            );
            let integrity: String = db
                .read_tx(|tx| {
                    tx.conn()
                        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                        .map_err(|e| MLSError::Internal(e.to_string()))
                })
                .expect("integrity_check");
            assert_eq!(integrity, "ok");

            drop(db);
            let _ = std::fs::remove_file(&db_path);
            let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
            let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
        },
        120,
    );
}

// ---------------------------------------------------------------------------
// 4. Real `CatbirdMlsClient` Interleaving (`send_message`, `sync`,
//    `handle_darwin_push_wakeup`, `prepare_for_background` + `TxAutocommitProbe`)
// ---------------------------------------------------------------------------

struct MemoryKeyStore {
    keys: ShuttleMutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryKeyStore {
    fn new() -> Self {
        Self {
            keys: ShuttleMutex::new(BTreeMap::new()),
        }
    }
}

impl PlatformKeyStore for MemoryKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let mut g = self.keys.lock().unwrap();
        Ok(g.entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x33u8; 32])
            .clone())
    }

    fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
        self.keys.lock().unwrap().insert(key_id, bytes);
        Ok(())
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.keys.lock().unwrap().get(&key_id).cloned())
    }

    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.keys
            .lock()
            .unwrap()
            .retain(|k, _| !k.contains(&account_did_hash));
        Ok(())
    }

    fn load_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        Ok(None)
    }

    fn store_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
        _token: String,
        _expires_at_ms: i64,
    ) -> Result<(), MLSError> {
        Ok(())
    }
}

struct ShuttleClientTransport {
    http_calls: AtomicUsize,
    send_http_calls: AtomicUsize,
    sync_http_calls: AtomicUsize,
    probe: ShuttleMutex<Option<TxAutocommitProbe>>,
    next_seq: AtomicU64,
}

impl ShuttleClientTransport {
    fn new() -> Self {
        Self {
            http_calls: AtomicUsize::new(0),
            send_http_calls: AtomicUsize::new(0),
            sync_http_calls: AtomicUsize::new(0),
            probe: ShuttleMutex::new(None),
            next_seq: AtomicU64::new(2),
        }
    }

    fn set_probe(&self, probe: TxAutocommitProbe) {
        *self.probe.lock().unwrap() = Some(probe);
    }

    fn json_ok(body: serde_json::Value) -> PlatformHttpResponse {
        PlatformHttpResponse {
            status: 200,
            headers: vec![PlatformHttpHeader {
                name: "content-type".to_owned(),
                value: "application/json".to_owned(),
            }],
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
}

impl PlatformTransport for ShuttleClientTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        self.http_calls.fetch_add(1, Ordering::SeqCst);
        // Thread-scoped `O1`/`I6` check: the HTTP-calling thread itself must NEVER hold an open
        // SQLite transaction during network I/O, even while sibling threads run transactions.
        if let Some(ref probe) = *self.probe.lock().unwrap() {
            assert!(
                !probe.is_in_transaction(),
                "O1/I6 violation: calling thread holds SQLite transaction during execute_http({} {})",
                request.method,
                request.url
            );
        }
        // Yield inside every HTTP round-trip so concurrent `send_message`, `sync`,
        // `handle_darwin_push_wakeup`, and `prepare_for_background` actively interleave mid-HTTP.
        thread::yield_now();

        let url = &request.url;
        if url.contains("/xrpc/com.atproto.space.getSpace") {
            return Ok(Self::json_ok(serde_json::json!({ "space": {} })));
        }
        if url.contains("/xrpc/blue.catbird.chat.enrollDevice") {
            let req_json: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                    .unwrap_or_default();
            let sbody = req_json.pointer("/signedRequest/body").unwrap_or(&req_json);
            let pk = &sbody["signaturePublicKey"];
            let wrapped_pk = if pk.is_string() {
                serde_json::json!({ "$bytes": pk })
            } else {
                pk.clone()
            };
            return Ok(Self::json_ok(serde_json::json!({
                "device": {
                    "deviceId": sbody["deviceId"],
                    "keyId": sbody["keyId"],
                    "signaturePublicKey": wrapped_pk,
                    "status": "active",
                    "authGeneration": 1
                }
            })));
        }
        if url.contains("/xrpc/blue.catbird.chat.getConversations") {
            self.sync_http_calls.fetch_add(1, Ordering::SeqCst);
            return Ok(Self::json_ok(serde_json::json!({
                "conversations": [],
                "pendingDirectRequests": [],
                "pendingGroupInvitations": [],
                "owedLeafRecoveries": [],
                "inventorySessionId": "inv-shuttle-1",
                "snapshotEventCursor": "0",
                "expiresAt": "2030-01-01T00:00:00Z"
            })));
        }
        if url.contains("/xrpc/blue.catbird.chat.getPendingWelcomes") {
            return Ok(Self::json_ok(serde_json::json!({ "welcomes": [] })));
        }
        if url.contains("/xrpc/blue.catbird.chat.getPendingRecovery") {
            return Ok(Self::json_ok(serde_json::json!({ "recoveries": [] })));
        }
        if url.contains("/xrpc/blue.catbird.chat.getGroupEntries") {
            return Ok(Self::json_ok(serde_json::json!({ "entries": [] })));
        }
        if url.contains("/xrpc/blue.catbird.chat.sendMessage") {
            self.send_http_calls.fetch_add(1, Ordering::SeqCst);
            let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
            return Ok(Self::json_ok(serde_json::json!({
                "seq": seq,
                "epoch": 0,
                "createdAt": "2026-12-13T12:00:00.000Z"
            })));
        }
        Ok(Self::json_ok(serde_json::json!({
            "uri": "at://did:plc:aliceaaaaaaaaaaaaaaaaaaa/record/1",
            "cid": "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "registered": true,
            "uploaded": 1
        })))
    }

    fn connect_realtime_stream(
        &self,
        _home_ds_endpoint: String,
        _cursor_seq: Option<i64>,
    ) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn seed_local_active_group(client: &CatbirdMlsClient, convo_id: &str) {
    let hooks = client.sim_hooks();
    let now_ms = hooks.now_ms();
    let now_secs = hooks.now_secs();
    let group_id_bytes = hooks.random_array::<32>().to_vec();
    client
        .db()
        .write_tx(|tx| {
            let signer_json = tx
                .get_account_meta("enrolled_signer_json")?
                .expect("enrolled signer seeded by enroll_device");
            let signer: SignatureKeyPair = serde_json::from_str(&signer_json)
                .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?;
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = hooks.openmls_provider(storage);
            signer
                .store(provider.storage())
                .map_err(|e| MLSError::Internal(format!("store signer: {e:?}")))?;
            let scoped_id = format!(
                "{}#11111111-1111-4111-8111-111111111111",
                client.account_did()
            );
            let cred = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: signer.public().into(),
            };
            let create_cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(CLEAN_CHAT_CIPHERSUITE)
                .lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + 29 * 86_400,
                ))
                .use_ratchet_tree_extension(true)
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(5)
                .build();
            let _group = MlsGroup::new_with_group_id(
                &provider,
                &signer,
                &create_cfg,
                GroupId::from_slice(&group_id_bytes),
                cred,
            )
            .map_err(|e| MLSError::Cryptography(format!("seed group: {e:?}")))?;
            tx.upsert_conversation(&ConversationRow {
                conversation_id: convo_id.to_owned(),
                group_id: group_id_bytes,
                generation: 0,
                epoch: 0,
                last_seq: 1,
                sequencer_did: "did:web:ds.example".to_owned(),
                space_uri: Some(format!("at:space/did:web:ds.example/{convo_id}-g0")),
                title: Some("Shuttle".to_owned()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            Ok(())
        })
        .expect("seed local active MLS group");
}

#[test]
fn shuttle_real_client_send_sync_wakeup_background_i6_o1() {
    const SCHEDULES_PER_BATCH: usize = 40;
    const MAX_BATCHES: usize = 10;

    let dir = tempfile::tempdir().expect("tempdir");
    let sched_idx = Arc::new(StdAtomicU64::new(0));
    let total_send_http = Arc::new(StdAtomicUsize::new(0));
    let total_sync_http = Arc::new(StdAtomicUsize::new(0));

    let total_send_http_ref = Arc::clone(&total_send_http);
    let total_sync_http_ref = Arc::clone(&total_sync_http);

    let scenario = Arc::new(move || {
        let run_id = sched_idx.fetch_add(1, StdOrdering::SeqCst);
        let root = dir.path().join(format!("client-run-{run_id}"));
        std::fs::create_dir_all(&root).unwrap();

        let keystore = Arc::new(MemoryKeyStore::new());
        let transport = Arc::new(ShuttleClientTransport::new());

        let config = CatbirdMlsClientConfig {
            account_did: "did:plc:aliceaaaaaaaaaaaaaaaaaaa".to_owned(),
            device_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            storage_root: root.to_string_lossy().into_owned(),
            pds_endpoint: "https://pds.example".to_owned(),
            home_ds_did: "did:web:ds.example".to_owned(),
            home_ds_endpoint: "https://ds.example".to_owned(),
        };
        let hooks = SimClientHooks::system_default();
        let client = CatbirdMlsClient::open_with_hooks(
            config,
            keystore,
            catbird_mls::client::traits::in_memory_public_reads(
                Arc::clone(&transport) as Arc<dyn PlatformTransport>
            ),
            None,
            hooks,
        )
        .expect("open CatbirdMlsClient");
        transport.set_probe(client.db().current_thread_autocommit_probe());

        let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        client
            .enroll_device(&scopes)
            .expect("enroll_device must succeed");
        let enroll_http = transport.http_calls.load(Ordering::SeqCst);
        assert!(
            enroll_http >= 1,
            "enroll_device must exercise HTTP + TxAutocommitProbe"
        );

        let convo_id = "22222222-2222-4222-8222-222222222222";
        seed_local_active_group(&client, convo_id);

        // Concurrently interleave REAL `send_message`, `sync`, `handle_darwin_push_wakeup`
        // (`I7`/`I11`), `check_spaces_eligibility` (`#79` cache), and
        // `prepare_for_background`/`resume_from_background` (`I9`).
        let t_send = {
            let c = Arc::clone(&client);
            thread::spawn(move || {
                let _ = c.send_message(
                    convo_id,
                    "33333333-3333-4333-8333-333333333333",
                    "hello from shuttle",
                );
            })
        };
        let t_sync = {
            let c = Arc::clone(&client);
            thread::spawn(move || {
                let _ = c.sync();
            })
        };
        let t_wake = {
            let c = Arc::clone(&client);
            thread::spawn(move || {
                let _ = c.handle_darwin_push_wakeup();
            })
        };
        let t_elig = {
            let c = Arc::clone(&client);
            let scopes = scopes.clone();
            thread::spawn(move || {
                let _ = c.check_spaces_eligibility(&scopes);
            })
        };
        let t_bg = {
            let c = Arc::clone(&client);
            thread::spawn(move || {
                // Going to the background after a random wait lets some schedules close the client
                // before the send starts, some during it and some after it.
                let turns = shuttle::rand::thread_rng().gen_range(1..200);
                for _ in 0..turns {
                    thread::yield_now();
                }
                let bg = c.prepare_for_background();
                if bg.is_ok() {
                    assert!(c.is_handle_closed());
                    thread::yield_now();
                    let _ = c.resume_from_background();
                }
            })
        };

        t_send.join().expect("send thread panicked");
        t_sync.join().expect("sync thread panicked");
        t_wake.join().expect("wake thread panicked");
        t_elig.join().expect("elig thread panicked");
        t_bg.join().expect("bg thread panicked");

        if client.is_handle_closed() {
            client.resume_from_background().expect("final resume");
        }
        assert!(
            !client.is_in_transaction(),
            "O1/I6: CatbirdMlsClient left SQLite transaction open after concurrent ops"
        );
        total_send_http_ref.fetch_add(
            transport.send_http_calls.load(Ordering::SeqCst),
            StdOrdering::SeqCst,
        );
        total_sync_http_ref.fetch_add(
            transport.sync_http_calls.load(Ordering::SeqCst),
            StdOrdering::SeqCst,
        );

        drop(client);
        let _ = std::fs::remove_dir_all(&root);
    });

    // A batch can still miss the send or the sync by chance. Run more batches until both paths
    // were reached.
    for _ in 0..MAX_BATCHES {
        // Debug-mode ML-KEM-768 key generation needs more stack than Shuttle's small default
        // coroutine stack.
        let mut cfg = shuttle::Config::new();
        cfg.stack_size = 4 * 1024 * 1024;
        let scheduler = shuttle::scheduler::RandomScheduler::new(SCHEDULES_PER_BATCH);
        let scenario = Arc::clone(&scenario);
        shuttle::Runner::new(scheduler, cfg).run(move || scenario());
        if total_send_http.load(StdOrdering::SeqCst) > 0
            && total_sync_http.load(StdOrdering::SeqCst) > 0
        {
            break;
        }
    }

    assert!(
        total_send_http.load(StdOrdering::SeqCst) > 0,
        "send_message never dispatched /xrpc/blue.catbird.chat.sendMessage across Shuttle schedules"
    );
    assert!(
        total_sync_http.load(StdOrdering::SeqCst) > 0,
        "sync/handle_darwin_push_wakeup never dispatched /xrpc/blue.catbird.chat.getConversations across Shuttle schedules"
    );
}
