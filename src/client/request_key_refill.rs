//! Keeps this device's direct-request keys stocked on `mls-ds` (`C33`).
//!
//! Each new one-to-one chat uses up one of the recipient device's published request keys, and
//! keys also age out. Enrollment publishes the first batch; this module publishes the later ones.

use super::live_plane::{
    KEY_PACKAGE_REPLENISH_FAILURE_COOLDOWN_MS, KEY_PACKAGE_SERVER_RECHECK_INTERVAL_MS,
};
use super::CatbirdMlsClient;
use crate::error::MLSError;

/// Publish more request keys once fewer than this many are usable.
const REQUEST_KEY_LOW_WATER: u64 = 8;
/// Usable request keys to hold after a refill (`mls-ds` allows 128 per device).
const REQUEST_KEY_TARGET_POOL: u64 = 32;
/// Longest wait between refill attempts that keep failing.
const REQUEST_KEY_MAX_FAILURE_COOLDOWN_MS: i64 = 60 * 60 * 1_000;

const REQUEST_KEY_NEXT_CHECK_META: &str = "direct_request_key_next_check_ms";
const REQUEST_KEY_FAILURES_META: &str = "direct_request_key_refill_failures";

impl CatbirdMlsClient {
    /// A new one-to-one chat arrived, so one of this device's keys is gone: check the pool at the
    /// end of this sync instead of waiting for the next periodic look.
    pub(super) fn note_request_key_used(&self) {
        // Keep a failure's wait: an arrival must not turn it into a retry on every sync.
        let _ = self.db.write_tx(|tx| {
            if tx.get_account_meta(REQUEST_KEY_FAILURES_META)?.is_none() {
                tx.delete_account_meta(REQUEST_KEY_NEXT_CHECK_META)?;
            }
            Ok(())
        });
    }

    /// Non-fatal upkeep at the end of a full `sync()`: read how many request keys `mls-ds` still
    /// holds for this device and publish more when few are left. Keys close to expiry are not
    /// counted as usable by `mls-ds`, so they are replaced the same way.
    pub(super) fn maybe_refill_request_keys(&self) {
        if self.is_handle_closed()
            || self.canonical_uuid_v4_device_id().is_none()
            || self.is_device_pending_approval().unwrap_or(true)
        {
            return;
        }
        let Ok(_guard) = self.kp_replenish_lock.try_lock() else {
            return;
        };
        let Ok((next_check_ms, failures)) = self.db.read_tx(|tx| {
            Ok((
                tx.get_account_meta(REQUEST_KEY_NEXT_CHECK_META)?
                    .and_then(|raw| raw.parse::<i64>().ok()),
                tx.get_account_meta(REQUEST_KEY_FAILURES_META)?
                    .and_then(|raw| raw.parse::<u32>().ok())
                    .unwrap_or(0),
            ))
        }) else {
            return;
        };
        let now_ms = self.hooks.now_ms();
        // A check planned further ahead than any wait below was written under a wrong clock.
        if next_check_ms.is_some_and(|next| {
            now_ms < next && next.saturating_sub(now_ms) <= REQUEST_KEY_MAX_FAILURE_COOLDOWN_MS
        }) {
            return;
        }
        let (wait_ms, failures) = match self.refill_request_keys() {
            Ok(()) => (KEY_PACKAGE_SERVER_RECHECK_INTERVAL_MS, None),
            Err(error) => {
                tracing::warn!(%error, failures, "direct-request key refill failed");
                // Every attempt stores fresh private keys, so repeated failures wait longer.
                let wait = KEY_PACKAGE_REPLENISH_FAILURE_COOLDOWN_MS
                    .saturating_mul(1 << failures.min(6))
                    .min(REQUEST_KEY_MAX_FAILURE_COOLDOWN_MS);
                (wait, Some(failures.saturating_add(1)))
            }
        };
        let _ = self.db.write_tx(|tx| {
            tx.put_account_meta(
                REQUEST_KEY_NEXT_CHECK_META,
                &now_ms.saturating_add(wait_ms).to_string(),
                now_ms,
            )?;
            match failures {
                Some(count) => {
                    tx.put_account_meta(REQUEST_KEY_FAILURES_META, &count.to_string(), now_ms)
                }
                None => tx.delete_account_meta(REQUEST_KEY_FAILURES_META),
            }
        });
    }

    fn refill_request_keys(&self) -> Result<(), MLSError> {
        let device = self.live_device_id()?;
        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let own = self.own_enrolled_device(&device, &signer)?;
        // Absent until the first publication, which enrollment owns. A pool that is switched off
        // stays off: publishing would switch it back on.
        let pool = &own["directRequestKeyPool"];
        if pool["enabled"].as_bool() != Some(true) {
            return Ok(());
        }
        let malformed = || MLSError::InvalidState("Invalid direct-request key pool".into());
        let usable = pool["usableCount"].as_u64().ok_or_else(malformed)?;
        let revision = pool["revision"]
            .as_i64()
            .filter(|revision| *revision >= 1)
            .and_then(|revision| revision.checked_add(1))
            .ok_or_else(malformed)?;
        if usable >= REQUEST_KEY_LOW_WATER {
            return Ok(());
        }
        // `mls-ds` accepts only the next revision, so a publication whose response was lost can
        // not be doubled, and the next check reads the pool it left behind.
        self.publish_request_keys(
            &device,
            &signer,
            auth_generation,
            revision,
            (REQUEST_KEY_TARGET_POOL - usable) as u32,
            self.hooks.now_secs(),
        )
    }
}
