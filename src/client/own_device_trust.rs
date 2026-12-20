//! UI-only trust hints for this account's other devices.
//!
//! A device restored with the recovery code starts with an empty
//! `recognized_own_device:{id}` list, so every sibling looked unrecognized on it. Two local
//! markers let the Devices screen tell a sibling that was already part of the account from
//! one that appeared later:
//!
//! - [`ENROLLMENT_DIRECTORY_SNAPSHOT_META`]: the account's PDS device directory, proved under
//!   the account's `#atproto` key, as it stood just before this device enrolled.
//! - [`admitted_this_device_key`]: the own-account device whose verified leaf-recovery
//!   fulfillment admitted this device to a conversation.
//!
//! Neither marker is `recognized_own_device:{id}`. That key also lets a sibling be admitted
//! automatically into this device's other conversations, so only an explicit
//! `approve_device` writes it. These markers change labels and alerts, never admission.

use std::collections::BTreeMap;

use super::native_client::CatbirdMlsClient;
use crate::client::traits::PlatformChangeEvent;
use crate::error::MLSError;

/// The account's verified PDS device directory (device ID to signature key hex, this device
/// excluded) captured once, just before this device's first enrollment.
pub(crate) const ENROLLMENT_DIRECTORY_SNAPSHOT_META: &str = "own_device_directory_at_enrollment";

/// Account-meta key holding the signature key hex of the own-account device that admitted
/// this device through a verified leaf-recovery fulfillment.
pub(crate) fn admitted_this_device_key(device_id: &str) -> String {
    format!("admitted_this_device:{device_id}")
}

/// Account-meta key recording that a device admitted with a recovery-code proof has already
/// been reported through `OwnDeviceAddedWithRecoveryCode` (value: its key hex).
pub(crate) fn recovery_added_device_notice_key(device_id: &str) -> String {
    format!("recovery_added_device_notified:{device_id}")
}

/// Whether a sibling `device_id` holding `key_hex` was in this device's enrollment snapshot,
/// and whether it is the device that admitted this one. Both need the exact key.
pub(crate) fn sibling_trust_hints(
    get_meta: impl Fn(&str) -> Result<Option<String>, MLSError>,
    device_id: &str,
    key_hex: &str,
) -> Result<(bool, bool), MLSError> {
    let predates = get_meta(ENROLLMENT_DIRECTORY_SNAPSHOT_META)?
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
        .and_then(|snapshot| snapshot.get(device_id).cloned())
        .is_some_and(|snap_hex| snap_hex.eq_ignore_ascii_case(key_hex));
    let admitted = get_meta(&admitted_this_device_key(device_id))?
        .is_some_and(|stored| stored.eq_ignore_ascii_case(key_hex));
    Ok((predates, admitted))
}

impl CatbirdMlsClient {
    /// Record the account's proved PDS device directory before this device enrolls, once.
    /// A failed proof leaves no snapshot: every sibling then keeps the older behaviour.
    pub(crate) fn snapshot_own_directory_before_enrollment(&self, canonical_device_id: &str) {
        let already = self
            .db
            .read_tx(|tx| tx.get_account_meta(ENROLLMENT_DIRECTORY_SNAPSHOT_META))
            .ok()
            .flatten()
            .is_some();
        if already {
            return;
        }
        let directory = match self
            .authorized_pds_device_keys_reusing_verified_directory(&self.normalized_did)
        {
            Ok(keys) => keys
                .into_iter()
                .map(|record| (record.device_id, record.signature_public_key)),
            Err(error) => {
                tracing::warn!(%error, "own device directory unavailable before enrollment; no snapshot");
                return;
            }
        };
        let snapshot: BTreeMap<String, String> = directory
            .into_iter()
            .filter(|(device_id, _)| device_id != canonical_device_id)
            .map(|(device_id, key)| (device_id, hex::encode(key)))
            .collect();
        let Ok(encoded) = serde_json::to_string(&snapshot) else {
            return;
        };
        let now_ms = self.hooks.now_ms();
        if let Err(error) = self.db.write_tx(|tx| {
            if tx
                .get_account_meta(ENROLLMENT_DIRECTORY_SNAPSHOT_META)?
                .is_none()
            {
                tx.put_account_meta(ENROLLMENT_DIRECTORY_SNAPSHOT_META, &encoded, now_ms)?;
            }
            Ok(())
        }) {
            tracing::warn!(%error, "could not store the enrollment directory snapshot");
        }
    }

    /// Report, once per device and across restarts, that this device admitted a new device of
    /// this account on the strength of a recovery-code proof alone.
    pub(crate) fn notify_own_device_added_with_recovery_code(&self, device_id: &str, key: &[u8]) {
        let key_hex = hex::encode(key);
        let notice_key = recovery_added_device_notice_key(device_id);
        let now_ms = self.hooks.now_ms();
        let first = self.db.write_tx(|tx| {
            if tx
                .get_account_meta(&notice_key)?
                .is_some_and(|stored| stored.eq_ignore_ascii_case(&key_hex))
            {
                return Ok(false);
            }
            tx.put_account_meta(&notice_key, &key_hex, now_ms)?;
            Ok(true)
        });
        if matches!(first, Ok(true)) {
            self.notify_change(PlatformChangeEvent::OwnDeviceAddedWithRecoveryCode {
                device_id: device_id.to_owned(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta<'a>(
        entries: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Result<Option<String>, MLSError> + 'a {
        move |key| {
            Ok(entries
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned()))
        }
    }

    #[test]
    fn trust_hints_need_the_exact_key() {
        let snapshot = r#"{"dev-a":"aa11"}"#;
        let entries = [
            (ENROLLMENT_DIRECTORY_SNAPSHOT_META, snapshot),
            ("admitted_this_device:dev-b", "BB22"),
        ];
        assert_eq!(
            sibling_trust_hints(meta(&entries), "dev-a", "AA11").unwrap(),
            (true, false)
        );
        assert_eq!(
            sibling_trust_hints(meta(&entries), "dev-a", "aa12").unwrap(),
            (false, false),
            "a rotated key is a different device"
        );
        assert_eq!(
            sibling_trust_hints(meta(&entries), "dev-b", "bb22").unwrap(),
            (false, true)
        );
        assert_eq!(
            sibling_trust_hints(meta(&[]), "dev-a", "aa11").unwrap(),
            (false, false),
            "no snapshot (enrolled before this change) keeps the old behaviour"
        );
    }
}
