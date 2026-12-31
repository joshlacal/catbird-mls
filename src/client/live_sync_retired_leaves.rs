//! Removal of the leaves that revoked devices leave behind.
//!
//! A device cannot commit its own removal. Erasing one, or removing it from another account's
//! view, therefore leaves its leaf in every group until another member commits the removal:
//! a device of the same account, or an active admin. This does it during an ordinary sync, from
//! the revocations this device has already verified (`I4`), with no read of its own.

use super::super::live_plane::GenericCommitOp;
use super::super::native_client::CatbirdMlsClient;
use super::directories::RetiredDeviceKeys;
use super::{chat_wire, effective_verified_reset_roster};
use crate::client::traits::PlatformChangeEvent;
use crate::error::MLSError;

/// How long a refused removal is left alone.
const RETRY_AFTER_MS: i64 = 60 * 60 * 1_000;

fn retry_at_key(cid: &str) -> String {
    format!("retired_leaf_removal_retry_at:{cid}")
}

impl CatbirdMlsClient {
    /// Remove from `cid` the leaves of the devices in `retired` that this device may remove, and
    /// return how many. A removal that another member's Commit overtakes is dropped (`I3`), and
    /// one that is refused waits [`RETRY_AFTER_MS`]; neither fails the sync.
    pub(super) fn remove_retired_leaves(
        &self,
        cid: &str,
        retired: &RetiredDeviceKeys,
    ) -> Result<u32, MLSError> {
        let targets = self.removable_retired_leaves(cid, retired)?;
        let (Some(own_device), Ok(convo_uuid)) = (
            self.canonical_uuid_v4_device_id(),
            uuid::Uuid::parse_str(cid),
        ) else {
            return Ok(0);
        };
        let mut removed = 0;
        for (did, device) in targets {
            let op = GenericCommitOp::RemoveSpecificDevice {
                target_did: &did,
                target_device_id: &device,
                is_revoked_device_leaf: true,
            };
            match self.commit_generic_transition(cid, &own_device, &convo_uuid, op) {
                Ok(true) => removed += 1,
                Ok(false) => {}
                Err(error) if error.is_stale_coordinates() => break,
                Err(error) => {
                    tracing::warn!(cid, %error, "could not remove a revoked device's leaf");
                    let now_ms = self.hooks.now_ms();
                    let retry_at = now_ms.saturating_add(RETRY_AFTER_MS).to_string();
                    self.db.write_tx(|tx| {
                        tx.put_account_meta(&retry_at_key(cid), &retry_at, now_ms)
                    })?;
                    break;
                }
            }
        }
        if removed > 0 {
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(removed)
    }

    /// The `(did, device)` of `cid`'s revoked leaves this device may remove now.
    ///
    /// An account's last leaf stays, revoked or not: it is what entitles the account's next
    /// device to be added again, and a member that joined later can verify nothing else for it.
    fn removable_retired_leaves(
        &self,
        cid: &str,
        retired: &RetiredDeviceKeys,
    ) -> Result<Vec<(String, String)>, MLSError> {
        let Some(own_device) = self
            .canonical_uuid_v4_device_id()
            .filter(|device| !retired.is_empty() && !retired.holds(&self.normalized_did, device))
        else {
            return Ok(Vec::new());
        };
        let now_ms = self.hooks.now_ms();
        self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(cid)? else {
                return Ok(Vec::new());
            };
            let Some(group) = self
                .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                .filter(|group| group.is_active)
            else {
                return Ok(Vec::new());
            };
            let is_retired = |leaf: &(String, String, Vec<u8>)| {
                let (did, device, key) = leaf;
                retired.holds_leaf(did, device, key)
            };
            let mut targets: Vec<_> = group
                .leaves
                .iter()
                .filter(|leaf| is_retired(leaf))
                .filter(|(did, _, _)| {
                    group
                        .leaves
                        .iter()
                        .any(|other| other.0 == *did && !is_retired(other))
                })
                .collect();
            let holds_own_leaf = group
                .leaves
                .iter()
                .any(|(did, device, _)| *did == self.normalized_did && *device == own_device);
            if targets.is_empty()
                || !holds_own_leaf
                || Self::is_conversation_closed_tx(tx, cid)?
                || tx
                    .get_account_meta(&retry_at_key(cid))?
                    .and_then(|raw| raw.parse::<i64>().ok())
                    .is_some_and(|retry_at| {
                        // A clock set back must not put the retry off for longer.
                        now_ms < retry_at && retry_at - now_ms <= RETRY_AFTER_MS
                    })
            {
                return Ok(Vec::new());
            }
            let roster = effective_verified_reset_roster(tx, cid, Some(&convo))?;
            if chat_wire::require_active_admin(roster.as_ref(), &self.normalized_did, cid).is_err()
            {
                targets.retain(|(did, _, _)| *did == self.normalized_did);
            }
            Ok(targets
                .into_iter()
                .map(|(did, device, _)| (did.clone(), device.clone()))
                .collect())
        })
    }
}
