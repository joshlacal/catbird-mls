//! Repair of a conversation whose entry pass keeps stopping at the same entry.
//!
//! An entry this device can never apply holds its cursor for good, and every later entry with
//! it. Protocol v2 has one way out for such a device: it signs `requestLeafRecovery` with
//! `recoveryKind=replace`, another member's device removes and re-adds exactly its leaf, and it
//! resumes from the replacement. Nothing here rejoins on this device's own authority (`I3`):
//! the request asks, and only the verified Welcome that answers it moves the conversation.
//!
//! The entries between the stalled one and the replacement are never readable over MLS again;
//! an encrypted backup is their only source. So the request waits until the failure is lasting.

use std::collections::BTreeSet;

use openmls_basic_credential::SignatureKeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::native_client::CatbirdMlsClient;
use super::directories::is_account_gone;
use super::{stored_roster, EntryPass};
use crate::error::MLSError;
use crate::push::AuthorizedPeerDeviceKey;
use crate::storage::{ConversationRow, SqlReadTx};

/// The failed passes before a repair is due, so one bad answer never asks for one.
const MIN_FAILURES: u32 = 3;
/// How long an entry refused on its own evidence must have been failing.
const REFUSED_FOR_MS: i64 = 10 * 60 * 1_000;
/// How long an entry must have waited for an account directory that does not answer. A server
/// that is only down comes back, and then the entry applies with nothing lost.
const UNREACHABLE_FOR_MS: i64 = 24 * 60 * 60 * 1_000;

/// Why an entry pass stopped at one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum StallCause {
    /// The entry does not verify or apply, or the account it needs no longer exists: the next
    /// pass will find the same.
    Refused,
    /// The directory of an account the entry needs could not be read.
    Unreachable,
}

impl StallCause {
    /// The cause of `error` at one entry, or `None` for a failure of this device, its network
    /// or its service, which says nothing about the entry. `directory_unavailable` says that
    /// `error` is the failed directory read of an account whose key the entry needs.
    pub(super) fn of(error: &MLSError, directory_unavailable: bool) -> Option<Self> {
        if is_account_gone(error) {
            return Some(Self::Refused);
        }
        if directory_unavailable {
            return Some(Self::Unreachable);
        }
        matches!(
            error,
            MLSError::Cryptography(_)
                | MLSError::CommitProcessingFailed { .. }
                | MLSError::DecryptionFailed
                | MLSError::ForkDetected { .. }
                | MLSError::InsufficientPermissions { .. }
                | MLSError::InvalidCommit
                | MLSError::OpenMLS(_)
                | MLSError::OpenMLSError
        )
        .then_some(Self::Refused)
    }
}

/// The entry a conversation's passes stop at, kept until one gets past it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StalledEntry {
    seq: i64,
    cause: StallCause,
    /// When this entry first failed with this cause.
    since_ms: i64,
    failures: u32,
}

impl StalledEntry {
    /// The record after one more failed pass.
    fn failed_again(earlier: Option<Self>, seq: i64, cause: StallCause, now_ms: i64) -> Self {
        match earlier {
            Some(earlier) if earlier.seq == seq && earlier.cause == cause => Self {
                failures: earlier.failures.saturating_add(1),
                // A clock set back must not leave a start in the future.
                since_ms: earlier.since_ms.min(now_ms),
                ..earlier
            },
            _ => Self {
                seq,
                cause,
                since_ms: now_ms,
                failures: 1,
            },
        }
    }

    fn repair_due(&self, now_ms: i64) -> bool {
        let waited_ms = match self.cause {
            StallCause::Refused => REFUSED_FOR_MS,
            StallCause::Unreachable => UNREACHABLE_FOR_MS,
        };
        self.failures >= MIN_FAILURES && now_ms.saturating_sub(self.since_ms) >= waited_ms
    }
}

fn stalled_entry_key(cid: &str) -> String {
    format!("conversation_stalled_entry:{cid}")
}

fn stalled_entry(tx: &SqlReadTx<'_>, cid: &str) -> Result<Option<StalledEntry>, MLSError> {
    // A record this version cannot read is dropped: the next failed passes write a new one.
    Ok(tx
        .get_account_meta(&stalled_entry_key(cid))?
        .and_then(|raw| serde_json::from_str(&raw).ok()))
}

/// Forget the entry `cid` stalled at.
pub(super) fn clear_stalled_entry(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
) -> Result<(), MLSError> {
    tx.delete_account_meta(&stalled_entry_key(cid))
}

impl CatbirdMlsClient {
    /// Record how an entry pass over `cid` ended: `stopped` at an entry and why, or past it.
    pub(super) fn record_entry_pass(
        &self,
        cid: &str,
        pass: &EntryPass,
        stopped: Option<(i64, StallCause)>,
    ) -> Result<(), MLSError> {
        let earlier = self.db.read_tx(|tx| stalled_entry(tx, cid))?;
        let now_ms = self.hooks.now_ms();
        match stopped {
            Some((seq, cause)) => {
                let stalled = StalledEntry::failed_again(earlier, seq, cause, now_ms);
                let raw = serde_json::to_string(&stalled)?;
                self.db
                    .write_tx(|tx| tx.put_account_meta(&stalled_entry_key(cid), &raw, now_ms))
            }
            None if earlier.is_some_and(|earlier| pass.max_seq >= earlier.seq) => {
                self.db.write_tx(|tx| clear_stalled_entry(tx, cid))
            }
            None => Ok(()),
        }
    }

    /// `cid` has been stopped at one entry long enough to ask for a new leaf.
    pub(super) fn repair_due(&self, cid: &str) -> Result<bool, MLSError> {
        let now_ms = self.hooks.now_ms();
        self.db.read_tx(|tx| {
            Ok(stalled_entry(tx, cid)?.is_some_and(|stalled| stalled.repair_due(now_ms)))
        })
    }

    /// Sign this device's own `replace` request for `cid` when its repair is due. The state is
    /// mls-ds's view and only binds the request's coordinate; the device that fulfills the
    /// request checks that coordinate against its own verified group.
    pub(super) fn request_repair_if_due(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        cid: &str,
    ) -> Result<(), MLSError> {
        if !self.repair_due(cid)? || !self.is_own_participation_active(cid)? {
            return Ok(());
        }
        let Some(state) = self.own_recovery_state(canonical_dev_id, signer, cid)? else {
            return Ok(());
        };
        tracing::warn!(
            cid,
            "conversation is stopped at one entry; asking for a new leaf"
        );
        self.ensure_own_leaf_recovery(
            canonical_dev_id,
            signer,
            auth_generation,
            cid,
            &state["state"],
        )
    }

    /// This account is not known to have left `cid`: its verified roster lists it as active, or
    /// there is none.
    pub(super) fn is_own_participation_active(&self, cid: &str) -> Result<bool, MLSError> {
        self.db.read_tx(|tx| {
            Ok(stored_roster(tx, cid)?.is_none_or(|roster| {
                roster
                    .get(&self.normalized_did)
                    .and_then(|entry| entry["status"].as_str())
                    == Some("active")
            }))
        })
    }

    /// The conversation state a recovery request of this device binds, or `None` while this
    /// device may not read it.
    pub(super) fn own_recovery_state(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        cid: &str,
    ) -> Result<Option<Value>, MLSError> {
        match self.query_signed_chat_ds(
            "blue.catbird.chat.getConversationState",
            &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
            canonical_dev_id,
            signer,
        ) {
            Ok(state) => Ok(Some(state)),
            Err(MLSError::InvalidState(code))
                if matches!(
                    code.as_str(),
                    "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether the Welcome at `transition_seq` replaces the active group of `row`: its passes
    /// stop at an entry, so this device asked for a new leaf, and the entry still stops it.
    ///
    /// One more pass runs first. When the entry applies after all, the pass goes on to the
    /// Commit that replaced this device's leaf, and nothing before that is skipped. An error
    /// leaves the Welcome pending.
    pub(super) fn repairs_stalled_row(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        row: &ConversationRow,
        transition_seq: i64,
    ) -> Result<bool, MLSError> {
        let cid = row.conversation_id.as_str();
        let stalled = || self.db.read_tx(|tx| stalled_entry(tx, cid));
        let before = stalled()?;
        if transition_seq <= row.last_seq || before.is_none() {
            return Ok(false);
        }
        let Err(error) = self.sync_conversation_entries(canonical_dev_id, signer, row) else {
            return Ok(false);
        };
        let now_ms = self.hooks.now_ms();
        // A pass that the network or this device failed leaves the record as it was, and says
        // nothing about whether the entry applies by now.
        let after = stalled()?;
        let still_refused = StallCause::of(&error, false).is_some()
            || (after != before && after.is_some_and(|stalled| stalled.repair_due(now_ms)));
        // The replaced leaf may no longer read the entries before its replacement.
        let access_ended = matches!(
            &error,
            MLSError::InvalidState(code)
                if matches!(code.as_str(), "NotEntitled" | "AccessOutsideMembershipInterval")
        );
        if still_refused || access_ended {
            return Ok(true);
        }
        Err(error)
    }

    /// The leaves of `row`'s local group whose keys this device already verified there and has
    /// since seen no revocation for. The replacement keeps the leaves of an account that is gone
    /// until someone removes them, and that account's directory proves nothing any more.
    pub(super) fn known_unrevoked_leaves(
        &self,
        row: &ConversationRow,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        let leaves: Vec<_> = self
            .db
            .read_tx(|tx| self.load_cached_group_roster(tx, &row.group_id, row.epoch))?
            .map(|roster| roster.leaves)
            .unwrap_or_default();
        let dids: BTreeSet<&str> = leaves.iter().map(|(did, _, _)| did.as_str()).collect();
        let retired = self.retired_device_keys(dids)?;
        Ok(leaves
            .into_iter()
            .filter(|(did, device, _)| !retired.holds(did, device))
            .map(
                |(did, device_id, signature_public_key)| AuthorizedPeerDeviceKey {
                    did,
                    device_id,
                    signature_public_key,
                },
            )
            .collect())
    }
}

/// The `known` leaves of `did`, standing in for its directory that failed with `error`. Without
/// one, that failure stands.
pub(super) fn known_leaves_of(
    known: &[AuthorizedPeerDeviceKey],
    did: &str,
    error: MLSError,
) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
    let leaves: Vec<_> = known
        .iter()
        .filter(|leaf| leaf.did == did)
        .cloned()
        .collect();
    if leaves.is_empty() {
        return Err(error);
    }
    Ok(leaves)
}

#[cfg(test)]
mod tests {
    use super::super::directories::directory_read_refused;
    use super::*;

    fn after(failures: &[(i64, StallCause, i64)]) -> StalledEntry {
        failures
            .iter()
            .fold(None, |earlier, (seq, cause, at)| {
                Some(StalledEntry::failed_again(earlier, *seq, *cause, *at))
            })
            .unwrap()
    }

    #[test]
    fn a_repair_waits_for_repeated_failures_over_time() {
        use StallCause::{Refused, Unreachable};
        let due = |failures: &[(i64, StallCause, i64)], now_ms| after(failures).repair_due(now_ms);
        let refused = [(7, Refused, 0), (7, Refused, 1), (7, Refused, 2)];
        assert!(!due(&refused, REFUSED_FOR_MS - 1), "too soon");
        assert!(due(&refused, REFUSED_FOR_MS));
        assert!(!due(&refused[..2], REFUSED_FOR_MS), "too few");
        let moved = [(7, Refused, 0), (7, Refused, 1), (8, Refused, 2)];
        assert!(!due(&moved, REFUSED_FOR_MS), "another entry starts over");

        let down = [
            (7, Unreachable, 0),
            (7, Unreachable, 1),
            (7, Unreachable, 2),
        ];
        assert!(!due(&down, REFUSED_FOR_MS), "a server may only be down");
        assert!(due(&down, UNREACHABLE_FOR_MS));
        let then_refused = [(7, Unreachable, 0), (7, Unreachable, 1), (7, Refused, 9)];
        assert!(
            !due(&then_refused, UNREACHABLE_FOR_MS),
            "another cause starts over"
        );

        let set_back = [(7, Refused, 900_000), (7, Refused, 5), (7, Refused, 6)];
        assert!(due(&set_back, REFUSED_FOR_MS + 5), "a clock set back");
    }

    #[test]
    fn only_a_failure_of_the_entry_itself_counts() {
        let refused = [
            MLSError::Cryptography("process Commit".into()),
            MLSError::InsufficientPermissions {
                operation: "leaf".into(),
            },
            MLSError::DecryptionFailed,
        ];
        for error in refused {
            assert_eq!(
                StallCause::of(&error, false),
                Some(StallCause::Refused),
                "{error:?}"
            );
        }
        let transient = [
            MLSError::Internal("HTTP 502".into()),
            MLSError::InvalidState("RateLimitExceeded".into()),
            MLSError::StorageFailed,
            MLSError::ContextClosed,
        ];
        for error in transient {
            assert_eq!(StallCause::of(&error, false), None, "{error:?}");
        }
        assert_eq!(
            StallCause::of(&MLSError::Internal("HTTP 503".into()), true),
            Some(StallCause::Unreachable)
        );
        let gone = directory_read_refused("listRecords", 400, br#"{"error":"RepoNotFound"}"#);
        for directory_unavailable in [true, false] {
            assert_eq!(
                StallCause::of(&gone, directory_unavailable),
                Some(StallCause::Refused)
            );
        }
    }
}
