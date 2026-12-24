//! What a chat missed before this device's leaf in it was replaced.
//!
//! The entries between the stalled one and the replacement are never readable over MLS again,
//! and the encrypted backup may not hold them yet: another member's device writes them there,
//! and that device may be offline, or refused while some member's server is down. So this device
//! keeps looking, at growing intervals, until the backup accounts for all of them or a month has
//! passed: some are never backed up, and an unsent message leaves no trace of its number.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::MLSError;
use crate::storage::{SqlReadTx, SqlTx};

use super::chat_wire;
use super::deletion_authority::AppliedAccountDeletion;
use super::live_sync::live_integrity::list_state_prefix;
use super::native_client::CatbirdMlsClient;

/// `account_meta` key of the chats still missing entries, as a JSON object from conversation ID
/// to [`MissedEntries`].
const MISSED_ENTRIES_KEY: &str = "native.missed_entries";
/// How long after the replacement this device keeps looking.
const LOOK_FOR_MS: i64 = 30 * 24 * 3_600_000;
const FIRST_WAIT_MS: i64 = 10 * 60_000;
const MAX_WAIT_MS: i64 = 24 * 3_600_000;

/// The entries strictly between `after_seq` and `before_seq`, and when to look for them next.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MissedEntries {
    after_seq: i64,
    before_seq: i64,
    since_ms: i64,
    looked_ms: i64,
    wait_ms: i64,
}

impl MissedEntries {
    /// Everything between `after_seq` and `before_seq`, and what `earlier` still wanted.
    fn wanted(earlier: Option<&Self>, after_seq: i64, before_seq: i64, now_ms: i64) -> Self {
        Self {
            after_seq: earlier.map_or(after_seq, |earlier| earlier.after_seq.min(after_seq)),
            before_seq,
            since_ms: now_ms,
            looked_ms: now_ms,
            wait_ms: FIRST_WAIT_MS,
        }
    }

    /// A clock that was set back since does not postpone the next look.
    fn due(&self, now_ms: i64) -> bool {
        now_ms < self.looked_ms || now_ms - self.looked_ms >= self.wait_ms
    }

    fn expired(&self, now_ms: i64) -> bool {
        now_ms.saturating_sub(self.since_ms) >= LOOK_FOR_MS
    }

    fn all_in(&self, seqs: &BTreeSet<i64>) -> bool {
        (self.after_seq.saturating_add(1)..self.before_seq).all(|seq| seqs.contains(&seq))
    }

    fn looked(&mut self, now_ms: i64) {
        self.looked_ms = now_ms;
        // A clock that was ahead at the replacement does not lengthen the month.
        self.since_ms = self.since_ms.min(now_ms);
        self.wait_ms = self.wait_ms.saturating_mul(2).min(MAX_WAIT_MS);
    }
}

fn missed_entries(tx: &SqlReadTx<'_>) -> Result<BTreeMap<String, MissedEntries>, MLSError> {
    Ok(tx
        .get_account_meta(MISSED_ENTRIES_KEY)?
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default())
}

fn store(
    tx: &SqlTx<'_>,
    missed: &BTreeMap<String, MissedEntries>,
    now_ms: i64,
) -> Result<(), MLSError> {
    if missed.is_empty() {
        tx.delete_account_meta(MISSED_ENTRIES_KEY)
    } else {
        tx.put_account_meta(MISSED_ENTRIES_KEY, &serde_json::to_string(missed)?, now_ms)
    }
}

/// `cid` resumes at `before_seq` without having read anything after `after_seq`. Entries it
/// missed at an earlier replacement stay wanted.
pub(super) fn record(
    tx: &SqlTx<'_>,
    cid: &str,
    after_seq: i64,
    before_seq: i64,
    now_ms: i64,
) -> Result<(), MLSError> {
    if after_seq.saturating_add(1) >= before_seq {
        return Ok(());
    }
    let mut missed = missed_entries(tx)?;
    let wanted = MissedEntries::wanted(missed.get(cid), after_seq, before_seq, now_ms);
    missed.insert(cid.to_owned(), wanted);
    store(tx, &missed, now_ms)
}

/// The sequence numbers that an archive holding `messages` (sender and sequence number) and
/// `control_seqs` accounts for. A message of one of `gone`, the senders whose repository is gone
/// right now, is hidden but not accounted for: the account may come back. One with a verified
/// deletion does not, and the deletion itself is never archived.
pub(super) fn accounted_seqs<'a>(
    tx: &SqlReadTx<'_>,
    cid: &str,
    messages: impl Iterator<Item = (Option<&'a str>, u64)>,
    control_seqs: Vec<u64>,
    gone: &BTreeSet<String>,
) -> Result<BTreeSet<i64>, MLSError> {
    let mut deleted = BTreeSet::new();
    let mut accounted = BTreeSet::new();
    let prefix = chat_wire::account_deletion_key(cid, "");
    for (key, raw) in list_state_prefix(tx, &prefix)? {
        if let Some(marker) = AppliedAccountDeletion::decode(&raw) {
            accounted.extend(marker.seqs());
            deleted.insert(key[prefix.len()..].to_owned());
        }
    }
    accounted.extend(
        messages
            .filter(|(sender, _)| {
                sender.is_none_or(|did| !gone.contains(did) || deleted.contains(did))
            })
            .map(|(_, seq)| seq)
            .chain(control_seqs)
            .filter_map(|seq| i64::try_from(seq).ok()),
    );
    Ok(accounted)
}

impl CatbirdMlsClient {
    /// Look in the backup for what a repaired chat missed, where it is time to. `restore` loads a
    /// chat's backup and returns the sequence numbers it accounts for. A failure waits for the
    /// next look. One chat at a time, because each look reads a chat's whole archive while this
    /// device's own backup waits.
    pub(super) fn load_missed_entries(
        &self,
        restore: impl Fn(&str) -> Result<BTreeSet<i64>, MLSError>,
    ) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Ok(());
        }
        let now_ms = self.hooks.now_ms();
        let Some((cid, wanted)) = self
            .db
            .read_tx(|tx| missed_entries(tx))?
            .into_iter()
            .filter(|(_, wanted)| wanted.due(now_ms))
            .min_by_key(|(_, wanted)| wanted.looked_ms)
        else {
            return Ok(());
        };
        let closed = self
            .db
            .read_tx(|tx| tx.get_account_meta(&format!("conversation_closed:{cid}")))?
            .is_some_and(|closed| closed == "true");
        let left = closed || !self.is_own_participation_active(&cid)?;
        let found_all = !left
            && match restore(&cid) {
                Ok(seqs) => wanted.all_in(&seqs),
                Err(error) => {
                    tracing::warn!(conversation_id = cid, %error, "missed entries not loaded");
                    false
                }
            };
        let done = left || found_all || wanted.expired(now_ms);
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            let mut missed = missed_entries(tx)?;
            // A sync that ran meanwhile can have replaced the leaf again.
            if missed.get(&cid) != Some(&wanted) {
                return Ok(());
            }
            if done {
                missed.remove(&cid);
            } else if let Some(entry) = missed.get_mut(&cid) {
                entry.looked(now_ms);
            }
            store(tx, &missed, now_ms)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::live_sync::record_account_deletion;
    use crate::storage::MlsAccountDb;

    #[test]
    fn looks_are_spaced_out_up_to_a_day_apart() {
        let mut missed = MissedEntries::wanted(None, 4, 8, 1_000);
        assert!(!missed.due(1_000 + FIRST_WAIT_MS - 1));
        assert!(missed.due(1_000 + FIRST_WAIT_MS));
        assert!(missed.due(999), "the clock was set back");

        let mut now_ms = 1_000;
        let mut looks = 0;
        while !missed.expired(now_ms) {
            now_ms += missed.wait_ms;
            assert!(missed.due(now_ms));
            missed.looked(now_ms);
            assert!(!missed.due(now_ms));
            looks += 1;
        }
        assert_eq!(missed.wait_ms, MAX_WAIT_MS);
        assert!((30..45).contains(&looks), "{looks} looks in a month");
    }

    #[test]
    fn it_looks_for_a_month() {
        let missed = MissedEntries::wanted(None, 4, 8, 1_000);
        assert!(!missed.expired(1_000 + LOOK_FOR_MS - 1));
        assert!(missed.expired(1_000 + LOOK_FOR_MS));
    }

    #[test]
    fn a_clock_that_was_ahead_does_not_make_it_look_for_longer() {
        let mut missed = MissedEntries::wanted(None, 4, 8, 365 * 24 * 3_600_000);
        missed.looked(1_000);
        assert!(!missed.expired(1_000 + LOOK_FOR_MS - 1));
        assert!(missed.expired(1_000 + LOOK_FOR_MS));
    }

    #[test]
    fn a_verified_deletion_accounts_for_itself_and_for_what_it_hides() {
        const CID: &str = "chat";
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();
        db.write_tx(|tx| record_account_deletion(tx, CID, "did:plc:deleted", 7, 0))
            .unwrap();
        let messages = [
            (Some("did:plc:here"), 4),
            (Some("did:plc:gone"), 5),
            (Some("did:plc:deleted"), 6),
        ];
        let gone = BTreeSet::from(["did:plc:gone", "did:plc:deleted"].map(str::to_owned));
        let seqs = db
            .read_tx(|tx| accounted_seqs(tx, CID, messages.into_iter(), vec![8], &gone))
            .unwrap();
        assert_eq!(seqs, BTreeSet::from([4, 6, 7, 8]));
    }

    #[test]
    fn only_the_entries_in_between_are_wanted() {
        let missed = MissedEntries::wanted(None, 4, 8, 0);
        assert!(missed.all_in(&BTreeSet::from([5, 6, 7])));
        assert!(!missed.all_in(&BTreeSet::from([4, 5, 6, 8])));
        assert!(!missed.all_in(&BTreeSet::from([4, 6, 7, 8])));
    }

    #[test]
    fn a_second_repair_still_wants_what_the_first_one_missed() {
        let first = MissedEntries::wanted(None, 4, 8, 0);
        let second = MissedEntries::wanted(Some(&first), 10, 12, 500);
        assert_eq!((second.after_seq, second.before_seq), (4, 12));
        assert_eq!((second.since_ms, second.looked_ms), (500, 500));
    }
}
