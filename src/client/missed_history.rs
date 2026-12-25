//! What a chat missed before this device's leaf in it was replaced.
//!
//! The entries between the stalled one and the replacement are never readable over MLS again,
//! and the encrypted backup may not hold them yet: another member's device writes them there,
//! and that device may be offline, or refused while some member's server is down. So this device
//! keeps looking, at growing intervals, until the backup accounts for all of them. The number of
//! looks is limited: some entries are never backed up, and an unsent message leaves no trace of
//! its number.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::MLSError;
use crate::storage::{SqlReadTx, SqlTx};

use super::chat_wire;
use super::deletion_authority::{AppliedAccountDeletion, StoredAccountDeletion};
use super::live_sync::live_integrity::list_state_prefix;
use super::native_client::CatbirdMlsClient;

/// `account_meta` key of the chats still missing entries, as a JSON object from conversation ID
/// to [`MissedEntries`].
const MISSED_ENTRIES_KEY: &str = "native.missed_entries";
const FIRST_WAIT_MS: i64 = 10 * 60_000;
const MAX_WAIT_MS: i64 = 24 * 3_600_000;
/// How often this device looks: a month's worth. Looks are counted rather than days, so neither
/// a phone that was off nor a clock that was wrong for a while ends the search early.
const MAX_LOOKS: u32 = 36;
/// How many looks it takes until they are a day apart.
const LOOKS_BEFORE_DAILY: u32 = 8;

/// The entries strictly between `after_seq` and `before_seq`, and how the search for them goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MissedEntries {
    after_seq: i64,
    before_seq: i64,
    /// When this device last looked, or the replacement before that.
    looked_ms: i64,
    looks: u32,
}

impl MissedEntries {
    /// Everything between `after_seq` and `before_seq`, and what `earlier` still wanted.
    fn wanted(earlier: Option<&Self>, after_seq: i64, before_seq: i64, now_ms: i64) -> Self {
        Self {
            after_seq: earlier.map_or(after_seq, |earlier| earlier.after_seq.min(after_seq)),
            before_seq,
            looked_ms: now_ms,
            looks: 0,
        }
    }

    /// The wait after the last look, twice as long each time up to a day.
    fn wait_ms(&self) -> i64 {
        (0..self.looks)
            .try_fold(FIRST_WAIT_MS, |wait_ms, _| {
                let doubled = wait_ms * 2;
                (doubled < MAX_WAIT_MS).then_some(doubled)
            })
            .unwrap_or(MAX_WAIT_MS)
    }

    /// A clock that was set back since does not postpone the next look.
    fn due(&self, now_ms: i64) -> bool {
        now_ms < self.looked_ms || now_ms - self.looked_ms >= self.wait_ms()
    }

    /// What is left to do after a look, which says whether the search is over or failed. A failure
    /// lengthens the wait but uses up none of the daily looks, because it says nothing about the
    /// backup: a member's server can be down, or this phone offline, for weeks. A chat whose
    /// backup never loads is tried once a day.
    fn after_look(self, over: Result<bool, MLSError>, now_ms: i64) -> Option<Self> {
        let next = self.looks.saturating_add(1);
        let looks = match over {
            Ok(over) if over || next >= MAX_LOOKS => return None,
            Ok(_) => next,
            Err(_) => next.min(LOOKS_BEFORE_DAILY).max(self.looks),
        };
        Some(Self {
            looked_ms: now_ms,
            looks,
            ..self
        })
    }

    fn all_in(&self, seqs: &BTreeSet<i64>) -> bool {
        (self.after_seq.saturating_add(1)..self.before_seq).all(|seq| seqs.contains(&seq))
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

/// The sequence numbers that an archive holding `messages` and `control_seqs` accounts for. A
/// message of one of `gone`, the senders whose repository is gone right now, is hidden but not
/// accounted for, because the account may come back, unless a verified deletion covers it. The
/// deletion itself is never archived.
pub(super) fn accounted_seqs<'a>(
    tx: &SqlReadTx<'_>,
    cid: &str,
    messages: impl Iterator<Item = ArchivedAs<'a>>,
    control_seqs: Vec<u64>,
    gone: &BTreeSet<String>,
) -> Result<BTreeSet<i64>, MLSError> {
    let prefix = chat_wire::account_deletion_key(cid, "");
    let deletions: BTreeMap<String, StoredAccountDeletion> = list_state_prefix(tx, &prefix)?
        .into_iter()
        .filter_map(|(key, raw)| {
            let marker = AppliedAccountDeletion::decode(&raw)?;
            Some((key[prefix.len()..].to_owned(), marker))
        })
        .collect();
    let deletion_seqs = deletions.values().flat_map(StoredAccountDeletion::seqs);
    let message_seqs = messages.filter_map(|message| {
        let seq = i64::try_from(message.seq).ok()?;
        let hidden_for_now = message.sender.is_some_and(|did| {
            gone.contains(did)
                && !deletions
                    .get(did)
                    .is_some_and(|marker| marker.covers(seq, Some(message.issued_at_ms)))
        });
        (!hidden_for_now).then_some(seq)
    });
    Ok(deletion_seqs
        .chain(message_seqs)
        .chain(
            control_seqs
                .into_iter()
                .filter_map(|seq| i64::try_from(seq).ok()),
        )
        .collect())
}

/// The authenticated position of an archived message.
pub(super) struct ArchivedAs<'a> {
    pub(super) sender: Option<&'a str>,
    pub(super) seq: u64,
    pub(super) issued_at_ms: i64,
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
        let missed = self.db.read_tx(missed_entries)?;
        if missed.is_empty() {
            return Ok(());
        }
        let now_ms = self.hooks.now_ms();
        let Some((cid, wanted)) = missed
            .into_iter()
            .filter(|(_, wanted)| wanted.due(now_ms))
            .min_by_key(|(_, wanted)| wanted.looked_ms)
        else {
            return Ok(());
        };
        let over = self
            .is_conversation_closed(&cid)
            .and_then(|closed| Ok(closed || !self.is_own_participation_active(&cid)?))
            .and_then(|left| Ok(left || wanted.all_in(&restore(&cid)?)));
        if let Err(error) = &over {
            tracing::warn!(conversation_id = cid, %error, "missed entries not loaded");
        }
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            let mut missed = missed_entries(tx)?;
            // A sync that ran meanwhile can have replaced the leaf again.
            if missed.get(&cid) != Some(&wanted) {
                return Ok(());
            }
            missed.remove(&cid);
            if let Some(wanted) = wanted.after_look(over, now_ms) {
                missed.insert(cid, wanted);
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

        let waits: Vec<i64> = (0..MAX_LOOKS)
            .map(|looks| {
                missed.looks = looks;
                missed.wait_ms()
            })
            .collect();
        assert_eq!(waits[..3], [10 * 60_000, 20 * 60_000, 40 * 60_000]);
        assert!(waits.windows(2).all(|pair| pair[0] <= pair[1]));
        let daily = LOOKS_BEFORE_DAILY as usize;
        assert!(waits[daily - 1] < MAX_WAIT_MS && waits[daily] == MAX_WAIT_MS);
        let days = waits.iter().sum::<i64>() / MAX_WAIT_MS;
        assert!((28..=31).contains(&days), "{days} days");
    }

    #[test]
    fn a_failed_look_is_never_the_last_one() {
        let failed = || Err(MLSError::Internal("offline".to_owned()));
        let mut missed = MissedEntries::wanted(None, 4, 8, 0);
        for day in 0..100 {
            missed = missed.after_look(failed(), day).unwrap();
        }
        assert_eq!((missed.looked_ms, missed.wait_ms()), (99, MAX_WAIT_MS));

        let mut looks = 0;
        while let Some(next) = missed.clone().after_look(Ok(false), 100) {
            missed = next.after_look(failed(), 100).unwrap();
            looks += 1;
        }
        assert_eq!(looks + 1, MAX_LOOKS - LOOKS_BEFORE_DAILY);
        assert_eq!(missed.after_look(Ok(true), 100), None);
    }

    #[test]
    fn a_verified_deletion_accounts_for_itself_and_for_what_it_covers() {
        const CID: &str = "chat";
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();
        db.write_tx(|tx| record_account_deletion(tx, CID, "did:plc:deleted", 7, 0))
            .unwrap();
        let messages = [
            ("did:plc:here", 4),
            ("did:plc:gone", 5),
            ("did:plc:deleted", 6),
            ("did:plc:deleted", 9),
        ]
        .map(|(sender, seq)| ArchivedAs {
            sender: Some(sender),
            seq,
            issued_at_ms: 0,
        });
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
        let mut first = MissedEntries::wanted(None, 4, 8, 0);
        first.looks = 9;
        let second = MissedEntries::wanted(Some(&first), 10, 12, 500);
        assert_eq!((second.after_seq, second.before_seq), (4, 12));
        assert_eq!((second.looked_ms, second.looks), (500, 0));
    }
}
