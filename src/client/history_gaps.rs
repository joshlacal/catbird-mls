//! Unified per-conversation history-gap ledger persisted under `labyrinth_state`.
//!
//! Consolidates all sources of missing conversation history:
//! - [`HistoryGapKind::MissingArchiveReceipts`]: missing `I13` sequencer receipt sequence numbers
//!   reported by Labyrinth archive restore or history reindexing.
//! - [`HistoryGapKind::MissedLeafReplacementRange`]: sequence ranges missed before this device's
//!   MLS leaf was replaced, starting as [`HistoryGapStatus::PendingRecovery`] and transitioning to
//!   [`HistoryGapStatus::Permanent`] once `missed_history` exhausts its recovery looks.
//! - [`HistoryGapKind::UndecryptableEntry`]: sequenced application entries that failed decryption
//!   permanently during live sync and can only be replaced by a verified archive copy.
//!
//! Stored as JSON under `labyrinth_state` key `native.history_gaps:<conversation_id>` so no
//! SQLite schema migration is needed.

use serde::{Deserialize, Serialize};

#[cfg(all(not(target_arch = "wasm32"), any(feature = "labyrinth", test)))]
use std::collections::BTreeSet;

#[cfg(not(target_arch = "wasm32"))]
use crate::error::MLSError;
#[cfg(not(target_arch = "wasm32"))]
use crate::storage::{SqlReadTx, SqlTx};

#[cfg(not(target_arch = "wasm32"))]
use super::chat_wire::UndecryptableEntryEvidence;
#[cfg(not(target_arch = "wasm32"))]
use super::live_sync::live_integrity::list_state_prefix;
#[cfg(not(target_arch = "wasm32"))]
use super::native_client::CatbirdMlsClient;
#[cfg(not(target_arch = "wasm32"))]
use super::PlatformChangeEvent;

/// `labyrinth_state` key prefix for per-conversation history-gap ledgers.
pub const HISTORY_GAPS_PREFIX: &str = "native.history_gaps:";

/// `labyrinth_state` key for a single conversation's history-gap ledger.
pub fn history_gaps_key(conversation_id: &str) -> String {
    format!("{HISTORY_GAPS_PREFIX}{conversation_id}")
}

/// Stable deterministic ID for a conversation's missing-archive-receipts gap record.
pub fn missing_archive_receipts_gap_id(conversation_id: &str) -> String {
    format!("missing_archive_receipts:{conversation_id}")
}

/// Stable deterministic ID for a conversation's missed leaf-replacement range gap record.
///
/// Keyed by the inclusive sequence range (`range_start_seq..=range_end_seq`) so multiple disjoint
/// leaf-replacement gaps in the same conversation are preserved independently.
pub fn missed_leaf_replacement_gap_id(
    conversation_id: &str,
    range_start_seq: i64,
    range_end_seq: i64,
) -> String {
    format!("missed_leaf_replacement:{conversation_id}:{range_start_seq}:{range_end_seq}")
}

/// Stable deterministic ID for an undecryptable live entry gap record.
pub fn undecryptable_entry_gap_id(conversation_id: &str, message_id: &str) -> String {
    format!("undecryptable_entry:{conversation_id}:{message_id}")
}

/// Classification of how a history gap originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum HistoryGapKind {
    MissingArchiveReceipts,
    MissedLeafReplacementRange,
    UndecryptableEntry,
}

/// Whether the client is still actively attempting background recovery for this gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum HistoryGapStatus {
    PendingRecovery,
    Permanent,
}

/// Structured record of missing conversation history exposed over UniFFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct HistoryGapRecord {
    pub id: String,
    pub conversation_id: String,
    pub kind: HistoryGapKind,
    pub status: HistoryGapStatus,
    pub seq_numbers: Vec<i64>,
    pub range_start_seq: Option<i64>,
    pub range_end_seq: Option<i64>,
    pub message_id: Option<String>,
    pub sender_did: Option<String>,
    pub sender_device_id: Option<String>,
    pub reason: Option<String>,
    pub discovered_at_ms: i64,
}

#[cfg(not(target_arch = "wasm32"))]
const LEDGER_VERSION: u32 = 1;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedHistoryGapEntry {
    record: HistoryGapRecord,
    #[serde(default)]
    dismissed: bool,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedHistoryGapLedger {
    version: u32,
    entries: Vec<PersistedHistoryGapEntry>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for PersistedHistoryGapLedger {
    fn default() -> Self {
        Self {
            version: LEDGER_VERSION,
            entries: Vec::new(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl PersistedHistoryGapLedger {
    fn active_records(&self) -> Vec<HistoryGapRecord> {
        let mut records: Vec<HistoryGapRecord> = self
            .entries
            .iter()
            .filter(|entry| !entry.dismissed)
            .map(|entry| entry.record.clone())
            .collect();
        records.sort_by(|a, b| {
            a.range_start_seq
                .cmp(&b.range_start_seq)
                .then_with(|| a.discovered_at_ms.cmp(&b.discovered_at_ms))
                .then_with(|| a.id.cmp(&b.id))
        });
        records
    }

    fn has_active(&self) -> bool {
        self.entries.iter().any(|entry| !entry.dismissed)
    }

    fn normalize(&mut self) {
        self.entries.sort_by(|a, b| a.record.id.cmp(&b.record.id));
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_ledger(key: &str, raw: &[u8]) -> Result<PersistedHistoryGapLedger, MLSError> {
    let ledger: PersistedHistoryGapLedger = serde_json::from_slice(raw).map_err(|e| {
        MLSError::Internal(format!(
            "corrupt persisted history gap ledger for '{key}': {e}"
        ))
    })?;
    if ledger.version != LEDGER_VERSION {
        return Err(MLSError::Internal(format!(
            "unsupported persisted history gap ledger version {} for '{key}'",
            ledger.version
        )));
    }
    Ok(ledger)
}

#[cfg(not(target_arch = "wasm32"))]
fn load_ledger(tx: &SqlReadTx<'_>, cid: &str) -> Result<PersistedHistoryGapLedger, MLSError> {
    let key = history_gaps_key(cid);
    let Some(raw) = tx.get_labyrinth_state(&key)? else {
        return Ok(PersistedHistoryGapLedger::default());
    };
    parse_ledger(&key, &raw)
}

#[cfg(not(target_arch = "wasm32"))]
fn save_ledger(
    tx: &SqlTx<'_>,
    cid: &str,
    ledger: &mut PersistedHistoryGapLedger,
    now_ms: i64,
) -> Result<(), MLSError> {
    let key = history_gaps_key(cid);
    if ledger.entries.is_empty() {
        tx.conn()
            .execute("DELETE FROM labyrinth_state WHERE state_key = ?1", [&key])
            .map_err(|e| MLSError::Internal(format!("delete history gap ledger: {e}")))?;
        return Ok(());
    }
    ledger.normalize();
    let bytes = serde_json::to_vec(ledger)
        .map_err(|e| MLSError::Internal(format!("serialize history gap ledger: {e}")))?;
    tx.put_labyrinth_state(&key, &bytes, now_ms)
}

#[cfg(not(target_arch = "wasm32"))]
fn mutate_ledger(
    tx: &SqlTx<'_>,
    cid: &str,
    now_ms: i64,
    mutate: impl FnOnce(&mut PersistedHistoryGapLedger) -> Result<(), MLSError>,
) -> Result<bool, MLSError> {
    let mut ledger = load_ledger(tx, cid)?;
    let before_persisted = ledger.clone();
    let before_active = ledger.active_records();
    mutate(&mut ledger)?;
    ledger.normalize();
    if ledger != before_persisted {
        save_ledger(tx, cid, &mut ledger, now_ms)?;
    }
    Ok(ledger.active_records() != before_active)
}

/// List all active (non-dismissed) history gaps for `cid`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn list_active_gaps(
    tx: &SqlReadTx<'_>,
    cid: &str,
) -> Result<Vec<HistoryGapRecord>, MLSError> {
    Ok(load_ledger(tx, cid)?.active_records())
}

/// Returns `true` if any conversation has at least one active (non-dismissed) history gap.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn has_unresolved_gaps(tx: &SqlReadTx<'_>) -> Result<bool, MLSError> {
    let mut any_active = false;
    for (key, raw) in list_state_prefix(tx, HISTORY_GAPS_PREFIX)? {
        let ledger = parse_ledger(&key, &raw)?;
        if ledger.has_active() {
            any_active = true;
        }
    }
    Ok(any_active)
}

/// Dismiss an acknowledged permanent gap for `cid`.
///
/// Returns `Ok(true)` if an active permanent gap was dismissed, `Ok(false)` if no matching active
/// gap existed, or `Err(MLSError::InvalidState)` if the matching gap is still `PendingRecovery`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn dismiss_permanent_gap(
    tx: &SqlTx<'_>,
    cid: &str,
    gap_id: &str,
    now_ms: i64,
) -> Result<bool, MLSError> {
    mutate_ledger(tx, cid, now_ms, |ledger| {
        if let Some(entry) = ledger
            .entries
            .iter_mut()
            .find(|entry| entry.record.id == gap_id)
        {
            if entry.record.status != HistoryGapStatus::Permanent {
                return Err(MLSError::InvalidState(
                    "only permanent history gaps can be dismissed".into(),
                ));
            }
            entry.dismissed = true;
        }
        Ok(())
    })
}

/// Record or update a `PendingRecovery` leaf-replacement range strictly between `after_seq` and
/// `before_seq` (i.e. inclusive bounds `after_seq + 1 ..= before_seq - 1`).
///
/// Independent disjoint ranges (including earlier `Permanent` gaps) are preserved under their own
/// range-qualified IDs. When an active `PendingRecovery` range is widened to an overlapping
/// range, the superseded pending entry is replaced while preserving its earliest `discovered_at_ms`.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "labyrinth", test)))]
pub(crate) fn record_missed_leaf_replacement(
    tx: &SqlTx<'_>,
    cid: &str,
    after_seq: i64,
    before_seq: i64,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let start_seq = after_seq.saturating_add(1);
    let end_seq = before_seq.saturating_sub(1);
    if start_seq > end_seq {
        return Ok(false);
    }
    let gap_id = missed_leaf_replacement_gap_id(cid, start_seq, end_seq);
    mutate_ledger(tx, cid, now_ms, |ledger| {
        if let Some(existing) = ledger
            .entries
            .iter_mut()
            .find(|entry| entry.record.id == gap_id)
        {
            existing.record.status = HistoryGapStatus::PendingRecovery;
            existing.record.range_start_seq = Some(start_seq);
            existing.record.range_end_seq = Some(end_seq);
            existing.dismissed = false;
        } else {
            let mut discovered_at_ms = now_ms;
            ledger.entries.retain(|entry| {
                let is_overlapping_pending = entry.record.kind
                    == HistoryGapKind::MissedLeafReplacementRange
                    && entry.record.status == HistoryGapStatus::PendingRecovery
                    && matches!(
                        (entry.record.range_start_seq, entry.record.range_end_seq),
                        (Some(es), Some(ee)) if es <= end_seq && start_seq <= ee
                    );
                if is_overlapping_pending {
                    discovered_at_ms = discovered_at_ms.min(entry.record.discovered_at_ms);
                    false
                } else {
                    true
                }
            });
            ledger.entries.push(PersistedHistoryGapEntry {
                record: HistoryGapRecord {
                    id: gap_id,
                    conversation_id: cid.to_owned(),
                    kind: HistoryGapKind::MissedLeafReplacementRange,
                    status: HistoryGapStatus::PendingRecovery,
                    seq_numbers: Vec::new(),
                    range_start_seq: Some(start_seq),
                    range_end_seq: Some(end_seq),
                    message_id: None,
                    sender_did: None,
                    sender_device_id: None,
                    reason: None,
                    discovered_at_ms,
                },
                dismissed: false,
            });
        }
        Ok(())
    })
}

/// Remove the `MissedLeafReplacementRange` record for the specific range strictly between
/// `after_seq` and `before_seq` after recovery completes or the conversation is closed/left,
/// preserving any other independent ranges in the ledger.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "labyrinth", test)))]
pub(crate) fn resolve_missed_leaf_replacement(
    tx: &SqlTx<'_>,
    cid: &str,
    after_seq: i64,
    before_seq: i64,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let start_seq = after_seq.saturating_add(1);
    let end_seq = before_seq.saturating_sub(1);
    if start_seq > end_seq {
        return Ok(false);
    }
    let gap_id = missed_leaf_replacement_gap_id(cid, start_seq, end_seq);
    mutate_ledger(tx, cid, now_ms, |ledger| {
        ledger.entries.retain(|entry| entry.record.id != gap_id);
        Ok(())
    })
}

/// Transition the specific `MissedLeafReplacementRange` record for `(after_seq, before_seq)` from
/// `PendingRecovery` to `Permanent` once `missed_history` exhausts `MAX_LOOKS`.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "labyrinth", test)))]
pub(crate) fn mark_missed_leaf_replacement_permanent(
    tx: &SqlTx<'_>,
    cid: &str,
    after_seq: i64,
    before_seq: i64,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let start_seq = after_seq.saturating_add(1);
    let end_seq = before_seq.saturating_sub(1);
    if start_seq > end_seq {
        return Ok(false);
    }
    let gap_id = missed_leaf_replacement_gap_id(cid, start_seq, end_seq);
    mutate_ledger(tx, cid, now_ms, |ledger| {
        if let Some(existing) = ledger
            .entries
            .iter_mut()
            .find(|entry| entry.record.id == gap_id)
        {
            existing.record.status = HistoryGapStatus::Permanent;
            existing.record.range_start_seq = Some(start_seq);
            existing.record.range_end_seq = Some(end_seq);
        } else {
            ledger.entries.push(PersistedHistoryGapEntry {
                record: HistoryGapRecord {
                    id: gap_id,
                    conversation_id: cid.to_owned(),
                    kind: HistoryGapKind::MissedLeafReplacementRange,
                    status: HistoryGapStatus::Permanent,
                    seq_numbers: Vec::new(),
                    range_start_seq: Some(start_seq),
                    range_end_seq: Some(end_seq),
                    message_id: None,
                    sender_did: None,
                    sender_device_id: None,
                    reason: None,
                    discovered_at_ms: now_ms,
                },
                dismissed: false,
            });
        }
        Ok(())
    })
}

/// Record a permanently undecryptable live application entry in the conversation's gap ledger.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn record_undecryptable_entry(
    tx: &SqlTx<'_>,
    evidence: &UndecryptableEntryEvidence,
) -> Result<bool, MLSError> {
    let cid = evidence.conversation_id.as_str();
    let gap_id = undecryptable_entry_gap_id(cid, &evidence.message_id);
    mutate_ledger(tx, cid, evidence.recorded_at_ms, |ledger| {
        if ledger.entries.iter().any(|entry| entry.record.id == gap_id) {
            return Ok(());
        }
        ledger.entries.push(PersistedHistoryGapEntry {
            record: HistoryGapRecord {
                id: gap_id,
                conversation_id: cid.to_owned(),
                kind: HistoryGapKind::UndecryptableEntry,
                status: HistoryGapStatus::Permanent,
                seq_numbers: vec![evidence.seq],
                range_start_seq: Some(evidence.seq),
                range_end_seq: Some(evidence.seq),
                message_id: Some(evidence.message_id.clone()),
                sender_did: Some(evidence.sender_did.clone()),
                sender_device_id: Some(evidence.sender_device_id.clone()),
                reason: Some(evidence.reason.clone()),
                discovered_at_ms: evidence.recorded_at_ms,
            },
            dismissed: false,
        });
        Ok(())
    })
}

/// Clear an `UndecryptableEntry` gap record once replaced by a verified archive copy or erased.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn clear_undecryptable_entry(
    tx: &SqlTx<'_>,
    cid: &str,
    message_id: &str,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let gap_id = undecryptable_entry_gap_id(cid, message_id);
    mutate_ledger(tx, cid, now_ms, |ledger| {
        ledger.entries.retain(|entry| entry.record.id != gap_id);
        Ok(())
    })
}

/// Reconcile a conversation's gap ledger after a verified archive restore or history reindex.
///
/// - Filters `missing_receipt_seqs` to exclude any sequence numbers already covered by
///   `accounted_seqs` (including verified messages, control markers, and verified account
///   deletions).
/// - Updates or clears the conversation's `MissingArchiveReceipts` gap record.
/// - Clears any `MissedLeafReplacementRange` record whose entire inclusive range is now covered
///   by `accounted_seqs`.
/// - Clears any `UndecryptableEntry` record whose `message_id` was replaced by a verified copy.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "labyrinth", test)))]
pub(crate) fn reconcile_archive_restore(
    tx: &SqlTx<'_>,
    cid: &str,
    missing_receipt_seqs: &[u64],
    accounted_seqs: &BTreeSet<i64>,
    resolved_message_ids: &BTreeSet<String>,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let unaccounted_new: BTreeSet<i64> = missing_receipt_seqs
        .iter()
        .filter_map(|seq| i64::try_from(*seq).ok())
        .filter(|seq| !accounted_seqs.contains(seq))
        .collect();
    let missing_id = missing_archive_receipts_gap_id(cid);

    mutate_ledger(tx, cid, now_ms, |ledger| {
        // 1. Update or clear `MissingArchiveReceipts`.
        if let Some(pos) = ledger
            .entries
            .iter()
            .position(|entry| entry.record.id == missing_id)
        {
            let existing_seqs: BTreeSet<i64> = ledger.entries[pos]
                .record
                .seq_numbers
                .iter()
                .copied()
                .collect();
            let mut merged: BTreeSet<i64> = existing_seqs
                .iter()
                .copied()
                .filter(|seq| !accounted_seqs.contains(seq))
                .collect();
            let has_newly_discovered = unaccounted_new
                .iter()
                .any(|seq| !existing_seqs.contains(seq));
            merged.extend(unaccounted_new.iter().copied());
            if merged.is_empty() {
                ledger.entries.remove(pos);
            } else {
                let entry = &mut ledger.entries[pos];
                entry.record.range_start_seq = merged.iter().next().copied();
                entry.record.range_end_seq = merged.iter().next_back().copied();
                entry.record.seq_numbers = merged.into_iter().collect();
                if has_newly_discovered {
                    entry.dismissed = false;
                }
            }
        } else if !unaccounted_new.is_empty() {
            let range_start_seq = unaccounted_new.iter().next().copied();
            let range_end_seq = unaccounted_new.iter().next_back().copied();
            ledger.entries.push(PersistedHistoryGapEntry {
                record: HistoryGapRecord {
                    id: missing_id,
                    conversation_id: cid.to_owned(),
                    kind: HistoryGapKind::MissingArchiveReceipts,
                    status: HistoryGapStatus::Permanent,
                    seq_numbers: unaccounted_new.into_iter().collect(),
                    range_start_seq,
                    range_end_seq,
                    message_id: None,
                    sender_did: None,
                    sender_device_id: None,
                    reason: None,
                    discovered_at_ms: now_ms,
                },
                dismissed: false,
            });
        }

        // 2. Remove `MissedLeafReplacementRange` entries fully covered by `accounted_seqs` and
        //    `UndecryptableEntry` entries whose message was replaced by a verified copy.
        ledger.entries.retain(|entry| match entry.record.kind {
            HistoryGapKind::MissedLeafReplacementRange => {
                match (entry.record.range_start_seq, entry.record.range_end_seq) {
                    (Some(start), Some(end)) if start <= end => {
                        !(start..=end).all(|seq| accounted_seqs.contains(&seq))
                    }
                    _ => true,
                }
            }
            HistoryGapKind::UndecryptableEntry => entry
                .record
                .message_id
                .as_deref()
                .is_none_or(|msg_id| !resolved_message_ids.contains(msg_id)),
            HistoryGapKind::MissingArchiveReceipts => true,
        });

        Ok(())
    })
}

#[cfg(not(target_arch = "wasm32"))]
impl CatbirdMlsClient {
    /// List active (non-dismissed) history gaps for `conversation_id`.
    pub fn list_history_gaps(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<HistoryGapRecord>, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        self.db.read_tx(|tx| list_active_gaps(tx, conversation_id))
    }

    /// Returns `true` if any conversation in this account database has an unresolved history gap.
    pub fn has_unresolved_history_gaps(&self) -> Result<bool, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        self.db.read_tx(has_unresolved_gaps)
    }

    /// Dismiss an acknowledged permanent history gap for `conversation_id`.
    ///
    /// Returns `true` if an active permanent gap was dismissed (and emits
    /// [`PlatformChangeEvent::MessagesUpdated`]), `false` if no matching active gap existed, or
    /// an error if the gap is still [`HistoryGapStatus::PendingRecovery`].
    pub fn dismiss_history_gap(
        &self,
        conversation_id: &str,
        gap_id: &str,
    ) -> Result<bool, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let now_ms = self.hooks.now_ms();
        let changed = self
            .db
            .write_tx(|tx| dismiss_permanent_gap(tx, conversation_id, gap_id, now_ms))?;
        if changed {
            self.notify_change(PlatformChangeEvent::MessagesUpdated {
                conversation_id: conversation_id.to_owned(),
            });
        }
        Ok(changed)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::storage::MlsAccountDb;

    const CID: &str = "conv-gap-test";

    fn sample_undecryptable(msg_id: &str, seq: i64) -> UndecryptableEntryEvidence {
        UndecryptableEntryEvidence {
            version: 1,
            conversation_id: CID.to_owned(),
            message_id: msg_id.to_owned(),
            entry_id: format!("entry-{seq}"),
            seq,
            epoch: 3,
            sender_did: "did:plc:sender".to_owned(),
            sender_device_id: "dev-1".to_owned(),
            send_counter: Some(42),
            reason: "permanent-decrypt-failure".to_owned(),
            recorded_at_ms: 10_000,
        }
    }

    #[test]
    fn missing_archive_receipts_reconciles_excludes_accounted_and_clears() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();

        // seq 4 is accounted for (e.g. deleted account / control seq) and must be excluded.
        let accounted = BTreeSet::from([1, 2, 4]);
        let changed = db
            .write_tx(|tx| {
                reconcile_archive_restore(tx, CID, &[3, 4, 7], &accounted, &BTreeSet::new(), 1_000)
            })
            .unwrap();
        assert!(changed);

        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].id, missing_archive_receipts_gap_id(CID));
        assert_eq!(gaps[0].kind, HistoryGapKind::MissingArchiveReceipts);
        assert_eq!(gaps[0].status, HistoryGapStatus::Permanent);
        assert_eq!(gaps[0].seq_numbers, vec![3, 7]);
        assert_eq!(gaps[0].range_start_seq, Some(3));
        assert_eq!(gaps[0].range_end_seq, Some(7));
        assert_eq!(gaps[0].discovered_at_ms, 1_000);
        assert!(db.read_tx(has_unresolved_gaps).unwrap());

        // Identical re-restore must be a no-op (no change event).
        let changed_again = db
            .write_tx(|tx| {
                reconcile_archive_restore(tx, CID, &[3, 4, 7], &accounted, &BTreeSet::new(), 2_000)
            })
            .unwrap();
        assert!(!changed_again);

        // Partial resolution clears seq 3, leaving seq 7.
        let changed_partial = db
            .write_tx(|tx| {
                reconcile_archive_restore(
                    tx,
                    CID,
                    &[7],
                    &BTreeSet::from([1, 2, 3, 4]),
                    &BTreeSet::new(),
                    3_000,
                )
            })
            .unwrap();
        assert!(changed_partial);
        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps[0].seq_numbers, vec![7]);
        assert_eq!(gaps[0].range_start_seq, Some(7));
        assert_eq!(gaps[0].range_end_seq, Some(7));

        // Full resolution clears the record completely.
        let changed_clear = db
            .write_tx(|tx| {
                reconcile_archive_restore(
                    tx,
                    CID,
                    &[],
                    &BTreeSet::from([1, 2, 3, 4, 7]),
                    &BTreeSet::new(),
                    4_000,
                )
            })
            .unwrap();
        assert!(changed_clear);
        assert!(db
            .read_tx(|tx| list_active_gaps(tx, CID))
            .unwrap()
            .is_empty());
        assert!(!db.read_tx(has_unresolved_gaps).unwrap());
    }

    #[test]
    fn missed_leaf_replacement_transitions_and_rejects_pending_dismiss() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();

        let changed = db
            .write_tx(|tx| record_missed_leaf_replacement(tx, CID, 4, 8, 1_000))
            .unwrap();
        assert!(changed);

        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].kind, HistoryGapKind::MissedLeafReplacementRange);
        assert_eq!(gaps[0].status, HistoryGapStatus::PendingRecovery);
        assert_eq!(gaps[0].range_start_seq, Some(5));
        assert_eq!(gaps[0].range_end_seq, Some(7));

        // PendingRecovery gaps cannot be dismissed.
        let dismiss_err = db.write_tx(|tx| {
            dismiss_permanent_gap(tx, CID, &missed_leaf_replacement_gap_id(CID, 5, 7), 1_500)
        });
        assert!(dismiss_err.is_err());

        // Transition to Permanent preserves discovered_at_ms and marks changed.
        let perm = db
            .write_tx(|tx| mark_missed_leaf_replacement_permanent(tx, CID, 4, 8, 2_000))
            .unwrap();
        assert!(perm);
        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps[0].status, HistoryGapStatus::Permanent);
        assert_eq!(gaps[0].discovered_at_ms, 1_000);

        // Permanent gap can now be dismissed.
        let dismissed = db
            .write_tx(|tx| {
                dismiss_permanent_gap(tx, CID, &missed_leaf_replacement_gap_id(CID, 5, 7), 3_000)
            })
            .unwrap();
        assert!(dismissed);
        assert!(db
            .read_tx(|tx| list_active_gaps(tx, CID))
            .unwrap()
            .is_empty());
        assert!(!db.read_tx(has_unresolved_gaps).unwrap());
    }

    #[test]
    fn undecryptable_entry_records_and_clears_on_restore() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();
        let ev = sample_undecryptable("msg-1", 12);

        let changed = db
            .write_tx(|tx| record_undecryptable_entry(tx, &ev))
            .unwrap();
        assert!(changed);
        // Recording the same undecryptable entry again is a no-op.
        let changed_dup = db
            .write_tx(|tx| record_undecryptable_entry(tx, &ev))
            .unwrap();
        assert!(!changed_dup);

        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].kind, HistoryGapKind::UndecryptableEntry);
        assert_eq!(gaps[0].status, HistoryGapStatus::Permanent);
        assert_eq!(gaps[0].seq_numbers, vec![12]);
        assert_eq!(gaps[0].message_id.as_deref(), Some("msg-1"));
        assert_eq!(gaps[0].sender_did.as_deref(), Some("did:plc:sender"));
        assert_eq!(gaps[0].sender_device_id.as_deref(), Some("dev-1"));
        assert_eq!(gaps[0].reason.as_deref(), Some("permanent-decrypt-failure"));

        let resolved = db
            .write_tx(|tx| {
                reconcile_archive_restore(
                    tx,
                    CID,
                    &[],
                    &BTreeSet::from([12]),
                    &BTreeSet::from(["msg-1".to_owned()]),
                    20_000,
                )
            })
            .unwrap();
        assert!(resolved);
        assert!(db
            .read_tx(|tx| list_active_gaps(tx, CID))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn dismissed_missing_receipts_do_not_resurrect_unless_new_seqs_appear() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();

        db.write_tx(|tx| {
            reconcile_archive_restore(tx, CID, &[5, 6], &BTreeSet::new(), &BTreeSet::new(), 1_000)
        })
        .unwrap();
        let dismissed = db
            .write_tx(|tx| {
                dismiss_permanent_gap(tx, CID, &missing_archive_receipts_gap_id(CID), 2_000)
            })
            .unwrap();
        assert!(dismissed);

        // Re-observing the same missing seqs keeps it dismissed and emits no change.
        let same = db
            .write_tx(|tx| {
                reconcile_archive_restore(
                    tx,
                    CID,
                    &[5, 6],
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    3_000,
                )
            })
            .unwrap();
        assert!(!same);
        assert!(db
            .read_tx(|tx| list_active_gaps(tx, CID))
            .unwrap()
            .is_empty());

        // Observing a new missing seq resurrects the gap.
        let newer = db
            .write_tx(|tx| {
                reconcile_archive_restore(
                    tx,
                    CID,
                    &[5, 6, 9],
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    4_000,
                )
            })
            .unwrap();
        assert!(newer);
        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].seq_numbers, vec![5, 6, 9]);
    }

    #[test]
    fn ffi_queries_persist_across_encrypted_db_reopen_and_dismiss_emits_event() {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};

        use crate::client::{
            CatbirdMlsClientConfig, PlatformChangeObserver, PlatformHttpRequest,
            PlatformHttpResponse, PlatformKeyStore, PlatformTransport,
        };

        #[derive(Default)]
        struct MemKeyStore(Mutex<HashMap<String, Vec<u8>>>);
        impl PlatformKeyStore for MemKeyStore {
            fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
                Ok(self
                    .0
                    .lock()
                    .unwrap()
                    .entry(format!("db:{account_did_hash}"))
                    .or_insert_with(|| vec![0x3Cu8; 32])
                    .clone())
            }
            fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
                Ok(self.0.lock().unwrap().get(&key_id).cloned())
            }
            fn store_signature_keypair(
                &self,
                key_id: String,
                keypair_bytes: Vec<u8>,
            ) -> Result<(), MLSError> {
                self.0.lock().unwrap().insert(key_id, keypair_bytes);
                Ok(())
            }
            fn delete_account_keys(&self, _: String) -> Result<(), MLSError> {
                Ok(())
            }
            fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
                Ok(None)
            }
            fn store_cached_chat_dpop_token(
                &self,
                _: String,
                _: String,
                _: i64,
            ) -> Result<(), MLSError> {
                Ok(())
            }
        }

        struct NoopTransport;
        impl PlatformTransport for NoopTransport {
            fn execute_http(
                &self,
                _: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, MLSError> {
                Err(MLSError::Internal("unused".into()))
            }
            fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
                Ok(())
            }
        }

        #[derive(Default)]
        struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);
        impl PlatformChangeObserver for RecordingObserver {
            fn on_change(&self, event: PlatformChangeEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let keystore: Arc<dyn PlatformKeyStore> = Arc::new(MemKeyStore::default());
        let transport: Arc<dyn PlatformTransport> = Arc::new(NoopTransport);
        let config = CatbirdMlsClientConfig {
            account_did: "did:plc:gapreopentest".to_owned(),
            device_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            storage_root: tmp.path().to_string_lossy().into_owned(),
            home_ds_did: "did:web:ds.example.test".to_owned(),
            home_ds_endpoint: "https://ds.example.test".to_owned(),
            pds_endpoint: "https://pds.example.test".to_owned(),
        };

        let expected_before_reopen = {
            let observer = Arc::new(RecordingObserver::default());
            let client = CatbirdMlsClient::open(
                config.clone(),
                keystore.clone(),
                transport.clone(),
                Some(observer.clone()),
            )
            .unwrap();
            assert!(!client.ffi_has_unresolved_history_gaps().unwrap());
            assert!(client
                .ffi_list_history_gaps(CID.to_owned())
                .unwrap()
                .is_empty());

            client
                .db
                .write_tx(|tx| {
                    reconcile_archive_restore(
                        tx,
                        CID,
                        &[2, 5],
                        &BTreeSet::new(),
                        &BTreeSet::new(),
                        10_000,
                    )?;
                    record_undecryptable_entry(tx, &sample_undecryptable("msg-u1", 9))?;
                    record_missed_leaf_replacement(tx, CID, 10, 14, 11_000)?;
                    Ok(())
                })
                .unwrap();

            assert!(client.ffi_has_unresolved_history_gaps().unwrap());
            let gaps = client.ffi_list_history_gaps(CID.to_owned()).unwrap();
            assert_eq!(gaps.len(), 3);
            client.prepare_for_background().unwrap();
            gaps
        };

        // Reopen the encrypted SQLCipher database and verify identical structured records.
        let observer2 = Arc::new(RecordingObserver::default());
        let reopened =
            CatbirdMlsClient::open(config, keystore, transport, Some(observer2.clone())).unwrap();
        assert!(reopened.ffi_has_unresolved_history_gaps().unwrap());
        let after_reopen = reopened.ffi_list_history_gaps(CID.to_owned()).unwrap();
        assert_eq!(after_reopen, expected_before_reopen);

        // Dismissing a PendingRecovery gap fails without emitting an event.
        assert!(reopened
            .ffi_dismiss_history_gap(CID.to_owned(), missed_leaf_replacement_gap_id(CID, 11, 13))
            .is_err());
        assert!(observer2.0.lock().unwrap().is_empty());

        // Dismissing a Permanent gap succeeds and emits MessagesUpdated once.
        let dismissed = reopened
            .ffi_dismiss_history_gap(CID.to_owned(), undecryptable_entry_gap_id(CID, "msg-u1"))
            .unwrap();
        assert!(dismissed);
        assert_eq!(
            *observer2.0.lock().unwrap(),
            vec![PlatformChangeEvent::MessagesUpdated {
                conversation_id: CID.to_owned(),
            }]
        );

        // Re-dismissing the same gap is a no-op and emits no additional event.
        let dismissed_again = reopened
            .ffi_dismiss_history_gap(CID.to_owned(), undecryptable_entry_gap_id(CID, "msg-u1"))
            .unwrap();
        assert!(!dismissed_again);
        assert_eq!(observer2.0.lock().unwrap().len(), 1);
        assert_eq!(
            reopened
                .ffi_list_history_gaps(CID.to_owned())
                .unwrap()
                .len(),
            2
        );

        // Dismissing a gap in another conversation emits MessagesUpdated for that conversation only.
        const OTHER_CID: &str = "conv-gap-other";
        reopened
            .db
            .write_tx(|tx| {
                reconcile_archive_restore(
                    tx,
                    OTHER_CID,
                    &[99],
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    12_000,
                )?;
                Ok(())
            })
            .unwrap();
        observer2.0.lock().unwrap().clear();
        assert!(reopened
            .ffi_dismiss_history_gap(
                OTHER_CID.to_owned(),
                missing_archive_receipts_gap_id(OTHER_CID),
            )
            .unwrap());
        assert_eq!(
            *observer2.0.lock().unwrap(),
            vec![PlatformChangeEvent::MessagesUpdated {
                conversation_id: OTHER_CID.to_owned(),
            }]
        );
        assert!(reopened
            .ffi_list_history_gaps(OTHER_CID.to_owned())
            .unwrap()
            .is_empty());
        assert_eq!(
            reopened
                .ffi_list_history_gaps(CID.to_owned())
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn consecutive_disjoint_missed_leaf_gaps_preserve_independent_records() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();

        // First gap: 5..=7 transitions from PendingRecovery to Permanent.
        assert!(db
            .write_tx(|tx| record_missed_leaf_replacement(tx, CID, 4, 8, 1_000))
            .unwrap());
        assert!(db
            .write_tx(|tx| mark_missed_leaf_replacement_permanent(tx, CID, 4, 8, 2_000))
            .unwrap());

        // Second disjoint gap: 21..=24 must not overwrite the earlier permanent gap.
        assert!(db
            .write_tx(|tx| record_missed_leaf_replacement(tx, CID, 20, 25, 3_000))
            .unwrap());

        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0].id, missed_leaf_replacement_gap_id(CID, 5, 7));
        assert_eq!(gaps[0].status, HistoryGapStatus::Permanent);
        assert_eq!(gaps[0].range_start_seq, Some(5));
        assert_eq!(gaps[0].range_end_seq, Some(7));
        assert_eq!(gaps[0].discovered_at_ms, 1_000);

        assert_eq!(gaps[1].id, missed_leaf_replacement_gap_id(CID, 21, 24));
        assert_eq!(gaps[1].status, HistoryGapStatus::PendingRecovery);
        assert_eq!(gaps[1].range_start_seq, Some(21));
        assert_eq!(gaps[1].range_end_seq, Some(24));
        assert_eq!(gaps[1].discovered_at_ms, 3_000);

        // Transitioning the second gap to Permanent keeps both independent records intact.
        assert!(db
            .write_tx(|tx| mark_missed_leaf_replacement_permanent(tx, CID, 20, 25, 4_000))
            .unwrap());
        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0].status, HistoryGapStatus::Permanent);
        assert_eq!(gaps[1].status, HistoryGapStatus::Permanent);
        assert_eq!(gaps[1].discovered_at_ms, 3_000);

        // Widening a third overlapping PendingRecovery range (31..=33 -> 31..=37) supersedes only
        // the overlapping pending record and preserves both earlier permanent gaps.
        assert!(db
            .write_tx(|tx| record_missed_leaf_replacement(tx, CID, 30, 34, 5_000))
            .unwrap());
        assert!(db
            .write_tx(|tx| record_missed_leaf_replacement(tx, CID, 30, 38, 6_000))
            .unwrap());
        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 3);
        assert_eq!(gaps[0].id, missed_leaf_replacement_gap_id(CID, 5, 7));
        assert_eq!(gaps[1].id, missed_leaf_replacement_gap_id(CID, 21, 24));
        assert_eq!(gaps[2].id, missed_leaf_replacement_gap_id(CID, 31, 37));
        assert_eq!(gaps[2].status, HistoryGapStatus::PendingRecovery);
        assert_eq!(gaps[2].discovered_at_ms, 5_000);
    }

    #[test]
    fn resolving_second_missed_leaf_gap_preserves_older_unresolved_gap() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();

        // Older unresolved permanent gap: 5..=7.
        db.write_tx(|tx| record_missed_leaf_replacement(tx, CID, 4, 8, 1_000))
            .unwrap();
        db.write_tx(|tx| mark_missed_leaf_replacement_permanent(tx, CID, 4, 8, 2_000))
            .unwrap();

        // Newer disjoint gap: 21..=24.
        db.write_tx(|tx| record_missed_leaf_replacement(tx, CID, 20, 25, 3_000))
            .unwrap();

        // Resolving only the newer gap must remove 21..=24 and preserve 5..=7.
        let changed = db
            .write_tx(|tx| resolve_missed_leaf_replacement(tx, CID, 20, 25, 4_000))
            .unwrap();
        assert!(changed);

        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].id, missed_leaf_replacement_gap_id(CID, 5, 7));
        assert_eq!(gaps[0].status, HistoryGapStatus::Permanent);
        assert_eq!(gaps[0].range_start_seq, Some(5));
        assert_eq!(gaps[0].range_end_seq, Some(7));
        assert!(db.read_tx(has_unresolved_gaps).unwrap());

        // Reconciling an archive restore that covers a third range (31..=33) must also leave
        // the older uncovered 5..=7 gap intact.
        db.write_tx(|tx| record_missed_leaf_replacement(tx, CID, 30, 34, 5_000))
            .unwrap();
        let reconciled = db
            .write_tx(|tx| {
                reconcile_archive_restore(
                    tx,
                    CID,
                    &[],
                    &BTreeSet::from([31, 32, 33]),
                    &BTreeSet::new(),
                    6_000,
                )
            })
            .unwrap();
        assert!(reconciled);
        let gaps = db.read_tx(|tx| list_active_gaps(tx, CID)).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].id, missed_leaf_replacement_gap_id(CID, 5, 7));
    }

    #[test]
    fn unreadable_persisted_ledger_surfaces_error_without_overwriting() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();
        let key = history_gaps_key(CID);
        let corrupt = b"{not valid json".to_vec();

        db.write_tx(|tx| tx.put_labyrinth_state(&key, &corrupt, 1_000))
            .unwrap();

        // Reads must surface the corrupt persisted payload rather than returning an empty ledger.
        assert!(db.read_tx(|tx| list_active_gaps(tx, CID)).is_err());
        assert!(db.read_tx(has_unresolved_gaps).is_err());

        // Mutations must fail without overwriting the corrupt persisted payload.
        assert!(db
            .write_tx(|tx| record_missed_leaf_replacement(tx, CID, 4, 8, 2_000))
            .is_err());
        assert!(db
            .write_tx(|tx| resolve_missed_leaf_replacement(tx, CID, 4, 8, 2_100))
            .is_err());
        assert!(db
            .write_tx(|tx| mark_missed_leaf_replacement_permanent(tx, CID, 4, 8, 2_200))
            .is_err());
        assert!(db
            .write_tx(|tx| record_undecryptable_entry(tx, &sample_undecryptable("msg-1", 9)))
            .is_err());
        assert!(db
            .write_tx(|tx| {
                reconcile_archive_restore(tx, CID, &[10], &BTreeSet::new(), &BTreeSet::new(), 2_300)
            })
            .is_err());
        assert!(db
            .write_tx(|tx| {
                dismiss_permanent_gap(tx, CID, &missed_leaf_replacement_gap_id(CID, 5, 7), 2_400)
            })
            .is_err());

        let persisted_after = db.read_tx(|tx| tx.get_labyrinth_state(&key)).unwrap();
        assert_eq!(
            persisted_after,
            Some(corrupt),
            "corrupt persisted ledger must not be overwritten by failed mutations"
        );

        // Unsupported future ledger versions must also surface an error without overwriting.
        let future_version = br#"{"version":999,"entries":[]}"#.to_vec();
        db.write_tx(|tx| tx.put_labyrinth_state(&key, &future_version, 3_000))
            .unwrap();
        assert!(db.read_tx(|tx| list_active_gaps(tx, CID)).is_err());
        assert!(db.read_tx(has_unresolved_gaps).is_err());
        assert!(db
            .write_tx(|tx| record_missed_leaf_replacement(tx, CID, 4, 8, 3_100))
            .is_err());
        assert_eq!(
            db.read_tx(|tx| tx.get_labyrinth_state(&key)).unwrap(),
            Some(future_version)
        );
    }
}
