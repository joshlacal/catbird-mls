//! Bounded concurrent read-ahead for [`CatbirdMlsClient::sync`] (chat latency v1, lane D).
//!
//! `PlatformTransport::execute_http` is synchronous, so one thread can have one request in
//! flight. Phase 3 of `sync()` used to read every conversation's `getEntries` page, and each
//! entry batch's `I4` PDS device directories, one after another. Here those read-only requests
//! run from a small pool of scoped threads, each blocked in its own `execute_http`. Every effect
//! still happens afterwards on the calling thread, conversation by conversation in the original
//! order and each conversation's entries in seq order (`I2`).
//!
//! `I6`: no worker opens a write transaction around a request. A worker only takes short read
//! transactions to compute its request and never writes.
//!
//! Platform contract: the transport must accept up to [`READ_AHEAD_CONCURRENCY`] concurrent
//! `execute_http` calls from distinct threads. `PlatformTransport` is already `Send + Sync`;
//! Swift (`PetrelPlatformTransport`, one semaphore per call), Tauri (shared multi-thread Tokio
//! runtime) and Android (OkHttp `execute()`) implementations block only the calling thread.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use openmls_basic_credential::SignatureKeyPair;
use serde_json::Value;

use crate::error::MLSError;
use crate::orchestrator::constants::INVENTORY_IDLE_HINT_MAX_AGE_MS;
use crate::storage::ConversationRow;

use super::super::native_client::CatbirdMlsClient;

/// In-flight request ceiling for one read-ahead batch. Matches the usual HTTP/1.1
/// per-host connection budget; HTTP/2 multiplexes these over one connection.
pub(crate) const READ_AHEAD_CONCURRENCY: usize = 6;

/// Conversations read ahead per batch. Bounds the memory held by fetched pages (each page is
/// at most 100 entries) and the staleness of a page before its conversation applies it.
pub(crate) const ENTRY_READ_AHEAD_BATCH: usize = READ_AHEAD_CONCURRENCY * 4;

/// `f` over every item, at most `limit` at a time, results in `items` order. Serial when
/// `limit <= 1`, when there is at most one item, or where threads are unavailable (wasm32).
pub(crate) fn bounded_parallel_map<T, R, F>(items: &[T], limit: usize, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let workers = limit.min(items.len());
    if workers <= 1 || cfg!(target_arch = "wasm32") {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let mut slots: Vec<Option<R>> = std::iter::repeat_with(|| None).take(items.len()).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(index) else {
                            break;
                        };
                        out.push((index, f(item)));
                    }
                    out
                })
            })
            .collect();
        for handle in handles {
            match handle.join() {
                Ok(results) => {
                    for (index, result) in results {
                        slots[index] = Some(result);
                    }
                }
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.expect("every index is claimed by exactly one worker"))
        .collect()
}

/// The first `getEntries?includeState=true` page of one conversation, read before that
/// conversation's serial apply. It is used only when the apply asks for exactly the same
/// position (`afterSeq`, `deletionsAfter`); otherwise the apply reads the page itself.
pub(crate) struct PrefetchedEntryPage {
    pub(crate) after_seq: i64,
    pub(crate) deletions_after: String,
    /// Exactly what `try_signed_chat_query` answered, failures included: `Ok(None)` is the older
    /// service's `InvalidRequest`. The apply handles it as if it had just sent the request, so a
    /// read-ahead never adds a request the serial pass would not have sent.
    pub(crate) response: Result<Option<Value>, MLSError>,
}

impl CatbirdMlsClient {
    /// Reads the first entry page of each of `convos` concurrently ([`READ_AHEAD_CONCURRENCY`]).
    /// A conversation whose position cannot be read locally is left out; its apply reports that
    /// failure where the serial pass did.
    pub(crate) fn prefetch_entry_pages(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convos: &[&ConversationRow],
    ) -> HashMap<String, PrefetchedEntryPage> {
        bounded_parallel_map(convos, READ_AHEAD_CONCURRENCY, |convo| {
            let (_, after_seq, deletions_after) = self.entry_sync_position(convo).ok()?;
            let after_seq_s = after_seq.to_string();
            let params = [
                ("actorDeviceId", canonical_dev_id),
                ("afterSeq", after_seq_s.as_str()),
                ("conversationId", convo.conversation_id.as_str()),
                ("limit", "100"),
                ("deletionsAfter", deletions_after.as_str()),
                ("includeState", "true"),
            ];
            let response = self.try_signed_chat_query(
                "blue.catbird.chat.getEntries",
                &params,
                canonical_dev_id,
                signer,
            );
            Some((
                convo.conversation_id.clone(),
                PrefetchedEntryPage {
                    after_seq,
                    deletions_after,
                    response,
                },
            ))
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// Whether phase 3 of `sync()` reads `convo`'s entries at all, mirroring the early returns
    /// of `sync_one_conversation` / `sync_joined_entries` and the entry apply, so no request is
    /// read ahead for a conversation that would never send it.
    pub(crate) fn entry_read_ahead_eligible(
        &self,
        convo: &ConversationRow,
        canonical_dev_id: &str,
        entries_only: bool,
    ) -> Result<bool, MLSError> {
        if uuid::Uuid::parse_str(&convo.conversation_id)
            .ok()
            .filter(|u| u.get_version_num() == 4)
            .is_none()
            || self.is_conversation_closed(&convo.conversation_id)?
            || self.is_conversation_server_missing(&convo.conversation_id)?
        {
            return Ok(false);
        }
        if entries_only {
            self.is_joined_active_leaf(convo, canonical_dev_id)
        } else {
            Ok(!self.is_retired(convo)?)
        }
    }
}

/// Freshness a `getConversations` item may carry (D-perf-3, additive and optional): the
/// conversation's highest sequenced entry, and how many leaf-recovery requests are open in it.
/// An older service sends neither, and then nothing is skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InventoryHint {
    pub(crate) last_seq: Option<i64>,
    pub(crate) pending_leaf_recoveries: Option<i64>,
    /// When the inventory read that carried this hint started (`hooks.now_ms()`). A hint
    /// without it, or older than [`INVENTORY_IDLE_HINT_MAX_AGE_MS`], never skips a read.
    pub(crate) read_at_ms: Option<i64>,
}

impl InventoryHint {
    /// Reads `lastSeq` / `pendingLeafRecoveryCount` from the item, or from its `state`.
    /// A value that is not a non-negative safe integer counts as absent.
    pub(crate) fn from_item(item: &Value) -> Self {
        let field = |name: &str| {
            item.get(name)
                .or_else(|| item.get("state").and_then(|state| state.get(name)))
                .and_then(Value::as_i64)
                .filter(|value| (0..=crate::chat_v2::ids::MAX_SAFE_INTEGER).contains(value))
        };
        Self {
            last_seq: field("lastSeq"),
            pending_leaf_recoveries: field("pendingLeafRecoveryCount"),
            read_at_ms: None,
        }
    }
}

impl CatbirdMlsClient {
    /// Whether `convo`'s per-conversation phase-3 work can be skipped because the inventory
    /// proves there is nothing to read: no entry past the local cursor, no open leaf-recovery
    /// request, and no local journal that a pass would resume (pending archive receipts, an
    /// NSE deferred-control marker, participant-removal intents, a stored leaf-recovery
    /// authorization, pending invite-link join adds). The hint must also be recent
    /// ([`INVENTORY_IDLE_HINT_MAX_AGE_MS`]): an entry sequenced after the inventory read is
    /// not in it. Any doubt answers `false`, which keeps the full read.
    pub(crate) fn inventory_says_idle(
        &self,
        convo: &ConversationRow,
        hint: Option<&InventoryHint>,
    ) -> Result<bool, MLSError> {
        let Some(hint) = hint else {
            return Ok(false);
        };
        let (Some(server_last_seq), Some(0)) = (hint.last_seq, hint.pending_leaf_recoveries) else {
            return Ok(false);
        };
        let Some(read_at_ms) = hint.read_at_ms else {
            return Ok(false);
        };
        let age_ms = self.hooks.now_ms().saturating_sub(read_at_ms);
        if !(0..=INVENTORY_IDLE_HINT_MAX_AGE_MS).contains(&age_ms) {
            return Ok(false);
        }
        if server_last_seq > convo.last_seq {
            return Ok(false);
        }
        let cid = convo.conversation_id.as_str();
        let (pending_receipts, cursor_seq, _) = self.entry_sync_position(convo)?;
        if !pending_receipts.is_empty() || cursor_seq != convo.last_seq.max(0) {
            return Ok(false);
        }
        self.db.read_tx(|tx| {
            if tx
                .get_pending_op(crate::push::NSE_DEFERRED_CONTROL_OP, cid)?
                .is_some()
                || tx
                    .get_account_meta(&super::chat_wire::leaf_recovery_authorization_key(cid))?
                    .is_some()
                || !super::stored_invite_links(tx, cid)?
                    .pending_join_adds
                    .is_empty()
            {
                return Ok(false);
            }
            let removal_intents: i64 = tx
                .conn()
                .prepare_cached(
                    "SELECT COUNT(*) FROM pending_ops \
                     WHERE op_kind = ?1 AND json_extract(payload_json, '$.conversation_id') = ?2",
                )
                .and_then(|mut stmt| {
                    stmt.query_row(
                        rusqlite::params![super::super::live_plane::PARTICIPANT_REMOVAL_OP, cid],
                        |row| row.get(0),
                    )
                })
                .map_err(|e| {
                    crate::storage::driver_native::map_rusqlite_err("idle removal intents", &e)
                })?;
            Ok(removal_intents == 0)
        })
    }
}

#[cfg(test)]
#[path = "live_sync_prefetch_tests.rs"]
mod tests;
