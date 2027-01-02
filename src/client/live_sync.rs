//! Live `sync()` reconciliation engine for `CatbirdMlsClient` (`Spec §6.3`, `I2`, `I4`, `I6`, `I13`, `I14`, `C33`).
//!
//! Executes strictly outside `MlsAccountDb::write_tx` (`I6`) in three phases:
//! 1. `getConversations` -> `C33` direct-request Welcome/introduction import + pending group invite acceptance; an active
//!    participant's conversation this device holds nothing of owes its own `requestLeafRecovery`, sent after phase 2.
//! 2. `getPendingWelcomes` -> `StagedWelcome` join (a reset-retired row rejoins in place) as the
//!    receipt-verified `leafRecoveryFulfillmentEntry`'s Welcome, then `acknowledgeWelcome`.
//! 3. Per conversation: `getEntries` -> `I2`-ordered entries, each verified under its kind's authority before any effect +
//!    `I14` `acknowledge_entries_up_to`; then at most one leaf recovery this device authorizes itself (a verified
//!    acceptance's authorization or the requester's verified `signedRequest`), as
//!    `getConversationState.pendingLeafRecoveryRequests` lists it -> add (or remove + add) Commit + `#leafRecoveryFulfillmentBody`.
//!    A conversation a reset retired this device from instead owes its own `requestLeafRecovery`.
//!
//! Every conversation-scoped step is isolated: one conversation that fails never stops another.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use rusqlite::OptionalExtension as _;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use crate::chat_v2::transcript::direct_request::{self as dr_transcript, DirectRequestKind};
use crate::chat_v2::transcript::SignedMutationKind;
use crate::client::channel_scaling::{
    self, BatchRecoveryKind, ChannelD1LeafStatus, ChannelD1QuarantineRecord,
    ChannelD1VerificationState, ChannelVerificationProgress, PendingLeaveCandidate,
    PendingRecoveryCandidate, PlannedMembershipBatch,
};
use crate::client::chat_wire;
use crate::client::chat_wire::verify_signed_mutation_body;
use crate::client::traits::PlatformChangeEvent;
use crate::client::QueuedLabyrinthArchivePayload;
use crate::error::{ConversationSyncFailure, MLSError};
use crate::messaging::receive::{
    extract_classified_body_and_verify_aad, verify_application_aad_archive_evidence,
};
use crate::orchestrator::canonical_transport::{
    canonical_application_aad_bytes, canonical_commit_aad_bytes, derive_key_id, CanonicalOperation,
};
use crate::orchestrator::direct_request_bootstrap::{
    DirectRequestBootstrap, DirectRequestIntroductionResult, DirectRequestWelcomeInput,
    C33_OPENING_UNAVAILABLE,
};
use crate::orchestrator::direct_request_shared_crypto::decrypt_introduction_with_provider;
use crate::push::processor::NATIVE_ARCHIVE_RECEIPT_OP;
use crate::push::{
    root_did_from_credential_bytes, AuthorizedPeerDeviceKey, NSE_DEFERRED_CONTROL_OP,
};
use crate::storage::driver_native::map_rusqlite_err;
use crate::storage::{
    ConversationRow, KvWriteOverlay, MessageRow, OpenMlsKvStorage, RequestRow, RusqliteKvBackend,
};

use super::live_plane::{verify_own_answer, PendingCommitTransition};
use super::native_client::CatbirdMlsClient;
use super::sequencer_migration::{
    extract_reset_activation_migration, read_sequencer_equivocation_alerts,
    read_sequencer_migration_prior, read_sequencer_term, record_sequencer_equivocation_alert,
    resolve_sequencer_precedence, write_sequencer_migration_prior, write_sequencer_term,
    SequencerCandidate, SequencerEquivocationAlert, SequencerMigrationPrior,
    SequencerPrecedenceDecision,
};

fn build_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(crate::messaging::receive::LIVE_MLS_PADDING_SIZE)
        .max_past_epochs(5)
        .sender_ratchet_configuration(
            crate::types::GroupConfig::default().sender_ratchet_configuration(),
        )
        .build()
}

/// Bare `I13` sequencing-authority DID that a conversation state view names. A joined group
/// never defaults to this device's home DS: a remote member reads entries another DS sequenced.
fn state_view_sequencer_did(state: &Value) -> Option<&str> {
    state
        .get("sequencerDid")
        .and_then(Value::as_str)
        .filter(|did| did.starts_with("did:") && !did.contains('#'))
}

pub(crate) fn conversation_space_uri(sequencer_did: &str, cid: &str, generation: i64) -> String {
    let rkey = format!("{cid}-{generation}");
    let candidate = format!("at:space/{sequencer_did}/blue.catbird.partridge.conversation/{rkey}");
    petrel_spaces::SpaceRef::parse(&candidate)
        .map(|u| u.as_str().to_owned())
        .unwrap_or(candidate)
}

/// Which cryptographic `admissionProof` branch verified a `requestLeafRecovery` (`add`) request (`P0 S2b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifiedAdmissionProofKind {
    SiblingLeafApproval,
    RecoveryChainProof,
}

/// How many recent `postPolicy` rejections a channel keeps.
const MAX_POST_POLICY_REJECTIONS: usize = 200;

/// What one conversation's entry pass applied before it finished or stopped.
#[derive(Default)]
struct EntryPass {
    /// The seq of the last entry applied: the cursor the pass moved to.
    max_seq: i64,
    applied: u32,
    saw_c33_accept: bool,
    was_kicked: bool,
    was_closed: bool,
    /// A verified reset activation retired this device's leaf.
    was_retired: bool,
    /// `getEntries` returned `ConversationNotFound` on the first page (`sorted_entries` empty).
    not_found_on_server: bool,
}

#[path = "live_integrity.rs"]
pub(crate) mod live_integrity;

#[path = "live_sync_directories.rs"]
pub(in crate::client) mod directories;
use directories::{verify_joined_leaf, PassDirectories};

#[path = "live_sync_repair.rs"]
mod repair;
use repair::known_leaves_of;

#[path = "live_sync_retired_leaves.rs"]
mod retired_leaves;

#[path = "live_sync_prefetch.rs"]
pub(crate) mod prefetch;
use prefetch::{InventoryHint, PrefetchedEntryPage};

/// Writes the earlier marker form, the deletion's seq alone, which readers still honour: archive
/// history loads and restores hide every copy of `deleted_did`'s messages ordered before it.
#[cfg(test)]
pub(super) fn record_account_deletion(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    deleted_did: &str,
    seq: i64,
    now_ms: i64,
) -> Result<(), MLSError> {
    tx.put_labyrinth_state(
        &chat_wire::account_deletion_key(cid, deleted_did),
        seq.to_string().as_bytes(),
        now_ms,
    )
}

/// `cid`'s verified invite-link table (`Spec §5.5`, `O8`), defaulting to empty if none yet.
pub(super) fn stored_invite_links(
    tx: &crate::storage::SqlReadTx<'_>,
    cid: &str,
) -> Result<super::invite_link::VerifiedInviteLinkTable, MLSError> {
    match tx.get_account_meta(&super::invite_link::verified_invite_links_key(cid))? {
        Some(raw) => serde_json::from_str(&raw).map_err(MLSError::from),
        None => Ok(super::invite_link::VerifiedInviteLinkTable::default()),
    }
}

pub(super) fn stored_coordinate(
    tx: &crate::storage::SqlReadTx<'_>,
    cid: &str,
) -> Result<Option<Value>, MLSError> {
    tx.get_account_meta(&format!("conversation_coords:{cid}"))?
        .map(|raw| chat_wire::canonicalize_wire_coordinate(&serde_json::from_str(&raw)?, Some(cid)))
        .transpose()
}

pub(super) fn store_invite_links(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    table: &super::invite_link::VerifiedInviteLinkTable,
    now_ms: i64,
) -> Result<(), MLSError> {
    tx.put_account_meta(
        &super::invite_link::verified_invite_links_key(cid),
        &serde_json::to_string(table)?,
        now_ms,
    )
}

pub(super) fn clear_invite_links(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
) -> Result<(), MLSError> {
    tx.delete_account_meta(&super::invite_link::verified_invite_links_key(cid))
}

pub(super) fn record_invite_link_removals(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    removed_dids: &[String],
    removal_seq: i64,
    now_ms: i64,
) -> Result<(), MLSError> {
    if removed_dids.is_empty() || removal_seq <= 0 {
        return Ok(());
    }
    let mut table = stored_invite_links(tx, cid)?;
    if table.active.is_empty() && table.pending_join_adds.is_empty() {
        return Ok(());
    }
    let seq_u64 = removal_seq as u64;
    for did in removed_dids {
        table.apply_participant_removed(did, seq_u64)?;
    }
    store_invite_links(tx, cid, &table, now_ms)
}

pub(super) fn purge_pending_join_adds_for_dids(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    dids: &[String],
    now_ms: i64,
) -> Result<(), MLSError> {
    if dids.is_empty() {
        return Ok(());
    }
    let mut table = stored_invite_links(tx, cid)?;
    let before = table.pending_join_adds.len();
    table
        .pending_join_adds
        .retain(|_, auth| !dids.iter().any(|d| d == &auth.requester_did));
    if table.pending_join_adds.len() != before {
        store_invite_links(tx, cid, &table, now_ms)?;
    }
    Ok(())
}

pub(super) fn consume_verified_join_add(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    recovery_request_id: &str,
    now_ms: i64,
) -> Result<(), MLSError> {
    if recovery_request_id.is_empty() {
        return Ok(());
    }
    let mut table = stored_invite_links(tx, cid)?;
    if table
        .pending_join_adds
        .remove(recovery_request_id)
        .is_some()
    {
        store_invite_links(tx, cid, &table, now_ms)?;
    }
    Ok(())
}

/// `cid`'s verified roster as `tx` holds it ([`chat_wire::conversation_roster_key`]); `None`
/// when this device never verified one.
pub(crate) fn stored_roster(
    tx: &crate::storage::SqlReadTx<'_>,
    cid: &str,
) -> Result<Option<Value>, MLSError> {
    tx.get_account_meta(&chat_wire::conversation_roster_key(cid))?
        .map(|raw| serde_json::from_str(&raw).map_err(MLSError::from))
        .transpose()
}

/// Authenticated reset/migration authorization roster for `cid`.
///
/// - When a member-authenticated `stored_roster` exists, it is authoritative.
/// - For a 1:1 `direct` conversation without a `stored_roster` baseline (e.g.,
///   before its first reset), both participants of an accepted direct request
///   retain role `admin`; a pending invitee stays `pending` and cannot activate.
///   When no request row exists, active I4-verified OpenMLS leaf identities on
///   the direct group establish active participants.
/// - For `group` conversations without a verified roster, returns `None` so
///   callers fail closed with [`MLSError::RosterUnverified`].
pub(super) fn effective_verified_reset_roster(
    tx: &crate::storage::SqlReadTx<'_>,
    cid: &str,
    convo: Option<&ConversationRow>,
) -> Result<Option<Value>, MLSError> {
    if let Some(roster) = stored_roster(tx, cid)? {
        return Ok(Some(roster));
    }
    let is_direct = tx
        .get_account_meta(&format!("conversation_kind:{cid}"))?
        .is_some_and(|kind| kind.eq_ignore_ascii_case("direct"));
    if !is_direct {
        return Ok(None);
    }
    if let Some((sender, recipient)) = tx
        .conn()
        .query_row(
            "SELECT sender_did, recipient_did FROM requests \
             WHERE conversation_id = ?1 AND consent = 'accepted' LIMIT 1",
            [cid],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| map_rusqlite_err("read accepted direct request for reset", &e))?
    {
        return Ok(Some(json!({
            sender: { "status": "active", "role": "admin" },
            recipient: { "status": "active", "role": "admin" },
        })));
    }
    if let Some((sender, recipient)) = tx
        .conn()
        .query_row(
            "SELECT sender_did, recipient_did FROM requests \
             WHERE conversation_id = ?1 \
               AND consent IN ('pending', 'incomingPending', 'outgoingPending') \
             LIMIT 1",
            [cid],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| map_rusqlite_err("read pending direct request for reset", &e))?
    {
        return Ok(Some(json!({
            sender: { "status": "active", "role": "admin" },
            recipient: { "status": "pending", "role": "admin" },
        })));
    }
    if let Some(row) = convo {
        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
        if let Some(group) = MlsGroup::load(&storage, &GroupId::from_slice(&row.group_id))
            .map_err(|e| MLSError::Internal(format!("load direct group for reset: {e:?}")))?
            .filter(|g| g.is_active())
        {
            let mut map = serde_json::Map::new();
            for member in group.members() {
                if let Ok((did, _)) =
                    root_did_from_credential_bytes(member.credential.serialized_content())
                {
                    map.insert(did, json!({ "status": "active", "role": "admin" }));
                }
            }
            if !map.is_empty() {
                return Ok(Some(Value::Object(map)));
            }
        }
    }
    Ok(None)
}

fn clear_roster_baseline(tx: &crate::storage::SqlTx<'_>, cid: &str) -> Result<(), MLSError> {
    if let Some(previous) = stored_roster(tx, cid)? {
        for did in previous
            .as_object()
            .into_iter()
            .flatten()
            .map(|(did, _)| did)
        {
            tx.delete_account_meta(&chat_wire::verified_participant_admission_key(cid, did))?;
            tx.delete_account_meta(&chat_wire::verified_admitted_device_key(cid, did))?;
        }
    }
    tx.delete_account_meta(&chat_wire::conversation_roster_key(cid))
}

/// Records a member-authenticated roster baseline for `cid`, replacing any. Active rows carry
/// admission authority to this device; pending rows carry only their immutable invitation
/// provenance. Old baseline markers are removed before the replacement is installed.
pub(super) fn store_roster(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    roster: &Value,
    now_ms: i64,
) -> Result<(), MLSError> {
    clear_roster_baseline(tx, cid)?;
    tx.put_account_meta(
        &chat_wire::conversation_roster_key(cid),
        &roster.to_string(),
        now_ms,
    )?;
    for (did, row) in roster.as_object().into_iter().flatten() {
        if row["status"] == "active" {
            tx.put_account_meta(
                &chat_wire::verified_participant_admission_key(cid, did),
                "true",
                now_ms,
            )?;
        } else if row["status"] == "pending" {
            tx.delete_account_meta(&chat_wire::invitation_closed_key(cid, did))?;
        }
    }
    Ok(())
}

/// The participant effects of a verified `kind` body on `cid`'s verified roster
/// ([`chat_wire::apply_roster_effects`]), in the transaction that applies that body's
/// transition, once per transition. Without a verified roster there is nothing to keep current;
/// a body without participant effects writes nothing.
pub(crate) fn apply_verified_roster_effects(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    kind: SignedMutationKind,
    body: &Value,
    now_ms: i64,
) -> Result<(), MLSError> {
    let key = chat_wire::conversation_roster_key(cid);
    let acceptance_did = (kind == SignedMutationKind::ParticipantAcceptance)
        .then(|| body["actorDid"].as_str())
        .flatten();
    let Some(stored) = tx.get_account_meta(&key)? else {
        return if acceptance_did.is_some() {
            Err(MLSError::Cryptography(
                "invitation chain: no locally verified pending invitation".into(),
            ))
        } else {
            Ok(())
        };
    };
    let mut roster: Value = serde_json::from_str(&stored)?;
    if acceptance_did.is_some_and(|did| roster[did]["status"] != "pending") {
        return Err(MLSError::Cryptography(
            "invitation chain: actor has no locally verified pending invitation".into(),
        ));
    }
    let removed = chat_wire::removed_participants(kind, body);
    chat_wire::apply_roster_effects(&mut roster, kind, body);
    for (did, row) in roster.as_object().into_iter().flatten() {
        if row["status"] == "pending" {
            tx.delete_account_meta(&chat_wire::invitation_closed_key(cid, did))?;
        }
    }
    if let Some(did) = acceptance_did {
        tx.put_account_meta(
            &chat_wire::verified_participant_admission_key(cid, did),
            "true",
            now_ms,
        )?;
        if let (Some(dev_id), Some(key_id)) =
            (body["actorDeviceId"].as_str(), body["keyId"].as_str())
        {
            tx.put_account_meta(
                &chat_wire::verified_admitted_device_key(cid, did),
                &format!("{dev_id}|{key_id}"),
                now_ms,
            )?;
        }
    }
    for did in removed {
        tx.delete_account_meta(&chat_wire::verified_participant_admission_key(cid, &did))?;
        tx.delete_account_meta(&chat_wire::verified_admitted_device_key(cid, &did))?;
    }
    let updated = roster.to_string();
    if updated != stored {
        tx.put_account_meta(&key, &updated, now_ms)?;
    }
    Ok(())
}

/// Record a verified invite-link admission (open redemption or admin join-request approval) on
/// `cid`'s verified roster and admission marker (`Spec §5.5`).
pub(super) fn apply_verified_invite_admission(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    redeemer_did: &str,
    entry_seq: i64,
    now_ms: i64,
) -> Result<(), MLSError> {
    let key = chat_wire::conversation_roster_key(cid);
    if let Some(stored) = tx.get_account_meta(&key)? {
        let mut roster: Value = serde_json::from_str(&stored)?;
        if let Some(obj) = roster.as_object_mut() {
            chat_wire::apply_active_member_admission(obj, redeemer_did);
        }
        let updated = roster.to_string();
        if updated != stored {
            tx.put_account_meta(&key, &updated, now_ms)?;
        }
    }
    tx.put_account_meta(
        &chat_wire::verified_participant_admission_key(cid, redeemer_did),
        "true",
        now_ms,
    )?;
    tx.put_account_meta(
        &chat_wire::invitation_closed_key(cid, redeemer_did),
        &entry_seq.to_string(),
        now_ms,
    )?;
    record_role_change_in_timeline(
        tx,
        cid,
        entry_seq,
        redeemer_did,
        crate::groups::lifecycle::MemberRole::Member,
        now_ms,
    )?;
    Ok(())
}

/// Load a channel's persisted immutable MLS control-log role & `postPolicy` timeline (`Spec §5.4`).
pub(crate) fn load_channel_role_timeline(
    tx: &crate::storage::SqlReadTx<'_>,
    cid: &str,
) -> Result<crate::workspaces::ChannelRoleTimeline, MLSError> {
    let key = crate::workspaces::channel_role_timeline_key(cid);
    match tx.get_account_meta(&key)? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| {
            MLSError::Internal(format!("decode channel role timeline for {cid}: {e}"))
        }),
        None => Ok(crate::workspaces::ChannelRoleTimeline::default()),
    }
}

fn save_channel_role_timeline(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    timeline: &crate::workspaces::ChannelRoleTimeline,
    now_ms: i64,
) -> Result<(), MLSError> {
    let key = crate::workspaces::channel_role_timeline_key(cid);
    let raw = serde_json::to_string(timeline)
        .map_err(|e| MLSError::Internal(format!("encode channel role timeline for {cid}: {e}")))?;
    tx.put_account_meta(&key, &raw, now_ms)
}

/// Record every active participant's verified MLS role from `roster` at control-log `seq`.
pub(super) fn record_roster_roles_in_timeline(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    seq: i64,
    roster: &Value,
    now_ms: i64,
) -> Result<(), MLSError> {
    let Some(obj) = roster.as_object() else {
        return Ok(());
    };
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    let mut changed = false;
    for (did, row) in obj {
        if row["status"].as_str() != Some("active") {
            continue;
        }
        let role = row["role"]
            .as_str()
            .and_then(|s| crate::groups::lifecycle::MemberRole::from_wire_str(s).ok())
            .unwrap_or(crate::groups::lifecycle::MemberRole::Member);
        if timeline.role_at_seq(did, seq) != Some(role) {
            timeline.record_role(seq, did, role, true)?;
            changed = true;
        }
    }
    if changed {
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Record a single verified role change at control-log `seq`.
pub(super) fn record_role_change_in_timeline(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    seq: i64,
    user_did: &str,
    role: crate::groups::lifecycle::MemberRole,
    now_ms: i64,
) -> Result<(), MLSError> {
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    if timeline.role_at_seq(user_did, seq) != Some(role) {
        timeline.record_role(seq, user_did, role, true)?;
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Record explicit `active: false` departures/removals in the channel's control-log timeline.
pub(super) fn record_removed_dids_in_timeline(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    seq: i64,
    removed_dids: &[String],
    now_ms: i64,
) -> Result<(), MLSError> {
    if removed_dids.is_empty() {
        return Ok(());
    }
    let is_channel = tx
        .get_account_meta(&format!("conversation_kind:{cid}"))?
        .is_some_and(|k| k == "channel");
    if !is_channel
        && tx
            .get_account_meta(&crate::workspaces::channel_role_timeline_key(cid))?
            .is_none()
    {
        return Ok(());
    }
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    let mut changed = false;
    for did in removed_dids {
        let prior_role = timeline
            .role_at_seq(did, seq.saturating_sub(1))
            .unwrap_or(crate::groups::lifecycle::MemberRole::Member);
        if timeline.role_at_seq(did, seq).is_some()
            || !timeline
                .role_events
                .iter()
                .any(|e| e.seq == seq && e.user_did == *did && !e.active)
        {
            timeline.record_role(seq, did, prior_role, false)?;
            changed = true;
        }
    }
    if changed {
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Record a verified `postPolicy` change from an admin-authored metadata snapshot at `seq`.
pub(super) fn record_post_policy_in_timeline(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    seq: i64,
    post_policy: crate::metadata::ChannelPostPolicy,
    now_ms: i64,
) -> Result<(), MLSError> {
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    if !timeline
        .policy_events
        .iter()
        .any(|e| e.seq == seq && e.post_policy == post_policy)
    {
        timeline.record_post_policy(seq, post_policy)?;
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Evaluate `postPolicy` against the sender's immutable MLS control-log role at `entry_seq`
/// (`Spec §5.4`).
///
/// Called strictly AFTER MLS decryption + per-sender counter advance + `I13` receipt verification
/// so that an unauthorized live message NEVER wedges `seq` or the sender's ratchet, and is instead
/// deterministically recorded as a policy rejection and excluded from `messages` and archive.
/// Only the latest [`MAX_POST_POLICY_REJECTIONS`] rejections are kept.
fn evaluate_channel_post_policy_in_tx(
    tx: &crate::storage::SqlTx<'_>,
    cid: &str,
    sender_did: &str,
    entry_seq: i64,
    message_id: &str,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let is_channel = tx
        .get_account_meta(&format!("conversation_kind:{cid}"))?
        .is_some_and(|kind| kind == "channel");
    let stored_binding = tx
        .get_account_meta(&crate::workspaces::channel_workspace_binding_meta_key(cid))?
        .and_then(|raw| serde_json::from_str::<crate::metadata::WorkspaceBinding>(&raw).ok())
        .or_else(|| {
            tx.get_group_metadata(cid)
                .ok()
                .flatten()
                .as_ref()
                .map(chat_wire::group_metadata_v1_from_row)
                .and_then(|meta| meta.workspace_binding)
        });
    if !is_channel && stored_binding.is_none() {
        return Ok(true);
    }
    let timeline = load_channel_role_timeline(tx, cid)?;
    let fallback_policy = stored_binding
        .map(|b| b.post_policy)
        .unwrap_or(crate::metadata::ChannelPostPolicy::AllMembers);
    let roster = stored_roster(tx, cid)?;
    let fallback_role = chat_wire::active_roster_role(roster.as_ref(), sender_did);

    match timeline.evaluate_post_at_seq(sender_did, entry_seq, fallback_policy, fallback_role) {
        crate::workspaces::PostPolicyCheckOutcome::Allowed { .. } => Ok(true),
        crate::workspaces::PostPolicyCheckOutcome::Rejected {
            sender_role,
            required_policy,
        } => {
            let rej_key = crate::workspaces::channel_post_policy_rejections_key(cid);
            let mut records: Vec<crate::workspaces::PostPolicyRejectionRecord> = tx
                .get_account_meta(&rej_key)?
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            if !records
                .iter()
                .any(|r| r.message_id == message_id && r.seq == entry_seq)
            {
                records.push(crate::workspaces::PostPolicyRejectionRecord {
                    conversation_id: cid.to_owned(),
                    message_id: message_id.to_owned(),
                    sender_did: sender_did.to_owned(),
                    seq: entry_seq,
                    sender_role_at_seq: sender_role,
                    required_policy,
                    rejected_at_ms: now_ms,
                });
                // A member who keeps posting against the policy must not make this row grow forever.
                let excess = records.len().saturating_sub(MAX_POST_POLICY_REJECTIONS);
                records.drain(..excess);
                let encoded = serde_json::to_string(&records)?;
                tx.put_account_meta(&rej_key, &encoded, now_ms)?;
            }
            tracing::warn!(
                cid,
                message_id,
                sender_did,
                entry_seq,
                ?sender_role,
                ?required_policy,
                "channel postPolicy rejected live application message after advancing MLS ratchet"
            );
            Ok(false)
        }
    }
}

/// Shared receipt check for an already authenticated control body. Foreground sync resolves the
/// key normally; the NSE supplies only the matching key retained in local account state.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_control_entry_receipt_with_key_stored(
    sequencer_did: &str,
    cid: &str,
    entry_id: &str,
    entry_seq: i64,
    receipt: &Value,
    verified_body: &Value,
    request_digest: &[u8; 32],
    receipt_key: &[u8],
    fallback_coordinate: Option<&Value>,
) -> Result<chat_wire::StoredArchivedReceipt, MLSError> {
    let coordinate = ["next", "successor", "retired", "prior"]
        .iter()
        .find_map(|field| verified_body.get(field))
        .or(fallback_coordinate)
        .ok_or_else(|| MLSError::Cryptography("control entry has no receipt coordinate".into()))?;
    let actor_did = verified_body["actorDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("control body missing actorDid".into()))?;
    let actor_device_id = verified_body["actorDeviceId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("control body missing actorDeviceId".into()))?;
    chat_wire::verify_control_sequencer_receipt_stored(
        receipt,
        receipt_key,
        sequencer_did,
        cid,
        entry_id,
        entry_seq,
        actor_did,
        actor_device_id,
        coordinate,
        request_digest,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn verify_control_entry_receipt_with_key(
    sequencer_did: &str,
    cid: &str,
    entry_id: &str,
    entry_seq: i64,
    receipt: &Value,
    verified_body: &Value,
    request_digest: &[u8; 32],
    receipt_key: &[u8],
    fallback_coordinate: Option<&Value>,
) -> Result<(), MLSError> {
    let _ = verify_control_entry_receipt_with_key_stored(
        sequencer_did,
        cid,
        entry_id,
        entry_seq,
        receipt,
        verified_body,
        request_digest,
        receipt_key,
        fallback_coordinate,
    )?;
    Ok(())
}

impl CatbirdMlsClient {
    /// Verifies an `accountDeletedEntry`'s `sequencerAuthority` (`I13`) before any effect: it
    /// must bind `cid` and the conversation's pinned `sequencer_did`, and carry a low-S ES256
    /// signature under the exact versioned method named by `keyId`. Returns the deleted DID and
    /// seq, or `None` (logged) for an entry that does not verify; such an entry never hides
    /// anything. `Err` only when that historical method cannot be resolved (retryable).
    pub(super) fn verify_account_deleted_entry(
        &self,
        cid: &str,
        sequencer_did: &str,
        entry: &Value,
    ) -> Result<Option<(String, i64)>, MLSError> {
        let Some(key_id) = chat_wire::account_deleted_entry_key_id(cid, sequencer_did, entry)
        else {
            tracing::warn!(
                cid,
                "ignoring account deletion not bound to this conversation's sequencer"
            );
            return Ok(None);
        };
        let sequencer = sequencer_did.split('#').next().unwrap_or(sequencer_did);
        let key = self
            .resolve_sequencer_receipt_key(sequencer, key_id)?
            .ok_or_else(|| {
                MLSError::Cryptography("I13: account deletion authority key unavailable".into())
            })?;
        let verified =
            chat_wire::verify_account_deleted_entry_signature(cid, sequencer_did, entry, &key);
        if verified.is_none() {
            tracing::warn!(
                cid,
                "ignoring account deletion with an invalid sequencer signature"
            );
        }
        Ok(verified)
    }
}

impl CatbirdMlsClient {
    /// `(did, device, signature key)` of every current leaf of `cid`'s local MLS group, reloaded
    /// so each entry sees the roster the entries before it left. A missing local conversation or
    /// group is an error.
    fn current_leaves(&self, cid: &str) -> Result<Vec<(String, String, Vec<u8>)>, MLSError> {
        self.db.read_tx(|tx| {
            let convo = tx.get_conversation(cid)?.ok_or_else(|| {
                MLSError::Cryptography("control entry has no local conversation".into())
            })?;
            let roster = self
                .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                .ok_or_else(|| {
                    MLSError::Cryptography("control entry has no active MLS group".into())
                })?;
            Ok(roster.leaves)
        })
    }

    /// PDS authorization alone does not grant conversation authority: the signing device must
    /// hold a current leaf ([`Self::current_leaves`]) whose key is the device's PDS-authorized
    /// key or this device's own. Returns the leaf key.
    fn participant_leaf_key(
        &self,
        cid: &str,
        signed_request: &Value,
        keys: &[AuthorizedPeerDeviceKey],
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Vec<u8>, MLSError> {
        let actor_did = signed_request
            .pointer("/body/actorDid")
            .and_then(Value::as_str);
        let actor_dev = signed_request
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str);
        const REFUSED: &str =
            "I4: control entry signer is not an authorized active participant device";
        let mut signer_leaf = None;
        for (did, device, key) in self.current_leaves(cid)? {
            if actor_did != Some(did.as_str()) || actor_dev != Some(device.as_str()) {
                continue;
            }
            let is_own = did == self.normalized_did
                && device == canonical_dev_id
                && key.as_slice() == signer.public();
            if is_own
                || keys.iter().any(|authorized| {
                    authorized.did == did
                        && authorized.device_id == device
                        && authorized.signature_public_key == key
                })
            {
                return Ok(key);
            }
            signer_leaf = Some((did, device));
        }
        Err(match signer_leaf {
            Some((did, device)) => directories::missing_device_key(REFUSED, &did, &device),
            None => MLSError::Cryptography(REFUSED.into()),
        })
    }

    /// Older clients retained message receipts but no leave controls. Read at most one page.
    /// An intervening sequence can only be bridged by an application receipt already verified
    /// on this device. A missing receipt or an intervening control leaves consent unresolved.
    #[allow(clippy::too_many_arguments)]
    fn recover_prior_leave_request(
        &self,
        cid: &str,
        sequencer: &str,
        fulfillment: &Value,
        seq: i64,
        keys: &[AuthorizedPeerDeviceKey],
        device: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Option<(String, Value)>, MLSError> {
        let Some(target) = fulfillment
            .pointer("/manifest/participantChanges/0/userDid")
            .and_then(Value::as_str)
        else {
            return Ok(None);
        };
        let key = chat_wire::peer_membership::leave_key(cid, target);
        if seq < 2 || self.db.read_tx(|tx| tx.get_account_meta(&key))?.is_some() {
            return Ok(None);
        }
        let after = seq.saturating_sub(101).max(0).to_string();
        let page = self.query_signed_chat_ds(
            "blue.catbird.chat.getEntries",
            &[
                ("actorDeviceId", device),
                ("conversationId", cid),
                ("afterSeq", &after),
                ("limit", "100"),
            ],
            device,
            signer,
        )?;
        let Some(rows) = page["entries"].as_array().filter(|r| r.len() <= 100) else {
            return Ok(None);
        };
        let Some(pos) = rows.iter().position(|entry| {
            entry.pointer("/signedRequest/body/leaveRequestId") == fulfillment.get("leaveRequestId")
                && chat_wire::signed_entry_kind(entry).ok()
                    == Some(SignedMutationKind::LeaveRequest)
        }) else {
            return Ok(None);
        };
        let entry = &rows[pos];
        let Some(request_seq) = entry["seq"].as_i64().filter(|n| *n > 0 && *n < seq) else {
            return Ok(None);
        };
        let subsequent = rows[pos + 1..]
            .iter()
            .take_while(|row| row["seq"].as_i64().is_some_and(|s| s < seq));
        let complete = self.db.read_tx(|tx| {
            let mut expected = request_seq + 1;
            for row in subsequent {
                if row["seq"].as_i64() != Some(expected)
                    || !chat_wire::peer_membership::retained_application_at(
                        tx, cid, sequencer, expected, row,
                    )?
                {
                    return Ok(false);
                }
                expected += 1;
            }
            Ok(expected == seq)
        })?;
        if !complete {
            return Ok(None);
        }
        let signed = &entry["signedRequest"];
        let retired = self.retired_device_keys([target])?;
        let leaf_key =
            self.participant_leaf_key(cid, signed, &retired.with(entry, keys), device, signer)?;
        let (mut consent, digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed,
            SignedMutationKind::LeaveRequest,
            &leaf_key,
        )?;
        if consent["actorDid"] != target
            || consent["leaveRequestId"] != fulfillment["leaveRequestId"]
            || consent["prior"]["conversationId"] != cid
        {
            return Ok(None);
        }
        self.verify_control_entry_receipt(sequencer, cid, entry, request_seq, &consent, &digest)?;
        consent["issuedAtMs"] = entry["sequencerReceipt"]["issuedAtMs"].clone();
        Ok(Some((key, consent)))
    }

    /// The PDS-authorized key of exactly `(did, device)` (`I4`): from the batch's prefetched
    /// keys, or, for a DID the batch does not name, from a directory verified within the
    /// reuse window that lists the device, else a fresh proof.
    pub(super) fn pds_device_key(
        &self,
        did: &str,
        device: &str,
        keys_by_did: &BTreeMap<String, Vec<AuthorizedPeerDeviceKey>>,
    ) -> Result<Vec<u8>, MLSError> {
        let fetched;
        let keys = match keys_by_did.get(did) {
            Some(keys) => keys,
            None => {
                fetched = self.authorized_pds_device_keys_for_admission(did, &[device])?;
                &fetched
            }
        };
        keys.iter()
            .find(|key| key.did == did && key.device_id == device)
            .map(|key| key.signature_public_key.clone())
            .ok_or_else(|| {
                directories::missing_device_key(
                    "I4: signer is not a PDS-authorized device",
                    did,
                    device,
                )
            })
    }

    /// The PDS-authorized key of exactly `(did, device)` for admitting that device to a group
    /// (`I4`), from a directory verified within the admission reuse window
    /// ([`Self::authorized_pds_device_keys_for_admission`]).
    pub(super) fn admission_device_key(
        &self,
        did: &str,
        device: &str,
    ) -> Result<Vec<u8>, MLSError> {
        self.authorized_pds_device_keys_for_admission(did, &[device])?
            .into_iter()
            .find(|key| key.did == did && key.device_id == device)
            .map(|key| key.signature_public_key)
            .ok_or_else(|| {
                MLSError::Cryptography("I4: signer is not a PDS-authorized device".into())
            })
    }

    /// `cid`'s current coordinate as this device last verified and recorded it, canonical; `None`
    /// before any was recorded.
    pub(super) fn local_coordinates(&self, cid: &str) -> Result<Option<Value>, MLSError> {
        self.db.read_tx(|tx| stored_coordinate(tx, cid))
    }
}

/// Verified admin-signed sequencer migration state to commit atomically inside
/// [`CatbirdMlsClient::apply_reset_activation_with_options`].
pub(super) struct AppliedSequencerMigration {
    pub(super) new_sequencer_did: String,
    pub(super) new_sequencer_term: i64,
    pub(super) prior_coordinate: Value,
    pub(super) prior_roster: Value,
    pub(super) supersede_pair_pin: bool,
    pub(super) alert: Option<SequencerEquivocationAlert>,
    pub(super) replace_cursor: bool,
}

enum ResetActivationOutcome {
    OwnEchoCursorOnly,
    AppliedOwn {
        migrated_to: Option<String>,
        decision: Option<SequencerPrecedenceDecision>,
    },
    AppliedPeer {
        migrated_to: Option<String>,
        decision: Option<SequencerPrecedenceDecision>,
    },
    KeptCurrentEquivocation {
        decision: SequencerPrecedenceDecision,
    },
}

impl CatbirdMlsClient {
    /// Read durable ATProto non-CAS sequencer equivocation alerts recorded for
    /// `conversation_id` (`P2-5a`), in observation order.
    pub fn sequencer_equivocation_alerts(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<SequencerEquivocationAlert>, MLSError> {
        self.db
            .read_tx(|tx| read_sequencer_equivocation_alerts(tx, conversation_id))
    }

    /// Read the durable `sequencer_term` persisted for `conversation_id`
    /// (defaults to `0` prior to any admin-signed sequencer migration).
    pub fn sequencer_term(&self, conversation_id: &str) -> Result<i64, MLSError> {
        self.db
            .read_tx(|tx| read_sequencer_term(tx, conversation_id))
    }

    /// Verify and apply a single admin-signed `resetActivationEntry` carrying a
    /// sequencer migration — including out-of-band competing migrations from
    /// another delivery service at the same `(generation, sequencer_term)`.
    pub fn verify_and_apply_sequencer_migration_entry(
        &self,
        conversation_id: &str,
        entry: &Value,
    ) -> Result<SequencerPrecedenceDecision, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let canonical_dev_id = self.live_device_id()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let entry_seq = entry
            .get("seq")
            .and_then(Value::as_i64)
            .filter(|seq| *seq >= 1)
            .ok_or_else(|| {
                MLSError::Cryptography("resetActivationEntry missing a positive seq".into())
            })?;
        let mut candidate_dids = BTreeMap::new();
        chat_wire::collect_dids_from_json(entry, &mut candidate_dids);
        let mut auth_keys_by_did = BTreeMap::new();
        for did in candidate_dids.into_keys() {
            let keys = self.fetch_and_cache_authorized_pds_device_keys(&did)?;
            auth_keys_by_did.insert(did, keys);
        }
        let outcome = self.verify_and_apply_reset_activation_entry(
            conversation_id,
            &canonical_dev_id,
            &signer,
            entry,
            entry_seq,
            &[],
            &auth_keys_by_did,
            true,
        )?;
        match outcome {
            ResetActivationOutcome::AppliedOwn {
                decision: Some(decision),
                ..
            }
            | ResetActivationOutcome::AppliedPeer {
                decision: Some(decision),
                ..
            }
            | ResetActivationOutcome::KeptCurrentEquivocation { decision } => {
                self.notify_change(PlatformChangeEvent::ConversationsUpdated);
                Ok(decision)
            }
            ResetActivationOutcome::OwnEchoCursorOnly => {
                let (gen, term, did) = self.db.read_tx(|tx| {
                    let row = tx
                        .get_conversation(conversation_id)?
                        .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
                    let seq_did = tx.effective_conversation_sequencer(
                        conversation_id,
                        row.generation,
                        &row.sequencer_did,
                    )?;
                    let seq_term = read_sequencer_term(tx, conversation_id)?;
                    Ok((row.generation, seq_term, seq_did))
                })?;
                Ok(SequencerPrecedenceDecision::KeepCurrent {
                    winner: SequencerCandidate {
                        generation: gen,
                        sequencer_term: term,
                        sequencer_did: did,
                    },
                })
            }
            ResetActivationOutcome::AppliedOwn { decision: None, .. }
            | ResetActivationOutcome::AppliedPeer { decision: None, .. } => Err(
                MLSError::invalid_input("resetActivationEntry carried no sequencer migration"),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_and_apply_reset_activation_entry(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        entry: &Value,
        entry_seq: i64,
        earlier: &[Value],
        auth_keys_by_did: &BTreeMap<String, Vec<AuthorizedPeerDeviceKey>>,
        allow_equal_or_lower_seq: bool,
    ) -> Result<ResetActivationOutcome, MLSError> {
        let now_ms = self.hooks.now_ms();
        let signed_req = entry.get("signedRequest").unwrap_or(entry);
        let body = signed_req.get("body").unwrap_or(signed_req);
        let actor_did = body["actorDid"].as_str().unwrap_or_default();
        let actor_dev = body["actorDeviceId"].as_str().unwrap_or_default();
        let is_own = actor_did == self.normalized_did && actor_dev == canonical_dev_id;
        let key = if is_own {
            signer.public().to_vec()
        } else {
            self.pds_device_key(actor_did, actor_dev, auth_keys_by_did)?
        };
        let (verified, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed_req,
            SignedMutationKind::ResetActivation,
            &key,
        )?;
        let migration = extract_reset_activation_migration(&verified)?;
        let successor = chat_wire::reset_successor(&verified, cid)?;
        let successor_gen = successor["generation"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("reset activation: missing successor generation".into())
        })?;
        let prior = chat_wire::canonicalize_wire_coordinate(&verified["prior"], None)?;
        let manifest_roster =
            chat_wire::roster_from_participants(&verified["manifest"]["participants"])?;

        let (
            local_convo,
            local_sequencer_did,
            local_sequencer_term,
            local_roster,
            migration_prior,
            local_coords,
        ) = self.db.read_tx(|tx| {
            let convo = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let seq_did =
                tx.effective_conversation_sequencer(cid, convo.generation, &convo.sequencer_did)?;
            let seq_term = read_sequencer_term(tx, cid)?;
            let roster = effective_verified_reset_roster(tx, cid, Some(&convo))?;
            let mig_prior = read_sequencer_migration_prior(tx, cid)?;
            let coords = tx
                .get_account_meta(&format!("conversation_coords:{cid}"))?
                .map(|raw| serde_json::from_str::<Value>(&raw))
                .transpose()?
                .map(|val| chat_wire::canonicalize_wire_coordinate(&val, Some(cid)))
                .transpose()?;
            Ok((convo, seq_did, seq_term, roster, mig_prior, coords))
        })?;

        let Some(mig) = migration else {
            // Ordinary same-DS reset activation (no sequencer migration).
            let verified_ctrl = self.verify_control_entry_receipt(
                &local_sequencer_did,
                cid,
                entry,
                entry_seq,
                &verified,
                &request_digest,
            )?;
            chat_wire::require_active_admin(local_roster.as_ref(), actor_did, cid)?;
            if is_own && local_coords.as_ref() == Some(&successor) {
                self.db.write_tx(|tx| {
                    if let Some(mut c) = tx.get_conversation(cid)? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        tx.upsert_conversation(&c)?;
                    }
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok(())
                })?;
                return Ok(ResetActivationOutcome::OwnEchoCursorOnly);
            }
            chat_wire::steps_from_local(
                &verified["prior"],
                &verified["retired"],
                local_coords.as_ref(),
                false,
                cid,
            )?;
            if is_own {
                let transition_id = verified["transitionId"].as_str().unwrap_or_default();
                let journal: super::live_plane::PendingResetActivation = self
                    .db
                    .read_tx(|tx| {
                        tx.get_pending_op(super::live_plane::RESET_ACTIVATION_OP, transition_id)
                    })?
                    .map(|raw| serde_json::from_str(&raw))
                    .transpose()?
                    .ok_or_else(|| {
                        MLSError::InvalidState(format!(
                            "own reset activation {transition_id} has no journal"
                        ))
                    })?;
                if journal.conversation_id != cid
                    || journal.successor != successor
                    || journal.new_sequencer_did.is_some()
                    || journal.new_sequencer_term.is_some()
                {
                    return Err(MLSError::Cryptography(
                        "reset journal does not match the sequenced own activation".into(),
                    ));
                }
                self.apply_reset_activation_with_options(
                    cid,
                    &successor,
                    &manifest_roster,
                    Some(entry_seq),
                    Some((&journal.kv_batch, &verified["metadataSnapshot"])),
                    None,
                    None,
                )?;
                self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                return Ok(ResetActivationOutcome::AppliedOwn {
                    migrated_to: None,
                    decision: None,
                });
            }
            self.verify_peer_reset_old_group(cid, &prior)?;
            self.require_participant(
                canonical_dev_id,
                signer,
                cid,
                &local_sequencer_did,
                actor_did,
                None,
                entry_seq,
                earlier,
                auth_keys_by_did,
            )?;
            self.apply_reset_activation_with_options(
                cid,
                &successor,
                &manifest_roster,
                Some(entry_seq),
                None,
                None,
                None,
            )?;
            self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
            return Ok(ResetActivationOutcome::AppliedPeer {
                migrated_to: None,
                decision: None,
            });
        };

        // Admin-signed sequencer migration (`P2-5a`):
        let current_cand = SequencerCandidate {
            generation: local_convo.generation,
            sequencer_term: local_sequencer_term,
            sequencer_did: local_sequencer_did.clone(),
        };
        let incoming_cand = SequencerCandidate {
            generation: successor_gen,
            sequencer_term: mig.new_sequencer_term,
            sequencer_did: mig.new_sequencer_did.clone(),
        };
        let decision = resolve_sequencer_precedence(cid, &current_cand, &incoming_cand, now_ms)?;

        // Own echo of an already-applied migration.
        if is_own
            && matches!(decision, SequencerPrecedenceDecision::KeepCurrent { .. })
            && local_coords.as_ref() == Some(&successor)
        {
            let auth_roster = migration_prior
                .as_ref()
                .map(|mp| &mp.prior_roster)
                .or(local_roster.as_ref());
            chat_wire::require_active_admin(auth_roster, actor_did, cid)?;
            let verified_ctrl = self.verify_control_entry_receipt(
                &mig.new_sequencer_did,
                cid,
                entry,
                entry_seq,
                &verified,
                &request_digest,
            )?;
            self.db.write_tx(|tx| {
                if let Some(mut c) = tx.get_conversation(cid)? {
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                }
                self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                Ok(())
            })?;
            return Ok(ResetActivationOutcome::OwnEchoCursorOnly);
        }

        let next_gen = local_convo.generation.checked_add(1).ok_or_else(|| {
            MLSError::Cryptography("reset activation: local generation overflow".into())
        })?;

        if successor_gen == next_gen {
            // Forward `generation + 1` migration: require strictly increasing `sequencer_term`.
            if mig.new_sequencer_term <= local_sequencer_term {
                return Err(MLSError::Cryptography(format!(
                    "reset activation: stale newSequencerTerm {} <= local sequencer_term {}",
                    mig.new_sequencer_term, local_sequencer_term
                )));
            }
            chat_wire::require_active_admin(local_roster.as_ref(), actor_did, cid)?;
            let prior_roster = local_roster.ok_or_else(|| MLSError::RosterUnverified {
                conversation_id: cid.to_owned(),
            })?;
            chat_wire::steps_from_local(
                &verified["prior"],
                &verified["retired"],
                local_coords.as_ref(),
                false,
                cid,
            )?;
            // Verify I13 receipt strictly under `newSequencerDid` (`P2-5a`).
            let verified_ctrl = self.verify_control_entry_receipt(
                &mig.new_sequencer_did,
                cid,
                entry,
                entry_seq,
                &verified,
                &request_digest,
            )?;
            let applied_migration = AppliedSequencerMigration {
                new_sequencer_did: mig.new_sequencer_did.clone(),
                new_sequencer_term: mig.new_sequencer_term,
                prior_coordinate: prior.clone(),
                prior_roster,
                supersede_pair_pin: false,
                alert: None,
                replace_cursor: allow_equal_or_lower_seq,
            };
            if is_own {
                let transition_id = verified["transitionId"].as_str().unwrap_or_default();
                let journal: super::live_plane::PendingResetActivation = self
                    .db
                    .read_tx(|tx| {
                        tx.get_pending_op(super::live_plane::RESET_ACTIVATION_OP, transition_id)
                    })?
                    .map(|raw| serde_json::from_str(&raw))
                    .transpose()?
                    .ok_or_else(|| {
                        MLSError::InvalidState(format!(
                            "own reset activation {transition_id} has no journal"
                        ))
                    })?;
                if journal.conversation_id != cid
                    || journal.successor != successor
                    || journal.new_sequencer_did.as_deref() != Some(mig.new_sequencer_did.as_str())
                    || journal.new_sequencer_term != Some(mig.new_sequencer_term)
                {
                    return Err(MLSError::Cryptography(
                        "reset journal does not match the sequenced own migration".into(),
                    ));
                }
                self.apply_reset_activation_with_options(
                    cid,
                    &successor,
                    &manifest_roster,
                    Some(entry_seq),
                    Some((&journal.kv_batch, &verified["metadataSnapshot"])),
                    None,
                    Some(applied_migration),
                )?;
                self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                return Ok(ResetActivationOutcome::AppliedOwn {
                    migrated_to: Some(mig.new_sequencer_did),
                    decision: Some(decision),
                });
            }
            self.verify_peer_reset_old_group(cid, &prior)?;
            self.require_participant(
                canonical_dev_id,
                signer,
                cid,
                &local_sequencer_did,
                actor_did,
                None,
                entry_seq,
                earlier,
                auth_keys_by_did,
            )?;
            self.apply_reset_activation_with_options(
                cid,
                &successor,
                &manifest_roster,
                Some(entry_seq),
                None,
                None,
                Some(applied_migration),
            )?;
            self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
            return Ok(ResetActivationOutcome::AppliedPeer {
                migrated_to: Some(mig.new_sequencer_did),
                decision: Some(decision),
            });
        }

        if successor_gen == local_convo.generation {
            // Same-generation competing migration (equivocation tie-break or higher term).
            match decision {
                SequencerPrecedenceDecision::RejectedStale => {
                    return Err(MLSError::Cryptography(format!(
                        "reset activation: stale newSequencerTerm {} < local sequencer_term {}",
                        mig.new_sequencer_term, local_sequencer_term
                    )));
                }
                SequencerPrecedenceDecision::KeepCurrent { .. } => {
                    if local_coords.as_ref() != Some(&successor) {
                        return Err(MLSError::Cryptography(
                            "reset activation: conflicting successor from same sequencer at same generation and term"
                                .into(),
                        ));
                    }
                    let auth_roster = migration_prior
                        .as_ref()
                        .map(|mp| &mp.prior_roster)
                        .or(local_roster.as_ref());
                    chat_wire::require_active_admin(auth_roster, actor_did, cid)?;
                    let verified_ctrl = self.verify_control_entry_receipt(
                        &mig.new_sequencer_did,
                        cid,
                        entry,
                        entry_seq,
                        &verified,
                        &request_digest,
                    )?;
                    self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                    return Ok(ResetActivationOutcome::KeptCurrentEquivocation { decision });
                }
                SequencerPrecedenceDecision::KeepCurrentWithEquivocation { winner, alert } => {
                    let mp = migration_prior.ok_or_else(|| {
                        MLSError::Cryptography(
                            "reset activation: competing migration lacks prior migration anchor"
                                .into(),
                        )
                    })?;
                    if mp.generation != local_convo.generation || mp.prior_coordinate != prior {
                        return Err(MLSError::Cryptography(
                            "reset activation: competing migration prior does not match retired generation coordinate"
                                .into(),
                        ));
                    }
                    chat_wire::require_active_admin(Some(&mp.prior_roster), actor_did, cid)?;
                    // Cryptographically verify competing DS's I13 receipt BEFORE recording alert.
                    let _ = self.verify_control_entry_receipt(
                        &mig.new_sequencer_did,
                        cid,
                        entry,
                        entry_seq,
                        &verified,
                        &request_digest,
                    )?;
                    tracing::warn!(
                        cid,
                        generation = alert.generation,
                        sequencer_term = alert.sequencer_term,
                        winning_sequencer = %alert.winning_sequencer_did,
                        competing_sequencer = %alert.competing_sequencer_did,
                        "sequencer equivocation detected on competing resetActivationEntry; retaining lexicographically lower sequencer"
                    );
                    self.db.write_tx(|tx| {
                        let _ = record_sequencer_equivocation_alert(tx, &alert, now_ms)?;
                        if !allow_equal_or_lower_seq && entry_seq > local_convo.last_seq {
                            if let Some(mut c) = tx.get_conversation(cid)? {
                                c.last_seq = c.last_seq.max(entry_seq);
                                c.updated_at_ms = now_ms;
                                tx.upsert_conversation(&c)?;
                            }
                        }
                        Ok(())
                    })?;
                    return Ok(ResetActivationOutcome::KeptCurrentEquivocation {
                        decision: SequencerPrecedenceDecision::KeepCurrentWithEquivocation {
                            winner,
                            alert,
                        },
                    });
                }
                SequencerPrecedenceDecision::AdoptEquivocationWinner { winner, alert } => {
                    let mp = migration_prior.ok_or_else(|| {
                        MLSError::Cryptography(
                            "reset activation: competing migration lacks prior migration anchor"
                                .into(),
                        )
                    })?;
                    if mp.generation != local_convo.generation || mp.prior_coordinate != prior {
                        return Err(MLSError::Cryptography(
                            "reset activation: competing migration prior does not match retired generation coordinate"
                                .into(),
                        ));
                    }
                    chat_wire::require_active_admin(Some(&mp.prior_roster), actor_did, cid)?;
                    let verified_ctrl = self.verify_control_entry_receipt(
                        &mig.new_sequencer_did,
                        cid,
                        entry,
                        entry_seq,
                        &verified,
                        &request_digest,
                    )?;
                    tracing::warn!(
                        cid,
                        generation = alert.generation,
                        sequencer_term = alert.sequencer_term,
                        winning_sequencer = %alert.winning_sequencer_did,
                        competing_sequencer = %alert.competing_sequencer_did,
                        "sequencer equivocation detected on competing resetActivationEntry; switching to lexicographically lower sequencer"
                    );
                    let applied_migration = AppliedSequencerMigration {
                        new_sequencer_did: mig.new_sequencer_did.clone(),
                        new_sequencer_term: mig.new_sequencer_term,
                        prior_coordinate: mp.prior_coordinate,
                        prior_roster: mp.prior_roster,
                        supersede_pair_pin: true,
                        alert: Some(alert.clone()),
                        replace_cursor: allow_equal_or_lower_seq,
                    };
                    let final_decision =
                        SequencerPrecedenceDecision::AdoptEquivocationWinner { winner, alert };
                    if is_own {
                        let transition_id = verified["transitionId"].as_str().unwrap_or_default();
                        let journal: super::live_plane::PendingResetActivation = self
                            .db
                            .read_tx(|tx| {
                                tx.get_pending_op(
                                    super::live_plane::RESET_ACTIVATION_OP,
                                    transition_id,
                                )
                            })?
                            .map(|raw| serde_json::from_str(&raw))
                            .transpose()?
                            .ok_or_else(|| {
                                MLSError::InvalidState(format!(
                                    "own reset activation {transition_id} has no journal"
                                ))
                            })?;
                        if journal.conversation_id != cid
                            || journal.successor != successor
                            || journal.new_sequencer_did.as_deref()
                                != Some(mig.new_sequencer_did.as_str())
                            || journal.new_sequencer_term != Some(mig.new_sequencer_term)
                        {
                            return Err(MLSError::Cryptography(
                                "reset journal does not match the sequenced own migration".into(),
                            ));
                        }
                        self.apply_reset_activation_with_options(
                            cid,
                            &successor,
                            &manifest_roster,
                            Some(entry_seq),
                            Some((&journal.kv_batch, &verified["metadataSnapshot"])),
                            None,
                            Some(applied_migration),
                        )?;
                        self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                        return Ok(ResetActivationOutcome::AppliedOwn {
                            migrated_to: Some(mig.new_sequencer_did),
                            decision: Some(final_decision),
                        });
                    }
                    self.apply_reset_activation_with_options(
                        cid,
                        &successor,
                        &manifest_roster,
                        Some(entry_seq),
                        None,
                        None,
                        Some(applied_migration),
                    )?;
                    self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                    return Ok(ResetActivationOutcome::AppliedPeer {
                        migrated_to: Some(mig.new_sequencer_did),
                        decision: Some(final_decision),
                    });
                }
                SequencerPrecedenceDecision::AdoptIncoming { winner } => {
                    let mp = migration_prior.ok_or_else(|| {
                        MLSError::Cryptography(
                            "reset activation: same-generation higher-term migration lacks prior migration anchor"
                                .into(),
                        )
                    })?;
                    if mp.generation != local_convo.generation || mp.prior_coordinate != prior {
                        return Err(MLSError::Cryptography(
                            "reset activation: same-generation higher-term migration prior does not match retired generation coordinate"
                                .into(),
                        ));
                    }
                    chat_wire::require_active_admin(Some(&mp.prior_roster), actor_did, cid)?;
                    let verified_ctrl = self.verify_control_entry_receipt(
                        &mig.new_sequencer_did,
                        cid,
                        entry,
                        entry_seq,
                        &verified,
                        &request_digest,
                    )?;
                    let applied_migration = AppliedSequencerMigration {
                        new_sequencer_did: mig.new_sequencer_did.clone(),
                        new_sequencer_term: mig.new_sequencer_term,
                        prior_coordinate: mp.prior_coordinate,
                        prior_roster: mp.prior_roster,
                        supersede_pair_pin: true,
                        alert: None,
                        replace_cursor: allow_equal_or_lower_seq,
                    };
                    let final_decision = SequencerPrecedenceDecision::AdoptIncoming { winner };
                    if is_own {
                        let transition_id = verified["transitionId"].as_str().unwrap_or_default();
                        let journal: super::live_plane::PendingResetActivation = self
                            .db
                            .read_tx(|tx| {
                                tx.get_pending_op(
                                    super::live_plane::RESET_ACTIVATION_OP,
                                    transition_id,
                                )
                            })?
                            .map(|raw| serde_json::from_str(&raw))
                            .transpose()?
                            .ok_or_else(|| {
                                MLSError::InvalidState(format!(
                                    "own reset activation {transition_id} has no journal"
                                ))
                            })?;
                        if journal.conversation_id != cid
                            || journal.successor != successor
                            || journal.new_sequencer_did.as_deref()
                                != Some(mig.new_sequencer_did.as_str())
                            || journal.new_sequencer_term != Some(mig.new_sequencer_term)
                        {
                            return Err(MLSError::Cryptography(
                                "reset journal does not match the sequenced own migration".into(),
                            ));
                        }
                        self.apply_reset_activation_with_options(
                            cid,
                            &successor,
                            &manifest_roster,
                            Some(entry_seq),
                            Some((&journal.kv_batch, &verified["metadataSnapshot"])),
                            None,
                            Some(applied_migration),
                        )?;
                        self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                        return Ok(ResetActivationOutcome::AppliedOwn {
                            migrated_to: Some(mig.new_sequencer_did),
                            decision: Some(final_decision),
                        });
                    }
                    self.apply_reset_activation_with_options(
                        cid,
                        &successor,
                        &manifest_roster,
                        Some(entry_seq),
                        None,
                        None,
                        Some(applied_migration),
                    )?;
                    self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                    return Ok(ResetActivationOutcome::AppliedPeer {
                        migrated_to: Some(mig.new_sequencer_did),
                        decision: Some(final_decision),
                    });
                }
            }
        }

        if successor_gen < local_convo.generation {
            return Err(MLSError::Cryptography(format!(
                "reset activation: stale successor generation {successor_gen} < local generation {}",
                local_convo.generation
            )));
        }
        Err(MLSError::Cryptography(format!(
            "reset activation: successor generation {successor_gen} skips ahead of local generation {}",
            local_convo.generation
        )))
    }

    fn verify_peer_reset_old_group(&self, cid: &str, prior: &Value) -> Result<(), MLSError> {
        self.db.read_tx(|tx| {
            let c = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                .map_err(|e| MLSError::Internal(format!("load reset group: {e:?}")))?
                .filter(|group| group.is_active())
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "reset activation: no old-generation leaf here to retire".into(),
                    )
                })?;
            if prior["generation"].as_i64() != Some(c.generation) {
                return Err(MLSError::Cryptography(
                    "reset activation: prior is not the local generation".into(),
                ));
            }
            chat_wire::require_coordinate_names_group(prior, &group, &provider)
        })
    }

    /// A verified reset activation moves `cid` to its `successor` generation in one transaction
    /// (`CHAT_PROTOCOL` §6): the old MLS group, its epoch secrets, every staged Commit and own
    /// reset journal and any leaf-recovery authorization are erased; the conversation takes the
    /// successor's group, generation (and that generation's conversation Space) and coordinate at
    /// epoch 0, and `roster` (the activation manifest's) as its verified roster; the cursor moves
    /// to `cursor` when given.
    ///
    /// A peer's activation retires this device (`own` is `None`): every old leaf but the
    /// activator only closes and recovers later through its own signed request, so the
    /// conversation stays unsendable until a recovery Welcome of the successor adds this device.
    /// This device's own activation (`own`: its journaled successor group and the metadata
    /// snapshot it signed) installs that group, this device its only leaf, and that snapshot.
    #[allow(dead_code)]
    pub(super) fn apply_reset_activation(
        &self,
        cid: &str,
        successor: &Value,
        roster: &Value,
        cursor: Option<i64>,
        own: Option<(&crate::storage::KvWriteBatch, &Value)>,
    ) -> Result<(), MLSError> {
        self.apply_reset_activation_with_options(cid, successor, roster, cursor, own, None, None)
    }

    /// Variant of [`Self::apply_reset_activation`] that also supports creating the local
    /// `ConversationRow` from scratch when a wiped / zero-leaf active admin activates a reset
    /// (`P1-3`). `bootstrap_meta` is `(sequencer_did, conversation_kind)` and is only honored when
    /// `own.is_some()`.
    #[allow(dead_code)]
    pub(super) fn apply_reset_activation_with_bootstrap(
        &self,
        cid: &str,
        successor: &Value,
        roster: &Value,
        cursor: Option<i64>,
        own: Option<(&crate::storage::KvWriteBatch, &Value)>,
        bootstrap_meta: Option<(&str, Option<&str>)>,
    ) -> Result<(), MLSError> {
        self.apply_reset_activation_with_options(
            cid,
            successor,
            roster,
            cursor,
            own,
            bootstrap_meta,
            None,
        )
    }

    /// Full atomic reset activation commit supporting both zero-leaf bootstrap (`P1-3`) and
    /// admin-signed sequencer migration / equivocation resolution (`P2-5a`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_reset_activation_with_options(
        &self,
        cid: &str,
        successor: &Value,
        roster: &Value,
        cursor: Option<i64>,
        own: Option<(&crate::storage::KvWriteBatch, &Value)>,
        bootstrap_meta: Option<(&str, Option<&str>)>,
        migration: Option<AppliedSequencerMigration>,
    ) -> Result<(), MLSError> {
        let successor_group = chat_wire::json_bytes(&successor["groupId"])?;
        let generation = successor["generation"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("reset successor generation".into()))?;
        let successor_str = serde_json::to_string(successor)?;
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            let existing_convo = tx.get_conversation(cid)?;
            if let Some(existing) = existing_convo.as_ref() {
                self.evict_cached_group(&existing.group_id);
            }
            self.evict_cached_group(&successor_group);
            let had_existing_convo = existing_convo.is_some();
            let (mut convo, old_generation) = match existing_convo {
                Some(convo) => {
                    let old_gen = convo.generation;
                    (convo, old_gen)
                }
                None => match (own.is_some(), bootstrap_meta) {
                    (true, Some((seq_did, _))) => (
                        ConversationRow {
                            conversation_id: cid.to_owned(),
                            group_id: successor_group.clone(),
                            generation,
                            epoch: 0,
                            last_seq: cursor.unwrap_or(0),
                            sequencer_did: seq_did.to_owned(),
                            space_uri: Some(conversation_space_uri(seq_did, cid, generation)),
                            title: None,
                            unread_count: 0,
                            updated_at_ms: now_ms,
                        },
                        generation.saturating_sub(1),
                    ),
                    _ => return Err(MLSError::group_not_found(cid)),
                },
            };
            if let Some((_, Some(kind))) = bootstrap_meta.filter(|_| own.is_some()) {
                if !kind.is_empty() {
                    tx.put_account_meta(&format!("conversation_kind:{cid}"), kind, now_ms)?;
                }
            }
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            if had_existing_convo {
                if let Some(mut group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    // Preserve exact verified leaf keys from the retired generation so those
                    // previously-admitted devices can rejoin `generation` after reset while
                    // keeping `P0 S2b` `admissionProof` mandatory for any new device.
                    let prior_leaves: Vec<(String, String, String)> = group
                        .members()
                        .filter_map(|m| {
                            let (leaf_did, leaf_dev) = crate::push::root_did_from_credential_bytes(
                                m.credential.serialized_content(),
                            )
                            .ok()?;
                            Some((leaf_did, leaf_dev, hex::encode(m.signature_key.as_slice())))
                        })
                        .collect();
                    group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                    for (leaf_did, leaf_dev, pk_hex) in prior_leaves {
                        tx.put_account_meta(
                            &chat_wire::verified_reset_prior_leaf_key(
                                cid, generation, &leaf_did, &leaf_dev,
                            ),
                            &pk_hex,
                            now_ms,
                        )?;
                    }
                }
                tx.conn()
                    .execute(
                        "DELETE FROM epoch_secrets WHERE group_id_hex = ?1",
                        [hex::encode(&convo.group_id)],
                    )
                    .map_err(|e| map_rusqlite_err("erase retired epoch secrets", &e))?;
            }
            Self::prune_pending_commit_transitions(tx, cid, generation, 0, true)?;
            tx.conn()
                .execute(
                    "DELETE FROM pending_ops WHERE op_kind = ?1 \
                     AND json_extract(payload_json, '$.conversation_id') = ?2",
                    [super::live_plane::RESET_ACTIVATION_OP, cid],
                )
                .map_err(|e| map_rusqlite_err("erase reset journals", &e))?;
            if let Some((kv_batch, snapshot)) = own {
                kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
                let mut group =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&successor_group))
                        .map_err(|e| MLSError::Internal(format!("load successor group: {e:?}")))?
                        .ok_or_else(|| MLSError::group_not_found(cid))?;
                if let Some((epoch, version, meta)) =
                    chat_wire::try_decrypt_group_metadata_snapshot(&mut group, &provider, snapshot)
                {
                    super::archive_policy::accept_snapshot(
                        tx,
                        cid,
                        cursor.unwrap_or(0),
                        &meta,
                        super::archive_policy::SnapshotPolicyAuthority::ExactCarry,
                        now_ms,
                    )?;
                    let row =
                        chat_wire::group_metadata_row_from_v1(cid, version, epoch, &meta, now_ms)?;
                    convo.title = row.title.clone();
                    tx.upsert_group_metadata(&row)?;
                }
                tx.put_account_meta(
                    &format!("metadata_snapshot_json:{cid}"),
                    &snapshot.to_string(),
                    now_ms,
                )?;
            }
            let effective_sequencer = match migration.as_ref() {
                Some(mig) => mig.new_sequencer_did.clone(),
                None => {
                    tx.effective_conversation_sequencer(cid, old_generation, &convo.sequencer_did)?
                }
            };
            let prior_pin = match tx.get_pair_coordinator_pin(cid, old_generation)? {
                Some(pin) => Some(pin),
                None if old_generation > 0 => {
                    tx.get_pair_coordinator_pin(cid, old_generation - 1)?
                }
                None => None,
            };
            let is_direct = tx
                .get_account_meta(&format!("conversation_kind:{cid}"))?
                .is_some_and(|kind| kind.eq_ignore_ascii_case("direct"));
            convo.group_id = successor_group;
            convo.generation = generation;
            convo.sequencer_did = effective_sequencer.clone();
            convo.space_uri = Some(conversation_space_uri(
                &convo.sequencer_did,
                cid,
                generation,
            ));
            convo.epoch = 0;
            if let Some(seq) = cursor {
                if migration.as_ref().is_some_and(|mig| mig.replace_cursor) {
                    convo.last_seq = seq;
                } else {
                    convo.last_seq = convo.last_seq.max(seq);
                }
            }
            convo.updated_at_ms = now_ms;
            tx.upsert_conversation(&convo)?;
            #[cfg(feature = "labyrinth")]
            if tx
                .get_account_meta(&format!("conversation_kind:{cid}"))?
                .as_deref()
                == Some("channel")
            {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                if let Some(group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| {
                            MLSError::Internal(format!("load reset channel group: {e:?}"))
                        })?
                {
                    super::channel_archive::init_channel_genesis_era_tx(
                        tx,
                        &group,
                        &provider,
                        cid,
                        generation.max(0) as u64,
                        None,
                        &self.normalized_did,
                        now_ms,
                    )?;
                }
            }
            if is_direct || prior_pin.is_some() {
                let (peer_home_ds_did, peer_did) = prior_pin
                    .as_ref()
                    .map(|p| (p.peer_home_ds_did.clone(), p.peer_did.clone()))
                    .unwrap_or_default();
                if !effective_sequencer.is_empty() {
                    let pin = crate::storage::PairCoordinatorPin {
                        conversation_id: cid.to_owned(),
                        generation,
                        coordinator_did: effective_sequencer,
                        peer_home_ds_did,
                        peer_did,
                        pinned_at_ms: now_ms,
                    };
                    if migration.as_ref().is_some_and(|mig| mig.supersede_pair_pin) {
                        tx.supersede_pair_coordinator_pin_for_verified_migration(&pin)?;
                    } else {
                        tx.pin_pair_coordinator_immutable(&pin)?;
                    }
                }
            }
            if let Some(mig) = migration.as_ref() {
                write_sequencer_term(tx, cid, mig.new_sequencer_term, now_ms)?;
                write_sequencer_migration_prior(
                    tx,
                    cid,
                    &SequencerMigrationPrior {
                        generation,
                        sequencer_term: mig.new_sequencer_term,
                        prior_coordinate: mig.prior_coordinate.clone(),
                        prior_roster: mig.prior_roster.clone(),
                    },
                    now_ms,
                )?;
                if let Some(alert) = mig.alert.as_ref() {
                    let _ = record_sequencer_equivocation_alert(tx, alert, now_ms)?;
                }
            }
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &successor_str,
                now_ms,
            )?;
            store_roster(tx, cid, roster, now_ms)?;
            tx.delete_account_meta(&chat_wire::verified_reset_request_key(cid))?;
            tx.delete_account_meta(&chat_wire::fork_detected_key(cid))?;
            clear_invite_links(tx, cid)?;
            tx.delete_account_meta(&chat_wire::leaf_recovery_authorization_key(cid))
        })
    }

    /// `did` takes part in `cid`. Without `provenance`, a DID holding a current leaf of the local
    /// group does; any other DID must be the invitee of a `creationEntry` or `policyEntry`. With
    /// `provenance` (a participant acceptance's signed `invitationProvenance`), the invitation is
    /// proven by either its signed, receipted entry in this device's contiguous post-join batch or
    /// the exact pending row in this device's member-authenticated roster baseline.
    ///
    /// Historical lookup is retained only for no-provenance participant controls. An acceptance
    /// never asks the sequencer for unreadable pre-join history. Its own entry still arrives at
    /// exactly `last_seq + 1`, and any post-join gap has already stopped the entry pass.
    ///
    /// Returns the verified invitation seq, `0` for a member-attested pending baseline, or `None`
    /// only for a current leaf or the no-provenance later-device case.
    #[allow(clippy::too_many_arguments)]
    fn require_participant(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        cid: &str,
        sequencer_did: &str,
        did: &str,
        provenance: Option<&Value>,
        before_seq: i64,
        earlier: &[Value],
        keys_by_did: &BTreeMap<String, Vec<AuthorizedPeerDeviceKey>>,
    ) -> Result<Option<i64>, MLSError> {
        let refused = |what: &str| MLSError::Cryptography(format!("invitation chain: {what}"));
        if let Some(provenance) = provenance {
            let roster = self.db.read_tx(|tx| stored_roster(tx, cid))?;
            if chat_wire::roster_has_pending_invitation(roster.as_ref(), did, provenance) {
                return Ok(Some(0));
            }
        }
        if provenance.is_none()
            && self
                .current_leaves(cid)?
                .iter()
                .any(|(leaf_did, _, _)| leaf_did == did)
        {
            return Ok(None);
        }
        if provenance.is_none() {
            let (roster, admission) = self.db.read_tx(|tx| {
                Ok((
                    stored_roster(tx, cid)?,
                    tx.get_account_meta(&chat_wire::verified_participant_admission_key(cid, did))?,
                ))
            })?;
            if admission.is_some() && chat_wire::roster_active(roster.as_ref(), did) {
                return Ok(None);
            }
        }
        let invites = |entry: &Value| {
            let body = &entry["signedRequest"]["body"];
            chat_wire::signed_entry_kind(entry).is_ok_and(|kind| match provenance {
                Some(provenance) => {
                    matches!(
                        kind,
                        SignedMutationKind::Creation | SignedMutationKind::PolicyTransition
                    ) && provenance["invitationTransitionId"].is_string()
                        && body["transitionId"] == provenance["invitationTransitionId"]
                }
                None => chat_wire::invitation_provenance(kind, body, cid, did).is_some(),
            })
        };
        let mut found = earlier.iter().find(|entry| invites(entry)).cloned();
        if provenance.is_some() && found.is_none() {
            return Err(refused(
                "no invitation in this device's contiguous history or member-attested baseline",
            ));
        }
        let mut reads_seq_one = false;
        let mut after_seq = 0i64;
        while found.is_none() {
            let after = after_seq.to_string();
            let page = self.query_signed_chat_ds(
                "blue.catbird.chat.getEntries",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("afterSeq", &after),
                    ("conversationId", cid),
                    ("limit", "100"),
                ],
                canonical_dev_id,
                signer,
            )?;
            let entries = page
                .get("entries")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut prior: Vec<&Value> = entries
                .iter()
                .filter(|entry| {
                    entry["seq"]
                        .as_i64()
                        .is_some_and(|seq| seq > after_seq && seq < before_seq)
                })
                .collect();
            prior.sort_by_key(|entry| entry["seq"].as_i64().unwrap_or_default());
            for entry in prior {
                let seq = entry["seq"].as_i64().unwrap_or_default();
                reads_seq_one |= seq == 1;
                if found.is_none() && invites(entry) {
                    found = Some(entry.clone());
                }
            }
            if found.is_some() {
                break;
            }
            let last = entries
                .iter()
                .filter_map(|entry| entry["seq"].as_i64())
                .max()
                .unwrap_or(after_seq);
            if entries.len() < 100 || last <= after_seq || last >= before_seq {
                break;
            }
            after_seq = last;
        }
        let Some(invitation) = found else {
            return if reads_seq_one {
                Err(refused("no invitation in readable history"))
            } else {
                Ok(None)
            };
        };
        let kind = chat_wire::signed_entry_kind(&invitation)?;
        let body = &invitation["signedRequest"]["body"];
        let (inviter_did, inviter_device) = match provenance {
            Some(provenance) => (
                &provenance["invitedByDid"],
                &provenance["invitedByDeviceId"],
            ),
            None => (&body["actorDid"], &body["actorDeviceId"]),
        };
        let (Some(inviter_did), Some(inviter_device)) =
            (inviter_did.as_str(), inviter_device.as_str())
        else {
            return Err(refused("no inviter device"));
        };
        // The inviter's device may have been removed since: its key is judged at the time the
        // sequencer accepted the invitation, not this participant's control.
        let retired = self.retired_device_keys([inviter_did])?;
        let (verified, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &invitation["signedRequest"],
            kind,
            &self.pds_device_key(
                inviter_did,
                inviter_device,
                &retired.with_by_did(&invitation, keys_by_did),
            )?,
        )?;
        let invitation_seq = invitation["seq"]
            .as_i64()
            .ok_or_else(|| refused("the verified invitation has no seq"))?;
        self.verify_control_entry_receipt(
            sequencer_did,
            cid,
            &invitation,
            invitation_seq,
            &verified,
            &request_digest,
        )?;
        match chat_wire::invitation_provenance(kind, &verified, cid, did) {
            Some(invited) if provenance.is_none_or(|provenance| *provenance == invited) => {
                Ok(Some(invitation_seq))
            }
            _ => Err(refused(
                "the verified invitation does not invite this participant",
            )),
        }
    }

    /// A sequenced `directRequestAcceptanceEntry` verifies before any effect: the exact entry for
    /// this conversation at `seq`; its signer a current leaf ([`Self::participant_leaf_key`]);
    /// its `Accept`-domain signature under that leaf key; a `next` that only advances
    /// `prior.stateVersion`; the local request's recipient accepting that request; and its required
    /// coordinator receipt under the exact method it names. Returns the verified next coordinates.
    fn verify_direct_request_acceptance_entry(
        &self,
        convo: &ConversationRow,
        seq: i64,
        entry: &Value,
        keys: &[AuthorizedPeerDeviceKey],
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<(Value, Option<chat_wire::VerifiedControlSeqReceipt>), MLSError> {
        let cid = convo.conversation_id.as_str();
        let refused = |what: &str| MLSError::Cryptography(format!("C33 acceptance entry: {what}"));
        let mut entry = entry.clone();
        let fields = entry
            .as_object_mut()
            .ok_or_else(|| refused("not an object"))?;
        if fields.remove("$type")
            != Some(json!("blue.catbird.chat.defs#directRequestAcceptanceEntry"))
        {
            return Err(refused("$type"));
        }
        let receipt = fields.remove("sequencerReceipt");
        let entry = dr_transcript::normalize_read_presentation(
            &serde_json::to_vec(&entry)?,
            "directRequestAcceptanceEntry",
            false,
        )
        .map_err(|e| refused(&e.to_string()))?;
        if entry["conversationId"].as_str() != Some(cid) || entry["seq"].as_i64() != Some(seq) {
            return Err(refused("not this conversation's entry at this seq"));
        }
        let signed_request = &entry["signedRequest"];
        let actor_key =
            self.participant_leaf_key(cid, signed_request, keys, canonical_dev_id, signer)?;
        let accepted = dr_transcript::verify_received_signed_request(
            DirectRequestKind::Accept,
            &serde_json::to_vec(signed_request)?,
            &actor_key,
        )
        .map_err(|e| refused(&e.to_string()))?;
        let body = accepted.body();
        let next_version = body["prior"]["stateVersion"]
            .as_u64()
            .and_then(|version| version.checked_add(1))
            .ok_or_else(|| refused("prior stateVersion"))?;
        let mut advanced = body["prior"].clone();
        advanced["stateVersion"] = json!(next_version);
        if body["prior"]["conversationId"].as_str() != Some(cid) || body["next"] != advanced {
            return Err(refused(
                "must only advance this conversation's stateVersion",
            ));
        }
        let requested = self.db.read_tx(|tx| {
            if tx
                .get_account_meta(&format!("conversation_kind:{cid}"))?
                .is_some_and(|kind| {
                    kind.eq_ignore_ascii_case("group") || kind.eq_ignore_ascii_case("channel")
                })
            {
                return Ok(false);
            }
            let matches: Vec<_> = tx
                .list_requests(None)?
                .into_iter()
                .filter(|r| r.conversation_id == cid)
                .collect();
            let Some(first) = matches.first() else {
                return Ok(false);
            };
            let consent_allowed = matches!(
                first.consent.as_str(),
                "pending"
                    | "incomingPending"
                    | "outgoingPending"
                    | "accepted"
                    | C33_OPENING_UNAVAILABLE
            );
            Ok(consent_allowed
                && matches.iter().all(|r| {
                    body["actorDid"].as_str() == Some(r.recipient_did.as_str())
                        && body["requestId"].as_str() == Some(r.request_id.as_str())
                }))
        })?;
        if !requested {
            return Err(refused("not the local request's recipient accepting it"));
        }
        let receipt = receipt
            .filter(Value::is_object)
            .ok_or_else(|| refused("missing I13 sequencerReceipt"))?;
        let mut receipt_entry = entry;
        receipt_entry["sequencerReceipt"] = receipt;
        let verified_ctrl = self.verify_control_entry_receipt(
            &convo.sequencer_did,
            cid,
            &receipt_entry,
            seq,
            body,
            accepted.request_digest(),
        )?;
        let next = chat_wire::canonicalize_wire_coordinate(&body["next"], Some(cid))?;
        Ok((next, verified_ctrl))
    }

    /// Complete NSE-retained plaintext proof without replaying its consumed MLS ratchet. The
    /// verified outer sender, retained frame/nonce and signed I13 receipt bind the completion.
    fn finish_received_archive_evidence(
        &self,
        cid: &str,
        message_id: &str,
        entry_seq: i64,
        entry_id: &str,
        receipt: &Value,
        outer_sender: Option<(&str, &str)>,
        send_counter: Option<u64>,
        canonical_device_id: &str,
    ) -> Result<(), MLSError> {
        let authority = self.db.read_tx(|tx| {
            let row = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            tx.effective_conversation_sequencer(cid, row.generation, &row.sequencer_did)
        })?;
        let kid = chat_wire::sequencer_receipt_kid(&authority, receipt)?;
        let key = self
            .resolve_sequencer_receipt_key(&authority, kid)?
            .ok_or_else(|| {
                MLSError::Cryptography("I13: cached message receipt authority unavailable".into())
            })?;
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            let mut convo = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let message = tx
                .get_conversation_message(cid, message_id)?
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "cached message disappeared before receipt validation".into(),
                    )
                })?;
            if outer_sender.is_some_and(|(did, device)| {
                message.sender_did != did || message.sender_device_id != device
            }) {
                return Err(MLSError::Cryptography(
                    "cached application outer sender mismatch".into(),
                ));
            }
            let state_key = format!("native.message:{cid}:{message_id}");
            let raw = tx.get_labyrinth_state(&state_key)?.ok_or_else(|| {
                MLSError::Cryptography(
                    "cached message has no retained authenticated archive frame".into(),
                )
            })?;
            let mut evidence: Value = serde_json::from_slice(&raw)?;
            let frame = evidence["labyrinth_frame_json"].as_str().ok_or_else(|| {
                MLSError::Cryptography("cached message archive frame missing".into())
            })?;
            serde_json::from_str::<crate::orchestrator::MLSMessagePayload>(frame)
                .map_err(|e| MLSError::Cryptography(format!("cached archive payload: {e}")))?;
            let nonce = STANDARD
                .decode(evidence["frame_nonce_b64"].as_str().ok_or_else(|| {
                    MLSError::Cryptography("cached message archive nonce missing".into())
                })?)
                .map_err(|e| MLSError::Cryptography(format!("cached archive nonce: {e}")))?;
            let nonce: [u8; 32] = nonce.try_into().map_err(|_| {
                MLSError::Cryptography("cached archive nonce must be 32 bytes".into())
            })?;
            let commitment =
                labyrinth_protocol::receipt::compute_archive_commitment(&nonce, frame.as_bytes());
            // Bind to the epoch the retained evidence authenticated, never the display row:
            // restored history (`import_conversation_history`) keeps historical rows at epoch 0.
            let bound_epoch = match evidence["sequencer_receipt_json"].as_str() {
                Some(prior) => {
                    serde_json::from_str::<chat_wire::StoredArchivedReceipt>(prior)
                        .map_err(|e| {
                            MLSError::Cryptography(format!("cached archive receipt: {e}"))
                        })?
                        .epoch
                }
                None => evidence["epoch"].as_u64().ok_or_else(|| {
                    MLSError::Cryptography("cached message archive epoch missing".into())
                })?,
            };
            let original_sender_attestation:
                crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope =
                serde_json::from_str(
                    evidence["original_sender_attestation_json"]
                        .as_str()
                        .ok_or_else(|| {
                            MLSError::Cryptography(
                                "cached message missing original sender attestation".into(),
                            )
                        })?,
                )
                .map_err(|error| {
                    MLSError::Cryptography(format!(
                        "cached original sender attestation: {error}"
                    ))
                })?;
            if original_sender_attestation.sender_did != message.sender_did
                || original_sender_attestation.sender_device_id != message.sender_device_id
            {
                return Err(MLSError::Cryptography(
                    "cached original sender attestation attribution mismatch".into(),
                ));
            }
            let (seq, generation, stored_receipt) =
                chat_wire::parse_and_verify_i13_sequencer_receipt(
                    receipt,
                    &key,
                    &authority,
                    cid,
                    &message.group_id,
                    bound_epoch,
                    entry_id,
                    message_id,
                    &commitment,
                    Some(&original_sender_attestation),
                )?;
            if evidence["message_id"].as_str() != Some(message_id)
                // The display row must still be the plaintext this evidence authenticated:
                // an imported or replaced row never inherits another frame's receipt.
                || evidence["plaintext_json"].as_str() != Some(message.plaintext_json.as_str())
                || evidence["conversation_id"].as_str() != Some(cid)
                || message.conversation_id != cid
                || convo.sequencer_did != authority
                || message.group_id != convo.group_id
                || generation != convo.generation.max(0) as u64
                || i64::try_from(seq).ok() != Some(entry_seq)
                || receipt["senderDid"].as_str() != Some(message.sender_did.as_str())
                || receipt["senderDeviceId"].as_str() != Some(message.sender_device_id.as_str())
                || evidence["sequencer_receipt_json"]
                    .as_str()
                    .is_some_and(|prior| prior != stored_receipt.as_str())
            {
                return Err(MLSError::Cryptography(
                    "I13: cached archive proof binding mismatch".into(),
                ));
            }
            // NSE-retained evidence becomes archivable only once its I13 receipt verifies.
            let completes = evidence["sequencer_receipt_json"].is_null();
            if completes
                && (message.sender_did != self.normalized_did
                    || message.sender_device_id != canonical_device_id)
            {
                // The extension records the counter in the transaction that stores the
                // message; completing that entry here must not count it a second time.
                if evidence[chat_wire::NSE_SEND_COUNTER_RECORDED].is_null() {
                    super::send_counter::record_peer_send_counter(
                        tx,
                        cid,
                        convo.generation,
                        bound_epoch as i64,
                        &message.sender_did,
                        &message.sender_device_id,
                        send_counter,
                        entry_seq,
                        now_ms,
                    )?;
                }
            }
            if crate::client::deletion_authority::suppress_local_frame(
                tx,
                cid,
                &message.sender_did,
                &message.sender_device_id,
                entry_seq,
                receipt["issuedAtMs"].as_i64(),
            )? {
                tx.conn()
                    .execute(
                        "DELETE FROM messages WHERE conversation_id=?1 AND message_id=?2",
                        rusqlite::params![cid, message_id],
                    )
                    .map_err(|e| map_rusqlite_err("clear deleted cached message", &e))?;
                tx.conn()
                    .execute(
                        "DELETE FROM labyrinth_state WHERE state_key=?1",
                        [&state_key],
                    )
                    .map_err(|e| map_rusqlite_err("clear deleted cached frame", &e))?;
                tx.dequeue_conversation_item(cid, message_id)?;
                tx.delete_message_pending_op(NATIVE_ARCHIVE_RECEIPT_OP, cid, message_id)?;
                convo.last_seq = convo.last_seq.max(entry_seq);
                convo.updated_at_ms = now_ms;
                return tx.upsert_conversation(&convo);
            }
            evidence["sequencer_receipt_json"] = json!(stored_receipt);
            if completes {
                evidence["seq"] = json!(entry_seq);
            }
            tx.put_labyrinth_state(&state_key, &serde_json::to_vec(&evidence)?, now_ms)?;
            if completes {
                let archive: QueuedLabyrinthArchivePayload = serde_json::from_value(evidence)
                    .map_err(|e| {
                        MLSError::Cryptography(format!("retained archive payload: {e}"))
                    })?;
                super::archive_policy::observe_frame(tx, &archive)?;
                self.maybe_enqueue_witness_archive_tx(tx, &convo, &archive, now_ms)?;
            }
            tx.delete_message_pending_op(NATIVE_ARCHIVE_RECEIPT_OP, cid, message_id)?;
            tx.conn()
                .execute(
                    "UPDATE messages SET seq = ?1 WHERE conversation_id = ?2 AND message_id = ?3",
                    rusqlite::params![entry_seq, cid, message_id],
                )
                .map_err(|e| map_rusqlite_err("update authenticated cached message seq", &e))?;
            convo.last_seq = convo.last_seq.max(entry_seq);
            convo.updated_at_ms = now_ms;
            tx.upsert_conversation(&convo)
        })
    }

    /// Route received-message witness enqueueing:
    /// - Partridge v1 (`direct`, `group`): unchanged unconditional witnessing for `sender != self`.
    /// - Partridge v2 (`channel`): deterministic `k=2` recent-sender sampling over the preceding
    ///   64-entry lookback window (`Spec §7.3`), recording every sequenced application entry so
    ///   all members maintain identical windows.
    fn maybe_enqueue_witness_archive_tx(
        &self,
        tx: &crate::storage::SqlTx<'_>,
        convo: &ConversationRow,
        archive: &QueuedLabyrinthArchivePayload,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let is_channel = tx
            .get_account_meta(&format!("conversation_kind:{}", convo.conversation_id))?
            .as_deref()
            == Some("channel");
        if !is_channel {
            if archive.sender_did != self.normalized_did {
                super::live_plane::enqueue_labyrinth_archive(tx, archive)?;
            }
            return Ok(());
        }
        #[cfg(feature = "labyrinth")]
        {
            let should_witness = super::channel_archive::evaluate_and_record_channel_witness_tx(
                tx,
                &self.normalized_did,
                &convo.conversation_id,
                convo.generation.max(0) as u64,
                archive.seq.max(0) as u64,
                &archive.sender_did,
                now_ms,
            )?;
            if archive.sender_did != self.normalized_did && should_witness {
                super::live_plane::enqueue_labyrinth_archive(tx, archive)?;
            }
        }
        #[cfg(not(feature = "labyrinth"))]
        {
            let _ = (archive, now_ms);
        }
        Ok(())
    }

    /// Record a sequenced application entry this device can never decrypt: durable evidence and a
    /// system gap row at its seq, so the timeline shows the gap and sync moves on to later
    /// Commits. First, in the same transaction, the entry must authenticate without its
    /// plaintext: its signed sender is an active, PDS-authorized leaf of the group; the verified
    /// outer AAD carries that sender's archive commitment and original attestation; and the I13
    /// receipt (the method its `kid` names) sequenced exactly this entry at `seq`. An already
    /// stored message keeps its row. No archive or witness copy exists.
    fn record_undecryptable_entry(
        &self,
        evidence: &chat_wire::UndecryptableEntryEvidence,
        signed_aad: &Value,
        receipt: &Value,
        receipt_key: &[u8],
        keys: &[AuthorizedPeerDeviceKey],
    ) -> Result<bool, MLSError> {
        let cid = evidence.conversation_id.as_str();
        let aad = canonical_application_aad_bytes(signed_aad).map_err(|error| {
            MLSError::Cryptography(format!("invalid signed application AAD: {error}"))
        })?;
        let (commitment, attestation) =
            verify_application_aad_archive_evidence(&aad, cid, &evidence.message_id)?;
        if attestation.sender_did != evidence.sender_did
            || attestation.sender_device_id != evidence.sender_device_id
        {
            return Err(MLSError::Cryptography(
                "undecryptable entry attestation differs from its signed sender".into(),
            ));
        }
        let epoch = u64::try_from(evidence.epoch)
            .map_err(|_| MLSError::Cryptography("undecryptable entry epoch is negative".into()))?;
        let gaps_changed = self.db.write_tx(|tx| {
            let mut convo = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let mut sender_leaf = None;
            for member in group.members() {
                let (did, device) =
                    root_did_from_credential_bytes(member.credential.serialized_content())?;
                if did == evidence.sender_did && device == evidence.sender_device_id {
                    sender_leaf = Some(member);
                    break;
                }
            }
            let member = sender_leaf.ok_or_else(|| {
                MLSError::Cryptography(
                    "I4: undecryptable entry sender is not an active group leaf".into(),
                )
            })?;
            chat_wire::verify_leaf_slice_i4(
                member.credential.serialized_content(),
                member.signature_key.as_slice(),
                keys,
            )?;
            if attestation.sender_transport_public_key.as_slice() != member.signature_key.as_slice()
            {
                return Err(MLSError::Cryptography(
                    "original sender attestation differs from the sender's MLS leaf".into(),
                ));
            }
            let (seq, generation, _) = chat_wire::parse_and_verify_i13_sequencer_receipt(
                receipt,
                receipt_key,
                &convo.sequencer_did,
                cid,
                &convo.group_id,
                epoch,
                &evidence.entry_id,
                &evidence.message_id,
                &commitment,
                Some(&attestation),
            )?;
            if i64::try_from(seq).ok() != Some(evidence.seq) {
                return Err(MLSError::Cryptography(format!(
                    "I13: receipt seq {seq} != entry seq {}",
                    evidence.seq
                )));
            }
            if generation != convo.generation.max(0) as u64 {
                return Err(MLSError::Cryptography(
                    "I13: receipt generation mismatch".into(),
                ));
            }
            if evidence.sender_did != self.normalized_did
                || evidence.sender_device_id != self.config.device_id
            {
                super::send_counter::record_peer_send_counter(
                    tx,
                    cid,
                    convo.generation,
                    evidence.epoch,
                    &evidence.sender_did,
                    &evidence.sender_device_id,
                    evidence.send_counter,
                    evidence.seq,
                    evidence.recorded_at_ms,
                )?;
            }
            let mut gaps_changed = false;
            if tx
                .get_conversation_message(cid, &evidence.message_id)?
                .is_none()
            {
                let is_own = evidence.sender_did == self.normalized_did;
                tx.insert_message(&evidence.gap_row(&convo.group_id, is_own)?)?;
                tx.put_labyrinth_state(
                    &chat_wire::undecryptable_evidence_key(cid, &evidence.message_id),
                    &serde_json::to_vec(evidence)?,
                    evidence.recorded_at_ms,
                )?;
                gaps_changed = super::history_gaps::record_undecryptable_entry(tx, evidence)?;
                if !is_own {
                    convo.unread_count = convo.unread_count.saturating_add(1);
                }
            }
            convo.last_seq = convo.last_seq.max(evidence.seq);
            convo.updated_at_ms = evidence.recorded_at_ms;
            tx.upsert_conversation(&convo)?;
            Ok(gaps_changed)
        })?;
        if gaps_changed {
            self.notify_change(PlatformChangeEvent::MessagesUpdated {
                conversation_id: cid.to_owned(),
            });
        }
        Ok(gaps_changed)
    }

    /// Reconcile conversations, `C33` direct requests, pending `Welcome`s, ordered `getEntries`
    /// deltas and authorized leaf-recovery work from the home `mls-ds` (`Spec §6.3`, `I2`, `I4`,
    /// `I6`, `I13`, `I14`).
    ///
    /// Every conversation-scoped step is isolated: a conversation that fails stops at its failing
    /// step, its cursor and acknowledgement still below a failing entry, and every other
    /// conversation still syncs. The failures are returned together as
    /// [`MLSError::SyncIncomplete`]. A rate-limited account inventory permits only independently
    /// authorized entries for local active groups. Other account-read failures stop the pass.
    pub fn sync(&self) -> Result<u32, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let Some(canonical_dev_id) = self.canonical_uuid_v4_device_id() else {
            return Ok(0);
        };
        // Attempt each exact creation before inventory. Retained failures remain scoped to their
        // conversation, and suppress impossible leaf recovery while every healthy group proceeds.
        let (mut total_applied, pending_creations, creation_failures) =
            self.complete_pending_group_creations()?;
        let mut failures = creation_failures
            .into_iter()
            .map(|(conversation_id, error)| ConversationSyncFailure {
                conversation_id,
                error: Box::new(error),
            })
            .collect::<Vec<_>>();
        let Ok((signer, auth_generation)) = self.load_enrolled_signer_and_auth_gen() else {
            return if failures.is_empty() {
                Ok(total_applied)
            } else {
                Err(MLSError::SyncIncomplete {
                    applied: total_applied,
                    failures,
                })
            };
        };

        // Phase 1: `getConversations` -> C33 incoming direct requests + group invitation
        // acceptance, and the conversations whose leaf recovery this device owes.
        let mut owed = Vec::new();
        let mut inventory_hints = HashMap::new();
        let inventory = match self.sync_conversations_list(
            &canonical_dev_id,
            &signer,
            auth_generation,
            &mut owed,
            &mut inventory_hints,
            &mut failures,
        ) {
            Ok(result) => result,
            Err(error) => {
                self.mark_device_unregistered_if_applicable(&error);
                failures.push(ConversationSyncFailure {
                    conversation_id: "<conversation-inventory>".into(),
                    error: Box::new(error),
                });
                if total_applied > 0 || !failures.is_empty() {
                    self.notify_change(PlatformChangeEvent::ConversationsUpdated);
                }
                return Err(MLSError::SyncIncomplete {
                    applied: total_applied,
                    failures,
                });
            }
        };
        let mut welcomed = BTreeSet::new();
        let mut seen_in_inventory = BTreeSet::new();
        let entries_only = inventory.is_none();
        let deferred_entries = if let Some((conv_applied, inventory_session_id, seen)) = inventory {
            seen_in_inventory = seen;
            total_applied = total_applied.saturating_add(conv_applied);

            // Phase 2: `getPendingWelcomes` -> StagedWelcome join + acknowledgeWelcome.
            total_applied = total_applied.saturating_add(self.sync_pending_welcomes(
                &canonical_dev_id,
                &signer,
                auth_generation,
                inventory_session_id.as_deref(),
                None,
                &mut welcomed,
                &mut failures,
            )?);
            // Every inventory item and pending Welcome of this session has now been handled
            // (a per-conversation failure stays on the server and is retried by a later sync),
            // so a realtime subscription may start at its snapshot cursor.
            if let Some(sid) = inventory_session_id.as_deref() {
                self.mark_inventory_session_applied(sid);
            }

            // Owed leaf recoveries, once the Welcomes are in: a conversation with a Welcome pending
            // for this device requests nothing (a just-fulfilled device already holds a leaf).
            for (cid, state) in owed {
                if pending_creations.contains(&cid) || welcomed.contains(&cid) {
                    continue;
                }
                if let Err(error) = self.ensure_own_leaf_recovery(
                    &canonical_dev_id,
                    &signer,
                    auth_generation,
                    &cid,
                    &state,
                ) {
                    failures.push(ConversationSyncFailure {
                        conversation_id: cid,
                        error: Box::new(error),
                    });
                }
            }

            // Journaled own closes whose answer was lost, refused or unverifiable: exact replay.
            let (closed, close_failures) = self.complete_pending_closes()?;
            total_applied = total_applied.saturating_add(closed);
            failures.extend(close_failures.into_iter().map(|(conversation_id, error)| {
                ConversationSyncFailure {
                    conversation_id,
                    error: Box::new(error),
                }
            }));
            None
        } else {
            failures.push(ConversationSyncFailure {
                conversation_id: "<conversation-inventory>".into(),
                error: Box::new(MLSError::InvalidState("RateLimited".into())),
            });
            // Foreground sync, push notifications and periodic polling can overlap on one client.
            // An in-flight pass already reads the joined groups. The new caller still receives
            // the inventory failure and may retry through its ordinary sync entry point.
            match self.deferred_entries_lock.try_lock() {
                Ok(guard) => Some(guard),
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(MLSError::SyncIncomplete {
                        applied: total_applied,
                        failures,
                    });
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(MLSError::LockPoisoned {
                        message: "deferred entry sync".into(),
                    });
                }
            }
        };
        // Phase 3: every known conversation's entries, then its owed and authorized work.
        // Keyset pagination includes the conversation-id tiebreaker, so more than 200 rows
        // sharing one timestamp cannot disappear between pages.
        let mut local_cursor: Option<(i64, String)> = None;
        let retired_keys = self.all_retired_device_keys()?;
        loop {
            let cursor = local_cursor
                .as_ref()
                .map(|(updated_at_ms, conversation_id)| (*updated_at_ms, conversation_id.as_str()));
            let convos = self
                .db
                .read_tx(|tx| tx.list_conversations_page(cursor, 200))?;
            if convos.is_empty() {
                break;
            }
            let Some(last) = convos.last() else {
                break;
            };
            let next_cursor = (last.updated_at_ms, last.conversation_id.clone());
            if local_cursor.as_ref().is_some_and(|previous| {
                next_cursor.0 > previous.0
                    || (next_cursor.0 == previous.0 && next_cursor.1 <= previous.1)
            }) {
                failures.push(ConversationSyncFailure {
                    conversation_id: "<local-conversation-inventory>".into(),
                    error: Box::new(MLSError::Cryptography(
                        "local conversation pagination made no progress".into(),
                    )),
                });
                break;
            }
            let has_more = convos.len() == 200;
            // Read-only first entry pages are read ahead concurrently, a bounded batch at a
            // time, outside any transaction (`I6`); every effect below still applies
            // conversation by conversation in this page's order (`I2`).
            // A conversation the inventory proves idle (D-perf-3: no entry past the local
            // cursor, no open leaf recovery, no local journal to resume) skips its reads.
            for batch in convos.chunks(prefetch::ENTRY_READ_AHEAD_BATCH) {
                let mut idle = BTreeSet::new();
                let mut eligible = Vec::new();
                for convo in batch {
                    if !self
                        .entry_read_ahead_eligible(convo, &canonical_dev_id, entries_only)
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    if !entries_only
                        && self
                            .inventory_says_idle(convo, inventory_hints.get(&convo.conversation_id))
                            .unwrap_or(false)
                    {
                        idle.insert(convo.conversation_id.as_str());
                    } else {
                        eligible.push(convo);
                    }
                }
                let mut prefetched =
                    self.prefetch_entry_pages(&canonical_dev_id, &signer, &eligible);
                for convo in batch {
                    if failures
                        .iter()
                        .any(|failure| failure.conversation_id == convo.conversation_id)
                    {
                        continue;
                    }
                    if idle.contains(convo.conversation_id.as_str()) {
                        // Only what this device decides from its own records can still be due.
                        if let Err(error) = self
                            .remove_retired_leaves(&convo.conversation_id, &retired_keys)
                            .and_then(|_| self.maybe_auto_self_update(&convo.conversation_id))
                        {
                            failures.push(ConversationSyncFailure {
                                conversation_id: convo.conversation_id.clone(),
                                error: Box::new(error),
                            });
                        }
                        continue;
                    }
                    let absent_from_inventory = !entries_only
                        && !seen_in_inventory.contains(&convo.conversation_id)
                        && !pending_creations.contains(&convo.conversation_id)
                        && !welcomed.contains(&convo.conversation_id);
                    if self
                        .is_conversation_server_missing(&convo.conversation_id)
                        .unwrap_or(false)
                        && !seen_in_inventory.contains(&convo.conversation_id)
                        && !pending_creations.contains(&convo.conversation_id)
                        && !welcomed.contains(&convo.conversation_id)
                    {
                        continue;
                    }
                    let page = prefetched.remove(&convo.conversation_id);
                    let outcome = if entries_only {
                        self.sync_joined_entries(&canonical_dev_id, &signer, convo, page)
                    } else {
                        self.sync_one_conversation(
                            &canonical_dev_id,
                            &signer,
                            auth_generation,
                            convo,
                            welcomed.contains(&convo.conversation_id),
                            page,
                            absent_from_inventory,
                            &retired_keys,
                        )
                    };
                    match outcome {
                        Ok(applied) => total_applied = total_applied.saturating_add(applied),
                        Err(error) => failures.push(ConversationSyncFailure {
                            conversation_id: convo.conversation_id.clone(),
                            error: Box::new(error),
                        }),
                    }
                }
            }
            if !has_more {
                break;
            }
            local_cursor = Some(next_cursor);
        }

        drop(deferred_entries);
        if !entries_only {
            self.maybe_replenish_key_packages(failures.is_empty());
            self.maybe_refill_request_keys();
        }
        if let Err(error) = self.retry_pending_invite_secret_uploads() {
            tracing::warn!(%error, "ordinary sync could not load pending invite secret uploads");
        }
        if let Err(error) = self.flush_pending_existing_direct_intros() {
            tracing::warn!(%error, "ordinary sync could not flush preserved ExistingDirect intros");
        }
        // A failed conversation may still have applied the entries before its failing one.
        if total_applied > 0 || !failures.is_empty() {
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        }
        if failures.is_empty() {
            Ok(total_applied)
        } else {
            Err(MLSError::SyncIncomplete {
                applied: total_applied,
                failures,
            })
        }
    }

    /// Only a persisted, active MLS leaf for this device can attempt a scoped entry read
    /// during an inventory pause. The DS still authorizes every signed request independently.
    fn sync_joined_entries(
        &self,
        device_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
        prefetched: Option<PrefetchedEntryPage>,
    ) -> Result<u32, MLSError> {
        if self.is_joined_active_leaf(convo, device_id)? {
            self.sync_conversation_entries_prefetched(device_id, signer, convo, prefetched)
                .map(|(applied, _)| applied)
        } else {
            Ok(0)
        }
    }

    /// Whether `device_id` holds a leaf of `convo`'s persisted, active MLS roster.
    pub(crate) fn is_joined_active_leaf(
        &self,
        convo: &ConversationRow,
        device_id: &str,
    ) -> Result<bool, MLSError> {
        self.db.read_tx(|tx| {
            Ok(self
                .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                .is_some_and(|roster| {
                    roster.is_active
                        && roster.leaves.iter().any(|(did, device, _)| {
                            did == &self.normalized_did && device == device_id
                        })
                }))
        })
    }

    /// `convo`'s ordered entries; then, once they all applied, the participant-removal policy a
    /// leaf-removal Commit accepted without its response still owes, and at most one leaf
    /// recovery this device authorizes ([`Self::fulfill_leaf_recovery`]).
    ///
    /// A conversation a reset retired this device from ([`Self::is_retired`]), before or by this
    /// pass, reads no entry past the reset: none verifies without its group, and mls-ds serves
    /// none to a device whose membership the reset closed. It owes only this device's own
    /// recovery request, unless a Welcome of it is pending ([`Self::ensure_own_leaf_recovery`]),
    /// from the state mls-ds presents; while this device may not read that state, nothing.
    #[allow(clippy::too_many_arguments)]
    fn sync_one_conversation(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        convo: &ConversationRow,
        welcome_pending: bool,
        prefetched: Option<PrefetchedEntryPage>,
        allow_mark_server_missing: bool,
        retired_keys: &directories::RetiredDeviceKeys,
    ) -> Result<u32, MLSError> {
        let cid = convo.conversation_id.as_str();
        let mut applied = 0;
        if !self.is_retired(convo)? {
            let (entry_applied, inline_state, not_found_on_server) = self
                .sync_conversation_entries_with_outcome(canonical_dev_id, signer, convo, prefetched)
                .inspect_err(|_| {
                    if welcome_pending {
                        return;
                    }
                    if let Err(error) =
                        self.request_repair_if_due(canonical_dev_id, signer, auth_generation, cid)
                    {
                        tracing::warn!(cid, %error, "could not ask for a new leaf");
                    }
                })?;
            applied = entry_applied;
            if not_found_on_server {
                if allow_mark_server_missing {
                    self.mark_conversation_server_missing(cid)?;
                }
                return Ok(applied);
            }
            // Within its entries either a verified reset moves the row to another group or a
            // self-removing Commit marks this device's local MLS group inactive in place.
            let retired = match self.db.read_tx(|tx| tx.get_conversation(cid))? {
                Some(row) => self.is_retired(&row)?,
                None => false,
            };
            if !retired {
                let mut state_for_recovery = inline_state;
                if self.complete_participant_removals_with_state(
                    cid,
                    canonical_dev_id,
                    signer,
                    state_for_recovery.as_ref(),
                )? {
                    // A policy transition mutated server coordinates, invalidating the snapshot.
                    state_for_recovery = None;
                }
                let applied = applied.saturating_add(self.fulfill_leaf_recovery_with_state(
                    cid,
                    canonical_dev_id,
                    signer,
                    auth_generation,
                    state_for_recovery,
                )?);
                // After the recovery above: a request is bound to the coordinate this moves.
                self.remove_retired_leaves(cid, retired_keys)?;
                self.maybe_auto_self_update(cid)?;
                return Ok(applied);
            }
        }
        if welcome_pending {
            return Ok(applied);
        }
        // A device retired by removal (whose verified roster no longer lists this account as
        // active) does not owe own-leaf recovery; it waits for a re-invitation and verified
        // acceptance/Welcome rather than acting on an unverified `getConversationState` view.
        if !self.is_own_participation_active(cid)? {
            return Ok(applied);
        }
        let Some(state) = self.own_recovery_state(canonical_dev_id, signer, cid)? else {
            return Ok(applied);
        };
        self.ensure_own_leaf_recovery(
            canonical_dev_id,
            signer,
            auth_generation,
            cid,
            &state["state"],
        )?;
        Ok(applied)
    }

    /// The inventory's conversations ([`Self::sync_inventory_item`]); `owed` collects each
    /// `(cid, state)` whose leaf recovery this device owes.
    fn sync_conversations_list(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        owed: &mut Vec<(String, Value)>,
        hints: &mut HashMap<String, InventoryHint>,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<Option<(u32, Option<String>, BTreeSet<String>)>, MLSError> {
        let mut page_cursor: Option<String> = None;
        let mut inventory_session_id: Option<String> = None;
        let mut snapshot_event_cursor: Option<String> = None;
        let mut snapshot_expires_at_ms: Option<i64> = None;
        let mut first_page = true;
        let mut pagination = crate::orchestrator::pagination::PaginationGuard::for_conversations(
            "live conversation inventory",
        );
        let mut inventory_items = Vec::new();
        // Taken before the first page is requested, so every hint is at least this old.
        let inventory_read_at_ms = self.hooks.now_ms();
        loop {
            let mut params = vec![
                ("actorDeviceId", canonical_dev_id),
                ("limit", "100"),
                ("supportedProtocolVersions", "1"),
                ("supportedProtocolVersions", "2"),
            ];
            if let Some(cursor) = page_cursor.as_deref() {
                params.push(("pageCursor", cursor));
            }
            let Some(mut resp) = self.query_inventory_page(&params, canonical_dev_id, signer)?
            else {
                return Ok(None);
            };
            let page_session_id = match resp.get("inventorySessionId") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
                _ => {
                    return Err(MLSError::Cryptography(
                        "conversation inventory has an invalid inventorySessionId".into(),
                    ));
                }
            };
            if first_page {
                inventory_session_id = page_session_id;
                snapshot_event_cursor = resp
                    .get("snapshotEventCursor")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                snapshot_expires_at_ms = resp
                    .get("snapshotExpiresAt")
                    .and_then(Value::as_str)
                    .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                    .map(|dt| dt.timestamp_millis());
                first_page = false;
            } else if page_session_id != inventory_session_id {
                return Err(MLSError::Cryptography(
                    "conversation inventory changed its snapshot session between pages".into(),
                ));
            }
            let next_cursor = match resp.get("nextPageCursor") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
                _ => {
                    return Err(MLSError::Cryptography(
                        "conversation inventory has an invalid continuation cursor".into(),
                    ));
                }
            };
            if let Some(has_more) = resp.get("hasMore") {
                if has_more.as_bool() != Some(next_cursor.is_some()) {
                    return Err(MLSError::Cryptography(
                        "conversation inventory has inconsistent pagination".into(),
                    ));
                }
            }
            let object = resp.as_object_mut().ok_or_else(|| {
                MLSError::Cryptography("conversation inventory is not an object".into())
            })?;
            let page_items = if let Some(items) = object.remove("items") {
                items
            } else if let Some(items) = object.remove("conversations") {
                items
            } else if let Some(items) = object.remove("states") {
                items
            } else {
                return Err(MLSError::Cryptography(
                    "conversation inventory is missing items".into(),
                ));
            };
            let Value::Array(page_items) = page_items else {
                return Err(MLSError::Cryptography(
                    "conversation inventory items are malformed".into(),
                ));
            };
            pagination
                .observe_page(page_items.len(), next_cursor.as_deref())
                .map_err(|error| MLSError::Cryptography(error.to_string()))?;
            inventory_items.extend(page_items);
            match next_cursor {
                Some(next) => page_cursor = Some(next),
                None => break,
            }
        }

        let mut states = Vec::with_capacity(inventory_items.len());
        let mut seen = BTreeSet::new();
        for item in inventory_items {
            let hint = InventoryHint::from_item(&item);
            let state = match item {
                Value::Object(mut object) => match object.remove("state") {
                    Some(state) => state,
                    None => Value::Object(object),
                },
                value => value,
            };
            let cid = state
                .pointer("/coordinates/conversationId")
                .or_else(|| state.get("conversationId"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "conversation inventory item has no conversation id".into(),
                    )
                })?
                .to_owned();
            if !seen.insert(cid.clone()) {
                return Err(MLSError::Cryptography(format!(
                    "conversation inventory repeated conversation {cid}"
                )));
            }
            if hint != InventoryHint::default() {
                hints.insert(
                    cid.clone(),
                    InventoryHint {
                        read_at_ms: Some(inventory_read_at_ms),
                        ..hint
                    },
                );
            }
            states.push((cid, state));
        }

        // Older responses sometimes lack the session id. Acquire it before applying any item
        // so even a rate-limit on this secondary read leaves discovery and Welcomes untouched.
        if inventory_session_id.is_none() {
            let Some(page) = self.query_inventory_page(
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("limit", "1"),
                    ("supportedProtocolVersions", "1"),
                    ("supportedProtocolVersions", "2"),
                ],
                canonical_dev_id,
                signer,
            )?
            else {
                return Ok(None);
            };
            inventory_session_id = page
                .get("inventorySessionId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if snapshot_event_cursor.is_none() {
                snapshot_event_cursor = page
                    .get("snapshotEventCursor")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            if snapshot_expires_at_ms.is_none() {
                snapshot_expires_at_ms = page
                    .get("snapshotExpiresAt")
                    .and_then(Value::as_str)
                    .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                    .map(|dt| dt.timestamp_millis());
            }
        }

        if let (Some(sid), Some(cursor)) = (
            inventory_session_id.as_deref(),
            snapshot_event_cursor.as_deref(),
        ) {
            let expires_at_ms = snapshot_expires_at_ms
                .unwrap_or_else(|| inventory_read_at_ms.saturating_add(14 * 60 * 1_000));
            self.record_completed_inventory_session(sid, cursor, expires_at_ms);
        }

        let mut count = 0u32;
        for (cid, state) in states {
            match self.sync_inventory_item(
                canonical_dev_id,
                signer,
                auth_generation,
                &cid,
                &state,
                owed,
            ) {
                Ok(applied) => count = count.saturating_add(applied),
                Err(error) => failures.push(ConversationSyncFailure {
                    conversation_id: cid,
                    error: Box::new(error),
                }),
            }
        }
        Ok(Some((count, inventory_session_id, seen)))
    }

    /// One inventory conversation: pin an unknown group authority, import an incoming `C33`
    /// direct request, or act on this account's group participant row. A pending invitation is
    /// accepted, so the inviter can discover the acceptance's add request through
    /// `getConversationState`. An active row without a local conversation (a new or reinstalled
    /// device) owes this device's own recovery request: `owed` collects it, and `sync` sends it
    /// once that pass's Welcomes are in ([`Self::ensure_own_leaf_recovery`]).
    fn sync_inventory_item(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        cid: &str,
        state: &Value,
        owed: &mut Vec<(String, Value)>,
    ) -> Result<u32, MLSError> {
        self.clear_conversation_server_missing(cid)?;
        let coords = state.get("coordinates").unwrap_or(&Value::Null);
        let explicit_kind = state
            .get("conversationKind")
            .or_else(|| state.get("kind"))
            .and_then(|v| v.as_str())
            .filter(|k| !k.is_empty());
        let kind_key = format!("conversation_kind:{cid}");
        let (existing_kind, local) = self
            .db
            .read_tx(|tx| Ok((tx.get_account_meta(&kind_key)?, tx.get_conversation(cid)?)))?;
        // Pin `conversationKind` immutably: unsigned inventory responses must never overwrite
        // an existing stored kind, and an omitted kind must never permanently pin `"group"`.
        let kind = if let Some(pinned) = existing_kind.as_deref().filter(|k| !k.is_empty()) {
            if let Some(incoming) = explicit_kind {
                if incoming != pinned {
                    tracing::warn!(
                        cid,
                        pinned_kind = pinned,
                        inventory_kind = incoming,
                        "refusing unsigned conversationKind swap"
                    );
                }
            }
            pinned.to_owned()
        } else if let Some(incoming) = explicit_kind {
            self.db
                .write_tx(|tx| tx.put_account_meta(&kind_key, incoming, self.hooks.now_ms()))?;
            incoming.to_owned()
        } else {
            "group".to_owned()
        };
        let kind = kind.as_str();

        let has_local = local.is_some();
        // Direct rows take their authority from the request entry's own receipt.
        // Unsigned inventory views must NEVER replace an existing pinned sequencer.
        if let (Some(row), Some(authority)) = (&local, state_view_sequencer_did(state)) {
            if row.sequencer_did.is_empty() && matches!(kind, "group" | "channel") {
                self.repair_conversation_authority(cid, authority)?;
            } else if !row.sequencer_did.is_empty() && row.sequencer_did != authority {
                tracing::warn!(
                    cid,
                    pinned_sequencer = %row.sequencer_did,
                    inventory_sequencer = %authority,
                    "refusing unsigned conversationState.sequencerDid swap; sequencer changes require an admin-signed resetActivationEntry"
                );
            }
        }

        let me = state
            .get("participants")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|p| p["userDid"].as_str() == Some(self.normalized_did.as_str()));

        if kind == "direct" && !has_local {
            let active_in_direct = me.is_some_and(|p| p["status"].as_str() == Some("active"));
            // A pruned opening's terminal state is recorded once; it is never re-fetched.
            let terminal = self.db.read_tx(|tx| {
                Ok(tx
                    .list_requests(Some(C33_OPENING_UNAVAILABLE))?
                    .iter()
                    .any(|r| r.conversation_id == cid))
            })?;
            if terminal {
                if active_in_direct {
                    owed.push((cid.to_owned(), state.clone()));
                }
                return Ok(0);
            }
            return match self.import_incoming_c33_direct_request(canonical_dev_id, signer, cid) {
                Ok(true) => {
                    self.note_request_key_used();
                    Ok(1)
                }
                Ok(false) => {
                    if active_in_direct {
                        owed.push((cid.to_owned(), state.clone()));
                    }
                    Ok(0)
                }
                Err(MLSError::InvalidState(code))
                    if active_in_direct
                        && matches!(
                            code.as_str(),
                            "ConversationNotFound"
                                | "NotEntitled"
                                | "AccessOutsideMembershipInterval"
                        ) =>
                {
                    owed.push((cid.to_owned(), state.clone()));
                    Ok(0)
                }
                Err(err) => Err(err),
            };
        }

        if matches!(kind, "group" | "channel") {
            match me.map(|me| (&me["status"], me.get("invitationProvenance"))) {
                Some((status, Some(prov))) if status == "pending" => {
                    if let Err(e) = self.accept_group_invitation(
                        canonical_dev_id,
                        signer,
                        auth_generation,
                        cid,
                        state_view_sequencer_did(state),
                        coords,
                        prov,
                    ) {
                        if !e.is_stale_coordinates() {
                            return Err(e);
                        }
                    }
                }
                Some((status, _)) if status == "active" && !has_local => {
                    owed.push((cid.to_owned(), state.clone()))
                }
                _ => {}
            }
        }
        Ok(0)
    }

    /// Pin an initially unknown authority. Inventory JSON is not a transfer proof and
    /// must never replace an existing `I13` trust anchor or its journaled sends.
    pub(super) fn repair_conversation_authority(
        &self,
        cid: &str,
        authority: &str,
    ) -> Result<(), MLSError> {
        self.db.write_tx(|tx| {
            let Some(mut row) = tx.get_conversation(cid)? else {
                return Ok(());
            };
            if let Some(pin) = tx.get_pair_coordinator_pin(cid, row.generation)? {
                if pin.coordinator_did != authority {
                    return Err(MLSError::Cryptography(
                        "unsigned conversation inventory cannot replace a pinned pair coordinator"
                            .into(),
                    ));
                }
            }
            if row.sequencer_did == authority {
                return Ok(());
            }
            if !row.sequencer_did.is_empty() {
                return Err(MLSError::Cryptography(
                    "unsigned conversation inventory cannot replace a pinned sequencer".into(),
                ));
            }
            let space_uri = row
                .space_uri
                .as_deref()
                .and_then(|uri| petrel_spaces::SpaceRef::parse(uri).ok())
                .and_then(|uri| {
                    petrel_spaces::SpaceRef::parse(format!(
                        "at:space/{authority}/{}/{}",
                        uri.space_type(),
                        uri.skey()
                    ))
                    .ok()
                })
                .map(|uri| uri.as_str().to_owned())
                .unwrap_or_else(|| conversation_space_uri(authority, cid, row.generation));
            tx.conn()
                .execute(
                    "UPDATE pending_ops SET payload_json = json_set(payload_json, \
                     '$.archive.sequencer_did', ?2, '$.archive.space_uri', ?3) \
                     WHERE op_kind = 'application_send' \
                     AND json_extract(payload_json, '$.archive.conversation_id') = ?1",
                    rusqlite::params![cid, authority, space_uri],
                )
                .map_err(|e| map_rusqlite_err("repair pending send authority", &e))?;
            row.sequencer_did = authority.to_owned();
            row.space_uri = Some(space_uri);
            tx.upsert_conversation(&row)
        })
    }

    /// Accepts this account's pending invitation to `cid` from this device. mls-ds opens the
    /// acceptance's add request with it: the answer's `recovery` view is recorded as this
    /// device's own open request ([`Self::own_request_record`]), so no duplicate is signed.
    fn accept_group_invitation(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        cid: &str,
        state_sequencer_did: Option<&str>,
        coords: &Value,
        invitation_provenance: &Value,
    ) -> Result<(), MLSError> {
        let prior = chat_wire::canonicalize_wire_coordinate(coords, Some(cid))?;
        let prior_sv = prior
            .get("stateVersion")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior_sv + 1);
        let sequencer_did = self
            .db
            .read_tx(|tx| tx.get_conversation(cid))?
            .map(|conversation| conversation.sequencer_did)
            .filter(|authority| !authority.is_empty())
            .or_else(|| state_sequencer_did.map(|authority| authority.to_owned()))
            .unwrap_or_else(|| self.config.home_ds_did.clone());
        let (answer, recovery_request_id) = {
            let mut outcome = None;
            for attempt in 0..2 {
                let epoch_before = self.current_kp_replenish_epoch();
                let transition_id = self.hooks.uuid_v4().to_string();
                let recovery_request_id = self.hooks.uuid_v4().to_string();
                let body = json!({
                    "$type": "blue.catbird.chat.defs#participantAcceptanceBody",
                    "signatureDomain": "CATBIRD-CHAT-ACCEPT\0",
                    "transitionId": transition_id,
                    "recoveryRequestId": recovery_request_id,
                    "idempotencyKey": transition_id,
                    "actorDid": self.normalized_did,
                    "actorDeviceId": canonical_dev_id,
                    "keyId": derive_key_id(signer.public()),
                    "authGeneration": auth_generation,
                    "signedAt": self.hooks.now_rfc3339_millis(),
                    "prior": prior,
                    "next": next,
                    "invitationProvenance": invitation_provenance,
                });
                match self.submit_own_control_for_authority(
                    canonical_dev_id,
                    auth_generation,
                    CanonicalOperation::AcceptConversation,
                    &body,
                    signer,
                    Some(&sequencer_did),
                ) {
                    Ok((answer, _)) => {
                        self.decrement_known_available_key_packages(1);
                        outcome = Some((answer, recovery_request_id));
                        break;
                    }
                    Err(MLSError::InvalidState(code))
                        if code == "KeyPackageUnavailable" && attempt == 0 =>
                    {
                        tracing::warn!(
                            cid,
                            "acceptConversation returned KeyPackageUnavailable; replenishing KeyPackages and retrying once"
                        );
                        self.replenish_key_packages_after_unavailable(epoch_before)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            outcome.ok_or_else(|| MLSError::InvalidState("KeyPackageUnavailable".into()))?
        };
        let record = self.own_request_record(
            &answer["recovery"],
            cid,
            canonical_dev_id,
            &recovery_request_id,
            &next,
        )?;
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::own_leaf_recovery_key(cid),
                &record.to_string(),
                now_ms,
            )
        })
    }

    /// This device's record of its own open request `recovery_request_id` bound to `bound`, from
    /// mls-ds's view of it in an answer ([`chat_wire::own_leaf_recovery_record`]); a view of any
    /// other request is refused.
    fn own_request_record(
        &self,
        view: &Value,
        cid: &str,
        canonical_dev_id: &str,
        recovery_request_id: &str,
        bound: &Value,
    ) -> Result<Value, MLSError> {
        let record =
            chat_wire::own_leaf_recovery_record(view, cid, &self.normalized_did, canonical_dev_id)?;
        if record["recoveryRequestId"] != recovery_request_id || record["boundCoordinate"] != *bound
        {
            return Err(MLSError::Cryptography(
                "leaf recovery: the answer is not this device's request".into(),
            ));
        }
        Ok(record)
    }

    /// `row` holds no active MLS group and is not closed: a verified reset erased this device's
    /// group ([`Self::apply_reset_activation`]), a Commit removed this device's leaf (leaving an
    /// inactive `MlsGroup` in `openmls_kv`), or an archive restore brought back its history
    /// without one. Only a verified recovery/rejoin Welcome joins it again
    /// ([`Self::join_pending_welcome`]); until then this device owes its own recovery request
    /// when it is still an active participant ([`Self::ensure_own_leaf_recovery`]).
    pub(super) fn is_retired(&self, row: &ConversationRow) -> Result<bool, MLSError> {
        if self.is_conversation_closed(&row.conversation_id)? {
            return Ok(false);
        }
        self.db.read_tx(|tx| {
            Ok(!self
                .load_cached_group_roster(tx, &row.group_id, row.epoch)?
                .is_some_and(|roster| roster.is_active))
        })
    }

    /// This device's own leaf-recovery request in `cid`, which it owes (a reset retired it, or it
    /// is a new device of an active participant), from `state`: the conversation state as
    /// mls-ds presents it, active and with this account an active participant. A request still
    /// open at `state`'s coordinate is never repeated ([`chat_wire::own_leaf_recovery_open`]);
    /// otherwise this device signs one bound to that coordinate, a `replace` when `state` lists
    /// this exact device's leaf and an `add` otherwise, and records the answer's view of it.
    /// mls-ds refusing it as a duplicate (`LeafRecoveryAlreadyOpen`: one open request per exact
    /// device) records that coordinate for five minutes; a coordinate another transition took
    /// (`StaleCoordinates`) is left to a later sync.
    fn ensure_own_leaf_recovery(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        cid: &str,
        state: &Value,
    ) -> Result<(), MLSError> {
        let current = chat_wire::canonicalize_wire_coordinate(&state["coordinates"], Some(cid))?;
        let is_own = |row: &Value| row["userDid"].as_str() == Some(self.normalized_did.as_str());
        let active = state["participants"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|participant| is_own(participant) && participant["status"] == "active");
        if current["lifecycle"] != "active" || !active {
            return Ok(());
        }
        let holds_leaf = state["leaves"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|leaf| is_own(leaf) && leaf["deviceId"] == canonical_dev_id);
        let key = chat_wire::own_leaf_recovery_key(cid);
        let now_ms = self.hooks.now_ms();
        let record = self
            .db
            .read_tx(|tx| tx.get_account_meta(&key))?
            .map(|raw| serde_json::from_str::<Value>(&raw))
            .transpose()?;
        let is_channel = state
            .get("conversationKind")
            .or_else(|| state.get("kind"))
            .and_then(Value::as_str)
            == Some("channel")
            || self
                .db
                .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{cid}")))?
                .as_deref()
                == Some("channel");
        if record.is_some_and(|record| {
            !chat_wire::own_leaf_recovery_superseded_by_own_leaf(&record, holds_leaf)
                && chat_wire::own_leaf_recovery_open_for_kind(
                    &record, &current, cid, now_ms, is_channel,
                )
        }) {
            return Ok(());
        }
        let recovery_kind = if holds_leaf { "replace" } else { "add" };
        let own_admission_proof: Option<Value> = if recovery_kind == "add" {
            self.db
                .read_tx(|tx| tx.get_account_meta(chat_wire::OWN_ADMISSION_PROOF_META_KEY))?
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        } else {
            None
        };
        let record = {
            let mut outcome = None;
            for attempt in 0..2 {
                let epoch_before = self.current_kp_replenish_epoch();
                let recovery_request_id = self.hooks.uuid_v4().to_string();
                let body = chat_wire::leaf_recovery_request_body_with_admission_proof(
                    &recovery_request_id,
                    &self.normalized_did,
                    canonical_dev_id,
                    &derive_key_id(signer.public()),
                    auth_generation,
                    &current,
                    recovery_kind,
                    &self.hooks.now_rfc3339_millis(),
                    own_admission_proof.as_ref(),
                )?;
                match self.submit_signed_chat_op(
                    canonical_dev_id,
                    Some(auth_generation),
                    CanonicalOperation::RequestLeafRecovery,
                    &body,
                    signer,
                ) {
                    Ok(answer) => {
                        self.decrement_known_available_key_packages(1);
                        outcome = Some(self.own_request_record(
                            &answer["recovery"],
                            cid,
                            canonical_dev_id,
                            &recovery_request_id,
                            &current,
                        )?);
                        break;
                    }
                    Err(MLSError::InvalidState(code))
                        if code == "KeyPackageUnavailable" && attempt == 0 =>
                    {
                        tracing::warn!(
                            cid,
                            "requestLeafRecovery returned KeyPackageUnavailable; replenishing KeyPackages and retrying once"
                        );
                        self.replenish_key_packages_after_unavailable(epoch_before)?;
                    }
                    Err(MLSError::InvalidState(code)) if code == "LeafRecoveryAlreadyOpen" => {
                        outcome = Some(json!({
                            "boundCoordinate": current,
                            "recoveryKind": recovery_kind,
                            "expiresAtMs": now_ms + 300_000,
                        }));
                        break;
                    }
                    Err(error) if error.is_stale_coordinates() => return Ok(()),
                    Err(error) => return Err(error),
                }
            }
            outcome.ok_or_else(|| MLSError::InvalidState("KeyPackageUnavailable".into()))?
        };
        self.db
            .write_tx(|tx| tx.put_account_meta(&key, &record.to_string(), now_ms))
    }

    pub(super) fn import_incoming_c33_direct_request(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        cid: &str,
    ) -> Result<bool, MLSError> {
        let entries_val = self.query_signed_chat_ds(
            "blue.catbird.chat.getEntries",
            &[
                ("actorDeviceId", canonical_dev_id),
                ("afterSeq", "0"),
                ("conversationId", cid),
                ("limit", "100"),
            ],
            canonical_dev_id,
            signer,
        )?;
        let Some(entries) = entries_val.get("entries").and_then(|v| v.as_array()) else {
            return Ok(false);
        };
        let Some(raw_dr_entry) = entries.iter().find(|e| {
            e.get("$type").and_then(|t| t.as_str())
                == Some("blue.catbird.chat.defs#directRequestEntry")
                || e.get("entryKind").and_then(|t| t.as_str()) == Some("directRequest")
                || e.get("directRequest").is_some()
        }) else {
            return Ok(false);
        };
        if raw_dr_entry["payloadPruned"] == true
            || (raw_dr_entry.get("directRequest").is_none()
                && raw_dr_entry["$type"] == "blue.catbird.chat.defs#directRequestEntry"
                && crate::orchestrator::direct_request_bootstrap::is_pruned_opening_entry(
                    raw_dr_entry,
                ))
        {
            return self.record_pruned_c33_opening(cid, raw_dr_entry);
        }

        let pub_wrapper = raw_dr_entry
            .get("signedRequest")
            .or_else(|| raw_dr_entry.get("directRequest"))
            .unwrap_or(raw_dr_entry);
        let p_body = pub_wrapper.get("body").unwrap_or(pub_wrapper);
        let sender_did = p_body
            .get("actorDid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing actorDid".to_string()))?;
        let sender_device_id = p_body
            .get("actorDeviceId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing actorDeviceId".to_string()))?;
        let request_id = p_body
            .get("requestId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing requestId".to_string()))?;
        let first_message_id = p_body
            .get("firstMessageId")
            .and_then(|v| v.as_str())
            .unwrap_or(request_id);

        // Enforce `I4` (`ADR-009`): verify sender device key in PDS `blue.catbird.chat.device` BEFORE Welcome join!
        let sender_pds_keys = self.fetch_and_cache_authorized_pds_device_keys(sender_did)?;
        let candidate_key = chat_wire::json_bytes(
            &p_body["artifacts"]["metadataSnapshot"]["authorProof"]["signaturePublicKey"],
        )?;
        let sender_scoped_id = format!("{sender_did}#{sender_device_id}");
        chat_wire::verify_leaf_slice_i4(
            sender_scoped_id.as_bytes(),
            &candidate_key,
            &sender_pds_keys,
        )?;

        let pub_norm = dr_transcript::normalize_read_presentation(
            &serde_json::to_vec(pub_wrapper).map_err(|e| MLSError::Internal(e.to_string()))?,
            "signedDirectRequestPublication",
            false,
        )
        .map_err(|e| MLSError::Cryptography(format!("normalize C33 publication: {e}")))?;
        let pub_norm_bytes =
            serde_json::to_vec(&pub_norm).map_err(|e| MLSError::Internal(e.to_string()))?;
        let verified_pub = dr_transcript::verify_received_signed_request(
            DirectRequestKind::Publish,
            &pub_norm_bytes,
            &candidate_key,
        )
        .map_err(|e| MLSError::Cryptography(format!("verify C33 publication signature: {e}")))?;

        let vp = verified_pub.body();
        if vp["conversationId"].as_str() != Some(cid)
            || vp["next"]["conversationId"].as_str() != Some(cid)
            || (vp["actorDid"].as_str() != Some(self.normalized_did.as_str())
                && vp["recipientDid"].as_str() != Some(self.normalized_did.as_str()))
        {
            return Err(MLSError::Cryptography(
                "C33 publication conversation/participant mismatch".into(),
            ));
        }
        let ctx_val = json!({
            "protocolVersion": "2",
            "requestId": vp["requestId"],
            "firstMessageId": vp["firstMessageId"],
            "conversationId": vp["conversationId"],
            "origin": vp["origin"],
            "actorDid": vp["actorDid"],
            "actorDeviceId": vp["actorDeviceId"],
            "actorKeyId": vp["keyId"],
            "recipientDid": vp["recipientDid"],
            "preparationDigest": vp["preparationDigest"],
        });
        let context_json =
            serde_json::to_vec(&ctx_val).map_err(|e| MLSError::Internal(e.to_string()))?;
        let context_hash = dr_transcript::direct_request_context_hash(&context_json)
            .map_err(|e| MLSError::Cryptography(format!("C33 context_hash: {e}")))?;
        let expected_ctx_hash = chat_wire::json_bytes(&vp["contextHash"])?;
        if expected_ctx_hash.as_slice() != context_hash {
            return Err(MLSError::Cryptography(
                "C33 contextHash mismatch".to_string(),
            ));
        }

        let artifact = &vp["artifacts"];
        let mut local_pkg_ref: Option<Vec<u8>> = None;
        let deliveries_arr = artifact["welcome"]["deliveries"]
            .as_array()
            .ok_or_else(|| MLSError::invalid_input("C33 welcome missing deliveries"))?;
        let mut refs: Vec<Vec<u8>> = Vec::with_capacity(deliveries_arr.len());
        for d in deliveries_arr {
            let r = chat_wire::json_bytes(&d["provenance"]["keyPackageRef"])?;
            if d.get("recipientDid").and_then(|v| v.as_str()) == Some(self.normalized_did.as_str())
                && d.get("recipientDeviceId").and_then(|v| v.as_str()) == Some(canonical_dev_id)
            {
                local_pkg_ref = Some(r.clone());
            }
            refs.push(r);
        }
        if local_pkg_ref.is_none() {
            return Ok(false);
        }
        let import_until = chrono::DateTime::parse_from_rfc3339(
            vp["importUntil"]
                .as_str()
                .ok_or_else(|| MLSError::invalid_input("C33 missing importUntil"))?,
        )
        .map_err(|e| MLSError::invalid_input(format!("C33 importUntil: {e}")))?
        .timestamp()
        .max(0) as u64;

        let opening_commitment: [u8; 32] = chat_wire::json_bytes(&vp["archiveCommitment"])?
            .try_into()
            .map_err(|_| MLSError::Cryptography("C33 archiveCommitment must be 32 bytes".into()))?;
        let original_sender_attestation =
            crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope::from_aad_json(
                vp.get("originalSenderAttestation").ok_or_else(|| {
                    MLSError::Cryptography(
                        "C33 publication missing original sender attestation".into(),
                    )
                })?,
            )?;
        if original_sender_attestation.sender_did != sender_did
            || original_sender_attestation.sender_device_id != sender_device_id
        {
            return Err(MLSError::Cryptography(
                "C33 original sender attestation attribution mismatch".into(),
            ));
        }
        original_sender_attestation.verify(
            ctx_val["conversationId"].as_str().unwrap_or_default(),
            ctx_val["firstMessageId"].as_str().unwrap_or_default(),
            &opening_commitment,
        )?;

        let bootstrap = DirectRequestBootstrap {
            context_json,
            context_hash,
            coordinates: vp["next"].clone(),
            import_until,
            expected_package_refs: refs.clone(),
            genesis_group_info: chat_wire::json_bytes(&artifact["genesisGroupInfo"]["bytes"])?,
            add_commit: chat_wire::json_bytes(&artifact["addCommit"]["bytes"])?,
            final_group_info: chat_wire::json_bytes(&artifact["finalGroupInfo"]["bytes"])?,
            welcome: chat_wire::json_bytes(&artifact["welcome"]["opaqueWelcome"])?,
            metadata_nonce: chat_wire::json_bytes(&artifact["metadataSnapshot"]["nonce"])?,
            metadata_ciphertext: chat_wire::json_bytes(
                &artifact["metadataSnapshot"]["ciphertext"],
            )?,
            initial_ciphertext: chat_wire::json_bytes(&artifact["initialCiphertext"])?,
            archive_commitment: opening_commitment,
            original_sender_attestation,
            opening: None,
        };

        // An own opening, which another of this account's devices published, names the peer as
        // its recipient; an incoming one names this account. The group holds both accounts'
        // devices.
        let recipient_did = vp["recipientDid"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("C33 missing recipient".into()))?;
        let is_incoming = sender_did != self.normalized_did;
        let mut all_auth_keys = sender_pds_keys;
        all_auth_keys.extend(self.fetch_and_cache_authorized_pds_device_keys(recipient_did)?);
        let retired_keys = self.retired_device_keys([sender_did, recipient_did])?;

        let peer_did = if is_incoming {
            sender_did
        } else {
            recipient_did
        };
        // P0-2: If `(cid, 0)` is already pinned in SQLCipher, keep the immutable genesis
        // coordinator instead of recomputing `min()` from live peer declarations.
        let (effective_seq_did, peer_ds) =
            match self.db.read_tx(|tx| tx.get_pair_coordinator_pin(cid, 0))? {
                Some(pin) => (pin.coordinator_did, pin.peer_home_ds_did),
                None => {
                    let peer_ds = self.resolve_peer_home_ds_did(peer_did)?.ok_or_else(|| {
                        MLSError::Cryptography("C33 peer home DS authority unavailable".into())
                    })?;
                    let effective_seq_did = dr_transcript::derive_deterministic_coordinator(
                        self.config.home_ds_did.trim(),
                        &peer_ds,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("C33 coordinator: {e}")))?;
                    (effective_seq_did, peer_ds)
                }
            };
        let publication_receipt = raw_dr_entry.get("publicationReceipt").ok_or_else(|| {
            MLSError::Cryptography("C33 entry missing signed publicationReceipt".into())
        })?;
        // Closed single-variant union: `$type` is required and exact.
        let publication_receipt = dr_transcript::normalize_read_presentation(
            &serde_json::to_vec(publication_receipt)?,
            "signedDirectRequestReceipt",
            true,
        )
        .map_err(|e| MLSError::Cryptography(format!("C33 publication receipt: {e}")))?;
        let authority_doc = self
            .resolve_did_document(&effective_seq_did)?
            .ok_or_else(|| {
                MLSError::Cryptography("C33 receipt authority document unavailable".into())
            })?;
        let receipt_method = publication_receipt
            .pointer("/body/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| MLSError::Cryptography("C33 outcome missing receipt keyId".into()))?;
        let receipt_key = dr_transcript::resolve_direct_request_receipt_key_for_authority(
            &effective_seq_did,
            &authority_doc,
            receipt_method,
        )
        .map_err(|e| MLSError::Cryptography(format!("C33 receipt key: {e}")))?;
        let entry_receipt = raw_dr_entry.get("sequencerReceipt").ok_or_else(|| {
            MLSError::Cryptography("C33 entry missing I13 sequencerReceipt".into())
        })?;
        // The opening and the outcome carry one identical receipt: one exact method verifies both.
        let sequencer_receipt_key = chat_wire::decode_p256_sec1_from_did_doc(
            &authority_doc,
            &effective_seq_did,
            chat_wire::sequencer_receipt_kid(&effective_seq_did, entry_receipt)?,
        )?;
        let (entry_seq, _, dr_rcpt_json) =
            crate::orchestrator::direct_request_bootstrap::verify_opening_receipt(
                &bootstrap,
                entry_receipt,
                &effective_seq_did,
                &sequencer_receipt_key,
            )?;
        let (_, _, outcome_rcpt_json) =
            crate::orchestrator::direct_request_bootstrap::verify_opening_receipt(
                &bootstrap,
                &publication_receipt["body"]["receipt"]["sequencerReceipt"],
                &effective_seq_did,
                &sequencer_receipt_key,
            )?;
        let entry_seq = i64::try_from(entry_seq)
            .map_err(|_| MLSError::Cryptography("C33 entry sequence overflow".into()))?;
        if raw_dr_entry["seq"].as_i64() != Some(entry_seq)
            || dr_rcpt_json != outcome_rcpt_json
            || raw_dr_entry["entryId"].as_str() != Some(first_message_id)
        {
            return Err(MLSError::Cryptography(
                "C33 entry and outcome receipt mismatch".into(),
            ));
        }

        let welcome_input = DirectRequestWelcomeInput {
            bootstrap: bootstrap.clone(),
            publication_request: pub_norm_bytes.clone(),
            actor_signature_public_key: candidate_key,
            preparation_request_digest: chat_wire::json_bytes(&vp["preparationRequestDigest"])?
                .try_into()
                .map_err(|_| {
                    MLSError::Cryptography("C33 preparation digest must be 32 bytes".into())
                })?,
            local_identity: format!("{}#{}", self.normalized_did, canonical_dev_id).into_bytes(),
            local_package_ref: local_pkg_ref
                .or_else(|| refs.into_iter().next())
                .unwrap_or_default(),
            published_receipt: serde_json::to_vec(&publication_receipt)?,
            receipt_authority_did: effective_seq_did.clone(),
            receipt_authority_key: receipt_key,
            sequencer_receipt_authority_key: sequencer_receipt_key,
        };
        crate::orchestrator::direct_request_shared_crypto::validate_request_welcome_receipt(
            &welcome_input,
        )?;

        let now_ms = self.hooks.now_ms();
        let pub_norm_str = String::from_utf8(pub_norm_bytes)
            .map_err(|e| MLSError::Internal(format!("C33 pub UTF-8: {e}")))?;
        let coords_canon = chat_wire::canonicalize_wire_coordinate(&vp["next"], Some(cid))?;
        let coords_str =
            serde_json::to_string(&coords_canon).map_err(|e| MLSError::Internal(e.to_string()))?;
        let metadata_snapshot_str = serde_json::to_string(&artifact["metadataSnapshot"])
            .map_err(|e| MLSError::Internal(format!("serialize C33 metadata snapshot: {e}")))?;

        let imported = self.db.write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let mls_welcome = MlsMessageIn::tls_deserialize_exact(&bootstrap.welcome)
                .map_err(|e| MLSError::Cryptography(format!("deserialize C33 Welcome: {e:?}")))?;
            let MlsMessageBodyIn::Welcome(welcome) = mls_welcome.extract() else {
                return Err(MLSError::Cryptography(
                    "C33 opaqueWelcome is not an MLS Welcome".to_string(),
                ));
            };
            let staged = match crate::sim_hooks::build_staged_welcome_at(
                &provider,
                &build_join_config(),
                welcome,
                None,
                (now_ms.max(0) as u64) / 1_000,
            ) {
                Ok(staged) => staged,
                Err(WelcomeError::NoMatchingKeyPackage) => return Ok(false),
                Err(e) => return Err(MLSError::Cryptography(format!("stage C33 Welcome: {e:?}"))),
            };

            let sender_member = staged.welcome_sender().map_err(|e| {
                MLSError::Cryptography(format!("C33 welcome_sender lookup failed: {e:?}"))
            })?;
            chat_wire::verify_leaf_slice_i4(
                sender_member.credential().serialized_content(),
                sender_member.signature_key().as_slice(),
                &all_auth_keys,
            )?;

            let mut group = staged
                .into_group(&provider)
                .map_err(|e| MLSError::Cryptography(format!("into_group C33 Welcome: {e:?}")))?;
            self.evict_cached_group(group.group_id().as_slice());
            let mut unexpected_own_leaves: Vec<String> = Vec::new();
            for m in group.members() {
                if verify_joined_leaf(&m, &all_auth_keys, &retired_keys)? {
                    continue;
                }
                if let Ok((leaf_did, leaf_dev)) =
                    crate::push::root_did_from_credential_bytes(m.credential.serialized_content())
                {
                    if leaf_did == self.normalized_did && leaf_dev != canonical_dev_id {
                        let expected_hex = hex::encode(m.signature_key.as_slice());
                        let recognized =
                            tx.get_account_meta(&format!("recognized_own_device:{leaf_dev}"))?;
                        if recognized.as_deref() != Some(expected_hex.as_str()) {
                            unexpected_own_leaves.push(leaf_dev);
                        }
                    }
                }
            }

            let group_id = group.group_id().as_slice().to_vec();
            let epoch = group.epoch().as_u64() as i64;
            let (intro_json, opening) =
                match decrypt_introduction_with_provider(&provider, &mut group, &welcome_input)? {
                    DirectRequestIntroductionResult::Ready { plaintext, opening } => {
                        let intro_val = dr_transcript::decode_direct_request_introduction(
                            &plaintext,
                        )
                        .map_err(|e| MLSError::Cryptography(format!("decode C33 intro: {e}")))?;
                        let txt = intro_val.get("text").and_then(|v| v.as_str()).unwrap_or("");
                        (json!({ "text": txt }).to_string(), Some(opening))
                    }
                    DirectRequestIntroductionResult::Unavailable { code } => (
                        json!({ "text": format!("[unavailable:{code}]") }).to_string(),
                        None,
                    ),
                };

            let space_uri = Some(conversation_space_uri(&effective_seq_did, cid, 0));
            let convo_row = ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                generation: 0,
                epoch,
                last_seq: entry_seq,
                sequencer_did: effective_seq_did.clone(),
                space_uri: space_uri.clone(),
                title: None,
                unread_count: i64::from(is_incoming),
                updated_at_ms: now_ms,
            };
            tx.upsert_conversation(&convo_row)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: cid.to_string(),
                generation: 0,
                coordinator_did: effective_seq_did.clone(),
                peer_home_ds_did: peer_ds.clone(),
                peer_did: Some(peer_did.to_string()),
                pinned_at_ms: now_ms,
            })?;
            tx.put_account_meta(&format!("conversation_kind:{cid}"), "direct", now_ms)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &coords_str, now_ms)?;
            tx.put_account_meta(
                &format!("c33_publication_json:{cid}"),
                &pub_norm_str,
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &metadata_snapshot_str,
                now_ms,
            )?;

            tx.put_labyrinth_state(
                &live_integrity::opening_receipt_key(cid, first_message_id),
                dr_rcpt_json.as_bytes(),
                now_ms,
            )?;
            // An opening already erased here (deleted for me on another device of this
            // account, then re-imported) keeps the request but none of its text.
            let opening_erased = super::message_erase::is_frame_erased(
                tx,
                cid,
                first_message_id,
                sender_did,
                &intro_json,
            )?;
            tx.upsert_request(&RequestRow {
                request_id: request_id.to_string(),
                conversation_id: cid.to_string(),
                sender_did: sender_did.to_string(),
                recipient_did: recipient_did.to_string(),
                consent: if is_incoming {
                    "incomingPending".to_string()
                } else {
                    "outgoingPending".to_string()
                },
                first_message_id: Some(first_message_id.to_string()),
                first_message_archived: false,
                payload_json: if opening_erased {
                    "{}".to_owned()
                } else {
                    intro_json.clone()
                },
                expires_at_ms: (import_until as i64).saturating_mul(1000),
                updated_at_ms: now_ms,
            })?;
            if !opening_erased {
                tx.insert_message(&MessageRow {
                    message_id: first_message_id.to_string(),
                    conversation_id: cid.to_string(),
                    group_id: group_id.clone(),
                    epoch,
                    seq: entry_seq,
                    sender_did: sender_did.to_string(),
                    sender_device_id: sender_device_id.to_string(),
                    plaintext_json: intro_json.clone(),
                    created_at_ms: now_ms,
                    is_own: !is_incoming,
                })?;

                // Stage an incoming C33 opening so `accept_direct_request` archives it ONLY after
                // consent. An own opening is the sending device's archive duty.
                if let Some(opening) = opening.filter(|_| is_incoming) {
                    let staged_opening = QueuedLabyrinthArchivePayload {
                        expected_member_dids: group
                            .members()
                            .map(|member| {
                                root_did_from_credential_bytes(
                                    member.credential.serialized_content(),
                                )
                                .map(|(did, _)| did)
                            })
                            .collect::<Result<std::collections::BTreeSet<_>, _>>()?
                            .into_iter()
                            .collect(),
                        version: 1,
                        message_id: first_message_id.to_string(),
                        conversation_id: cid.to_string(),
                        group_id_hex: hex::encode(&group_id),
                        epoch,
                        seq: entry_seq,
                        sender_did: sender_did.to_string(),
                        sender_device_id: sender_device_id.to_string(),
                        sequencer_did: effective_seq_did,
                        space_uri,
                        plaintext_json: intro_json.clone(),
                        labyrinth_frame_json: String::from_utf8(opening.canonical_payload_bytes)
                            .map_err(|e| {
                                MLSError::Cryptography(format!("C33 canonical opening frame: {e}"))
                            })?,
                        mls_ciphertext_b64: STANDARD.encode(&bootstrap.initial_ciphertext),
                        frame_nonce_b64: Some(STANDARD.encode(opening.frame_nonce)),
                        sequencer_receipt_json: Some(dr_rcpt_json),
                        original_sender_attestation_json: Some(
                            serde_json::to_string(&bootstrap.original_sender_attestation).map_err(
                                |error| {
                                    MLSError::Internal(format!(
                                        "serialize C33 original sender attestation: {error}"
                                    ))
                                },
                            )?,
                        ),
                        created_at_ms: now_ms,
                    };
                    tx.put_labyrinth_state(
                        &format!("native.message:{cid}:{first_message_id}"),
                        &serde_json::to_vec(&staged_opening)?,
                        now_ms,
                    )?;
                    tx.put_account_meta(
                        &format!("c33_pending_opening:{cid}"),
                        &serde_json::to_string(&staged_opening)
                            .map_err(|e| MLSError::Internal(e.to_string()))?,
                        now_ms,
                    )?;
                }
            }
            live_integrity::reapply_opening_deletion(tx, cid, sender_did)?;
            Ok(true)
        })?;
        if !imported {
            return Ok(false);
        }

        self.notify_change(PlatformChangeEvent::RequestsUpdated);
        self.notify_change(PlatformChangeEvent::MessagesUpdated {
            conversation_id: cid.to_string(),
        });
        Ok(true)
    }

    /// An opening pruned before this device imported it keeps only its receipts: no Welcome,
    /// preview or acceptance can follow. Its participants come from signed evidence alone: the
    /// coordinator's outcome names the sender, and this account, which never imported the
    /// opening, is the recipient. Their homes select the coordinator; no inventory field does.
    fn record_pruned_c33_opening(&self, cid: &str, entry: &Value) -> Result<bool, MLSError> {
        let missing = |what: &str| MLSError::Cryptography(format!("C33 pruned opening: {what}"));
        // Read unverified only to select the coordinator, whose verified outcome must then name
        // the same sender.
        let sender_did = entry
            .pointer("/publicationReceipt/body/receipt/actorDid")
            .and_then(Value::as_str)
            .ok_or_else(|| missing("outcome actorDid"))?;
        if sender_did == self.normalized_did {
            // ponytail: re-read every sync. Nothing signed names the recipient of an own opening
            // another device published, so it is never recorded; keep a local skip marker if
            // such openings become common.
            return Ok(false);
        }
        let recipient_did = self.normalized_did.as_str();
        let (authority, sender_home) =
            match self.db.read_tx(|tx| tx.get_pair_coordinator_pin(cid, 0))? {
                Some(pin) => (pin.coordinator_did, pin.peer_home_ds_did),
                None => {
                    let sender_home = self
                        .resolve_peer_home_ds_did(sender_did)?
                        .ok_or_else(|| missing("sender home DS authority"))?;
                    let authority = dr_transcript::derive_deterministic_coordinator(
                        &sender_home,
                        self.config.home_ds_did.trim(),
                    )
                    .map_err(|e| MLSError::Cryptography(format!("C33 coordinator: {e}")))?;
                    (authority, sender_home)
                }
            };
        let document = self
            .resolve_did_document(&authority)?
            .ok_or_else(|| missing("receipt authority document"))?;
        let receipt = crate::orchestrator::direct_request_bootstrap::verify_pruned_opening_entry(
            entry, cid, &authority, &document,
        )?;
        if receipt["actorDid"].as_str() != Some(sender_did) {
            return Err(missing("receipt sender binding"));
        }
        let row = RequestRow {
            request_id: receipt["requestId"]
                .as_str()
                .ok_or_else(|| missing("requestId"))?
                .to_string(),
            conversation_id: cid.to_string(),
            sender_did: sender_did.to_string(),
            recipient_did: recipient_did.to_string(),
            consent: C33_OPENING_UNAVAILABLE.to_string(),
            first_message_id: receipt["firstMessageId"].as_str().map(str::to_owned),
            first_message_archived: false,
            payload_json: json!({ "unavailable": "OpeningPruned" }).to_string(),
            expires_at_ms: 0,
            updated_at_ms: self.hooks.now_ms(),
        };
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            tx.upsert_request(&row)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: cid.to_string(),
                generation: 0,
                coordinator_did: authority.clone(),
                peer_home_ds_did: sender_home.clone(),
                peer_did: Some(sender_did.to_string()),
                pinned_at_ms: now_ms,
            })?;
            Ok(())
        })?;
        self.notify_change(PlatformChangeEvent::RequestsUpdated);
        Ok(false)
    }

    /// This device's pending Welcomes ([`Self::join_pending_welcome`]); `welcomed` collects the
    /// conversation of every one listed, joined or not.
    fn sync_pending_welcomes(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        inventory_session_id: Option<&str>,
        only_conversation: Option<&str>,
        welcomed: &mut BTreeSet<String>,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<u32, MLSError> {
        const NSID: &str = "blue.catbird.chat.getPendingWelcomes";
        let mut joined = 0u32;
        let mut page_cursor: Option<String> = None;
        let mut pagination =
            crate::orchestrator::pagination::PaginationGuard::for_conversations(NSID);
        // Every page is joined, not only the first, so a subscription that starts at this
        // inventory session's snapshot cursor leaves no Welcome behind it.
        loop {
            let mut q_pairs: Vec<(&str, &str)> = vec![("actorDeviceId", canonical_dev_id)];
            if let Some(sid) = inventory_session_id {
                q_pairs.push(("inventorySessionId", sid));
            }
            q_pairs.extend_from_slice(&[
                ("limit", "100"),
                ("supportedProtocolVersions", "1"),
                ("supportedProtocolVersions", "2"),
            ]);
            if let Some(cursor) = page_cursor.as_deref() {
                q_pairs.push(("pageCursor", cursor));
            }
            let resp = self.query_signed_chat_ds(NSID, &q_pairs, canonical_dev_id, signer)?;
            let next_cursor = match resp.get("nextPageCursor") {
                None | Some(Value::Null) => None,
                Some(Value::String(v)) if !v.is_empty() => Some(v.clone()),
                _ => {
                    return Err(MLSError::Cryptography(format!(
                        "{NSID} has an invalid continuation cursor"
                    )));
                }
            };
            let welcomes = resp
                .get("items")
                .or_else(|| resp.get("welcomes"))
                .or_else(|| resp.get("deliveries"))
                .and_then(|v| v.as_array());
            pagination
                .observe_page(welcomes.map_or(0, Vec::len), next_cursor.as_deref())
                .map_err(|error| MLSError::Cryptography(error.to_string()))?;
            for raw_item in welcomes.into_iter().flatten() {
                let w_env = raw_item
                    .get("welcome")
                    .filter(|v| v.is_object() && v.get("welcomeId").is_some())
                    .unwrap_or(raw_item);
                let Some(cid) = w_env
                    .pointer("/coordinates/conversationId")
                    .or_else(|| w_env.get("conversationId"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                // A Welcome of another conversation stays pending for the next full sync.
                if only_conversation.is_some_and(|only| only != cid) {
                    continue;
                }
                welcomed.insert(cid.to_owned());
                match self.join_pending_welcome(
                    canonical_dev_id,
                    signer,
                    auth_generation,
                    w_env,
                    cid,
                ) {
                    Ok(joined_one) => {
                        joined = joined.saturating_add(u32::from(joined_one));
                        if let (true, Some(welcome_id), Ok(mut handled)) = (
                            joined_one,
                            w_env.get("welcomeId").and_then(Value::as_str),
                            self.handled_welcomes.lock(),
                        ) {
                            if handled.len() >= 512 {
                                handled.clear();
                            }
                            handled.insert(welcome_id.to_owned());
                        }
                    }
                    Err(error) => failures.push(ConversationSyncFailure {
                        conversation_id: cid.to_owned(),
                        error: Box::new(error),
                    }),
                }
            }
            match next_cursor {
                Some(next) => page_cursor = Some(next),
                None => {
                    if let Some(sid) = inventory_session_id {
                        if resp.get("hasMore").and_then(Value::as_bool) != Some(true) {
                            self.mark_inventory_welcomes_consumed(sid);
                        }
                    }
                    return Ok(joined);
                }
            }
        }
    }

    /// One pending Welcome `w_env` of `cid`: joined as the Welcome of its verified fulfillment
    /// and acknowledged (`true`), acknowledged only when this conversation is already joined, or
    /// left pending when it cannot be verified yet (`false`).
    fn join_pending_welcome(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        w_env: &Value,
        cid: &str,
    ) -> Result<bool, MLSError> {
        let welcome_id = w_env
            .get("welcomeId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let coords = w_env.get("coordinates").unwrap_or(&Value::Null);
        let transition_seq = w_env
            .get("transitionSeq")
            .or_else(|| w_env.get("seq"))
            .and_then(|v| v.as_i64())
            .unwrap_or(1);
        let coords_canon = chat_wire::canonicalize_wire_coordinate(coords, Some(cid))?;
        let is_dr_welcome = w_env.get("$type").and_then(|t| t.as_str())
            == Some("blue.catbird.chat.defs#directRequestWelcomeView");

        // Already joined: the local row and its MLS group. A row whose group a verified reset
        // retired joins again like a new device, only through a verified recovery Welcome. So
        // does a row whose entry pass is stopped, through the Welcome that replaces its leaf.
        let mut row = self.db.read_tx(|tx| tx.get_conversation(cid))?;
        let mut repairs = false;
        if let Some(active) = row.as_ref().filter(|_| !is_dr_welcome) {
            if !self.is_retired(active)? {
                repairs =
                    self.repairs_stalled_row(canonical_dev_id, signer, active, transition_seq)?;
                row = self.db.read_tx(|tx| tx.get_conversation(cid))?;
            }
        }
        let retired = match row {
            Some(row) if repairs || self.is_retired(&row)? => Some(row),
            Some(_) => {
                let has_pending_request = self.db.read_tx(|tx| {
                    Ok(tx
                        .list_requests(None)?
                        .iter()
                        .any(|r| r.conversation_id == cid && r.consent != "accepted"))
                })?;
                let status_str = w_env.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if !welcome_id.is_empty()
                    && status_str != "acknowledged"
                    && !is_dr_welcome
                    && !has_pending_request
                {
                    let ack_body = json!({
                        "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
                        "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\0",
                        "welcomeId": welcome_id,
                        "transitionSeq": transition_seq,
                        "coordinates": coords_canon,
                        "actorDid": self.normalized_did,
                        "actorDeviceId": canonical_dev_id,
                        "keyId": derive_key_id(signer.public()),
                        "authGeneration": auth_generation,
                        "idempotencyKey": self.hooks.uuid_v4().to_string(),
                        "signedAt": self.hooks.now_rfc3339_millis(),
                    });
                    let _ = self.submit_signed_chat_op(
                        canonical_dev_id,
                        Some(auth_generation),
                        CanonicalOperation::AcknowledgeWelcome,
                        &ack_body,
                        signer,
                    )?;
                }
                return Ok(false);
            }
            None => None,
        };
        let known_leaves = match retired.as_ref().filter(|_| repairs) {
            Some(row) => self.known_unrevoked_leaves(row)?,
            None => Vec::new(),
        };

        let welcome_bytes_res = w_env
            .get("opaqueWelcome")
            .or_else(|| w_env.get("welcome").and_then(|w| w.get("opaqueWelcome")))
            .or_else(|| w_env.get("bytes"))
            .ok_or_else(|| MLSError::invalid_input("pending welcome missing opaqueWelcome"))
            .and_then(chat_wire::json_bytes);
        let Ok(welcome_bytes) = welcome_bytes_res else {
            return Ok(false);
        };
        // A direct-request Welcome joins only through the checked `C33` import (signed
        // publication, coordinator outcome and `I13` receipt), never here, and is never
        // acknowledged here.
        if is_dr_welcome {
            return Ok(false);
        }

        // The frozen `welcomeView` names no sequencer; the conversation state view does.
        let state_resp = self.query_signed_chat_ds(
            "blue.catbird.chat.getConversationState",
            &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
            canonical_dev_id,
            signer,
        )?;
        let state_obj = state_resp.get("state").unwrap_or(&state_resp);
        let sequencer_did = state_view_sequencer_did(state_obj).map(str::to_owned);
        let Some(sequencer_did) = sequencer_did else {
            // Joining without the authority would fail every `I13` receipt; the Welcome
            // stays pending until a later sync can read the state view.
            return Ok(false);
        };
        let state_kind = state_obj
            .get("conversationKind")
            .or_else(|| state_obj.get("kind"))
            .and_then(Value::as_str);
        let is_channel = state_kind == Some("channel")
            || self
                .db
                .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{cid}")))?
                .as_deref()
                == Some("channel");
        let state_member_count = state_obj
            .get("memberCount")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let state_leaf_count = state_obj
            .get("leafCount")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());

        // A generic Welcome joins only as the Welcome of the receipt-verified, signed
        // `leafRecoveryFulfillmentEntry` or `batchMembershipFulfillmentEntry` at its `transitionSeq`,
        // which the added device can read. A `C33` opening's Welcome has none. A missing fulfillment
        // stays pending; an invalid fulfillment or receipt fails sync before installing or
        // acknowledging the Welcome.
        let after_seq = transition_seq.saturating_sub(1).to_string();
        let fulfillment = self
            .query_signed_chat_ds(
                "blue.catbird.chat.getEntries",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("afterSeq", &after_seq),
                    ("conversationId", cid),
                    ("limit", "1"),
                ],
                canonical_dev_id,
                signer,
            )?
            .get("entries")
            .and_then(Value::as_array)
            .and_then(|entries| entries.first().cloned())
            .filter(|entry| {
                entry["seq"].as_i64() == Some(transition_seq)
                    && matches!(
                        chat_wire::signed_entry_kind(entry).ok(),
                        Some(
                            SignedMutationKind::LeafRecoveryFulfillment
                                | SignedMutationKind::BatchMembershipFulfillment
                        )
                    )
            });
        let Some(fulfillment) = fulfillment else {
            return Ok(false);
        };
        let fulfillment_kind = chat_wire::signed_entry_kind(&fulfillment)?;
        let signed_fulfillment = &fulfillment["signedRequest"];
        let fulfiller_did = signed_fulfillment["body"]["actorDid"]
            .as_str()
            .unwrap_or_default();
        let fulfiller_device = signed_fulfillment["body"]["actorDeviceId"]
            .as_str()
            .unwrap_or_default();
        let metadata_author_did = signed_fulfillment
            .pointer("/body/metadataSnapshot/authorProof/authorDid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let metadata_author_device = signed_fulfillment
            .pointer("/body/metadataSnapshot/authorProof/authorDeviceId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        let mut candidate_dids = BTreeMap::new();
        if !is_channel {
            chat_wire::collect_dids_from_json(w_env, &mut candidate_dids);
        }
        candidate_dids.insert(self.normalized_did.clone(), ());
        candidate_dids.insert(fulfiller_did.to_owned(), ());
        if let Some(author_did) = metadata_author_did {
            candidate_dids.insert(author_did.to_owned(), ());
        }
        // Directories that still need a fresh proof are read side by side; the loop below
        // then reuses them. On `channel`, scheduled `D-1` (`Spec §6.4 #4`) synchronously verifies
        // ONLY own account + fulfilling committer + `metadataAuthorProof` admin leaf here to avoid
        // a 1,000-PDS join storm; remaining pre-join leaves run in the bounded 5-way backlog.
        let _ = self.verify_admission_directories(
            &candidate_dids
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        );
        let mut all_auth_keys: Vec<AuthorizedPeerDeviceKey> = Vec::new();
        let mut unproven = BTreeMap::new();
        for did in candidate_dids.keys() {
            // The fulfiller's device is relied on before the roster is known; a reused
            // directory must hold it.
            let devices: Vec<&str> = if did == fulfiller_did {
                vec![fulfiller_device]
            } else if Some(did.as_str()) == metadata_author_did {
                metadata_author_device.into_iter().collect()
            } else {
                Vec::new()
            };
            match self.authorized_pds_device_keys_for_admission(did, &devices) {
                Ok(keys) => all_auth_keys.extend(keys),
                // Neither this account nor the fulfiller is ever taken from the old group.
                Err(error) if *did == self.normalized_did || did == fulfiller_did => {
                    return Err(error)
                }
                Err(error) => {
                    unproven.insert(did.clone(), error);
                }
            }
        }

        let now_ms = self.hooks.now_ms();

        // Out-of-band `RatchetTree` check (`Spec §6.2 #1`): inspect the Welcome's GroupInfo in a
        // read-only overlay (zero SQLite mutation). When RFC 9420 extension `2` is omitted (all
        // `channel` Welcomes and trees >128 KiB), fetch the binary TLS tree outside any SQLite tx
        // via `blue.catbird.chat.getRatchetTree`; OpenMLS verifies
        // `tree_hash(fetched_tree) == GroupContext.tree_hash` fail-closed before installing (`O8`).
        let oob_tree_info = self.db.read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            let storage = OpenMlsKvStorage::new(overlay);
            let provider = self.hooks.openmls_provider(storage);
            let msg_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
                .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?;
            let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
                return Err(MLSError::Cryptography("not Welcome".to_string()));
            };
            if let Some(old_row) = retired.as_ref() {
                if let Some(mut old_group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    old_group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                }
            }
            crate::sim_hooks::peek_welcome_oob_ratchet_tree_info(
                &provider,
                &build_join_config(),
                welcome,
            )
            .map_err(|e| MLSError::Cryptography(format!("peek Welcome OOB tree info: {e:?}")))
        })?;
        let oob_ratchet_tree = if !oob_tree_info.has_inline_ratchet_tree {
            let gen = coords_canon["generation"].as_i64().unwrap_or(0);
            Some(self.fetch_out_of_band_ratchet_tree(
                cid,
                gen,
                oob_tree_info.epoch,
                &oob_tree_info.tree_hash,
                canonical_dev_id,
                signer,
            )?)
        } else {
            None
        };

        enum AttestedRosterBaseline {
            Inline(Result<Value, MLSError>),
            CompactHash([u8; 32]),
        }

        // Stage over KvWriteOverlay inside `read_tx`, so OpenMLS's one-time KeyPackageBundle
        // deletion never touches SQLite: the fulfiller must be a staged member under its
        // PDS-authorized key, its fulfillment must verify under that key and bind these
        // Welcome bytes to this device, a retired row rejoins only at its generation or a later
        // one, and the joined group must be the state its signed `next` names.
        //
        // The recovery attestation in the Welcome's GroupInfo is covered by the staged GroupInfo
        // signature. Its roster (or compact 32-byte `rosterHash`) and history-backup policy are
        // accepted only when that sender is exactly the verified fulfillment actor and the
        // attestation names the joined coordinate.
        let mut answers_no_request = false;
        let verified = self.db.read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            let storage = OpenMlsKvStorage::new(overlay);
            let provider = self.hooks.openmls_provider(storage);
            let msg_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
                .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?;
            let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
                return Err(MLSError::Cryptography("not Welcome".to_string()));
            };
            let [welcome_recipient] = welcome.secrets() else {
                return Err(MLSError::Cryptography(
                    "recovery Welcome must address one device".into(),
                ));
            };
            let recipient_ref = welcome_recipient.new_member();
            // Same-generation rejoin after a kick leaves the previous inactive `MlsGroup` under
            // the same `group_id` in storage; OpenMLS refuses to stage a Welcome when a group
            // with the same ID already exists (`GroupAlreadyExists`), so erase it in the
            // read-only overlay before staging. SQLite is untouched until `write_tx`.
            if let Some(old_row) = retired.as_ref() {
                if let Some(mut old_group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    old_group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                }
            }
            let (staged, attestation, history_keyring_transfer_ext) =
                crate::sim_hooks::build_staged_welcome_with_extensions_at(
                    &provider,
                    &build_join_config(),
                    welcome,
                    oob_ratchet_tree.clone(),
                    (now_ms.max(0) as u64) / 1_000,
                    Some(chat_wire::ROSTER_ATTESTATION_EXTENSION_TYPE),
                    Some(chat_wire::HISTORY_KEYRING_TRANSFER_EXTENSION_TYPE),
                )
                .map_err(|e| MLSError::Cryptography(format!("stage Welcome: {e:?}")))?;
            let mut member_dids = Vec::new();
            let mut member_leaves = Vec::new();
            let mut fulfiller_key = None;
            for m in staged.members() {
                let Ok((did, device)) =
                    root_did_from_credential_bytes(m.credential.serialized_content())
                else {
                    continue;
                };
                if did == fulfiller_did && device == fulfiller_device {
                    fulfiller_key = Some(m.signature_key.clone());
                }
                member_leaves.push((did.clone(), device, m.signature_key));
                member_dids.push(did);
            }
            let Some(key) = fulfiller_key.filter(|key| {
                all_auth_keys.iter().any(|authorized| {
                    authorized.did == fulfiller_did
                        && authorized.device_id == fulfiller_device
                        && authorized.signature_public_key == *key
                })
            }) else {
                return Ok(None);
            };
            let Ok((body, request_digest)) = chat_wire::verify_signed_mutation_body_and_digest(
                signed_fulfillment,
                fulfillment_kind,
                &key,
            ) else {
                return Ok(None);
            };
            let next = match fulfillment_kind {
                SignedMutationKind::LeafRecoveryFulfillment => {
                    let Ok(next) = chat_wire::fulfillment_welcome_next(
                        &body,
                        cid,
                        &welcome_bytes,
                        &self.normalized_did,
                        canonical_dev_id,
                    ) else {
                        return Ok(None);
                    };
                    chat_wire::peer_membership::require_welcome_recipient(
                        &body,
                        &self.normalized_did,
                        canonical_dev_id,
                        recipient_ref.as_slice(),
                    )?;
                    next
                }
                SignedMutationKind::BatchMembershipFulfillment => {
                    let (next, _req_id, _kp_ref) =
                        channel_scaling::verify_rebuilt_batch_welcome_components(
                            &welcome_bytes,
                            &body,
                            cid,
                            &self.normalized_did,
                            canonical_dev_id,
                            Some(w_env),
                        )?;
                    chat_wire::peer_membership::require_batch_welcome_recipient(
                        &body,
                        &self.normalized_did,
                        canonical_dev_id,
                        recipient_ref.as_slice(),
                    )?;
                    next
                }
                _ => return Ok(None),
            };
            let prior = chat_wire::canonicalize_wire_coordinate(&body["prior"], None)?;
            let own = tx
                .get_account_meta(&chat_wire::own_leaf_recovery_key(cid))?
                .map(|raw| serde_json::from_str::<Value>(&raw))
                .transpose()?;
            // A Welcome replaces a group this device still has only as the answer to the request
            // it recorded.
            if repairs
                && !own.as_ref().is_some_and(|own| {
                    chat_wire::own_recovery_request_answered_by_for_kind(
                        own, &body, &prior, is_channel,
                    )
                })
            {
                answers_no_request = true;
                return Ok(None);
            }
            let own_recovery_kind = own
                .as_ref()
                .and_then(|o| o.get("recoveryKind").and_then(Value::as_str))
                .map(str::to_owned);
            if let Some(own) = own {
                // A joinAdd (and channel add/replace) binds its generation (`Spec §5.5`, `§6.3 #2`).
                if chat_wire::own_recovery_welcome_conflicts_for_kind(
                    &own,
                    &body,
                    &prior,
                    recipient_ref.as_slice(),
                    is_channel,
                ) {
                    return Err(MLSError::Cryptography(
                        "recovery Welcome differs from this device's request".into(),
                    ));
                }
            }
            let generation = next["generation"].as_i64().unwrap_or(0);
            if retired
                .as_ref()
                .is_some_and(|row| generation < row.generation)
            {
                return Ok(None);
            }
            let from_fulfiller = staged.welcome_sender().is_ok_and(|sender| {
                sender.credential().serialized_content()
                    == format!("{fulfiller_did}#{fulfiller_device}").as_bytes()
                    && sender.signature_key().as_slice() == key.as_slice()
            });
            let attestation = attestation.filter(|_| from_fulfiller);
            let history_keyring_transfer_ext =
                history_keyring_transfer_ext.filter(|_| from_fulfiller);
            let history_backup = attestation.as_deref().and_then(|attestation| {
                chat_wire::attested_history_backup(attestation, cid, generation)
                    .ok()
                    .flatten()
            });
            let active_invite_links = attestation.as_deref().and_then(|attestation| {
                chat_wire::attested_active_invite_links(attestation, cid, generation)
                    .ok()
                    .flatten()
            });
            #[cfg(feature = "labyrinth")]
            let channel_era_attestation = attestation.as_deref().and_then(|att| {
                chat_wire::attested_channel_era(att, cid, generation)
                    .ok()
                    .flatten()
            });
            #[cfg(not(feature = "labyrinth"))]
            let channel_era_attestation: Option<()> = None;
            let has_remove_leaf_for_added = body
                .pointer("/manifest/leafChanges")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|l| {
                        l.get("$type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.ends_with("#removeLeaf"))
                    })
                });
            let same_batch_added_own_devices: std::collections::BTreeSet<&str> = body
                .pointer("/manifest/leafChanges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|l| {
                    l.get("$type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.ends_with("#addLeafByRecovery"))
                        && l.get("userDid").and_then(Value::as_str)
                            == Some(self.normalized_did.as_str())
                })
                .filter_map(|l| l.get("deviceId").and_then(Value::as_str))
                .collect();
            let own_had_prior_sibling_leaf = member_leaves.iter().any(|(d, dev, _)| {
                d == &self.normalized_did
                    && dev != canonical_dev_id
                    && !same_batch_added_own_devices.contains(dev.as_str())
            });
            let welcome_has_sibling_add_or_replace =
                matches!(own_recovery_kind.as_deref(), Some("add" | "replace"))
                    || has_remove_leaf_for_added
                    || own_had_prior_sibling_leaf;
            let welcome_has_join_add = !welcome_has_sibling_add_or_replace;
            let roster_baseline = match attestation.as_deref() {
                Some(att) => match chat_wire::attested_roster_hash(att, cid, generation) {
                    Ok(Some(hash)) => AttestedRosterBaseline::CompactHash(hash),
                    Ok(None) => AttestedRosterBaseline::Inline(chat_wire::attested_roster(
                        att,
                        cid,
                        generation,
                        &self.normalized_did,
                        &member_dids,
                    )),
                    Err(err) => AttestedRosterBaseline::Inline(Err(err)),
                },
                None => AttestedRosterBaseline::Inline(Err(MLSError::Cryptography(
                    "roster attestation: none from the verified fulfiller".into(),
                ))),
            };
            let group = staged
                .into_group(&provider)
                .map_err(|e| MLSError::Cryptography(format!("into_group: {e:?}")))?;
            if chat_wire::require_coordinate_names_group(&next, &group, &provider).is_err() {
                return Ok(None);
            }
            Ok(Some((
                member_dids,
                member_leaves,
                body,
                request_digest,
                next,
                roster_baseline,
                history_backup,
                active_invite_links,
                channel_era_attestation,
                history_keyring_transfer_ext,
                welcome_has_join_add,
                welcome_has_sibling_add_or_replace,
                key,
            )))
        })?;
        let Some((
            member_dids,
            member_leaves,
            fulfillment_body,
            request_digest,
            next,
            roster_baseline,
            attested_history_backup,
            attested_invite_links,
            attested_channel_era,
            attested_ff03_bytes,
            welcome_has_join_add,
            welcome_has_sibling_add_or_replace,
            fulfiller_key,
        )) = verified
        else {
            tracing::warn!(
                cid,
                transition_seq,
                "Welcome is not its verified fulfillment's"
            );
            // It stays pending, and a pending Welcome otherwise keeps this device from asking.
            if answers_no_request {
                self.request_repair_if_due(canonical_dev_id, signer, auth_generation, cid)?;
            }
            return Ok(false);
        };
        let recovery_history_backup = attested_history_backup.unwrap_or(false);
        let mut joined_member_count = state_member_count;
        let mut joined_leaf_count = state_leaf_count.or(Some(member_leaves.len() as u32));
        let roster = match roster_baseline {
            AttestedRosterBaseline::Inline(res) => res
                .inspect_err(
                    |error| tracing::warn!(cid, %error, "joining without a verified roster"),
                )
                .ok(),
            AttestedRosterBaseline::CompactHash(expected_hash) => {
                use subtle::ConstantTimeEq as _;
                let complete = self.fetch_complete_conversation_roster_with_signer(
                    cid,
                    canonical_dev_id,
                    signer,
                )?;
                let mut resolved_roster: Option<Value> = None;
                if complete
                    .roster_hash
                    .as_slice()
                    .ct_eq(&expected_hash)
                    .unwrap_u8()
                    == 1
                {
                    resolved_roster =
                        Some(channel_scaling::roster_value_from_paginated_participants(
                            &complete.participants,
                        )?);
                } else {
                    // Roster may have moved between Welcome creation (`transition_seq`) and this
                    // joiner's sync. Try cryptographically verified reconstruction against 0xFF01's
                    // `expected_hash`: fast zero-RTT restriction first, then bounded post-Welcome
                    // delta-log inversion. Never accept an unverified roster.
                    let welcome_dids: std::collections::BTreeSet<String> =
                        std::iter::once(self.normalized_did.clone())
                            .chain(member_dids.iter().cloned())
                            .collect();
                    let mut fast_candidate =
                        channel_scaling::roster_value_from_paginated_participants(
                            &complete.participants,
                        )?;
                    if let Some(map) = fast_candidate.as_object_mut() {
                        map.retain(|did, _| welcome_dids.contains(did));
                        for did in &welcome_dids {
                            map.entry(did.clone())
                                .or_insert_with(|| json!({ "role": "member", "status": "active" }));
                        }
                    }
                    if channel_scaling::compute_canonical_roster_hash_from_roster_value(
                        &fast_candidate,
                    )
                    .is_ok_and(|h| h.as_slice().ct_eq(&expected_hash).unwrap_u8() == 1)
                    {
                        resolved_roster = Some(fast_candidate);
                    } else if let Ok(delta_page) = self.query_signed_chat_ds(
                        "blue.catbird.chat.getEntries",
                        &[
                            ("actorDeviceId", canonical_dev_id),
                            ("conversationId", cid),
                            ("afterSeq", &transition_seq.to_string()),
                            ("limit", "100"),
                        ],
                        canonical_dev_id,
                        signer,
                    ) {
                        let mut ambiguous_dids: Vec<String> = Vec::new();
                        let mut delta_candidate =
                            channel_scaling::roster_value_from_paginated_participants(
                                &complete.participants,
                            )?;
                        if let Some(map) = delta_candidate.as_object_mut() {
                            for entry in delta_page["entries"].as_array().into_iter().flatten() {
                                let body_val =
                                    entry.pointer("/signedRequest/body").unwrap_or(&Value::Null);
                                for p in body_val
                                    .pointer("/manifest/participantChanges")
                                    .and_then(Value::as_array)
                                    .into_iter()
                                    .flatten()
                                {
                                    let Some(d) = p["userDid"].as_str() else {
                                        continue;
                                    };
                                    let ptype = p["$type"].as_str().unwrap_or_default();
                                    if ptype.ends_with("#removeParticipant") {
                                        if !map.contains_key(d) && welcome_dids.contains(d) {
                                            map.insert(
                                                d.to_owned(),
                                                json!({ "role": "member", "status": "active" }),
                                            );
                                            if !ambiguous_dids.contains(&d.to_owned()) {
                                                ambiguous_dids.push(d.to_owned());
                                            }
                                        }
                                    } else if ptype.ends_with("#addParticipant")
                                        && !welcome_dids.contains(d)
                                    {
                                        map.remove(d);
                                    } else if (ptype.ends_with("#changeRole")
                                        || ptype.ends_with("#setRole"))
                                        && welcome_dids.contains(d)
                                        && !ambiguous_dids.contains(&d.to_owned())
                                    {
                                        ambiguous_dids.push(d.to_owned());
                                    }
                                }
                            }
                            for entry in delta_page["entries"].as_array().into_iter().flatten() {
                                let body_val =
                                    entry.pointer("/signedRequest/body").unwrap_or(&Value::Null);
                                for lc in body_val
                                    .pointer("/manifest/leafChanges")
                                    .and_then(Value::as_array)
                                    .into_iter()
                                    .flatten()
                                {
                                    if lc["$type"]
                                        .as_str()
                                        .is_some_and(|t| t.ends_with("#addLeafByRecovery"))
                                    {
                                        if let Some(d) = lc["userDid"].as_str() {
                                            if !welcome_dids.contains(d) {
                                                map.remove(d);
                                            }
                                        }
                                    }
                                }
                            }
                            // Preserve zero-leaf active participants already present at transition_seq:
                            // do NOT retain only `welcome_dids` after inverting observed delta entries.
                            for did in &welcome_dids {
                                if !map.contains_key(did) {
                                    map.insert(
                                        did.clone(),
                                        json!({ "role": "member", "status": "active" }),
                                    );
                                    if !ambiguous_dids.contains(did) {
                                        ambiguous_dids.push(did.clone());
                                    }
                                }
                            }
                        }
                        if channel_scaling::compute_canonical_roster_hash_from_roster_value(
                            &delta_candidate,
                        )
                        .is_ok_and(|h| h.as_slice().ct_eq(&expected_hash).unwrap_u8() == 1)
                        {
                            resolved_roster = Some(delta_candidate);
                        } else if ambiguous_dids.len() <= 6 && !ambiguous_dids.is_empty() {
                            const ROLES: [&str; 3] = ["member", "moderator", "admin"];
                            let total = 3usize.pow(ambiguous_dids.len() as u32);
                            for mut combo in 0..total {
                                let mut trial = delta_candidate.clone();
                                if let Some(map) = trial.as_object_mut() {
                                    for did in &ambiguous_dids {
                                        let role = ROLES[combo % 3];
                                        combo /= 3;
                                        map.insert(
                                            did.clone(),
                                            json!({ "role": role, "status": "active" }),
                                        );
                                    }
                                }
                                if channel_scaling::compute_canonical_roster_hash_from_roster_value(
                                    &trial,
                                )
                                .is_ok_and(|h| h.as_slice().ct_eq(&expected_hash).unwrap_u8() == 1)
                                {
                                    resolved_roster = Some(trial);
                                    break;
                                }
                            }
                        }
                    }
                }
                let Some(verified_roster) = resolved_roster else {
                    let welcome_sv = next["stateVersion"].as_i64().unwrap_or(0);
                    if complete.roster_version <= welcome_sv {
                        return Err(MLSError::Cryptography(
                            "O8: paginated getConversationRoster rosterHash differs from 0xFF01 attestation"
                                .into(),
                        ));
                    }
                    tracing::warn!(
                        cid,
                        welcome_sv,
                        roster_version = complete.roster_version,
                        "O8: roster advanced past Welcome before joiner synced; requesting fresh recovery"
                    );
                    self.request_repair_if_due(canonical_dev_id, signer, auth_generation, cid)?;
                    return Ok(false);
                };
                if !std::iter::once(self.normalized_did.as_str())
                    .chain(member_dids.iter().map(String::as_str))
                    .all(|did| chat_wire::roster_active(Some(&verified_roster), did))
                {
                    return Err(MLSError::Cryptography(
                        "O8: paginated roster is not consistent with joined MLS group leaves"
                            .into(),
                    ));
                }
                joined_member_count = Some(complete.member_count);
                joined_leaf_count = Some(complete.leaf_count.max(member_leaves.len() as u32));
                Some(verified_roster)
            }
        };
        let mut retired_keys = if is_channel {
            // Scheduled `D-1` (`Spec §6.4 #4`): on `channel`, synchronously verify ONLY own
            // account, fulfilling committer, and `metadataAuthorProof` admin leaf here — never
            // trigger a 1,000-PDS join storm. Remaining pre-join leaves are queued into
            // `ChannelD1VerificationState` as `Pending` for the bounded 5-way background sweep.
            let sync_dids: Vec<&str> = candidate_dids.keys().map(String::as_str).collect();
            self.retired_device_keys(sync_dids)?
        } else {
            let _ = self.verify_admission_directories(
                &member_dids
                    .iter()
                    .filter(|did| !candidate_dids.contains_key(*did))
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            );
            for d in &member_dids {
                if candidate_dids.insert(d.clone(), ()).is_none() {
                    match self.authorized_pds_device_keys_for_admission(d, &[]) {
                        Ok(keys) => all_auth_keys.extend(keys),
                        Err(error) => {
                            unproven.insert(d.clone(), error);
                        }
                    }
                }
            }
            // An account without a current directory is vouched for by the leaves this device
            // already verified in the group it repairs, or by nothing but revoked leaves. An account
            // whose every device is revoked has no current directory.
            for (did, error) in unproven {
                let retired = self.retired_device_keys([did.as_str()])?;
                let mut leaves = member_leaves.iter().filter(|(d, _, _)| *d == did);
                if !leaves.all(|(did, device, key)| retired.holds_leaf(did, device, key)) {
                    all_auth_keys.extend(known_leaves_of(&known_leaves, &did, error)?);
                }
            }
            // Every member leaf is checked against these directories below. A reused directory
            // can predate a member's newest device: prove that account afresh, once.
            let mut proven_afresh = std::collections::BTreeSet::new();
            let mut retired_keys =
                self.retired_device_keys(member_dids.iter().map(String::as_str))?;
            for (did, device, key) in &member_leaves {
                let listed = all_auth_keys
                    .iter()
                    .any(|key| key.did == *did && key.device_id == *device);
                if !listed
                    && !retired_keys.holds_leaf(did, device, key)
                    && proven_afresh.insert(did.as_str())
                {
                    all_auth_keys.extend(self.fetch_and_cache_authorized_pds_device_keys(did)?);
                    retired_keys =
                        self.retired_device_keys(member_dids.iter().map(String::as_str))?;
                }
            }
            retired_keys
        };
        if is_channel {
            // Also verify metadata author leaf synchronously when present in the joined tree.
            if let (Some(author_did), Some(author_dev)) =
                (metadata_author_did, metadata_author_device)
            {
                if let Some((_, _, leaf_key)) = member_leaves
                    .iter()
                    .find(|(d, dev, _)| d == author_did && dev == author_dev)
                {
                    let listed = all_auth_keys.iter().any(|k| {
                        k.did == author_did
                            && k.device_id == author_dev
                            && k.signature_public_key == *leaf_key
                    });
                    if !listed && !retired_keys.holds_leaf(author_did, author_dev, leaf_key) {
                        let fresh = self.fetch_and_cache_authorized_pds_device_keys(author_did)?;
                        all_auth_keys.extend(fresh);
                        retired_keys =
                            self.retired_device_keys(candidate_dids.keys().map(String::as_str))?;
                    }
                }
            }
        }
        // A retired row's pinned authority (or an immutable per-generation 1:1 pair pin) remains
        // the I13 trust anchor; an unsigned inventory view cannot replace it.
        let next_generation = next["generation"].as_i64().unwrap_or(0);
        let pinned_for_gen = self
            .db
            .read_tx(|tx| tx.get_pair_coordinator_pin(cid, next_generation))?;
        let sequencer = pinned_for_gen
            .as_ref()
            .map(|pin| pin.coordinator_did.as_str())
            .or_else(|| {
                retired
                    .as_ref()
                    .map(|row| row.sequencer_did.as_str())
                    .filter(|pinned| !pinned.is_empty())
            })
            .unwrap_or(&sequencer_did)
            .to_owned();
        let verified_ctrl = self.verify_control_entry_receipt(
            &sequencer,
            cid,
            &fulfillment,
            transition_seq,
            &fulfillment_body,
            &request_digest,
        )?;
        let meta_snap_opt = fulfillment_body.get("metadataSnapshot");
        let next_str =
            serde_json::to_string(&next).map_err(|e| MLSError::Internal(e.to_string()))?;

        let (had_tracked_recovery, unexpected_own_leaves, history_gaps_changed) = self.db.write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let msg_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
                .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?;
            let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
                return Err(MLSError::Cryptography("not Welcome".to_string()));
            };
            // Erase any inactive pre-kick `MlsGroup` and its epoch secrets atomically inside
            // `write_tx` before OpenMLS stages the rejoin Welcome (`GroupAlreadyExists`), so
            // failure still rolls back SQLite cleanly and no stale pre-kick state leaks across.
            if let Some(old_row) = retired.as_ref() {
                self.evict_cached_group(&old_row.group_id);
                if let Some(mut old_group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    old_group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                }
                tx.conn()
                    .execute(
                        "DELETE FROM epoch_secrets WHERE group_id_hex = ?1",
                        [hex::encode(&old_row.group_id)],
                    )
                    .map_err(|e| map_rusqlite_err("erase retired epoch secrets", &e))?;
            }
            let staged = crate::sim_hooks::build_staged_welcome_at(
                &provider,
                &build_join_config(),
                welcome,
                oob_ratchet_tree,
                (now_ms.max(0) as u64) / 1_000,
            )
            .map_err(|e| MLSError::Cryptography(format!("stage Welcome: {e:?}")))?;
            let sender = staged
                .welcome_sender()
                .map_err(|e| MLSError::Cryptography(format!("welcome_sender: {e:?}")))?;
            chat_wire::verify_leaf_slice_i4(
                sender.credential().serialized_content(),
                sender.signature_key().as_slice(),
                &all_auth_keys,
            )?;
            let mut group = staged
                .into_group(&provider)
                .map_err(|e| MLSError::Cryptography(format!("into_group: {e:?}")))?;
            self.evict_cached_group(group.group_id().as_slice());
            // UI hint only: the sibling whose verified fulfillment admitted this device. It
            // is not `recognized_own_device:{id}`, which would also widen admission.
            if fulfiller_did == self.normalized_did && fulfiller_device != canonical_dev_id {
                tx.put_account_meta(
                    &super::own_device_trust::admitted_this_device_key(fulfiller_device),
                    &hex::encode(fulfiller_key.as_slice()),
                    now_ms,
                )?;
            }
            let mut unexpected_own_leaves: Vec<String> = Vec::new();
            let mut channel_d1_state = is_channel.then(ChannelD1VerificationState::default);
            for m in group.members() {
                let cred_pair =
                    crate::push::root_did_from_credential_bytes(m.credential.serialized_content())
                        .ok();
                let sync_required = !is_channel
                    || cred_pair.as_ref().is_some_and(|(leaf_did, leaf_dev)| {
                        *leaf_did == self.normalized_did
                            || (*leaf_did == fulfiller_did && *leaf_dev == fulfiller_device)
                            || (Some(leaf_did.as_str()) == metadata_author_did
                                && metadata_author_device.is_none_or(|d| d == leaf_dev))
                    });
                if sync_required {
                    let is_retired = verify_joined_leaf(&m, &all_auth_keys, &retired_keys)?;
                    if let (Some(ref mut d1), Some((leaf_did, leaf_dev))) =
                        (&mut channel_d1_state, &cred_pair)
                    {
                        d1.upsert_leaf(
                            leaf_did,
                            leaf_dev,
                            m.signature_key.as_slice(),
                            ChannelD1LeafStatus::Verified,
                            now_ms,
                        );
                    }
                    if is_retired {
                        continue;
                    }
                } else if let (Some(ref mut d1), Some((leaf_did, leaf_dev))) =
                    (&mut channel_d1_state, &cred_pair)
                {
                    // Pre-join peer leaf in a channel: queued for bounded 5-way `D-1` backlog
                    // (or JIT verified on first message receive, `Spec §6.4 #4`).
                    d1.upsert_leaf(
                        leaf_did,
                        leaf_dev,
                        m.signature_key.as_slice(),
                        ChannelD1LeafStatus::Pending,
                        now_ms,
                    );
                }
                if let Some((leaf_did, leaf_dev)) = cred_pair {
                    if leaf_did == self.normalized_did && leaf_dev != canonical_dev_id {
                        let expected_hex = hex::encode(m.signature_key.as_slice());
                        let recognized =
                            tx.get_account_meta(&format!("recognized_own_device:{leaf_dev}"))?;
                        // A sibling already in the account before this device enrolled, or
                        // the one that admitted it, is expected in the groups it joins.
                        let (predates, admitted) = super::own_device_trust::sibling_trust_hints(
                            |key| tx.get_account_meta(key),
                            &leaf_dev,
                            &expected_hex,
                        )?;
                        if recognized.as_deref() != Some(expected_hex.as_str())
                            && !predates
                            && !admitted
                        {
                            unexpected_own_leaves.push(leaf_dev);
                        }
                    }
                }
            }
            if let Some(ref d1) = channel_d1_state {
                tx.put_account_meta(
                    &channel_scaling::channel_d1_state_key(cid),
                    &serde_json::to_string(d1)?,
                    now_ms,
                )?;
            }
            chat_wire::require_coordinate_names_group(&next, &group, &provider)?;

            let mut decrypted_title: Option<String> = None;
            let mut decrypted_binding: Option<crate::metadata::WorkspaceBinding> = None;
            let mut decrypted_role_at_origin: Option<String> = None;
            let mut metadata_decrypted = false;
            if let Some(snap) = meta_snap_opt {
                if let Some((m_epoch, m_ver, meta)) =
                    chat_wire::try_decrypt_group_metadata_snapshot(&mut group, &provider, snap)
                {
                    metadata_decrypted = true;
                    let role_at_origin = chat_wire::metadata_snapshot_role_at_origin(snap);
                    decrypted_role_at_origin = role_at_origin.map(str::to_owned);
                    if let Some(ref binding) = meta.workspace_binding {
                        crate::metadata::validate_workspace_binding(binding)?;
                        if role_at_origin != Some("admin") {
                            return Err(MLSError::NotAuthorized {
                                reason: format!(
                                    "UnverifiedWorkspaceBinding: Welcome metadata workspaceBinding authored by non-admin role `{}`",
                                    role_at_origin.unwrap_or("<missing>")
                                ),
                            });
                        }
                    }
                    decrypted_binding = meta.workspace_binding.clone();
                    let meta_row =
                        chat_wire::group_metadata_row_from_v1(cid, m_ver, m_epoch, &meta, now_ms)?;
                    decrypted_title = meta_row.title.clone();
                    tx.upsert_group_metadata(&meta_row)?;
                }
                if let Ok(snap_s) = serde_json::to_string(snap) {
                    tx.put_account_meta(&format!("metadata_snapshot_json:{cid}"), &snap_s, now_ms)?;
                }
            }
            // Mandatory fail-closed two-way binding verification (`Spec §5.3`): checked
            // unconditionally outside the metadata `if let`s so a rogue Welcome omitting
            // `metadataSnapshot` or supplying an undecryptable snapshot NEVER bypasses verification.
            let expected_key = format!("expected_channel_binding:{cid}");
            if let Some(expected_raw) = tx.get_account_meta(&expected_key)? {
                if !metadata_decrypted {
                    return Err(MLSError::NotAuthorized {
                        reason: "UnverifiedWorkspaceBinding: Welcome omitted or failed to decrypt group metadata required to verify workspaceBinding".into(),
                    });
                }
                let expected_val: Value = serde_json::from_str(&expected_raw)?;
                let exp_group_did = expected_val["groupDid"].as_str().unwrap_or_default();
                let exp_space_uri =
                    expected_val["channelSpaceUri"].as_str().unwrap_or_default();
                let exp_rkey = expected_val["channelRkey"].as_str().unwrap_or_default();
                let exp_seq_did = expected_val["sequencerDid"].as_str().unwrap_or_default();
                let status = crate::metadata::verify_two_way_workspace_binding(
                    cid,
                    &sequencer,
                    decrypted_binding.as_ref(),
                    decrypted_role_at_origin.as_deref(),
                    crate::metadata::WorkspaceSpaceRecordObservation::Found {
                        group_did: exp_group_did,
                        channel_space_uri: exp_space_uri,
                        channel_rkey: exp_rkey,
                        record_conversation_id: cid,
                        record_sequencer_did: exp_seq_did,
                    },
                );
                if let crate::metadata::WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                    reason,
                } = status
                {
                    return Err(MLSError::NotAuthorized {
                        reason: format!("UnverifiedWorkspaceBinding: {reason}"),
                    });
                }
                tx.delete_account_meta(&expected_key)?;
            }
            super::archive_policy::accept_recovery_attestation(
                tx,
                cid,
                transition_seq,
                recovery_history_backup,
                now_ms,
            )?;

            let generation = next["generation"].as_i64().unwrap_or(0);
            // A retired row keeps its history, title, unread count and pinned sequencer.
            let sequencer = sequencer.clone();
            let row = ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group.group_id().as_slice().to_vec(),
                generation,
                epoch: group.epoch().as_u64() as i64,
                last_seq: transition_seq,
                space_uri: Some(conversation_space_uri(&sequencer, cid, generation)),
                sequencer_did: sequencer,
                title: decrypted_title,
                unread_count: retired.as_ref().map_or(0, |row| row.unread_count),
                updated_at_ms: now_ms,
            };
            tx.upsert_conversation(&row)?;
            if tx
                .get_account_meta(&format!("conversation_kind:{cid}"))?
                .is_some_and(|kind| kind.eq_ignore_ascii_case("direct"))
                && !row.sequencer_did.is_empty()
            {
                let prev_pin = retired
                    .as_ref()
                    .map(|old| tx.get_pair_coordinator_pin(cid, old.generation))
                    .transpose()?
                    .flatten();
                let (peer_home_ds_did, peer_did) = prev_pin
                    .map(|p| (p.peer_home_ds_did, p.peer_did))
                    .unwrap_or_default();
                tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                    conversation_id: cid.to_string(),
                    generation: row.generation,
                    coordinator_did: row.sequencer_did.clone(),
                    peer_home_ds_did,
                    peer_did,
                    pinned_at_ms: now_ms,
                })?;
            }
            Self::prune_pending_commit_transitions(tx, cid, row.generation, row.epoch, false)?;
            match &roster {
                Some(roster) => {
                    store_roster(tx, cid, roster, now_ms)?;
                    let is_channel = tx
                        .get_account_meta(&format!("conversation_kind:{cid}"))?
                        .is_some_and(|k| k == "channel");
                    if is_channel || decrypted_binding.is_some() {
                        record_roster_roles_in_timeline(tx, cid, transition_seq, roster, now_ms)?;
                    }
                }
                None => clear_roster_baseline(tx, cid)?,
            }
            if let Some(ref binding) = decrypted_binding {
                record_post_policy_in_timeline(
                    tx,
                    cid,
                    transition_seq,
                    binding.post_policy,
                    now_ms,
                )?;
            }
            let invite_link_baseline = super::invite_link::VerifiedInviteLinkTable::from_baseline(
                attested_invite_links.clone().unwrap_or_default(),
            )?;
            store_invite_links(tx, cid, &invite_link_baseline, now_ms)?;
            // The fulfillment answered this device's own request.
            let own_recovery_key = chat_wire::own_leaf_recovery_key(cid);
            let had_tracked_recovery = tx.get_account_meta(&own_recovery_key)?.is_some();
            tx.delete_account_meta(&own_recovery_key)?;
            repair::clear_stalled_entry(tx, cid)?;
            #[cfg(feature = "labyrinth")]
            let history_gaps_changed =
                if let Some(stopped) = retired.as_ref().filter(|_| repairs) {
                    super::missed_history::record(
                        tx,
                        cid,
                        stopped.last_seq,
                        transition_seq,
                        now_ms,
                    )?
                } else {
                    false
                };
            #[cfg(not(feature = "labyrinth"))]
            let history_gaps_changed = false;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, now_ms)?;
            if is_channel {
                tx.put_account_meta(&format!("conversation_kind:{cid}"), "channel", now_ms)?;
                if let Some(mc) = joined_member_count {
                    tx.put_account_meta(
                        &channel_scaling::channel_member_count_key(cid),
                        &mc.to_string(),
                        now_ms,
                    )?;
                }
                if let Some(lc) = joined_leaf_count {
                    tx.put_account_meta(
                        &channel_scaling::channel_leaf_count_key(cid),
                        &lc.to_string(),
                        now_ms,
                    )?;
                }
                let join_delay_ms = channel_scaling::compute_join_self_update_delay_ms(
                    cid,
                    generation,
                    canonical_dev_id,
                );
                tx.put_account_meta(
                    &channel_scaling::channel_join_self_update_due_key(cid, generation),
                    &now_ms.saturating_add(join_delay_ms).to_string(),
                    now_ms,
                )?;
                tx.put_account_meta(
                    &channel_scaling::channel_own_sent_since_update_key(cid),
                    "0",
                    now_ms,
                )?;
                tx.put_account_meta(
                    &channel_scaling::channel_last_path_update_ms_key(cid),
                    &now_ms.to_string(),
                    now_ms,
                )?;
                #[cfg(not(feature = "labyrinth"))]
                let _ = (
                    &attested_channel_era,
                    &attested_ff03_bytes,
                    welcome_has_join_add,
                    welcome_has_sibling_add_or_replace,
                );
                #[cfg(feature = "labyrinth")]
                super::channel_archive::ingest_channel_welcome_archive_state_tx(
                    tx,
                    &group,
                    &provider,
                    cid,
                    generation.max(0) as u64,
                    transition_seq,
                    decrypted_binding
                                .as_ref()
                                .map(crate::client::channel_archive::ChannelHistoryVisibilityDto::from_binding),
                    welcome_has_join_add,
                    welcome_has_sibling_add_or_replace,
                    attested_channel_era.as_ref(),
                    attested_ff03_bytes.as_deref(),
                    &self.normalized_did,
                    now_ms,
                )?;
            }
            self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
            Ok((had_tracked_recovery, unexpected_own_leaves, history_gaps_changed))
        })?;

        for unexpected_dev in unexpected_own_leaves {
            self.notify_change(PlatformChangeEvent::UnexpectedOwnLeafAdded {
                conversation_id: cid.to_owned(),
                device_id: unexpected_dev,
            });
        }
        if history_gaps_changed {
            self.notify_change(PlatformChangeEvent::MessagesUpdated {
                conversation_id: cid.to_owned(),
            });
        }

        if !had_tracked_recovery {
            self.decrement_known_available_key_packages(1);
        }

        if !welcome_id.is_empty() {
            let ack_body = json!({
                "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
                "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\0",
                "welcomeId": welcome_id,
                "transitionSeq": transition_seq,
                "coordinates": next,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_generation,
                "idempotencyKey": self.hooks.uuid_v4().to_string(),
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            let _ = self.submit_signed_chat_op(
                canonical_dev_id,
                Some(auth_generation),
                CanonicalOperation::AcknowledgeWelcome,
                &ack_body,
                signer,
            )?;
        }
        #[cfg(feature = "labyrinth")]
        if transition_seq > 1
            && self
                .labyrinth_status()
                .map(|st| st.backup_enabled)
                .unwrap_or(false)
        {
            // Earlier history is restored by the next archive flush, not while this sync
            // holds the join.
            let _ = self.defer_join_history_restore(cid);
        }
        Ok(true)
    }

    /// Fulfills at most one leaf recovery of `cid` per pass: the oldest that
    /// `getConversationState.pendingLeafRecoveryRequests` lists and this device authorizes
    /// itself, and only while it is a current leaf of the active local group. A request is
    /// authorized by exactly one of:
    /// - the acceptance authorization this device stored for it
    ///   ([`chat_wire::leaf_recovery_authorization`]) when it verified that requester's
    ///   participant acceptance together with the invitation the acceptance names;
    /// - its `signedRequest`, verified under the PDS-authorized key of exactly the requester
    ///   device ([`chat_wire::leaf_recovery_request_authorization`]), signed at this device's
    ///   verified coordinate by a requester entitled to it there
    ///   ([`chat_wire::recovery_request_entitled`]).
    ///
    /// A request signed at another coordinate, an unsigned listing, or a valid request that this
    /// account is not eligible to fulfill is skipped. A valid, coordinate-bound `add` whose
    /// zero-leaf participant lacks member-authenticated admission proof returns
    /// [`MLSError::AdmissionProofUnavailable`].
    /// A `signedRequest` that does not verify, or a listed request, reservation or KeyPackage that
    /// is not exactly the authorized one ([`chat_wire::authorized_recovery_reservation`],
    /// [`chat_wire::require_recovery_key_package`]), is an error before any effect.
    ///
    /// An `add` commits an Add of the KeyPackage; a `replace` removes the requester device's
    /// exact leaf and adds the KeyPackage in one Commit. The Welcome's GroupInfo attests the
    /// effective history-backup policy and, when available, this device's verified roster
    /// ([`chat_wire::recovery_attestation_extension`]).
    ///
    /// Consume-once: a request is bound to exactly the coordinate it was signed (or accepted)
    /// at, and every transition, this fulfillment included, moves the conversation past that
    /// coordinate, so no request ever matches twice. An acceptance authorization bound to any
    /// other coordinate is dropped, and this device's verified answer consumes it.
    #[cfg_attr(not(feature = "sim"), allow(clippy::never_loop))]
    pub(crate) fn fulfill_leaf_recovery(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
    ) -> Result<u32, MLSError> {
        self.fulfill_leaf_recovery_with_state(cid, canonical_dev_id, signer, auth_generation, None)
    }

    #[cfg_attr(not(feature = "sim"), allow(clippy::never_loop))]
    pub(crate) fn fulfill_leaf_recovery_with_state(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        prefetched_state: Option<Value>,
    ) -> Result<u32, MLSError> {
        self.fulfill_matching_leaf_recoveries(
            cid,
            canonical_dev_id,
            signer,
            auth_generation,
            prefetched_state,
            None,
        )
    }

    pub(super) fn fulfill_approved_invite_request(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        recovery_request_id: &str,
    ) -> Result<bool, MLSError> {
        self.fulfill_matching_leaf_recoveries(
            cid,
            canonical_dev_id,
            signer,
            auth_generation,
            None,
            Some(recovery_request_id),
        )
        .map(|count| count > 0)
    }

    fn fulfill_matching_leaf_recoveries(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        prefetched_state: Option<Value>,
        recovery_request_id: Option<&str>,
    ) -> Result<u32, MLSError> {
        let is_channel = self
            .db
            .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{cid}")))?
            .as_deref()
            == Some("channel");
        if is_channel && recovery_request_id.is_none() {
            return self.fulfill_channel_membership_batches_with_state(
                cid,
                canonical_dev_id,
                signer,
                auth_generation,
                prefetched_state,
            );
        }
        const MAX_SEQUENTIAL_JOIN_ADDS: usize = 20;
        let mut total_fulfilled = 0u32;
        let mut next_state = prefetched_state;
        for step in 0..MAX_SEQUENTIAL_JOIN_ADDS {
            let (count, hit_stale_join_add) = self.fulfill_single_leaf_recovery_with_state(
                cid,
                canonical_dev_id,
                signer,
                auth_generation,
                next_state.take(),
                recovery_request_id,
            )?;
            total_fulfilled = total_fulfilled.saturating_add(count);
            if recovery_request_id.is_some() && count > 0 {
                break;
            }
            let has_more_join_adds = self
                .db
                .read_tx(|tx| Ok(!stored_invite_links(tx, cid)?.pending_join_adds.is_empty()))?;
            if !has_more_join_adds {
                break;
            }
            if count == 0 {
                if hit_stale_join_add && step + 1 < MAX_SEQUENTIAL_JOIN_ADDS {
                    // Concurrent peer Commit moved `stateVersion`/`epoch` in the same generation;
                    // catch up entries and retry the generation-scoped `joinAdd`.
                    if let Some(convo) = self.db.read_tx(|tx| tx.get_conversation(cid))? {
                        let (_, refreshed_state) = self.sync_conversation_entries_with_state(
                            canonical_dev_id,
                            signer,
                            &convo,
                        )?;
                        next_state = refreshed_state;
                        continue;
                    }
                }
                break;
            }
        }
        Ok(total_fulfilled)
    }

    /// Fetch and CARv1-verify a contiguous `blue.catbird.partridge.mailboxKeys` epoch chain
    /// ending at `tip_epoch` for `target_did` (`P0 S2b`), walking backward to genesis (bounded
    /// to 64 epochs). Uses inline `mailboxKeysProof` CAR bytes for the tip epoch when supplied.
    fn fetch_verified_mailbox_keys_chain(
        &self,
        target_did: &str,
        tip_epoch: u64,
        inline_tip_car: Option<&[u8]>,
    ) -> Result<(Vec<labyrinth_protocol::EpochPublicHeader>, u64), MLSError> {
        const COLLECTION: &str = "blue.catbird.partridge.mailboxKeys";
        const MAX_CHAIN_EPOCHS: usize = 64;
        let max_car_bytes = crate::repo_proof::MAX_CAR_ARCHIVE_BYTES;
        let resolved = self.resolve_did_document(target_did)?;
        let atproto_key = resolved
            .as_deref()
            .and_then(|bytes| chat_wire::extract_atproto_key_from_did_doc(target_did, bytes))
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "S2b missing #atproto key in DID document for `{target_did}`"
                ))
            })?;
        let pds_endpoint = self.repo_pds_endpoint(target_did, resolved.as_deref())?;
        let observe_rev_floor = |commit_rev: &str| -> Result<(), MLSError> {
            if !crate::repo_proof::is_valid_tid(commit_rev) {
                return Err(MLSError::Cryptography(format!(
                    "S2b invalid commit rev TID `{commit_rev}` for `{target_did}`"
                )));
            }
            let floor_key = format!("pds_repo_rev_floor:{target_did}");
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                if tx.get_account_meta(&floor_key)?.is_some_and(|floor| {
                    !crate::repo_proof::is_valid_tid(&floor) || floor.as_str() > commit_rev
                }) {
                    return Err(MLSError::Cryptography(format!(
                        "S2b repository commit rev rolled back for `{target_did}`"
                    )));
                }
                tx.put_account_meta(&floor_key, commit_rev, now_ms)
            })
        };

        let fetch_one =
            |rkey: &str| -> Result<Option<labyrinth_protocol::EpochPublicHeader>, MLSError> {
                let url = format!(
                    "{}/xrpc/com.atproto.sync.getRecord?did={}&collection={}&rkey={}",
                    pds_endpoint.trim_end_matches('/'),
                    chat_wire::urlencode_form_component(target_did),
                    chat_wire::urlencode_form_component(COLLECTION),
                    chat_wire::urlencode_form_component(rkey),
                );
                let resp = self.transport.get_public(&url, max_car_bytes)?;
                if resp.status == 404 {
                    return Ok(None);
                }
                if resp.status >= 400 {
                    return Err(MLSError::Cryptography(format!(
                        "S2b sync.getRecord({target_did}/{COLLECTION}/{rkey}) HTTP {}",
                        resp.status
                    )));
                }
                let Some((header, commit_rev)) =
                    chat_wire::decode_verified_car_mailbox_keys_header(
                        &resp.body,
                        target_did,
                        rkey,
                        &atproto_key,
                    )?
                else {
                    return Ok(None);
                };
                observe_rev_floor(&commit_rev)?;
                Ok(Some(header))
            };

        let tip_rkey = format!("{tip_epoch:012}");
        let tip_header = if let Some(inline) = inline_tip_car {
            let decoded = match chat_wire::decode_verified_car_mailbox_keys_header(
                inline,
                target_did,
                &tip_rkey,
                &atproto_key,
            ) {
                Ok(Some(found)) => Some(found),
                _ => chat_wire::decode_verified_car_mailbox_keys_header(
                    inline,
                    target_did,
                    "self",
                    &atproto_key,
                )?,
            };
            let Some((header, commit_rev)) = decoded else {
                return Err(MLSError::Cryptography(
                    "S2b inline mailboxKeysProof excluded tip epoch".into(),
                ));
            };
            observe_rev_floor(&commit_rev)?;
            header
        } else if let Some(h) = fetch_one(&tip_rkey)? {
            h
        } else if let Some(h) = fetch_one("self")? {
            h
        } else {
            return Err(MLSError::Cryptography(format!(
                "S2b mailboxKeys epoch {tip_epoch} absent on PDS for `{target_did}`"
            )));
        };

        let mut chain = vec![tip_header];
        let mut cursor = tip_epoch;
        while chain.len() < MAX_CHAIN_EPOCHS {
            let last = chain.last().expect("non-empty chain");
            if last.is_genesis() {
                break;
            }
            let Some(prev_seq) = cursor.checked_sub(1) else {
                break;
            };
            let prev_rkey = format!("{prev_seq:012}");
            let Some(prev_header) = fetch_one(&prev_rkey)? else {
                return Err(MLSError::Cryptography(format!(
                    "S2b missing predecessor mailboxKeys epoch {prev_seq} for `{target_did}`"
                )));
            };
            chain.push(prev_header);
            cursor = prev_seq;
        }
        chain.reverse();
        let floor_seq = chain.first().map(|h| h.seq).unwrap_or(0);
        Ok((chain, floor_seq))
    }

    /// Cryptographically verify the `admissionProof` (`#siblingLeafApproval` or
    /// `#recoveryChainProof`) attached to a `requestLeafRecovery` (`recoveryKind = "add"`,
    /// `P0 S2b`). Returns `Ok(None)` when absent; returns `Err` when present but invalid.
    #[allow(clippy::too_many_arguments)]
    fn verify_leaf_recovery_admission_proof(
        &self,
        canonical_dev_id: &str,
        authorization: &Value,
        requester_did: &str,
        requester_device_id: &str,
        requester_key: &[u8],
        group_leaves_with_keys: &[(String, String, [u8; 32])],
    ) -> Result<Option<VerifiedAdmissionProofKind>, MLSError> {
        let Some(proof) = authorization.get("admissionProof").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let req_pk: [u8; 32] = requester_key.try_into().map_err(|_| {
            MLSError::Cryptography("admissionProof requester key must be 32 bytes".into())
        })?;
        match proof.get("$type").and_then(Value::as_str) {
            Some("blue.catbird.chat.defs#siblingLeafApproval") => {
                let auth_gen = authorization["authGeneration"].as_i64().unwrap_or(0);
                chat_wire::verify_sibling_leaf_approval(
                    proof,
                    requester_did,
                    requester_device_id,
                    &req_pk,
                    auth_gen,
                    group_leaves_with_keys,
                )?;
                Ok(Some(VerifiedAdmissionProofKind::SiblingLeafApproval))
            }
            Some("blue.catbird.chat.defs#recoveryChainProof") => {
                let (epoch_number, _, _, inline_car) =
                    chat_wire::parse_recovery_chain_proof_wire(proof)?;
                let (chain, floor_seq) = self.fetch_verified_mailbox_keys_chain(
                    requester_did,
                    epoch_number,
                    inline_car.as_deref(),
                )?;
                let anchor_key = chat_wire::partridge_epoch_anchor_key(requester_did);
                let (pinned_anchor, trusted_ancestor_keys) = self.db.read_tx(|tx| {
                    let pinned = tx
                        .get_account_meta(&anchor_key)?
                        .and_then(|raw| chat_wire::decode_partridge_epoch_anchor(&raw));
                    let mut trusted = Vec::new();
                    if requester_did == self.normalized_did {
                        for (leaf_did, leaf_dev, leaf_pk) in group_leaves_with_keys {
                            if leaf_did != requester_did
                                || leaf_dev == requester_device_id
                                || *leaf_pk == req_pk
                            {
                                continue;
                            }
                            if leaf_dev == canonical_dev_id {
                                trusted.push(*leaf_pk);
                            } else {
                                let pk_hex = hex::encode(leaf_pk);
                                if tx
                                    .get_account_meta(&format!("recognized_own_device:{leaf_dev}"))?
                                    .is_some_and(|stored| stored.eq_ignore_ascii_case(&pk_hex))
                                {
                                    trusted.push(*leaf_pk);
                                }
                            }
                        }
                    } else {
                        for (leaf_did, leaf_dev, leaf_pk) in group_leaves_with_keys {
                            if leaf_did == requester_did
                                && leaf_dev != requester_device_id
                                && *leaf_pk != req_pk
                            {
                                trusted.push(*leaf_pk);
                            }
                        }
                    }
                    Ok((pinned, trusted))
                })?;
                let verified = chat_wire::verify_recovery_chain_proof_anchored(
                    proof,
                    requester_did,
                    requester_device_id,
                    &req_pk,
                    &chain,
                    floor_seq,
                    pinned_anchor,
                    &trusted_ancestor_keys,
                )?;
                if pinned_anchor.is_none_or(|(pin_seq, _)| verified.latest.seq > pin_seq) {
                    let encoded = chat_wire::encode_partridge_epoch_anchor(
                        verified.latest.seq,
                        &verified.latest.head,
                    );
                    let now_ms = self.hooks.now_ms();
                    self.db
                        .write_tx(|tx| tx.put_account_meta(&anchor_key, &encoded, now_ms))?;
                }
                Ok(Some(VerifiedAdmissionProofKind::RecoveryChainProof))
            }
            other => Err(MLSError::Cryptography(format!(
                "unsupported admissionProof $type: {other:?}"
            ))),
        }
    }

    #[cfg_attr(not(feature = "sim"), allow(clippy::never_loop))]
    fn fulfill_single_leaf_recovery_with_state(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        prefetched_state: Option<Value>,
        recovery_request_id: Option<&str>,
    ) -> Result<(u32, bool), MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let refused = |what: &str| MLSError::Cryptography(format!("leaf recovery: {what}"));
        let authorization_key = chat_wire::leaf_recovery_authorization_key(cid);
        let closed = self.is_conversation_closed(cid)?;
        let local = self.local_coordinates(cid)?;
        let (stored, roster, invite_links) = self.db.read_tx(|tx| {
            Ok((
                tx.get_account_meta(&authorization_key)?,
                stored_roster(tx, cid)?,
                stored_invite_links(tx, cid)?,
            ))
        })?;
        let mut acceptance = None;
        if let Some(stored) = stored {
            let authorization: Value = serde_json::from_str(&stored)?;
            let bound = chat_wire::canonicalize_wire_coordinate(
                &authorization["boundCoordinate"],
                Some(cid),
            )?;
            if closed || local.as_ref() != Some(&bound) {
                // A later step superseded it: it can never apply again.
                self.db
                    .write_tx(|tx| tx.delete_account_meta(&authorization_key))?;
            } else {
                acceptance = Some(authorization);
            }
        }
        let Some(prior_coords) = local.filter(|_| !closed) else {
            return Ok((0, false));
        };
        let prior_generation = prior_coords["generation"].as_i64().unwrap_or(-1);
        // `(did, device)` and `(did, device, ed25519_sig_pubkey)` of every current leaf of the
        // active local group; none without one.
        let (leaves, leaves_with_keys): (Vec<(String, String)>, Vec<(String, String, [u8; 32])>) =
            self.db.read_tx(|tx| {
                let Some(convo) = tx.get_conversation(cid)? else {
                    return Ok((Vec::new(), Vec::new()));
                };
                let Some(roster) = self
                    .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                    .filter(|r| r.is_active)
                else {
                    return Ok((Vec::new(), Vec::new()));
                };
                let mut pairs = Vec::with_capacity(roster.leaves.len());
                let mut keyed = Vec::with_capacity(roster.leaves.len());
                for (did, device, key_bytes) in roster.leaves {
                    if let Ok(pk) = <[u8; 32]>::try_from(key_bytes.as_slice()) {
                        keyed.push((did.clone(), device.clone(), pk));
                    }
                    pairs.push((did, device));
                }
                Ok((pairs, keyed))
            })?;
        if !leaves
            .iter()
            .any(|(did, device)| *did == self.normalized_did && device == canonical_dev_id)
        {
            return Ok((0, false));
        }
        let convo_uuid = uuid::Uuid::parse_str(cid)
            .map_err(|e| MLSError::invalid_input(format!("conversation id: {e}")))?;
        let resp = match prefetched_state {
            Some(snapshot) => snapshot,
            None => match self.query_signed_chat_ds(
                "blue.catbird.chat.getConversationState",
                &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
                canonical_dev_id,
                signer,
            ) {
                Ok(resp) => resp,
                // A removed device is no current leaf and owes no fulfillment; its removal (and the
                // kick rescue) still arrives through `getEntries`.
                Err(MLSError::InvalidState(code))
                    if matches!(
                        code.as_str(),
                        "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                    ) =>
                {
                    return Ok((0, false))
                }
                Err(err) => return Err(err),
            },
        };
        let mut requests: Vec<&Value> = resp["pendingLeafRecoveryRequests"]
            .as_array()
            .map(|requests| requests.iter().collect())
            .unwrap_or_default();
        if let Some(recovery_request_id) = recovery_request_id {
            requests.retain(|request| {
                request["recoveryRequestId"].as_str() == Some(recovery_request_id)
            });
        }
        requests.sort_by_key(|request| request["requestedAt"].as_str());
        let mut unentitled = None;
        let mut cached_own_devices: Option<Value> = None;
        let found = 'found: {
            for request in requests {
                if request["requesterDeviceStatus"].as_str() == Some("pending_approval")
                    || request["deviceStatus"].as_str() == Some("pending_approval")
                    || request["status"].as_str() == Some("pending_approval")
                {
                    tracing::info!(
                        cid,
                        "leaf recovery: refusing pending_approval target device"
                    );
                    continue;
                }
                let is_join_add_kind = request["recoveryKind"].as_str() == Some("joinAdd");
                let verified_join_add = is_join_add_kind
                    .then(|| {
                        request["recoveryRequestId"]
                            .as_str()
                            .and_then(|id| invite_links.pending_join_adds.get(id))
                    })
                    .flatten();
                if is_join_add_kind && verified_join_add.is_none() {
                    tracing::info!(
                        cid,
                        "leaf recovery: skipping unverified joinAdd request without local O8 proof"
                    );
                    continue;
                }
                let accepted = (!is_join_add_kind)
                    .then(|| {
                        acceptance.as_ref().filter(|authorization| {
                            authorization["recoveryRequestId"] == request["recoveryRequestId"]
                        })
                    })
                    .flatten();
                if verified_join_add.is_none()
                    && accepted.is_none()
                    && request["signedRequest"].is_null()
                {
                    tracing::info!(cid, "leaf recovery: skipping an unsigned request");
                    continue;
                }
                let (Some(did), Some(device)) = (
                    request["requesterDid"].as_str(),
                    request["requesterDeviceId"].as_str(),
                ) else {
                    return Err(refused("the request names no requester device"));
                };
                // Check PDS authorization even for a previously accepted request, so a
                // signing-key change is observed before any recovery Welcome is produced. The
                // directory may be one verified within the admission reuse window.
                let requester_key = self.admission_device_key(did, device)?;
                if self
                    .db
                    .read_tx(|tx| {
                        tx.get_account_meta(&super::did_resolution::did_identity_changed_key(did))
                    })?
                    .is_some()
                {
                    return Err(refused("requester DID repository identity changed"));
                }
                if did == self.normalized_did {
                    if cached_own_devices.is_none() {
                        cached_own_devices = Some(self.query_signed_chat_ds(
                            "blue.catbird.chat.getOwnDevices",
                            &[("actorDeviceId", canonical_dev_id), ("limit", "100")],
                            canonical_dev_id,
                            signer,
                        )?);
                    }
                    let items = cached_own_devices
                        .as_ref()
                        .and_then(|response| response.get("items"))
                        .and_then(Value::as_array)
                        .ok_or_else(|| refused("getOwnDevices returned no device list"))?;
                    let own_device = items
                        .iter()
                        .map(|item| item.get("device").unwrap_or(item))
                        .find(|candidate| candidate["deviceId"].as_str() == Some(device))
                        .ok_or_else(|| refused("own requester absent from getOwnDevices"))?;
                    if own_device["status"].as_str() != Some("active") {
                        return Err(refused("own requester is not active"));
                    }
                    // P0 S2a/S2b: unproven fresh-start (`unattested`) own siblings may never
                    // auto-enter existing groups via leaf recovery.
                    if own_device["verificationTier"].as_str() != Some("verified") {
                        return Err(refused("own requester verificationTier is not verified"));
                    }
                    if chat_wire::json_bytes(&own_device["signaturePublicKey"])? != requester_key {
                        return Err(refused("own requester key differs between PDS and home DS"));
                    }
                }
                let (authorization, verified_key) = if let Some(join_auth) = verified_join_add {
                    if join_auth.bound_generation != prior_generation
                        || join_auth.requester_did != did
                        || join_auth.requester_device_id != device
                        || (did == self.normalized_did && device == canonical_dev_id)
                    {
                        tracing::info!(
                            cid,
                            "leaf recovery: skipping joinAdd outside current generation or own device"
                        );
                        continue;
                    }
                    if resp["state"]["leaves"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|leaf| {
                            leaf["userDid"].as_str() == Some(did)
                                && leaf["deviceId"].as_str() == Some(device)
                                && leaf["status"].as_str() == Some("pending_approval")
                        })
                    {
                        tracing::info!(
                            cid,
                            "leaf recovery: refusing pending_approval leaf in state for joinAdd"
                        );
                        continue;
                    }
                    if leaves
                        .iter()
                        .any(|(leaf_did, leaf_dev)| leaf_did == did && leaf_dev == device)
                    {
                        tracing::info!(
                            cid,
                            "leaf recovery: skipping joinAdd whose device already holds a leaf"
                        );
                        continue;
                    }
                    if let Some(ref verified_roster) = roster {
                        if !chat_wire::roster_active(Some(verified_roster), did) {
                            tracing::info!(
                                cid,
                                "leaf recovery: refusing joinAdd for non-active participant"
                            );
                            continue;
                        }
                    }
                    // Mandatory §5.5 OD-1A Check (a): before fulfilling ANY `joinAdd` on a
                    // workspace-bound channel (or any `conversationKind == "channel"`), verify
                    // live `org.atgrp.members` membership AND `org.atgrp.policy` read access on
                    // `binding.channel_space_uri`. Fail closed on missing binding or read errors.
                    let channel_binding_ctx = match self.channel_admission_binding(cid) {
                        Ok(ctx) => ctx,
                        Err(err) => {
                            tracing::warn!(
                                cid,
                                requester_did = %did,
                                %err,
                                "§5.5 OD-1A: failed to load channel binding; failing closed on joinAdd fulfillment"
                            );
                            continue;
                        }
                    };
                    if let Some((binding, role_at_origin, seq_did)) = channel_binding_ctx {
                        let ws_transport = crate::workspaces::WorkspaceHostTransport::new(
                            std::sync::Arc::clone(&self.transport),
                            self.normalized_did.clone(),
                            self.pds_base(),
                        );
                        let host_pair = match self.load_workspace_host_hint(&binding.group_did)? {
                            Some(hint) => Ok(hint),
                            None => ws_transport
                                .resolve_group_host(&binding.group_did)
                                .map(|r| {
                                    let _ = self.cache_workspace_host_hint(
                                        &binding.group_did,
                                        &r.host_origin,
                                        &r.host_did,
                                    );
                                    (r.host_origin, r.host_did)
                                }),
                        };
                        match host_pair {
                            Ok((host_origin, host_did)) => {
                                let decision = crate::workspaces::GroupRosterReconciler::new()
                                    .verify_join_add_admission(
                                        &ws_transport,
                                        &host_origin,
                                        &host_did,
                                        &binding,
                                        role_at_origin.as_deref(),
                                        cid,
                                        &seq_did,
                                        did,
                                    );
                                match decision {
                                    crate::workspaces::JoinAddAdmissionDecision::Admitted {
                                        ..
                                    } => {}
                                    crate::workspaces::JoinAddAdmissionDecision::Refused {
                                        reason,
                                    } => {
                                        tracing::warn!(
                                            cid,
                                            requester_did = %did,
                                            %reason,
                                            "§5.5 OD-1A: refusing workspace channel joinAdd fulfillment"
                                        );
                                        continue;
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    cid,
                                    requester_did = %did,
                                    group_did = %binding.group_did,
                                    %err,
                                    "§5.5 OD-1A: unable to resolve group host; failing closed on joinAdd fulfillment"
                                );
                                continue;
                            }
                        }
                    }
                    (
                        chat_wire::join_add_authorization(join_auth),
                        Some(requester_key),
                    )
                } else {
                    match accepted {
                        Some(authorization) => (authorization.clone(), None),
                        None => {
                            if resp["state"]["leaves"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .any(|leaf| {
                                    leaf["userDid"].as_str() == Some(did)
                                        && leaf["deviceId"].as_str() == Some(device)
                                        && leaf["status"].as_str() == Some("pending_approval")
                                })
                            {
                                tracing::info!(
                                    cid,
                                    "leaf recovery: refusing pending_approval leaf in state"
                                );
                                continue;
                            }
                            // `I4` (`ADR-009`): the PDS-authorized key of exactly that device.
                            let body = verify_signed_mutation_body(
                                &request["signedRequest"],
                                SignedMutationKind::LeafRecoveryRequest,
                                &requester_key,
                            )?;
                            let authorization =
                                chat_wire::leaf_recovery_request_authorization(&body, cid)?;
                            if authorization["boundCoordinate"] != prior_coords {
                                tracing::info!(
                                    cid,
                                    "leaf recovery: skipping a request signed at another coordinate"
                                );
                                continue;
                            }
                            let verified_admission = self.db.read_tx(|tx| {
                                tx.get_account_meta(&chat_wire::verified_participant_admission_key(
                                    cid, did,
                                ))
                            })?;
                            let has_admission_proof_field = authorization
                                .get("admissionProof")
                                .is_some_and(|v| !v.is_null());
                            let verified_proof_kind = if authorization["recoveryKind"] == "add" {
                                match self.verify_leaf_recovery_admission_proof(
                                    canonical_dev_id,
                                    &authorization,
                                    did,
                                    device,
                                    &requester_key,
                                    &leaves_with_keys,
                                ) {
                                    Ok(kind) => kind,
                                    Err(err) => {
                                        tracing::warn!(
                                            cid,
                                            requester_did = did,
                                            requester_device_id = device,
                                            error = %err,
                                            "P0 S2b: rejecting leaf recovery add with invalid admissionProof"
                                        );
                                        None
                                    }
                                }
                            } else {
                                None
                            };
                            // For a zero-leaf requester that supplied no `admissionProof`, allow
                            // ONLY the exact device already authenticated by a verified
                            // `acceptConversation` entry (concurrent multi-invitee acceptance) or
                            // already holding a verified leaf in the generation retired by
                            // `activateReset`. Any other device (and any supplied invalid proof)
                            // remains strictly gated by `P0 S2b`.
                            let prior_verified_zero_leaf_device = authorization["recoveryKind"]
                                == "add"
                                && !has_admission_proof_field
                                && verified_proof_kind.is_none()
                                && !leaves.iter().any(|(leaf_did, leaf_dev)| {
                                    leaf_did == did && leaf_dev == device
                                })
                                && {
                                    let req_key_id =
                                        crate::orchestrator::canonical_transport::derive_key_id(
                                            &requester_key,
                                        );
                                    let expected_accept_binding = format!("{device}|{req_key_id}");
                                    let expected_pk_hex = hex::encode(&requester_key);
                                    self.db.read_tx(|tx| {
                                        let from_acceptance = tx
                                            .get_account_meta(
                                                &chat_wire::verified_admitted_device_key(cid, did),
                                            )?
                                            .is_some_and(|v| v == expected_accept_binding);
                                        let from_reset = tx
                                            .get_account_meta(
                                                &chat_wire::verified_reset_prior_leaf_key(
                                                    cid,
                                                    prior_generation,
                                                    did,
                                                    device,
                                                ),
                                            )?
                                            .is_some_and(|v| {
                                                v.eq_ignore_ascii_case(&expected_pk_hex)
                                            });
                                        Ok(from_acceptance || from_reset)
                                    })?
                                };
                            let admission_proof_verified =
                                verified_proof_kind.is_some() || prior_verified_zero_leaf_device;
                            // P0 S2b own-DID sibling enforcement: in addition to verified
                            // `admissionProof` + `status == "active"` + `verificationTier == "verified"`,
                            // a same-DID sibling `add` requires local `recognized_own_device:{id}`
                            // matching `requester_key` OR a verified `recoveryChainProof`.
                            let own_sibling_ok = if did == self.normalized_did
                                && authorization["recoveryKind"] == "add"
                            {
                                let expected_hex = hex::encode(&requester_key);
                                let locally_recognized = self
                                    .db
                                    .read_tx(|tx| {
                                        tx.get_account_meta(&format!(
                                            "recognized_own_device:{device}"
                                        ))
                                    })?
                                    .is_some_and(|stored_hex| {
                                        stored_hex.eq_ignore_ascii_case(&expected_hex)
                                    });
                                locally_recognized
                                    || matches!(
                                        verified_proof_kind,
                                        Some(VerifiedAdmissionProofKind::RecoveryChainProof)
                                    )
                            } else {
                                true
                            };
                            if !own_sibling_ok
                                || !chat_wire::recovery_request_entitled(
                                    &authorization,
                                    &leaves,
                                    roster.as_ref(),
                                    verified_admission.is_some(),
                                    admission_proof_verified,
                                    &self.normalized_did,
                                    canonical_dev_id,
                                )
                            {
                                let has_account_leaf =
                                    leaves.iter().any(|(leaf_did, _)| leaf_did == did);
                                if authorization["recoveryKind"] == "add"
                                    && !has_account_leaf
                                    && !(verified_admission.is_some()
                                        && chat_wire::roster_active(roster.as_ref(), did))
                                {
                                    unentitled = Some(did.to_owned());
                                }
                                tracing::info!(cid, "leaf recovery: request is not eligible");
                                continue;
                            }
                            // Enforce live `org.atgrp.members` + `org.atgrp.policy` admission on
                            // workspace-bound channel `add` requests too (not only `joinAdd`).
                            if authorization["recoveryKind"] == "add" {
                                let channel_binding_ctx = match self.channel_admission_binding(cid)
                                {
                                    Ok(ctx) => ctx,
                                    Err(err) => {
                                        tracing::warn!(
                                            cid,
                                            requester_did = %did,
                                            %err,
                                            "§5.5 OD-1A: failed to load channel binding; failing closed on add fulfillment"
                                        );
                                        continue;
                                    }
                                };
                                if let Some((binding, role_at_origin, seq_did)) =
                                    channel_binding_ctx
                                {
                                    let ws_transport =
                                        crate::workspaces::WorkspaceHostTransport::new(
                                            std::sync::Arc::clone(&self.transport),
                                            self.normalized_did.clone(),
                                            self.pds_base(),
                                        );
                                    let host_pair =
                                        match self.load_workspace_host_hint(&binding.group_did)? {
                                            Some(hint) => Ok(hint),
                                            None => ws_transport
                                                .resolve_group_host(&binding.group_did)
                                                .map(|r| {
                                                    let _ = self.cache_workspace_host_hint(
                                                        &binding.group_did,
                                                        &r.host_origin,
                                                        &r.host_did,
                                                    );
                                                    (r.host_origin, r.host_did)
                                                }),
                                        };
                                    match host_pair {
                                        Ok((host_origin, host_did)) => {
                                            let decision =
                                                crate::workspaces::GroupRosterReconciler::new()
                                                    .verify_join_add_admission(
                                                        &ws_transport,
                                                        &host_origin,
                                                        &host_did,
                                                        &binding,
                                                        role_at_origin.as_deref(),
                                                        cid,
                                                        &seq_did,
                                                        did,
                                                    );
                                            if !matches!(
                                                decision,
                                                crate::workspaces::JoinAddAdmissionDecision::Admitted { .. }
                                            ) {
                                                tracing::warn!(
                                                    cid,
                                                    requester_did = %did,
                                                    "§5.5 OD-1A: refusing workspace channel plain add for non-admitted member"
                                                );
                                                continue;
                                            }
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                cid,
                                                requester_did = %did,
                                                %err,
                                                "§5.5 OD-1A: unable to resolve group host for plain add; failing closed"
                                            );
                                            continue;
                                        }
                                    }
                                }
                            }
                            (authorization, Some(requester_key))
                        }
                    }
                };
                let (kp_bytes, kp_ref) = chat_wire::authorized_recovery_reservation(
                    &authorization,
                    request,
                    &resp["state"]["coordinates"],
                    &prior_coords,
                    cid,
                )?;
                break 'found Some((authorization, verified_key, kp_bytes, kp_ref));
            }
            None
        };
        let Some((authorization, verified_key, kp_bytes, kp_ref)) = found else {
            if recovery_request_id.is_some() {
                return Ok((0, false));
            }
            return match unentitled {
                Some(participant_did) => Err(MLSError::AdmissionProofUnavailable {
                    conversation_id: cid.to_owned(),
                    participant_did,
                }),
                None => {
                    let leave_fulfilled = self.fulfill_pending_group_leave_from_state(
                        cid,
                        canonical_dev_id,
                        &convo_uuid,
                        signer,
                        auth_generation,
                        &resp,
                    )?;
                    Ok((u32::from(leave_fulfilled), false))
                }
            };
        };
        let (Some(recovery_request_id), Some(target_did), Some(target_device_id)) = (
            authorization["recoveryRequestId"].as_str(),
            authorization["requesterDid"].as_str(),
            authorization["requesterDeviceId"].as_str(),
        ) else {
            return Err(refused("malformed authorization"));
        };
        // `I4` (`ADR-009`): the requester device's PDS-authorized key.
        let target_key = match verified_key {
            Some(key) => key,
            None => self.admission_device_key(target_did, target_device_id)?,
        };
        let target_identity = format!("{target_did}#{target_device_id}");
        let prior_sv = prior_coords
            .get("stateVersion")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let prior_epoch = prior_coords
            .get("epoch")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let prior_gen = prior_coords
            .get("generation")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let prior_group_id = chat_wire::json_bytes(&prior_coords["groupId"])?;
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;
        let replace = authorization["recoveryKind"] == "replace";

        // Only the sim-only P15 calibration retries; production submits each Commit once.
        #[cfg_attr(not(feature = "sim"), allow(unused_mut, unused_variables))]
        let mut first_attempt = true;
        loop {
            let transition_uuid = self.hooks.uuid_v4();
            let transition_id = transition_uuid.to_string();
            let welcome_id = self.hooks.uuid_v4().to_string();
            let now_ms = self.hooks.now_ms();
            let now_secs = (now_ms.max(0) as u64) / 1_000;

            // Stage without changing `openmls_kv`; retain the merged batch in the journal
            // across an uncertain response so sync can recover the accepted own Commit.
            let built = self.db.read_tx(|tx| {
                let Some(convo) = tx.get_conversation(cid)? else {
                    return Ok(None);
                };
                let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
                let storage = OpenMlsKvStorage::new(&overlay);
                let provider = self.hooks.openmls_provider(storage);
                let MlsMessageBodyIn::KeyPackage(kp_for_attempt) =
                    MlsMessageIn::tls_deserialize_exact(&kp_bytes)
                        .map_err(|e| {
                            MLSError::Cryptography(format!("deserialize recovery KP: {e:?}"))
                        })?
                        .extract()
                else {
                    return Err(MLSError::Cryptography(
                        "leaf recovery: reservation holds no KeyPackage".into(),
                    ));
                };
                let validated_kp = crate::sim_hooks::validate_key_package_at(
                    kp_for_attempt,
                    provider.crypto(),
                    ProtocolVersion::Mls10,
                    now_secs,
                )
                .map_err(|e| MLSError::Cryptography(format!("validate recovery KP: {e:?}")))?;
                chat_wire::require_recovery_key_package(
                    &authorization,
                    &validated_kp,
                    &kp_ref,
                    &target_key,
                    &provider,
                )?;
                let Some(mut group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                else {
                    return Ok(None);
                };
                // A newer peer Commit must be reconciled by getEntries before
                // we can fulfill a request bound to its MLS coordinate.
                if !group.is_active()
                    || convo.generation != prior_gen
                    || convo.group_id != prior_group_id
                    || group.epoch().as_u64() != prior_epoch
                {
                    return Ok(None);
                }
                let (local_gch, local_ctag) =
                    chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                if local_gch.as_slice() != prior_gch.as_slice()
                    || local_ctag.as_slice() != prior_ctag.as_slice()
                {
                    return Ok(None);
                }
                // An add adds a device the tree does not hold; a replace removes the requester
                // device's one current leaf in the same Commit.
                let held: Vec<LeafNodeIndex> = group
                    .members()
                    .filter(|member| {
                        member.credential.serialized_content() == target_identity.as_bytes()
                    })
                    .map(|member| member.index)
                    .collect();
                if held.len() != usize::from(replace) {
                    return Err(refused(if replace {
                        "the requester device holds no leaf to replace"
                    } else {
                        "the requester device already holds a leaf"
                    }));
                }

                let metadata_carry = self.metadata_snapshot_plaintext_for_carry_forward(
                    tx,
                    cid,
                    &convo.group_id,
                    &mut group,
                    &provider,
                )?;

                let aad_prior = chat_wire::build_aad_prior_coordinate(
                    &convo_uuid,
                    &convo.group_id,
                    prior_gen,
                    prior_sv,
                    prior_epoch as i64,
                    &prior_gch,
                    &prior_ctag,
                );
                let commit_aad_val = json!({
                    "protocolVersion": "1",
                    "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                    "generation": prior_gen,
                    "transitionId": STANDARD.encode(transition_uuid.as_bytes()),
                    "prior": aad_prior,
                });
                let commit_aad_bytes =
                    canonical_commit_aad_bytes(&commit_aad_val).map_err(|e| {
                        MLSError::Cryptography(format!("canonical_commit_aad_bytes: {e}"))
                    })?;

                // Policy controls do not move MLS coordinates. Read the effective value only
                // after all discovery I/O, in the same transaction that constructs GroupInfo,
                // so a completed concurrent control cannot be attested from a stale preflight.
                let active_invite_links = stored_invite_links(tx, cid)?.active_sorted();
                let is_channel = tx
                    .get_account_meta(&format!("conversation_kind:{cid}"))?
                    .as_deref()
                    == Some("channel");
                // Only channels use out-of-band ratchet tree delivery; non-channel groups always
                // carry the ratchet tree inline in Welcome so joiners never hit missing-tree errors.
                let omit_ratchet_tree = is_channel;
                #[cfg(feature = "labyrinth")]
                let (channel_era_json, ff03_cbor_opt) = if is_channel {
                    let is_join_add = authorization["recoveryKind"].as_str() == Some("joinAdd");
                    let (era_att, ff03) =
                        super::channel_archive::build_channel_welcome_extensions_read(
                            tx,
                            cid,
                            prior_gen.max(0) as u64,
                            prior_epoch.saturating_add(1),
                            is_join_add,
                            !is_join_add,
                            now_ms.max(0) as u64,
                        )?;
                    (Some(serde_json::to_value(era_att)?), ff03)
                } else {
                    (None, None)
                };
                #[cfg(not(feature = "labyrinth"))]
                let (channel_era_json, ff03_cbor_opt): (
                    Option<Value>,
                    Option<Vec<u8>>,
                ) = (None, None);
                let attestation = if is_channel {
                    // The era travels only beside the roster hash. Adding the joiner without them
                    // would still send the history keys, with nothing to check them against.
                    let verified_roster = roster.as_ref().ok_or_else(|| {
                        MLSError::InvalidState(format!(
                            "channel {cid} has no verified roster to attest for a joiner"
                        ))
                    })?;
                    let roster_hash =
                        channel_scaling::compute_canonical_roster_hash_from_roster_value(
                            verified_roster,
                        )?;
                    chat_wire::recovery_attestation_extension_compact_with_channel_era(
                        cid,
                        prior_gen,
                        &roster_hash,
                        super::archive_policy::current_enabled(tx, cid)?,
                        Some(&active_invite_links),
                        channel_era_json,
                    )?
                } else {
                    chat_wire::recovery_attestation_extension_with_invite_links(
                        cid,
                        prior_gen,
                        roster.as_ref(),
                        super::archive_policy::current_enabled(tx, cid)?,
                        Some(&active_invite_links),
                    )?
                };
                group.set_aad(commit_aad_bytes);
                let mut builder = group
                    .commit_builder()
                    .propose_removals(held)
                    .propose_adds([validated_kp])
                    .force_self_update(true)
                    .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now_secs))
                    .load_psks(provider.storage())
                    .map_err(|e| MLSError::Cryptography(format!("recovery commit: {e:?}")))?
                    .use_ratchet_tree_extension(!omit_ratchet_tree);
                let mut group_info_exts = vec![attestation];
                if let Some(ff03_cbor) = ff03_cbor_opt {
                    group_info_exts.push(chat_wire::history_keyring_transfer_extension(ff03_cbor));
                }
                builder = builder
                    .create_group_info_with_extensions(group_info_exts)
                    .map_err(|e| MLSError::Cryptography(format!("recovery attestation: {e:?}")))?;
                let bundle = builder
                    .build(provider.rand(), provider.crypto(), signer, |_| true)
                    .map_err(|e| MLSError::Cryptography(format!("recovery commit: {e:?}")))?
                    .stage_commit(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("stage recovery commit: {e:?}")))?;
                let welcome_out = bundle
                    .to_welcome_msg()
                    .ok_or_else(|| refused("the Commit carries no Welcome"))?;
                let commit_out = bundle.into_commit();
                let staged_pending_batch = overlay.clone_batch();
                group
                    .merge_pending_commit(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("merge recovery commit: {e:?}")))?;
                group.set_aad(Vec::new());

                let commit_bytes = commit_out
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize commit: {e:?}")))?;
                let welcome_bytes = welcome_out
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize welcome: {e:?}")))?;
                let next_epoch = group.epoch().as_u64();
                let (next_gch, next_ctag) =
                    chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                let carried_snap = self.reencrypt_metadata_snapshot_for_epoch(
                    metadata_carry,
                    &mut group,
                    &provider,
                    &convo.group_id,
                    &convo_uuid,
                    prior_gen,
                    next_epoch,
                    &next_gch,
                    &next_ctag,
                )?;
                drop(provider);
                let kv_batch = overlay.into_batch();
                Ok(Some((
                    kv_batch,
                    staged_pending_batch,
                    convo.group_id,
                    commit_aad_val,
                    commit_bytes,
                    welcome_bytes,
                    next_epoch,
                    next_gch,
                    next_ctag,
                    carried_snap,
                )))
            })?;

            let Some((
                kv_batch,
                staged_pending_batch,
                group_id,
                commit_aad_val,
                commit_bytes,
                welcome_bytes,
                next_epoch,
                next_gch,
                next_ctag,
                carried_snap,
            )) = built
            else {
                break;
            };

            // Keep the verified target request and exact validated KeyPackage across a
            // race with a competing fulfiller or a lost submission response.
            let mut observed = authorization.clone();
            observed["keyPackageRef"] = json!({ "$bytes": STANDARD.encode(&kp_ref) });
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &chat_wire::peer_membership::observed_recovery_key(cid),
                    &observed.to_string(),
                    now_ms,
                )
            })?;

            let next_coords = json!({
                "conversationId": cid,
                "generation": prior_gen,
                "stateVersion": prior_sv + 1,
                "groupId": { "$bytes": STANDARD.encode(&group_id) },
                "epoch": next_epoch,
                "groupContextHash": { "$bytes": STANDARD.encode(next_gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&next_ctag) },
                "lifecycle": "active",
            });

            let commit_sha256: [u8; 32] = Sha256::digest(&commit_bytes).into();
            let fulfill_body = json!({
                "$type": "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
                "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\0",
                "transitionId": transition_id,
                "recoveryRequestId": recovery_request_id,
                "idempotencyKey": transition_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_generation,
                "signedAt": self.hooks.now_rfc3339_millis(),
                "prior": prior_coords,
                "next": next_coords,
                "aad": commit_aad_val,
                "manifest": {
                    "participantChanges": [],
                    "leafChanges": chat_wire::recovery_leaf_changes(&authorization, &kp_ref),
                    "leafRecoveryRequestId": recovery_request_id,
                    "welcomeBundle": {
                        "welcomeId": welcome_id,
                        "framing": "mlsMessage",
                        "contentType": "welcome",
                        "opaqueWelcome": { "$bytes": STANDARD.encode(&welcome_bytes) },
                        "sha256": STANDARD.encode(Sha256::digest(&welcome_bytes)),
                        "deliveries": [{
                            "recipientDid": target_did,
                            "recipientDeviceId": target_device_id,
                            "provenance": {
                                "recoveryRequestId": recovery_request_id,
                                "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                            }
                        }]
                    }
                },
                "commit": {
                    "framing": "mlsMessage",
                    "contentType": "publicMessageCommit",
                    "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                    "sha256": STANDARD.encode(commit_sha256),
                },
                "metadataSnapshot": carried_snap.clone(),
            });
            let kv_batch = self.persist_pending_commit_transition(PendingCommitTransition {
                conversation_id: cid.to_string(),
                transition_id: transition_id.clone(),
                commit_sha256,
                prior: prior_coords.clone(),
                next: next_coords.clone(),
                kv_batch,
                removed_participant_did: None,
            })?;

            if crate::planted::is_planted_bug_active(
                crate::planted::PlantedBug::P2PrematureMergeBeforeServerAccept,
            ) {
                self.db.write_tx(|tx| {
                    self.evict_cached_group(&group_id);
                    Ok(kv_batch.apply(&RusqliteKvBackend(tx.conn()))?)
                })?;
            }
            let (resp_val, sent) = match self.submit_own_control(
                canonical_dev_id,
                auth_generation,
                CanonicalOperation::SubmitTransition,
                &fulfill_body,
                signer,
            ) {
                Ok(answered) => answered,
                Err(e) if e.is_stale_coordinates() => {
                    self.db.write_tx(|tx| {
                        tx.delete_pending_op("commit_transition", &transition_id)?;
                        if crate::planted::is_planted_bug_active(
                            crate::planted::PlantedBug::P1KeepLoserStagedCommit,
                        ) {
                            staged_pending_batch.apply(&RusqliteKvBackend(tx.conn()))?;
                            self.evict_cached_group(&group_id);
                        }
                        Ok(())
                    })?;
                    // Concurrent peer transition moved coordinates; discard overlay cleanly.
                    // For generation-scoped `joinAdd`, tell the outer sequential loop to catch up
                    // entries and retry cleanly.
                    return Ok((0, authorization["recoveryKind"] == "joinAdd"));
                }
                Err(e) => {
                    #[cfg(feature = "sim")]
                    if first_attempt
                        && crate::planted::is_planted_bug_active(
                            crate::planted::PlantedBug::P15NonIdempotentCommitSubmitRetry,
                        )
                        && self
                            .db
                            .read_tx(|tx| tx.get_pending_op("commit_transition", &transition_id))?
                            .is_some()
                    {
                        first_attempt = false;
                        self.db.write_tx(|tx| {
                            tx.delete_pending_op("commit_transition", &transition_id)?;
                            Ok(())
                        })?;
                        continue;
                    }
                    return Err(e);
                }
            };

            // Only this device's own sequenced fulfillment moves anything. A foreign answer
            // keeps the journal unmerged, as a lost response does, for the own echo in sync.
            let authoritative_seq = verify_own_answer(
                &resp_val,
                &sent,
                cid,
                crate::chat_v2::wire::LEAF_RECOVERY_FULFILLMENT_ENTRY_KIND,
            )?;
            let coords_str = serde_json::to_string(&next_coords)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let snap_str = serde_json::to_string(&carried_snap)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            if crate::buggify!("after_http_2xx_before_db_commit") {
                return Err(MLSError::Internal(
                    "sim buggify: after_http_2xx_before_db_commit".to_string(),
                ));
            }
            self.db.write_tx(|tx| {
                // Sequenced, the fulfillment consumed the authorization.
                tx.delete_account_meta(&authorization_key)?;
                if authorization["recoveryKind"] == "joinAdd" {
                    consume_verified_join_add(tx, cid, recovery_request_id, now_ms)?;
                }
                let current = tx.get_conversation(cid)?;
                if let Some(c) = &current {
                    if authoritative_seq != c.last_seq.saturating_add(1) {
                        // Preserve the prior epoch until ordered entries recover this Commit. A
                        // sync that already applied it may have moved past it: change nothing.
                        return Ok(());
                    }
                }
                kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
                self.evict_cached_group(&group_id);
                if let Some(mut c) = current {
                    if (next_epoch as i64) > c.epoch {
                        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                        let provider = self.hooks.openmls_provider(storage);
                        if let Some(group) =
                            MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                        {
                            super::send_counter::advance_send_counter_epoch_chain(
                                tx,
                                cid,
                                c.generation,
                                c.epoch,
                                next_epoch as i64,
                                &super::send_counter::group_leaf_devices(&group),
                                now_ms,
                            )?;
                            #[cfg(feature = "labyrinth")]
                            if tx
                                .get_account_meta(&format!("conversation_kind:{cid}"))?
                                .as_deref()
                                == Some("channel")
                            {
                                let factors = super::channel_archive::extract_commit_era_factors(
                                    SignedMutationKind::LeafRecoveryFulfillment,
                                    &fulfill_body,
                                    false,
                                );
                                let _ = super::channel_archive::apply_channel_commit_era_tx(
                                    tx,
                                    &group,
                                    &provider,
                                    cid,
                                    c.generation.max(0) as u64,
                                    &factors,
                                    &self.normalized_did,
                                    now_ms,
                                )?;
                            }
                        }
                    }
                    c.epoch = next_epoch as i64;
                    c.last_seq = authoritative_seq;
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                }
                tx.put_account_meta(&format!("metadata_snapshot_json:{cid}"), &snap_str, now_ms)?;
                tx.put_account_meta(&format!("conversation_coords:{cid}"), &coords_str, now_ms)?;
                Self::prune_pending_commit_transitions(
                    tx,
                    cid,
                    prior_gen,
                    next_epoch as i64,
                    false,
                )?;
                Ok(())
            })?;
            // A same-account `add` this device did not recognize passed only on a verified
            // recovery-code proof: tell the user once that a device joined that way.
            if target_did == self.normalized_did
                && authorization["recoveryKind"] == "add"
                && authorization["admissionProof"]["$type"].as_str()
                    == Some("blue.catbird.chat.defs#recoveryChainProof")
            {
                let target_hex = hex::encode(&target_key);
                let recognized = self.db.read_tx(|tx| {
                    tx.get_account_meta(&format!("recognized_own_device:{target_device_id}"))
                })?;
                if !recognized.is_some_and(|stored| stored.eq_ignore_ascii_case(&target_hex)) {
                    self.notify_own_device_added_with_recovery_code(target_device_id, &target_key);
                }
            }
            return Ok((1, false));
        }
        Ok((0, false))
    }

    /// Advance PCS after a deterministic age or durable-message threshold in one active group
    /// Advance PCS after a deterministic age or durable-message threshold in one active group
    /// epoch, run channel tree healing (24h jittered join self-update + >128-ct blank-subtree hash
    /// lottery, `Spec §6.3 #4`) and relaxed active-sender PCS on `channel` (`Spec §6.3 #5`),
    /// or consume a pending `partridge_leaf_refresh_needed:{cid}` marker (`Workstream D §1a`).
    fn maybe_auto_self_update(&self, cid: &str) -> Result<(), MLSError> {
        enum AutoSelfUpdatePlan {
            Skip,
            SelfUpdate,
            Check {
                init_marker: Option<(String, i64)>,
                record_heal_ms: Option<i64>,
                should_self_update: bool,
            },
        }

        let check_partridge_refresh = self.partridge_leaf_ext_emission_enabled()
            && self.canonical_uuid_v4_device_id().is_some();
        let pcs_max_age_ms = self.hooks.pcs_max_age_ms;
        let pcs_max_messages = self.hooks.pcs_max_messages;
        let channel_pcs_max_age_ms = self.hooks.channel_pcs_max_age_ms;
        let channel_pcs_max_sent_messages = self.hooks.channel_pcs_max_sent_messages;
        let channel_tree_heal_rate_limit_ms = self.hooks.channel_tree_heal_rate_limit_ms;
        let canonical_dev_id = self.canonical_uuid_v4_device_id().unwrap_or_default();

        let plan = self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(cid)? else {
                return Ok(AutoSelfUpdatePlan::Skip);
            };
            if Self::is_conversation_closed_tx(tx, cid)? {
                return Ok(AutoSelfUpdatePlan::Skip);
            }
            let is_active = self
                .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                .is_some_and(|roster| roster.is_active);
            if !is_active {
                return Ok(AutoSelfUpdatePlan::Skip);
            }
            let conv_kind = tx.get_account_meta(&format!("conversation_kind:{cid}"))?;
            // Partridge v2 `channel` conversations never gate on `0xFF02` (`Spec §7.2`).
            if check_partridge_refresh && conv_kind.as_deref() != Some("channel") {
                let key = super::partridge_leaf_ext::partridge_leaf_refresh_needed_key(cid);
                if tx.get_account_meta(&key)?.is_some()
                    && tx.get_account_meta("enrolled_signer_json")?.is_some()
                {
                    return Ok(AutoSelfUpdatePlan::SelfUpdate);
                }
            }
            let now_ms = self.hooks.now_ms();

            // Channel scaling path (`Spec §6.3 #4–#5`): 24h jittered join self-update, >128-ct
            // blank-subtree healing hash lottery, and relaxed active-sender PCS (passive lurkers
            // with 0 sent messages never trigger periodic PCS).
            if conv_kind.as_deref() == Some("channel") {
                if tx.get_account_meta("enrolled_signer_json")?.is_none() {
                    return Ok(AutoSelfUpdatePlan::Skip);
                }
                let join_due_key =
                    channel_scaling::channel_join_self_update_due_key(cid, convo.generation);
                if let Some(due_ms) = tx
                    .get_account_meta(&join_due_key)?
                    .and_then(|raw| raw.parse::<i64>().ok())
                {
                    if now_ms >= due_ms {
                        return Ok(AutoSelfUpdatePlan::SelfUpdate);
                    }
                }
                let last_ct = tx
                    .get_account_meta(&channel_scaling::channel_last_commit_ct_key(cid))?
                    .and_then(|raw| raw.parse::<usize>().ok())
                    .unwrap_or(0);
                if last_ct > channel_scaling::TREE_HEALING_CIPHERTEXT_THRESHOLD {
                    let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                    let provider = self.hooks.openmls_provider(storage);
                    if let Some(group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        let tree = group.export_ratchet_tree();
                        let occupied = channel_scaling::extract_ratchet_tree_occupancy(&tree);
                        let own_idx = group.own_leaf_index().u32();
                        let has_blank =
                            channel_scaling::occupancy_leaf_has_blank_ancestor(&occupied, own_idx);
                        if has_blank {
                            let eligible_pool = group
                                .members()
                                .filter(|m| {
                                    channel_scaling::occupancy_leaf_has_blank_ancestor(
                                        &occupied,
                                        m.index.u32(),
                                    )
                                })
                                .count()
                                .max(1);
                            let last_heal_ms = tx
                                .get_account_meta(&channel_scaling::channel_tree_heal_last_ms_key(
                                    cid,
                                ))?
                                .and_then(|raw| raw.parse::<i64>().ok());
                            if channel_scaling::evaluate_tree_healing_lottery(
                                cid,
                                convo.epoch.max(0) as u64,
                                &canonical_dev_id,
                                last_ct,
                                true,
                                eligible_pool,
                                now_ms,
                                last_heal_ms,
                                channel_tree_heal_rate_limit_ms,
                            ) {
                                return Ok(AutoSelfUpdatePlan::Check {
                                    init_marker: None,
                                    record_heal_ms: Some(now_ms),
                                    should_self_update: true,
                                });
                            }
                        }
                    }
                }
                let path_key = channel_scaling::channel_last_path_update_ms_key(cid);
                let last_path_opt = tx
                    .get_account_meta(&path_key)?
                    .and_then(|raw| raw.parse::<i64>().ok());
                let last_path_ms = last_path_opt.unwrap_or(now_ms);
                let own_sent = tx
                    .get_account_meta(&channel_scaling::channel_own_sent_since_update_key(cid))?
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(0);
                let should_pcs = channel_scaling::should_run_channel_pcs_self_update(
                    own_sent,
                    last_path_ms,
                    now_ms,
                    channel_pcs_max_sent_messages,
                    channel_pcs_max_age_ms,
                );
                let init_marker = last_path_opt.is_none().then_some((path_key, now_ms));
                return Ok(AutoSelfUpdatePlan::Check {
                    init_marker,
                    record_heal_ms: None,
                    should_self_update: should_pcs,
                });
            }

            // Standard `group` PCS cadence unchanged (`direct` skips).
            if pcs_max_age_ms == 0 && pcs_max_messages == 0 {
                return Ok(AutoSelfUpdatePlan::Skip);
            }
            if conv_kind.as_deref() != Some("group") {
                return Ok(AutoSelfUpdatePlan::Skip);
            }
            let marker = format!(
                "pcs_epoch_started_at:{cid}:{}:{}",
                convo.generation, convo.epoch
            );
            let started_opt = tx
                .get_account_meta(&marker)?
                .and_then(|raw| raw.parse::<i64>().ok());
            let started_at = started_opt.unwrap_or(now_ms);
            let due_to_age =
                pcs_max_age_ms > 0 && now_ms.saturating_sub(started_at) > pcs_max_age_ms;
            let due_to_messages = if pcs_max_messages > 0 && !due_to_age {
                let count: i64 = tx
                    .conn()
                    .prepare_cached(
                        "SELECT COUNT(*) FROM messages \
                         WHERE conversation_id = ?1 AND group_id = ?2 AND epoch = ?3",
                    )
                    .and_then(|mut s| {
                        s.query_row(
                            rusqlite::params![cid, &convo.group_id, convo.epoch],
                            |row| row.get(0),
                        )
                    })
                    .map_err(|e| map_rusqlite_err("count PCS epoch messages", &e))?;
                (count.max(0) as u64) > pcs_max_messages
            } else {
                false
            };
            let init_marker = started_opt.is_none().then_some((marker, now_ms));
            Ok(AutoSelfUpdatePlan::Check {
                init_marker,
                record_heal_ms: None,
                should_self_update: due_to_age || due_to_messages,
            })
        })?;

        match plan {
            AutoSelfUpdatePlan::Skip => Ok(()),
            AutoSelfUpdatePlan::SelfUpdate => self.self_update(cid),
            AutoSelfUpdatePlan::Check {
                init_marker,
                record_heal_ms,
                should_self_update,
            } => {
                if let Some((marker, now_ms)) = init_marker {
                    self.db
                        .write_tx(|tx| tx.put_account_meta(&marker, &now_ms.to_string(), now_ms))?;
                }
                if should_self_update {
                    self.self_update(cid)?;
                    if let Some(heal_ms) = record_heal_ms {
                        self.db.write_tx(|tx| {
                            tx.put_account_meta(
                                &channel_scaling::channel_tree_heal_last_ms_key(cid),
                                &heal_ms.to_string(),
                                heal_ms,
                            )?;
                            tx.put_account_meta(
                                &channel_scaling::channel_last_commit_ct_key(cid),
                                "0",
                                heal_ms,
                            )
                        })?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Verify a generic control entry's I13 receipt against its signed request and post-entry
    /// coordinate. This runs before every transition effect, returning the verified receipt
    /// envelope so callers can enqueue an encrypted `ControlSeqMarker` (`P2-6`) atomically
    /// when committing the transition.
    pub(super) fn verify_control_entry_receipt(
        &self,
        sequencer_did: &str,
        cid: &str,
        entry: &Value,
        entry_seq: i64,
        verified_body: &Value,
        request_digest: &[u8; 32],
    ) -> Result<Option<chat_wire::VerifiedControlSeqReceipt>, MLSError> {
        let receipt = entry
            .get("sequencerReceipt")
            .filter(|value| value.is_object())
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: control entry at seq {entry_seq} missing sequencerReceipt"
                ))
            })?;
        let entry_id = entry
            .get("entryId")
            .and_then(Value::as_str)
            .ok_or_else(|| MLSError::Cryptography("control entry missing entryId".into()))?;
        let kid = chat_wire::sequencer_receipt_kid(sequencer_did, receipt)?;
        let key = self
            .resolve_sequencer_receipt_key(sequencer_did, kid)?
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: unable to resolve `{sequencer_did}` receipt method {kid}"
                ))
            })?;
        let is_redemption = verified_body.get("$type").and_then(Value::as_str)
            == Some("blue.catbird.chat.defs#inviteLinkRedemptionBody");
        let (commitment, fallback_coordinate) = if is_redemption {
            let next_coord = entry.get("next").ok_or_else(|| {
                MLSError::Cryptography(
                    "I13: inviteLinkRedemptionEntry missing next coordinates".into(),
                )
            })?;
            let commitment =
                crate::client::invite_link::compute_invite_redeem_commitment_from_coordinate(
                    request_digest,
                    next_coord,
                )?;
            (commitment, Some(next_coord.clone()))
        } else {
            (*request_digest, self.local_coordinates(cid)?)
        };
        let stored_receipt = verify_control_entry_receipt_with_key_stored(
            sequencer_did,
            cid,
            entry_id,
            entry_seq,
            receipt,
            verified_body,
            &commitment,
            &key,
            fallback_coordinate.as_ref(),
        )?;
        let marker =
            chat_wire::canonical_control_entry_kind(entry, verified_body).and_then(|entry_kind| {
                (stored_receipt.seq >= 1).then(|| chat_wire::VerifiedControlSeqReceipt {
                    seq: stored_receipt.seq,
                    entry_kind: entry_kind.to_owned(),
                    generation: stored_receipt.generation,
                    epoch: stored_receipt.epoch,
                    stored_receipt,
                })
            });
        Ok(marker)
    }
    /// A valid current leaf signature over a different prior at our current epoch proves a fork,
    /// but durable evidence is written only after `authenticate` verifies this entry's exact I13
    /// receipt, sender and archive commitment. The application receipt does not currently sign the
    /// signed-request digest or prior hash/tag; this check deliberately does not claim otherwise.
    fn verify_application_prior_or_flag_fork(
        &self,
        cid: &str,
        entry_seq: i64,
        body: &Value,
        authenticate: impl FnOnce() -> Result<(), MLSError>,
    ) -> Result<(), MLSError> {
        let Some(local) = self.local_coordinates(cid)? else {
            return Ok(());
        };
        let prior = chat_wire::canonicalize_wire_coordinate(&body["prior"], Some(cid))?;
        let local_epoch = local["epoch"]
            .as_i64()
            .ok_or_else(|| MLSError::Internal("local coordinate missing epoch".into()))?;
        let prior_epoch = prior["epoch"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("application prior missing epoch".into()))?;
        if prior_epoch < local_epoch {
            // An own Commit answer can put MLS ahead of its still-unread application prefix.
            return Ok(());
        }
        if prior_epoch > local_epoch || prior["generation"] != local["generation"] {
            return Err(MLSError::Cryptography(format!(
                "WrongEpoch: signed application prior is generation {}, epoch {}, local is generation {}, epoch {}",
                prior["generation"], prior_epoch, local["generation"], local_epoch
            )));
        }
        let prior_hash = chat_wire::json_bytes(&prior["groupContextHash"])?;
        let local_hash = chat_wire::json_bytes(&local["groupContextHash"])?;
        let prior_tag = chat_wire::json_bytes(&prior["confirmationTag"])?;
        let local_tag = chat_wire::json_bytes(&local["confirmationTag"])?;
        if prior_hash == local_hash && prior_tag == local_tag {
            return Ok(());
        }
        authenticate()?;
        let generation = local["generation"].as_i64().unwrap_or_default();
        let evidence = json!({
            "entrySeq": entry_seq,
            "generation": generation,
            "epoch": local_epoch,
            "localGroupContextHash": local["groupContextHash"],
            "localConfirmationTag": local["confirmationTag"],
            "signedPrior": prior,
        });
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::fork_detected_key(cid),
                &evidence.to_string(),
                now_ms,
            )
        })?;
        Err(MLSError::ForkDetected {
            conversation_id: cid.to_owned(),
            generation,
            epoch: local_epoch,
        })
    }

    /// Applies `convo`'s ordered entries past its cursor ([`Self::apply_conversation_entries`]).
    /// An entry that does not verify or apply stops the pass with its error after the applied
    /// prefix is finished as any pass is ([`Self::finish_entry_pass`]): the cursor and the
    /// acknowledgement both stay just below that entry.
    pub(crate) fn sync_conversation_entries(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
    ) -> Result<u32, MLSError> {
        self.sync_conversation_entries_with_state(canonical_dev_id, signer, convo)
            .map(|(applied, _)| applied)
    }

    pub(crate) fn sync_conversation_entries_with_state(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
    ) -> Result<(u32, Option<Value>), MLSError> {
        self.sync_conversation_entries_prefetched(canonical_dev_id, signer, convo, None)
    }

    /// [`Self::sync_conversation_entries_with_state`], starting from a first entry page read
    /// ahead by [`Self::prefetch_entry_pages`] when it is for exactly this pass's position.
    pub(crate) fn sync_conversation_entries_prefetched(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
        prefetched: Option<PrefetchedEntryPage>,
    ) -> Result<(u32, Option<Value>), MLSError> {
        self.sync_conversation_entries_with_outcome(canonical_dev_id, signer, convo, prefetched)
            .map(|(applied, state, _)| (applied, state))
    }

    fn sync_conversation_entries_with_outcome(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
        prefetched: Option<PrefetchedEntryPage>,
    ) -> Result<(u32, Option<Value>, bool), MLSError> {
        // P0-2: Always enforce the pinned `(conversation_id, generation)` coordinator during sync.
        let mut convo = convo.clone();
        convo.sequencer_did = self.db.read_tx(|tx| {
            tx.effective_conversation_sequencer(
                &convo.conversation_id,
                convo.generation,
                &convo.sequencer_did,
            )
        })?;
        let convo = &mut convo;
        let mut pass = EntryPass {
            max_seq: convo.last_seq,
            ..EntryPass::default()
        };
        let mut fetched_entries = Vec::new();
        let mut latest_state: Option<Value> = None;
        let outcome = self.apply_conversation_entries_with_state(
            canonical_dev_id,
            signer,
            convo,
            &mut pass,
            &mut fetched_entries,
            &mut latest_state,
            prefetched,
        );
        if outcome.is_err() {
            // Membership loss or pruning may make the contiguous prefix unavailable. A deletion
            // carries its own sequencer, device and historical authority evidence. Apply that
            // bounded effect independently, without consuming a missing entry or issuing an ACK.
            let mut deletions: Vec<_> = fetched_entries
                .iter()
                .filter(|entry| {
                    entry["$type"].as_str()
                        == Some(crate::chat_v2::wire::ACCOUNT_DELETED_ENTRY_KIND)
                        && entry["seq"].as_i64().is_some_and(|seq| seq > pass.max_seq)
                })
                .collect();
            deletions.sort_by_key(|entry| entry["seq"].as_i64());
            for entry in deletions {
                if let Err(error) = self.apply_live_account_deletion(convo, entry) {
                    tracing::warn!(cid = %convo.conversation_id, %error, "could not verify or apply independently received account deletion");
                }
            }
        } else if let Some(ref mut snapshot) = latest_state {
            if let Some(first_cursor_val) = snapshot
                .get("deletionsCursor")
                .filter(|v| !v.is_null())
                .cloned()
            {
                let mut all_deletions = snapshot
                    .get_mut("accountDeletions")
                    .and_then(Value::as_array_mut)
                    .map(std::mem::take)
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "WP-2 conversationState missing accountDeletions for deletionsCursor"
                                .into(),
                        )
                    })?;
                if all_deletions.len() > 100 {
                    return Err(MLSError::Cryptography(
                        "oversized deletion inventory page".into(),
                    ));
                }
                let mut last = 0i64;
                for entry in &all_deletions {
                    let seq = entry["seq"]
                        .as_i64()
                        .filter(|s| *s > last && *s <= crate::chat_v2::ids::MAX_SAFE_INTEGER)
                        .ok_or_else(|| {
                            MLSError::Cryptography("invalid deletion inventory order".into())
                        })?;
                    last = seq;
                }
                let mut after = first_cursor_val
                    .as_i64()
                    .filter(|c| *c == last && *c > 0)
                    .ok_or_else(|| {
                        MLSError::Cryptography("invalid deletion inventory cursor".into())
                    })?;
                let mut drained = false;
                for _ in 0..1024 {
                    let after_s = after.to_string();
                    let mut state_page = self.query_signed_chat_ds(
                        "blue.catbird.chat.getConversationState",
                        &[
                            ("actorDeviceId", canonical_dev_id),
                            ("conversationId", &convo.conversation_id),
                            ("deletionsAfter", after_s.as_str()),
                        ],
                        canonical_dev_id,
                        signer,
                    )?;
                    let page = state_page["accountDeletions"]
                        .as_array_mut()
                        .ok_or_else(|| {
                            MLSError::Cryptography("missing deletion inventory page".into())
                        })?;
                    if page.len() > 100 {
                        return Err(MLSError::Cryptography(
                            "oversized deletion inventory page".into(),
                        ));
                    }
                    let mut page_last = after;
                    for entry in page.iter() {
                        let seq = entry["seq"]
                            .as_i64()
                            .filter(|s| {
                                *s > page_last && *s <= crate::chat_v2::ids::MAX_SAFE_INTEGER
                            })
                            .ok_or_else(|| {
                                MLSError::Cryptography("invalid deletion inventory order".into())
                            })?;
                        page_last = seq;
                    }
                    all_deletions.append(page);
                    match state_page.get("deletionsCursor").filter(|v| !v.is_null()) {
                        None => {
                            drained = true;
                            break;
                        }
                        Some(cursor) if cursor.as_i64() == Some(page_last) && page_last > after => {
                            after = page_last;
                        }
                        _ => {
                            return Err(MLSError::Cryptography(
                                "invalid deletion inventory cursor".into(),
                            ));
                        }
                    }
                }
                if !drained {
                    return Err(MLSError::Cryptography(
                        "deletion inventory pagination budget exhausted".into(),
                    ));
                }
                if let Some(obj) = snapshot.as_object_mut() {
                    obj.remove("deletionsCursor");
                    obj.insert("accountDeletions".to_string(), Value::Array(all_deletions));
                }
            }
            if let Some(deletions) = snapshot
                .get("accountDeletions")
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty())
            {
                let mut sorted_del: Vec<&Value> = deletions.iter().collect();
                sorted_del.sort_by_key(|entry| entry["seq"].as_i64());
                for entry in sorted_del {
                    if entry["seq"].as_i64().is_some_and(|seq| seq > pass.max_seq) {
                        if let Err(error) = self.apply_live_account_deletion(convo, entry) {
                            tracing::warn!(cid = %convo.conversation_id, %error, "could not verify or apply WP-2 snapshot account deletion");
                        }
                    }
                }
            }
        }
        let finished = self.finish_entry_pass(&convo.conversation_id, &pass);
        outcome.and(finished)?;

        // Only a completely successful foreground pass may retire the NSE's reason marker.
        // A missing/invalid receipt leaves both the cursor and marker below the control.
        let has_deferred_marker = self.db.read_tx(|tx| {
            Ok(tx
                .get_pending_op(NSE_DEFERRED_CONTROL_OP, &convo.conversation_id)?
                .is_some())
        })?;
        if has_deferred_marker {
            self.db.write_tx(|tx| {
                let Some(raw_seq) =
                    tx.get_pending_op(NSE_DEFERRED_CONTROL_OP, &convo.conversation_id)?
                else {
                    return Ok(());
                };
                let deferred_seq = raw_seq.parse::<i64>().map_err(|error| {
                    MLSError::InvalidState(format!(
                        "invalid NSE deferred-control marker for {}: {error}",
                        convo.conversation_id
                    ))
                })?;
                if deferred_seq < 1 {
                    return Err(MLSError::InvalidState(format!(
                        "invalid NSE deferred-control seq {deferred_seq} for {}",
                        convo.conversation_id
                    )));
                }
                if pass.max_seq >= deferred_seq {
                    tx.delete_pending_op(NSE_DEFERRED_CONTROL_OP, &convo.conversation_id)?;
                }
                Ok(())
            })?;
        }
        Ok((pass.applied, latest_state, pass.not_found_on_server))
    }

    /// The end of an entry pass, over the entries it applied: the accepted opening's archive, the
    /// kick rescue, and the acknowledgement up to the last applied entry. Nothing is acknowledged
    /// once the pass ended this device's access: removed, closed, or retired by a reset.
    fn finish_entry_pass(&self, cid: &str, pass: &EntryPass) -> Result<(), MLSError> {
        let ended = pass.was_closed || pass.was_retired;
        if pass.saw_c33_accept && !ended {
            match self.archive_accepted_opening_messages(cid) {
                Ok(()) => {}
                Err(MLSError::OperationNotSupported { reason }) => {
                    tracing::warn!(
                        conversation_id = cid,
                        %reason,
                        "skipping C33 opening archive: encrypted backup unsupported on this account"
                    );
                }
                Err(err) => return Err(err),
            }
            self.notify_change(PlatformChangeEvent::RequestsUpdated);
        }
        if pass.was_kicked && !ended {
            match self.rescue_conversation_on_kick(cid) {
                Ok(_) => {}
                Err(MLSError::OperationNotSupported { reason }) => {
                    tracing::warn!(
                        conversation_id = cid,
                        %reason,
                        "skipping kick archive rescue: encrypted backup unsupported on this account"
                    );
                }
                Err(err) => return Err(err),
            }
        }
        if pass.max_seq >= 1 && pass.applied > 0 && !pass.was_kicked && !ended {
            match self.acknowledge_entries_up_to(cid, pass.max_seq) {
                Ok(()) => {}
                Err(MLSError::InvalidState(code)) if code == "ConversationNotFound" => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn apply_live_account_deletion(
        &self,
        convo: &ConversationRow,
        entry: &Value,
    ) -> Result<(), MLSError> {
        let cid = &convo.conversation_id;
        let decision = self.authorize_account_deletion(cid, &convo.sequencer_did, entry)?;
        if matches!(
            &decision,
            live_integrity::AccountDeletionDecision::Unverified {
                reason:
                    crate::client::deletion_authority::UnverifiedDeletionReason::SequencerUnverified,
                ..
            }
        ) {
            return Err(MLSError::Cryptography(
                "I13: account deletion authority does not verify".into(),
            ));
        }
        self.apply_account_deletion_decision(cid, entry, &decision)?;
        if let live_integrity::AccountDeletionDecision::Unverified { reason, .. } = decision {
            if !matches!(
                reason,
                crate::client::deletion_authority::UnverifiedDeletionReason::OtherConversation
                    | crate::client::deletion_authority::UnverifiedDeletionReason::Replayed
            ) {
                tracing::warn!(
                    cid,
                    seq = entry["seq"].as_i64(),
                    ?reason,
                    "account deletion remains unverified; sync will retry at this entry"
                );
                return Err(MLSError::InvalidState("AccountDeletionUnverified".into()));
            }
        }
        Ok(())
    }

    /// Every entry of `convo` past its cursor, in seq order, each verified before any effect and
    /// recorded in `pass` as it applies. Returns at the first that does not verify or apply.
    #[cfg(test)]
    fn apply_conversation_entries(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
        pass: &mut EntryPass,
        sorted_entries: &mut Vec<Value>,
    ) -> Result<(), MLSError> {
        let mut latest_state = None;
        let mut convo = convo.clone();
        self.apply_conversation_entries_with_state(
            canonical_dev_id,
            signer,
            &mut convo,
            pass,
            sorted_entries,
            &mut latest_state,
            None,
        )
    }

    /// Where `convo`'s entry pass starts: its pending archive receipts (which hold the cursor
    /// just below the first of them), the `afterSeq` cursor, and the `deletionsAfter` cursor.
    #[allow(clippy::type_complexity)]
    pub(crate) fn entry_sync_position(
        &self,
        convo: &ConversationRow,
    ) -> Result<(BTreeMap<i64, (String, Option<String>)>, i64, String), MLSError> {
        let cid = convo.conversation_id.as_str();
        let mut cursor_seq = convo.last_seq.max(0);
        let (pending_receipts, deletions_after): (BTreeMap<i64, (String, Option<String>)>, i64) =
            self.db.read_tx(|tx| {
                let mut stmt = tx
                    .conn()
                    .prepare_cached(
                        "SELECT op_key, json_extract(payload_json, '$.seq'), \
                            json_extract(payload_json, '$.entry_id') FROM pending_ops \
                     WHERE op_kind = ?1 AND json_extract(payload_json, '$.conversation_id') = ?2",
                    )
                    .map_err(|e| map_rusqlite_err("pending archive receipts.prepare", &e))?;
                let rows = stmt
                    .query_map(rusqlite::params![NATIVE_ARCHIVE_RECEIPT_OP, cid], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    })
                    .map_err(|e| map_rusqlite_err("pending archive receipts.query", &e))?;
                let mut pending = BTreeMap::new();
                for row in rows {
                    let (message_id, seq, entry_id) =
                        row.map_err(|e| map_rusqlite_err("pending archive receipts.row", &e))?;
                    if seq < 1 || pending.insert(seq, (message_id, entry_id)).is_some() {
                        return Err(MLSError::Cryptography(
                            "ambiguous pending archive receipt sequence".into(),
                        ));
                    }
                }
                let del_prefix = format!("native.account_deleted:{cid}:");
                let del_upper = format!("native.account_deleted:{cid};");
                let mut del_stmt = tx
                    .conn()
                    .prepare_cached(
                        "SELECT value_bytes FROM labyrinth_state \
                         WHERE state_key >= ?1 AND state_key < ?2;",
                    )
                    .map_err(|e| map_rusqlite_err("account_deleted cursor.prepare", &e))?;
                let del_rows = del_stmt
                    .query_map(rusqlite::params![del_prefix, del_upper], |row| {
                        row.get::<_, Vec<u8>>(0)
                    })
                    .map_err(|e| map_rusqlite_err("account_deleted cursor.query", &e))?;
                let mut max_del_seq = 0i64;
                for raw in del_rows {
                    let bytes =
                        raw.map_err(|e| map_rusqlite_err("account_deleted cursor.row", &e))?;
                    if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                        if let Some(s) = val
                            .as_i64()
                            .or_else(|| val.get("seq").and_then(Value::as_i64))
                            .filter(|s| *s >= 1)
                        {
                            max_del_seq = max_del_seq.max(s);
                        }
                    }
                }
                Ok((pending, max_del_seq))
            })?;
        let deletions_after_str = deletions_after.max(0).to_string();
        if let Some((seq, _)) = pending_receipts.first_key_value() {
            cursor_seq = cursor_seq.min(seq.saturating_sub(1));
        }
        Ok((pending_receipts, cursor_seq, deletions_after_str))
    }

    fn apply_conversation_entries_with_state(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &mut ConversationRow,
        pass: &mut EntryPass,
        sorted_entries: &mut Vec<Value>,
        latest_state: &mut Option<Value>,
        prefetched: Option<PrefetchedEntryPage>,
    ) -> Result<(), MLSError> {
        let mut directories = PassDirectories::default();
        let outcome = self.apply_conversation_entries_reusing_directories(
            canonical_dev_id,
            signer,
            convo,
            pass,
            sorted_entries,
            latest_state,
            prefetched,
            &mut directories,
        );
        let Err(error) = outcome else {
            return self.record_entry_pass(&convo.conversation_id, pass, None);
        };
        // The entry that failed may have been checked against a directory proven up to a
        // minute ago. Forget those, so the retry proves each account afresh.
        for did in &directories.reused {
            self.forget_verified_device_directory(did);
        }
        let (error, stalled) = directories.stopped(sorted_entries, error);
        if let Err(record) = self.record_entry_pass(&convo.conversation_id, pass, stalled) {
            tracing::warn!(cid = %convo.conversation_id, %record, "could not record the stopped entry pass");
        }
        Err(error)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_conversation_entries_reusing_directories(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &mut ConversationRow,
        pass: &mut EntryPass,
        sorted_entries: &mut Vec<Value>,
        latest_state: &mut Option<Value>,
        mut prefetched: Option<PrefetchedEntryPage>,
        directories: &mut PassDirectories,
    ) -> Result<(), MLSError> {
        let cid_owned = convo.conversation_id.clone();
        let cid = cid_owned.as_str();
        if self.is_conversation_closed(cid)? {
            return Ok(());
        }
        if uuid::Uuid::parse_str(cid)
            .ok()
            .filter(|u| u.get_version_num() == 4)
            .is_none()
        {
            return Ok(());
        }

        let (pending_receipts, mut cursor_seq, deletions_after_str) =
            self.entry_sync_position(convo)?;
        let mut request_inline_state = true;
        let mut pagination =
            crate::orchestrator::pagination::PaginationGuard::for_messages("live entry sync");
        loop {
            let after_seq_str = cursor_seq.to_string();
            let query_params = [
                ("actorDeviceId", canonical_dev_id),
                ("afterSeq", after_seq_str.as_str()),
                ("conversationId", cid),
                ("limit", "100"),
                ("deletionsAfter", deletions_after_str.as_str()),
                ("includeState", "true"),
            ];
            let params = if request_inline_state {
                &query_params[..]
            } else {
                &query_params[..4]
            };
            let read_ahead = prefetched.take().filter(|page| {
                request_inline_state
                    && page.after_seq == cursor_seq
                    && page.deletions_after == deletions_after_str
            });
            let answer = match read_ahead {
                Some(page) => page.response,
                None => self.try_signed_chat_query(
                    "blue.catbird.chat.getEntries",
                    params,
                    canonical_dev_id,
                    signer,
                ),
            };
            let mut resp = match answer {
                Ok(Some(resp)) => {
                    self.clear_conversation_server_missing(cid)?;
                    resp
                }
                Ok(None) if request_inline_state => {
                    // The previous service rejects unknown query fields before reading entries.
                    // Rebuild the read proof for the minimal URL at the same position.
                    request_inline_state = false;
                    continue;
                }
                Ok(None) => return Err(MLSError::InvalidState("InvalidRequest".into())),
                Err(MLSError::InvalidState(code)) if code == "ConversationNotFound" => {
                    if sorted_entries.is_empty() {
                        pass.not_found_on_server = true;
                        break;
                    }
                    return Err(MLSError::Cryptography(
                        "conversation disappeared during entry pagination".into(),
                    ));
                }
                Err(err) => return Err(err),
            };
            if let Some(snapshot) = resp
                .as_object_mut()
                .and_then(|object| object.remove("conversationState"))
                .filter(Value::is_object)
            {
                *latest_state = Some(snapshot);
            }
            let page_entries = resp
                .as_object_mut()
                .and_then(|object| object.remove("entries"))
                .ok_or_else(|| MLSError::Cryptography("entry page is missing entries".into()))?;
            let Value::Array(page_entries) = page_entries else {
                return Err(MLSError::Cryptography(
                    "entry page has malformed entries".into(),
                ));
            };
            if page_entries.len() > 100 {
                return Err(MLSError::Cryptography(
                    "entry page exceeds the requested limit".into(),
                ));
            }
            if page_entries.is_empty() {
                pagination
                    .observe_page(0, None)
                    .map_err(|error| MLSError::Cryptography(error.to_string()))?;
                break;
            }
            let mut page_max_seq = cursor_seq;
            for entry in &page_entries {
                let seq = entry.get("seq").and_then(Value::as_i64).ok_or_else(|| {
                    MLSError::Cryptography("entry page contains an invalid sequence".into())
                })?;
                if seq <= cursor_seq {
                    return Err(MLSError::Cryptography(
                        "entry pagination made no sequence progress".into(),
                    ));
                }
                page_max_seq = page_max_seq.max(seq);
            }
            let has_more = page_entries.len() == 100;
            let next_cursor = has_more.then(|| page_max_seq.to_string());
            pagination
                .observe_page(page_entries.len(), next_cursor.as_deref())
                .map_err(|error| MLSError::Cryptography(error.to_string()))?;
            sorted_entries.extend(page_entries);
            if !has_more {
                break;
            }
            cursor_seq = page_max_seq;
        }
        if !request_inline_state && !pass.not_found_on_server {
            *latest_state = match self.query_signed_chat_ds(
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("conversationId", cid),
                    ("deletionsAfter", &deletions_after_str),
                ],
                canonical_dev_id,
                signer,
            ) {
                Ok(state) => Some(state),
                // Entry history and current state have separate entitlements.
                Err(MLSError::InvalidState(code))
                    if matches!(
                        code.as_str(),
                        "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                    ) =>
                {
                    None
                }
                Err(error) => return Err(error),
            };
        }
        if sorted_entries.is_empty() {
            return Ok(());
        }

        sorted_entries.sort_by_key(|e| e.get("seq").and_then(|s| s.as_i64()).unwrap_or(0));

        let mut expected_next_seq = convo
            .last_seq
            .max(0)
            .checked_add(1)
            .ok_or_else(|| MLSError::Cryptography("conversation sequence exhausted".into()))?;

        // Pre-fetch PDS `blue.catbird.chat.device` keys (`I4`) for all DIDs referenced in batch
        // plus all current local `MlsGroup` members.
        let mut candidate_dids = BTreeMap::new();
        let deleting_dids: BTreeSet<String> = sorted_entries
            .iter()
            .filter(|entry| {
                entry.get("$type").and_then(Value::as_str)
                    == Some(crate::chat_v2::wire::ACCOUNT_DELETED_ENTRY_KIND)
            })
            .filter_map(|entry| entry["deletedDid"].as_str().map(str::to_owned))
            .collect();
        for entry in sorted_entries.iter() {
            chat_wire::collect_dids_from_json(entry, &mut candidate_dids);
        }
        let all_unpruned_app_entries = sorted_entries.iter().all(|entry| {
            let label = entry.get("$type").and_then(Value::as_str);
            let signed_req = entry.get("signedRequest").unwrap_or(entry);
            let body = signed_req.get("body").unwrap_or(signed_req);
            let body_type = body.get("$type").and_then(Value::as_str).unwrap_or("");
            let is_app = label.map_or(
                body_type == SignedMutationKind::ApplicationSend.type_id(),
                |lbl| lbl == crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
            );
            is_app && entry.get("payloadPruned").and_then(Value::as_bool) != Some(true)
        });
        let is_channel_entry_sync = self
            .db
            .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{cid}")))?
            .as_deref()
            == Some("channel");
        if !all_unpruned_app_entries && !is_channel_entry_sync {
            let existing_member_dids: Vec<String> = self.db.read_tx(|tx| {
                Ok(self
                    .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                    .map(|r| r.active_dids)
                    .unwrap_or_default())
            })?;
            for d in existing_member_dids {
                candidate_dids.insert(d, ());
            }
        }
        let mut auth_keys_by_did: BTreeMap<String, Vec<AuthorizedPeerDeviceKey>> = BTreeMap::new();
        // Each DID's directory read is independent, so they run concurrently; no transaction is
        // open here (`I6`). Results are taken in DID order, as the serial loop took them.
        //
        // A directory verified within the reuse window is taken as it is, provided it lists
        // every device these entries name. A device it cannot name in advance (one a Commit
        // adds) fails this pass; the caller then forgets the reused directories and the
        // retry proves them afresh.
        let candidate_list = candidate_dids.keys().collect::<Vec<_>>();
        let mut device_hints = BTreeMap::new();
        for entry in sorted_entries.iter() {
            chat_wire::collect_device_hints_from_json(entry, &mut device_hints);
        }
        let fetched_keys = prefetch::bounded_parallel_map(
            &candidate_list,
            prefetch::READ_AHEAD_CONCURRENCY,
            |did| {
                let devices: Vec<&str> = device_hints
                    .get(did.as_str())
                    .into_iter()
                    .flatten()
                    .map(String::as_str)
                    .collect();
                self.authorized_pds_device_keys_within_window(did, &devices)
            },
        );
        for (did, fetched) in candidate_list.into_iter().zip(fetched_keys) {
            // Deletion can arrive after the actor's PDS repository is gone. Its actorWrite
            // verifies through the self-contained keyProof below; a prior application entry
            // still has to prove its own sender key and will fail without one.
            let keys = match fetched {
                Ok((keys, reused)) => {
                    if reused {
                        directories.reused.insert(did.clone());
                    }
                    keys
                }
                Err(error) if deleting_dids.contains(did) => {
                    tracing::warn!(%did, %error, "deleted account PDS keys unavailable; verifying deletion keyProof");
                    Vec::new()
                }
                // A member whose account is deleted, deactivated or unreachable keeps its leaves
                // until a Commit removes them. Without its directory none of its keys is
                // authorized, so an entry that needs one stops the pass with this failure;
                // the entries of everyone else, that Commit included, still apply.
                Err(error) => {
                    tracing::warn!(%did, %error, "device directory unavailable; continuing without its keys");
                    directories.unavailable.insert(did.clone(), error);
                    Vec::new()
                }
            };
            auth_keys_by_did.insert(did.clone(), keys);
        }
        // Read after the directories above, whose verification retains these.
        let retired_keys = self.retired_device_keys(auth_keys_by_did.keys().map(String::as_str))?;
        let flat_auth_keys: Vec<AuthorizedPeerDeviceKey> = auth_keys_by_did
            .values()
            .flat_map(|v| v.iter().cloned())
            .collect();

        const DIRECT_REQUEST_ENTRY: &str = "blue.catbird.chat.defs#directRequestEntry";
        const DIRECT_REQUEST_ACCEPTANCE_ENTRY: &str =
            "blue.catbird.chat.defs#directRequestAcceptanceEntry";
        const DIRECT_REQUEST_ACCEPTANCE_BODY: &str =
            "blue.catbird.chat.defs#directRequestAcceptanceBody";
        let mut batch_skip_until = 0usize;
        let mut retired_by_migration = false;
        for (index, entry) in sorted_entries.iter().enumerate() {
            if index < batch_skip_until {
                continue;
            }
            directories.current_entry = Some(index);
            let entry_seq = entry
                .get("seq")
                .and_then(|v| v.as_i64())
                .filter(|seq| *seq >= 1)
                .ok_or_else(|| {
                    MLSError::Cryptography("conversation entry missing a positive seq".into())
                })?;
            let label = entry.get("$type").and_then(Value::as_str);
            let signed_req = entry.get("signedRequest").unwrap_or(entry);
            let body = signed_req.get("body").unwrap_or(signed_req);
            let body_type = body.get("$type").and_then(|v| v.as_str()).unwrap_or("");
            if retired_by_migration {
                let is_competing_migration = body_type
                    == SignedMutationKind::ResetActivation.type_id()
                    && (body.get("newSequencerDid").is_some()
                        || body.get("newSequencerTerm").is_some());
                if !is_competing_migration {
                    break;
                }
            }
            let now_ms = self.hooks.now_ms();
            // The exact `$type` label classifies an entry; an unlabelled one, its signed body.
            let is_application = label.map_or(
                body_type == SignedMutationKind::ApplicationSend.type_id(),
                |label| label == crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
            );
            if entry_seq > convo.last_seq && entry_seq == expected_next_seq && is_application {
                let batch_applied = self.try_apply_inbound_application_batch(
                    cid,
                    canonical_dev_id,
                    &convo.sequencer_did,
                    &sorted_entries[index..],
                    expected_next_seq,
                    |seq| pending_receipts.contains_key(&seq),
                    &flat_auth_keys,
                )?;
                if batch_applied > 0 {
                    let last_applied_seq = expected_next_seq
                        .checked_add((batch_applied as i64) - 1)
                        .ok_or_else(|| {
                            MLSError::Cryptography("conversation sequence exhausted".into())
                        })?;
                    expected_next_seq = last_applied_seq.checked_add(1).ok_or_else(|| {
                        MLSError::Cryptography("conversation sequence exhausted".into())
                    })?;
                    pass.max_seq = pass.max_seq.max(last_applied_seq);
                    pass.applied = pass.applied.saturating_add(batch_applied as u32);
                    batch_skip_until = index + batch_applied;
                    self.notify_change(PlatformChangeEvent::MessagesUpdated {
                        conversation_id: cid.to_string(),
                    });
                    continue;
                }
            }
            if entry_seq <= convo.last_seq {
                #[cfg(feature = "sim")]
                let sim_replay = self.sim_reopened
                    && crate::planted::is_planted_bug_active(
                        crate::planted::PlantedBug::P12SkipMessageIdDedupeAfterCrashRestart,
                    );
                #[cfg(not(feature = "sim"))]
                let sim_replay = false;
                if !is_application || (!pending_receipts.contains_key(&entry_seq) && !sim_replay) {
                    // Entries already at or below the durable cursor have already been applied;
                    // only a pending NSE archive receipt (or sim P12) re-inspects an application entry.
                    continue;
                }
            } else {
                if entry_seq != expected_next_seq {
                    return Err(MLSError::Cryptography(format!(
                        "non-contiguous conversation sequence: expected {expected_next_seq}, received {entry_seq}"
                    )));
                }
                // An own message the sequencer already receipted at this seq must be this entry.
                let entry_message_id = is_application
                    .then(|| {
                        body.get("messageId")
                            .or_else(|| entry.get("messageId"))
                            .or_else(|| entry.get("entryId"))
                            .and_then(Value::as_str)
                    })
                    .flatten();
                let has_mismatch = self.db.read_tx(|tx| {
                    super::send_counter::has_own_receipt_mismatch_at_entry(
                        tx,
                        cid,
                        entry_seq,
                        entry_message_id,
                    )
                })?;
                if has_mismatch {
                    self.db.write_tx(|tx| {
                        super::send_counter::check_own_receipt_at_entry(
                            tx,
                            cid,
                            entry_seq,
                            entry_message_id,
                            now_ms,
                        )
                    })?;
                }
                expected_next_seq = expected_next_seq.checked_add(1).ok_or_else(|| {
                    MLSError::Cryptography("conversation sequence exhausted".into())
                })?;
            }
            if pending_receipts.contains_key(&entry_seq) && !is_application {
                return Err(MLSError::Cryptography(
                    "pending archive receipt was replaced by a non-application entry".into(),
                ));
            }

            // A device removed since it signed this entry still vouches for it here.
            let flat_auth_keys = retired_keys.with(entry, &flat_auth_keys);
            let auth_keys_by_did = retired_keys.with_by_did(entry, &auth_keys_by_did);

            // Every entry below verifies before any effect. One that does not stops this
            // conversation's sync with the cursor below it: no later entry carries it past.
            if label == Some(crate::chat_v2::wire::ACCOUNT_DELETED_ENTRY_KIND) {
                // A deletion takes effect only under its deleting device's own signature. Keep
                // any unverified entry as evidence, then leave the cursor below it so later
                // messages cannot make an unresolved deletion silently permanent.
                self.apply_live_account_deletion(convo, entry)?;
                let now_ms = self.hooks.now_ms();
                self.db.write_tx(|tx| {
                    if let Some(mut c) = tx.get_conversation(cid)? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        tx.upsert_conversation(&c)?;
                    }
                    Ok(())
                })?;
                pass.applied = pass.applied.saturating_add(1);
                pass.max_seq = pass.max_seq.max(entry_seq);
                continue;
            }
            if label == Some(DIRECT_REQUEST_ENTRY) {
                return Err(MLSError::Cryptography(
                    "C33 opening: only the checked import consumes it".into(),
                ));
            }
            if label == Some(DIRECT_REQUEST_ACCEPTANCE_ENTRY)
                || body_type == DIRECT_REQUEST_ACCEPTANCE_BODY
            {
                // Only a verified direct-request acceptance touches the request, its pending
                // acceptance and the staged opening.
                let (next_val, verified_ctrl) = self.verify_direct_request_acceptance_entry(
                    convo,
                    entry_seq,
                    entry,
                    &flat_auth_keys,
                    canonical_dev_id,
                    signer,
                )?;
                let next = serde_json::to_string(&next_val)?;
                self.db.write_tx(|tx| {
                    let mut reqs = tx.list_requests(None)?;
                    for r in &mut reqs {
                        if r.conversation_id == cid {
                            // The acceptance is sequenced; nothing remains to replay.
                            tx.delete_pending_op(
                                super::live_plane::DIRECT_REQUEST_ACCEPTANCE_OP,
                                &r.request_id,
                            )?;
                            r.consent = "accepted".to_string();
                            r.updated_at_ms = now_ms;
                            tx.upsert_request(r)?;
                        }
                    }
                    tx.put_account_meta(&format!("conversation_coords:{cid}"), &next, now_ms)?;
                    if let Some(did) = body["actorDid"].as_str() {
                        tx.put_account_meta(
                            &chat_wire::verified_participant_admission_key(cid, did),
                            "true",
                            now_ms,
                        )?;
                        if let (Some(dev_id), Some(key_id)) =
                            (body["actorDeviceId"].as_str(), body["keyId"].as_str())
                        {
                            tx.put_account_meta(
                                &chat_wire::verified_admitted_device_key(cid, did),
                                &format!("{dev_id}|{key_id}"),
                                now_ms,
                            )?;
                        }
                    }
                    if let Some(mut c) = tx.get_conversation(cid)? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        tx.upsert_conversation(&c)?;
                    }
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok(())
                })?;
                pass.saw_c33_accept = true;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            // Control kinds come from the signed body; a relabelled entry is refused. The actor
            // labels below only select the authority the body must then verify under.
            let kind = if is_application {
                None
            } else {
                Some(chat_wire::signed_entry_kind(entry)?)
            };
            let actor_did = body["actorDid"].as_str().unwrap_or_default();
            let actor_dev = body["actorDeviceId"].as_str().unwrap_or_default();
            let earlier = &sorted_entries[..index];

            if let Some(
                kind @ (SignedMutationKind::PolicyTransition
                | SignedMutationKind::MetadataTransition
                | SignedMutationKind::SetWorkspaceBinding
                | SignedMutationKind::ParticipantAcceptance
                | SignedMutationKind::ZeroLeafLeave),
            ) = kind
            {
                // Policy, metadata, and setWorkspaceBinding are signed by a current leaf; an acceptance or a zero-leaf
                // leave by a participant device. An acceptance's invitation always verifies, a
                // leave's whenever its DID holds no current leaf. Each steps `stateVersion` from
                // this device's current coordinate (`chat_wire::steps_from_local`; an own
                // transition its answer already recorded moves only the cursor): the verified
                // `next`, its participant effects on the verified roster
                // ([`apply_verified_roster_effects`]) and a metadata transition's verified
                // snapshot are all that is written. With a verified roster, a policy applies only
                // under an active admin by it (`chat_wire::require_active_admin`; mls-ds sequences
                // no other), so no member raises its own role. An acceptance never touches a
                // direct request.
                //
                // An acceptance or a removal ends its DID's pending invitation at this seq
                // (`chat_wire::invitation_closed_key`): an invitation is accepted once, and never
                // after its invitee's removal, so an acceptance of an invitation ended before is
                // refused. An acceptance whose invitation this device verified grants the
                // leaf-recovery authorization of its add request
                // ([`Self::fulfill_leaf_recovery`]); one whose invitation predates this
                // device's history grants nothing.
                let leaf_signed = matches!(
                    kind,
                    SignedMutationKind::PolicyTransition
                        | SignedMutationKind::MetadataTransition
                        | SignedMutationKind::SetWorkspaceBinding
                );
                let key = if leaf_signed {
                    self.participant_leaf_key(
                        cid,
                        signed_req,
                        &flat_auth_keys,
                        canonical_dev_id,
                        signer,
                    )?
                } else {
                    self.pds_device_key(actor_did, actor_dev, &auth_keys_by_did)?
                };
                let (verified, request_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, &key)?;
                let verified_ctrl = self.verify_control_entry_receipt(
                    &convo.sequencer_did,
                    cid,
                    entry,
                    entry_seq,
                    &verified,
                    &request_digest,
                )?;
                let is_acceptance = kind == SignedMutationKind::ParticipantAcceptance;
                let invitation_seq = if leaf_signed {
                    None
                } else {
                    self.require_participant(
                        canonical_dev_id,
                        signer,
                        cid,
                        &convo.sequencer_did,
                        actor_did,
                        is_acceptance.then(|| &verified["invitationProvenance"]),
                        entry_seq,
                        earlier,
                        &auth_keys_by_did,
                    )?
                };
                let next = chat_wire::verify_state_version_step(&verified, cid)?;
                let steps = chat_wire::steps_from_local(
                    &verified["prior"],
                    &next,
                    self.local_coordinates(cid)?.as_ref(),
                    actor_did == self.normalized_did && actor_dev == canonical_dev_id,
                    cid,
                )?;
                if kind == SignedMutationKind::PolicyTransition && steps {
                    let (kind_meta, roster_opt) = self.db.read_tx(|tx| {
                        Ok((
                            tx.get_account_meta(&format!("conversation_kind:{cid}"))?,
                            stored_roster(tx, cid)?,
                        ))
                    })?;
                    if let Some(roster) = roster_opt {
                        chat_wire::require_active_admin_or_channel_moderator(
                            Some(&roster),
                            kind_meta.as_deref(),
                            actor_did,
                            cid,
                        )?;
                        if chat_wire::active_roster_role(Some(&roster), actor_did)
                            == Some(crate::groups::lifecycle::MemberRole::Moderator)
                        {
                            // On `channel`, a moderator may ONLY submit `removeParticipant`
                            // targeting non-admin DIDs other than themselves (`#46`).
                            let changes = verified["participantChanges"]
                                .as_array()
                                .filter(|arr| !arr.is_empty())
                                .ok_or_else(|| MLSError::NotAuthorized {
                                    reason: format!(
                                        "ChannelModeratorPolicyForbidden: empty participantChanges in {cid}"
                                    ),
                                })?;
                            for change in changes {
                                let change_type = change["$type"].as_str().unwrap_or_default();
                                if change_type != "blue.catbird.chat.defs#removeParticipant" {
                                    return Err(MLSError::NotAuthorized {
                                        reason: format!(
                                            "ChannelModeratorPolicyForbidden: moderator {actor_did} cannot submit `{change_type}` in {cid}"
                                        ),
                                    });
                                }
                                let target_did = change["userDid"].as_str().unwrap_or_default();
                                if target_did == actor_did
                                    || chat_wire::active_roster_role(Some(&roster), target_did)
                                        == Some(crate::groups::lifecycle::MemberRole::Admin)
                                {
                                    return Err(MLSError::NotAuthorized {
                                        reason: format!(
                                            "ChannelModeratorCannotRemoveAdmin: moderator {actor_did} cannot remove `{target_did}` in {cid}"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
                if matches!(
                    kind,
                    SignedMutationKind::MetadataTransition
                        | SignedMutationKind::SetWorkspaceBinding
                ) && steps
                {
                    if let Some(roster) = self.db.read_tx(|tx| stored_roster(tx, cid))? {
                        chat_wire::require_active_admin(Some(&roster), actor_did, cid)?;
                    }
                }
                let set_binding_opt = if kind == SignedMutationKind::SetWorkspaceBinding && steps {
                    let raw_wb = verified.get("workspaceBinding").ok_or_else(|| {
                        MLSError::Cryptography(
                            "setWorkspaceBindingBody missing workspaceBinding".into(),
                        )
                    })?;
                    let parsed_wb: crate::metadata::WorkspaceBinding =
                        serde_json::from_value(raw_wb.clone()).map_err(|e| {
                            MLSError::Cryptography(format!(
                                "invalid setWorkspaceBindingBody.workspaceBinding: {e}"
                            ))
                        })?;
                    crate::metadata::validate_workspace_binding(&parsed_wb)?;
                    Some(parsed_wb)
                } else {
                    None
                };
                let authorization = match invitation_seq.filter(|_| is_acceptance) {
                    Some(invitation_seq) => {
                        let closed = self.db.read_tx(|tx| {
                            tx.get_account_meta(&chat_wire::invitation_closed_key(cid, actor_did))
                        })?;
                        if closed
                            .and_then(|seq| seq.parse::<i64>().ok())
                            .is_some_and(|closed| closed >= invitation_seq)
                        {
                            return Err(MLSError::Cryptography(
                                "invitation chain: the invitation is no longer pending".into(),
                            ));
                        }
                        Some(chat_wire::leaf_recovery_authorization(&verified, cid)?.to_string())
                    }
                    None => None,
                };
                let mut invitations_closed = chat_wire::removed_participants(kind, &verified);
                if is_acceptance {
                    invitations_closed.push(actor_did.to_owned());
                }
                let next = serde_json::to_string(&next)?;
                let is_metadata = kind == SignedMutationKind::MetadataTransition && steps;
                let snap_opt = verified.get("metadataSnapshot").filter(|_| is_metadata);
                self.db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok(());
                    };
                    if let Some(snap) = snap_opt {
                        self.evict_cached_group(&c.group_id);
                        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                        let provider = self.hooks.openmls_provider(storage);
                        if let Some(mut group) =
                            MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                        {
                            if let Some((m_epoch, m_ver, meta)) =
                                chat_wire::try_decrypt_group_metadata_snapshot(
                                    &mut group, &provider, snap,
                                )
                            {
                                let prior_binding = tx
                                    .get_group_metadata(cid)?
                                    .as_ref()
                                    .map(chat_wire::group_metadata_v1_from_row)
                                    .and_then(|prior| prior.workspace_binding);
                                let role_at_origin =
                                    chat_wire::metadata_snapshot_role_at_origin(snap)
                                        .unwrap_or_default();
                                crate::metadata::validate_workspace_binding_transition(
                                    prior_binding.as_ref(),
                                    meta.workspace_binding.as_ref(),
                                    role_at_origin,
                                )?;
                                super::archive_policy::accept_snapshot(
                                    tx,
                                    cid,
                                    entry_seq,
                                    &meta,
                                    super::archive_policy::SnapshotPolicyAuthority::AuthoredMetadataTransition,
                                    now_ms,
                                )?;
                                let meta_row = chat_wire::group_metadata_row_from_v1(
                                    cid, m_ver, m_epoch, &meta, now_ms,
                                )?;
                                c.title = meta_row.title.clone();
                                tx.upsert_group_metadata(&meta_row)?;
                                if let Some(ref binding) = meta.workspace_binding {
                                    record_post_policy_in_timeline(
                                        tx,
                                        cid,
                                        entry_seq,
                                        binding.post_policy,
                                        now_ms,
                                    )?;
                                }
                            }
                        }
                        if let Ok(snap_s) = serde_json::to_string(snap) {
                            tx.put_account_meta(
                                &format!("metadata_snapshot_json:{cid}"),
                                &snap_s,
                                now_ms,
                            )?;
                        }
                    }
                    if let Some(ref parsed_wb) = set_binding_opt {
                        let prior_binding = chat_wire::merge_stored_workspace_binding(
                            tx.get_account_meta(
                                &crate::workspaces::channel_workspace_binding_meta_key(cid),
                            )?,
                            tx.get_group_metadata(cid)?.as_ref(),
                        );
                        // The delivery service's body cannot express a rolling history window.
                        let next_binding = parsed_wb
                            .clone()
                            .with_rolling_days_from(prior_binding.as_ref());
                        crate::metadata::validate_workspace_binding_transition(
                            prior_binding.as_ref(),
                            Some(&next_binding),
                            "admin",
                        )?;
                        let wb_json = serde_json::to_string(&next_binding)?;
                        tx.put_account_meta(
                            &crate::workspaces::channel_workspace_binding_meta_key(cid),
                            &wb_json,
                            now_ms,
                        )?;
                        tx.put_account_meta(
                            &crate::workspaces::channel_od1c_enabled_meta_key(cid),
                            "true",
                            now_ms,
                        )?;
                        record_post_policy_in_timeline(
                            tx,
                            cid,
                            entry_seq,
                            parsed_wb.post_policy,
                            now_ms,
                        )?;
                    }
                    if steps {
                        tx.put_account_meta(&format!("conversation_coords:{cid}"), &next, now_ms)?;
                        apply_verified_roster_effects(tx, cid, kind, &verified, now_ms)?;
                        if let Some(updated_roster) = stored_roster(tx, cid)? {
                            let is_channel = tx
                                .get_account_meta(&format!("conversation_kind:{cid}"))?
                                .is_some_and(|k| k == "channel");
                            if is_channel
                                || tx
                                    .get_account_meta(&crate::workspaces::channel_role_timeline_key(
                                        cid,
                                    ))?
                                    .is_some()
                            {
                                record_roster_roles_in_timeline(
                                    tx,
                                    cid,
                                    entry_seq,
                                    &updated_roster,
                                    now_ms,
                                )?;
                            }
                        }
                        let removed_dids = chat_wire::removed_participants(kind, &verified);
                        if kind == SignedMutationKind::PolicyTransition {
                            record_invite_link_removals(tx, cid, &removed_dids, entry_seq, now_ms)?;
                            record_removed_dids_in_timeline(
                                tx,
                                cid,
                                entry_seq,
                                &removed_dids,
                                now_ms,
                            )?;
                        } else if kind == SignedMutationKind::ZeroLeafLeave {
                            purge_pending_join_adds_for_dids(tx, cid, &removed_dids, now_ms)?;
                            record_removed_dids_in_timeline(
                                tx,
                                cid,
                                entry_seq,
                                &removed_dids,
                                now_ms,
                            )?;
                        }
                    }
                    for did in &invitations_closed {
                        tx.put_account_meta(
                            &chat_wire::invitation_closed_key(cid, did),
                            &entry_seq.to_string(),
                            now_ms,
                        )?;
                    }
                    if is_acceptance {
                        let key = chat_wire::leaf_recovery_authorization_key(cid);
                        match &authorization {
                            Some(authorization) => {
                                tx.put_account_meta(&key, authorization, now_ms)?
                            }
                            None => tx.delete_account_meta(&key)?,
                        }
                    }
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok(())
                })?;
                if is_metadata {
                    self.notify_change(PlatformChangeEvent::GroupMetadataUpdated {
                        conversation_id: cid.to_string(),
                    });
                }
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            if let Some(
                kind
                @ (SignedMutationKind::InviteLinkCreate | SignedMutationKind::InviteLinkRevoke),
            ) = kind
            {
                let key = self.participant_leaf_key(
                    cid,
                    signed_req,
                    &flat_auth_keys,
                    canonical_dev_id,
                    signer,
                )?;
                let (verified, request_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, &key)?;
                if verified["conversationId"].as_str() != Some(cid) {
                    return Err(MLSError::Cryptography(
                        "invite link entry conversationId mismatch".into(),
                    ));
                }
                let verified_ctrl = self.verify_control_entry_receipt(
                    &convo.sequencer_did,
                    cid,
                    entry,
                    entry_seq,
                    &verified,
                    &request_digest,
                )?;
                let next = chat_wire::verify_state_version_step(&verified, cid)?;
                let next_str = serde_json::to_string(&next)?;
                self.db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok(());
                    };
                    if entry_seq <= c.last_seq {
                        return Ok(());
                    }
                    let steps = chat_wire::steps_from_local(
                        &verified["prior"],
                        &next,
                        stored_coordinate(tx, cid)?.as_ref(),
                        actor_did == self.normalized_did && actor_dev == canonical_dev_id,
                        cid,
                    )?;
                    if steps {
                        let roster = stored_roster(tx, cid)?;
                        let kind_meta = tx.get_account_meta(&format!("conversation_kind:{cid}"))?;
                        chat_wire::require_active_admin_or_channel_moderator(
                            roster.as_ref(),
                            kind_meta.as_deref(),
                            actor_did,
                            cid,
                        )?;
                        let mut table = stored_invite_links(tx, cid)?;
                        match kind {
                            SignedMutationKind::InviteLinkCreate => {
                                let link =
                                    super::invite_link::VerifiedActiveInviteLink::from_create_body(
                                        &verified,
                                        entry_seq.max(0) as u64,
                                    )?;
                                let replace_id =
                                    verified.get("replaceInviteLinkId").and_then(Value::as_str);
                                let received_at =
                                    super::invite_link::invite_entry_received_at(entry)?;
                                let invite_link_id = link.invite_link_id.clone();
                                table.apply_link_created_at(link, replace_id, Some(received_at))?;
                                if actor_did == self.normalized_did {
                                    let pending_key =
                                        super::invite_link::pending_invite_link_create_key(cid);
                                    if tx
                                        .get_account_meta(&pending_key)?
                                        .and_then(|raw| {
                                            serde_json::from_str::<
                                                super::invite_link::PendingInviteLinkCreate,
                                            >(&raw)
                                            .ok()
                                        })
                                        .is_some_and(|pending| {
                                            pending.invite_link_id == invite_link_id
                                        })
                                    {
                                        tx.delete_account_meta(&pending_key)?;
                                    }
                                    if tx
                                        .get_account_meta(
                                            &super::invite_link::local_invite_link_secret_key(
                                                &invite_link_id,
                                            ),
                                        )?
                                        .is_some()
                                    {
                                        super::live_invite_links::queue_invite_secret_upload(
                                            tx,
                                            &invite_link_id,
                                            now_ms,
                                        )?;
                                    }
                                    if let Some(old_id) = replace_id {
                                        super::live_invite_links::forget_local_invite_secret(
                                            tx, old_id,
                                        )?;
                                    }
                                }
                            }
                            SignedMutationKind::InviteLinkRevoke => {
                                let link_id =
                                    verified["inviteLinkId"].as_str().ok_or_else(|| {
                                        MLSError::Cryptography(
                                            "inviteLinkRevokeBody missing inviteLinkId".into(),
                                        )
                                    })?;
                                table.apply_link_revoked(link_id);
                                super::live_invite_links::forget_local_invite_secret(tx, link_id)?;
                            }
                            _ => unreachable!(),
                        }
                        store_invite_links(tx, cid, &table, now_ms)?;
                        tx.put_account_meta(
                            &format!("conversation_coords:{cid}"),
                            &next_str,
                            now_ms,
                        )?;
                    }
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok(())
                })?;
                self.notify_change(PlatformChangeEvent::InviteLinksUpdated {
                    conversation_id: cid.to_string(),
                });
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            if kind == Some(SignedMutationKind::InviteLinkRedemption) {
                let key = self.pds_device_key(actor_did, actor_dev, &auth_keys_by_did)?;
                let (verified, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    signed_req,
                    SignedMutationKind::InviteLinkRedemption,
                    &key,
                )?;
                let verified_ctrl = self.verify_control_entry_receipt(
                    &convo.sequencer_did,
                    cid,
                    entry,
                    entry_seq,
                    &verified,
                    &request_digest,
                )?;
                let entry_next = chat_wire::canonicalize_wire_coordinate(
                    entry.get("next").ok_or_else(|| {
                        MLSError::Cryptography(
                            "inviteLinkRedemptionEntry missing next coordinates".into(),
                        )
                    })?,
                    Some(cid),
                )?;
                let local_coords = self.local_coordinates(cid)?;
                let is_own = actor_did == self.normalized_did && actor_dev == canonical_dev_id;
                let steps = match local_coords.as_ref() {
                    Some(local) => {
                        let already_at_or_past = is_own
                            && (*local == entry_next
                                || (local["generation"] == entry_next["generation"]
                                    && local["stateVersion"].as_i64().is_some_and(|lsv| {
                                        entry_next["stateVersion"]
                                            .as_i64()
                                            .is_some_and(|nsv| nsv <= lsv)
                                    })));
                        if already_at_or_past {
                            false
                        } else {
                            chat_wire::verify_coordinate_step(local, &entry_next, cid, "active")?;
                            true
                        }
                    }
                    None => true,
                };
                let received_at = super::invite_link::invite_entry_received_at(entry)?;
                let next_gen = entry_next["generation"].as_i64().ok_or_else(|| {
                    MLSError::Cryptography(
                        "inviteLinkRedemptionEntry missing next.generation".into(),
                    )
                })?;
                let next_str = serde_json::to_string(&entry_next)?;
                let recovery = entry.get("recovery").ok_or_else(|| {
                    MLSError::Cryptography("inviteLinkRedemptionEntry missing recovery".into())
                })?;
                let invite_link_id_opt = verified
                    .get("inviteLinkId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                self.db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok(());
                    };
                    if steps {
                        let mut table = stored_invite_links(tx, cid)?;
                        if let Some(invite_link_id) = invite_link_id_opt {
                            let link = table.active.get(invite_link_id).ok_or_else(|| {
                                MLSError::Cryptography(format!(
                                    "O8: invite link {invite_link_id} is not active in local verified state"
                                ))
                            })?;
                            let kp_ref = super::invite_link::verify_redemption_proof_against_link(
                                cid,
                                &convo.sequencer_did,
                                &verified,
                                link,
                            )?;
                            let already_pending = stored_roster(tx, cid)?
                                .as_ref()
                                .and_then(|r| r.get(actor_did))
                                .is_some_and(|row| row["status"] == "pending");
                            let expected_mode = if already_pending {
                                None
                            } else {
                                Some(super::invite_link::InviteLinkMode::Open)
                            };
                            let auth = super::invite_link::verified_join_add_from_entry(
                                cid,
                                &verified,
                                recovery,
                                kp_ref,
                                next_gen,
                                None,
                                entry_seq.max(0) as u64,
                            )?;
                            table.apply_verified_redemption(
                                invite_link_id,
                                expected_mode,
                                actor_did,
                                received_at,
                                Some(auth),
                            )?;
                        } else {
                            let is_channel = tx
                                .get_account_meta(&format!("conversation_kind:{cid}"))?
                                .is_some_and(|k| k == "channel");
                            if !is_channel {
                                return Err(MLSError::Cryptography(
                                    "inviteLinkRedemptionBody missing inviteLinkId".into(),
                                ));
                            }
                            if verified["conversationId"].as_str() != Some(cid)
                                || verified["sequencerDid"].as_str()
                                    != Some(convo.sequencer_did.as_str())
                            {
                                return Err(MLSError::Cryptography(
                                    "O8: OD-1C inviteLinkRedemptionBody conversationId/sequencerDid mismatch".into(),
                                ));
                            }
                            let kp_ref: [u8; 32] = chat_wire::json_bytes(
                                verified.get("keyPackageRef").ok_or_else(|| {
                                    MLSError::Cryptography(
                                        "OD-1C redemption missing keyPackageRef".into(),
                                    )
                                })?,
                            )?
                            .try_into()
                            .map_err(|_| {
                                MLSError::Cryptography(
                                    "OD-1C redemption keyPackageRef must be 32 bytes".into(),
                                )
                            })?;
                            let auth = super::invite_link::verified_linkless_join_add_from_entry(
                                cid,
                                &verified,
                                recovery,
                                kp_ref,
                                next_gen,
                                None,
                                entry_seq.max(0) as u64,
                            )?;
                            table.record_linkless_join_add(Some(auth));
                        }
                        store_invite_links(tx, cid, &table, now_ms)?;
                        tx.put_account_meta(
                            &format!("conversation_coords:{cid}"),
                            &next_str,
                            now_ms,
                        )?;
                        apply_verified_invite_admission(tx, cid, actor_did, entry_seq, now_ms)?;
                    }
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok(())
                })?;
                self.notify_change(PlatformChangeEvent::InviteLinksUpdated {
                    conversation_id: cid.to_string(),
                });
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            if kind == Some(SignedMutationKind::JoinRequestApprove) {
                let admin_key = self.participant_leaf_key(
                    cid,
                    signed_req,
                    &flat_auth_keys,
                    canonical_dev_id,
                    signer,
                )?;
                let (verified_approve, approve_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(
                        signed_req,
                        SignedMutationKind::JoinRequestApprove,
                        &admin_key,
                    )?;
                if verified_approve["conversationId"].as_str() != Some(cid)
                    || verified_approve["decision"].as_str() != Some("approve")
                {
                    return Err(MLSError::Cryptography(
                        "joinRequestApprovedEntry conversationId or decision mismatch".into(),
                    ));
                }
                let verified_ctrl = self.verify_control_entry_receipt(
                    &convo.sequencer_did,
                    cid,
                    entry,
                    entry_seq,
                    &verified_approve,
                    &approve_digest,
                )?;
                let next = chat_wire::verify_state_version_step(&verified_approve, cid)?;
                let redemption_req = entry.get("redemptionRequest").ok_or_else(|| {
                    MLSError::Cryptography(
                        "O8: joinRequestApprovedEntry missing embedded redemptionRequest".into(),
                    )
                })?;
                let req_did = redemption_req
                    .pointer("/body/actorDid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "O8: joinRequestApprovedEntry redemptionRequest missing actorDid"
                                .into(),
                        )
                    })?;
                let req_dev = redemption_req
                    .pointer("/body/actorDeviceId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "O8: joinRequestApprovedEntry redemptionRequest missing actorDeviceId"
                                .into(),
                        )
                    })?;
                let req_key = self.pds_device_key(req_did, req_dev, &auth_keys_by_did)?;
                let (verified_redemption, redemption_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(
                        redemption_req,
                        SignedMutationKind::InviteLinkRedemption,
                        &req_key,
                    )?;
                let committed_digest = chat_wire::json_bytes(
                    verified_approve.get("joinRequestDigest").ok_or_else(|| {
                        MLSError::Cryptography(
                            "joinRequestApproveBody missing joinRequestDigest".into(),
                        )
                    })?,
                )?;
                if committed_digest.as_slice() != redemption_digest {
                    return Err(MLSError::Cryptography(
                        "O8: joinRequestApprovedEntry joinRequestDigest mismatch".into(),
                    ));
                }
                let received_at = super::invite_link::invite_entry_received_at(entry)?;
                let next_gen = next["generation"].as_i64().ok_or_else(|| {
                    MLSError::Cryptography(
                        "joinRequestApprovedEntry missing next.generation".into(),
                    )
                })?;
                let join_request_id =
                    verified_approve["joinRequestId"].as_str().ok_or_else(|| {
                        MLSError::Cryptography(
                            "joinRequestApproveBody missing joinRequestId".into(),
                        )
                    })?;
                let invite_link_id_opt = verified_redemption
                    .get("inviteLinkId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let recovery_opt = entry.get("recovery").filter(|v| !v.is_null());
                let next_str = serde_json::to_string(&next)?;
                self.db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok(());
                    };
                    if entry_seq <= c.last_seq {
                        return Ok(());
                    }
                    let steps = chat_wire::steps_from_local(
                        &verified_approve["prior"],
                        &next,
                        stored_coordinate(tx, cid)?.as_ref(),
                        actor_did == self.normalized_did && actor_dev == canonical_dev_id,
                        cid,
                    )?;
                    if steps {
                        let roster = stored_roster(tx, cid)?;
                        let kind_meta = tx.get_account_meta(&format!("conversation_kind:{cid}"))?;
                        chat_wire::require_active_admin_or_channel_moderator(
                            roster.as_ref(),
                            kind_meta.as_deref(),
                            actor_did,
                            cid,
                        )?;
                        let mut table = stored_invite_links(tx, cid)?;
                        if let Some(invite_link_id) = invite_link_id_opt {
                            let link = table.active.get(invite_link_id).ok_or_else(|| {
                                MLSError::Cryptography(format!(
                                    "O8: invite link {invite_link_id} is not active in local verified state"
                                ))
                            })?;
                            let kp_ref = super::invite_link::verify_redemption_proof_against_link(
                                cid,
                                &convo.sequencer_did,
                                &verified_redemption,
                                link,
                            )?;
                            let already_pending = stored_roster(tx, cid)?
                                .as_ref()
                                .and_then(|r| r.get(req_did))
                                .is_some_and(|row| row["status"] == "pending");
                            let expected_mode = if already_pending {
                                None
                            } else {
                                Some(super::invite_link::InviteLinkMode::ApprovalRequired)
                            };
                            let auth = recovery_opt
                                .map(|recovery| {
                                    super::invite_link::verified_join_add_from_entry(
                                        cid,
                                        &verified_redemption,
                                        recovery,
                                        kp_ref,
                                        next_gen,
                                        Some(join_request_id),
                                        entry_seq.max(0) as u64,
                                    )
                                })
                                .transpose()?;
                            table.apply_verified_redemption(
                                invite_link_id,
                                expected_mode,
                                req_did,
                                received_at,
                                auth,
                            )?;
                        } else {
                            if kind_meta.as_deref() != Some("channel") {
                                return Err(MLSError::Cryptography(
                                    "redemptionRequest missing inviteLinkId".into(),
                                ));
                            }
                            if verified_redemption["conversationId"].as_str() != Some(cid)
                                || verified_redemption["sequencerDid"].as_str()
                                    != Some(convo.sequencer_did.as_str())
                            {
                                return Err(MLSError::Cryptography(
                                    "O8: OD-1C redemptionRequest conversationId/sequencerDid mismatch".into(),
                                ));
                            }
                            let kp_ref: [u8; 32] = chat_wire::json_bytes(
                                verified_redemption.get("keyPackageRef").ok_or_else(|| {
                                    MLSError::Cryptography(
                                        "OD-1C redemptionRequest missing keyPackageRef".into(),
                                    )
                                })?,
                            )?
                            .try_into()
                            .map_err(|_| {
                                MLSError::Cryptography(
                                    "OD-1C redemptionRequest keyPackageRef must be 32 bytes".into(),
                                )
                            })?;
                            let auth = recovery_opt
                                .map(|recovery| {
                                    super::invite_link::verified_linkless_join_add_from_entry(
                                        cid,
                                        &verified_redemption,
                                        recovery,
                                        kp_ref,
                                        next_gen,
                                        Some(join_request_id),
                                        entry_seq.max(0) as u64,
                                    )
                                })
                                .transpose()?;
                            table.record_linkless_join_add(auth);
                        }
                        store_invite_links(tx, cid, &table, now_ms)?;
                        tx.put_account_meta(
                            &format!("conversation_coords:{cid}"),
                            &next_str,
                            now_ms,
                        )?;
                        apply_verified_invite_admission(tx, cid, req_did, entry_seq, now_ms)?;
                    }
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok(())
                })?;
                self.notify_change(PlatformChangeEvent::InviteLinksUpdated {
                    conversation_id: cid.to_string(),
                });
                self.notify_change(PlatformChangeEvent::JoinRequestsUpdated {
                    conversation_id: cid.to_string(),
                    join_request_id: join_request_id.to_owned(),
                    kind: "approved".to_owned(),
                });
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            if kind == Some(SignedMutationKind::ConversationClose) {
                // A current leaf closes. Otherwise only a direct conversation's participant
                // device does: its pending invitee may close it. The close retires exactly the
                // signed `prior` with `stateVersion + 1`.
                let is_leaf = self
                    .current_leaves(cid)?
                    .iter()
                    .any(|(did, device, _)| did == actor_did && device == actor_dev);
                let key = if is_leaf {
                    self.participant_leaf_key(
                        cid,
                        signed_req,
                        &flat_auth_keys,
                        canonical_dev_id,
                        signer,
                    )?
                } else if body["conversationKind"] == "direct" {
                    self.pds_device_key(actor_did, actor_dev, &auth_keys_by_did)?
                } else {
                    return Err(MLSError::Cryptography(
                        "I4: control entry signer is not an authorized active participant device"
                            .into(),
                    ));
                };
                let (verified, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    signed_req,
                    SignedMutationKind::ConversationClose,
                    &key,
                )?;
                let verified_ctrl = self.verify_control_entry_receipt(
                    &convo.sequencer_did,
                    cid,
                    entry,
                    entry_seq,
                    &verified,
                    &request_digest,
                )?;
                if !is_leaf {
                    self.require_participant(
                        canonical_dev_id,
                        signer,
                        cid,
                        &convo.sequencer_did,
                        actor_did,
                        None,
                        entry_seq,
                        earlier,
                        &auth_keys_by_did,
                    )?;
                }
                let retired = chat_wire::verify_coordinate_step(
                    &verified["prior"],
                    &verified["retired"],
                    cid,
                    "superseded",
                )?;
                // A close retires this device's current coordinate, never one it already left.
                chat_wire::steps_from_local(
                    &verified["prior"],
                    &retired,
                    self.local_coordinates(cid)?.as_ref(),
                    false,
                    cid,
                )?;
                self.apply_terminal_close(cid, Some(&retired), Some(entry_seq))?;
                self.enqueue_control_marker_standalone(cid, verified_ctrl.as_ref());
                pass.was_closed = true;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                break;
            }

            if kind == Some(SignedMutationKind::ResetActivation) {
                match self.verify_and_apply_reset_activation_entry(
                    cid,
                    canonical_dev_id,
                    signer,
                    entry,
                    entry_seq,
                    earlier,
                    &auth_keys_by_did,
                    false,
                )? {
                    ResetActivationOutcome::OwnEchoCursorOnly => {
                        pass.max_seq = pass.max_seq.max(entry_seq);
                        continue;
                    }
                    ResetActivationOutcome::KeptCurrentEquivocation { .. } => {
                        pass.max_seq = pass.max_seq.max(entry_seq);
                        continue;
                    }
                    ResetActivationOutcome::AppliedOwn { migrated_to, .. } => {
                        if migrated_to.is_some() {
                            if let Some(updated) = self.db.read_tx(|tx| tx.get_conversation(cid))? {
                                *convo = updated;
                            }
                        }
                        pass.max_seq = pass.max_seq.max(entry_seq);
                        pass.applied = pass.applied.saturating_add(1);
                        continue;
                    }
                    ResetActivationOutcome::AppliedPeer { migrated_to, .. } => {
                        if migrated_to.is_some() {
                            if let Some(updated) = self.db.read_tx(|tx| tx.get_conversation(cid))? {
                                *convo = updated;
                            }
                            retired_by_migration = true;
                        }
                        pass.was_retired = true;
                        pass.max_seq = pass.max_seq.max(entry_seq);
                        pass.applied = pass.applied.saturating_add(1);
                        if !retired_by_migration {
                            break;
                        }
                        continue;
                    }
                }
            }

            if let Some(
                kind @ (SignedMutationKind::ResetRequest
                | SignedMutationKind::LeaveCancellation
                | SignedMutationKind::Creation
                | SignedMutationKind::LeaveRequest),
            ) = kind
            {
                // Verified and bound to this conversation, these move only the cursor: a leave
                // request is signed by a current leaf, the others by a participant device.
                let (verified, request_digest) = if kind == SignedMutationKind::LeaveRequest {
                    let key = self.participant_leaf_key(
                        cid,
                        signed_req,
                        &flat_auth_keys,
                        canonical_dev_id,
                        signer,
                    )?;
                    chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, &key)?
                } else {
                    let key = self.pds_device_key(actor_did, actor_dev, &auth_keys_by_did)?;
                    let verified =
                        chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, &key)?;
                    self.require_participant(
                        canonical_dev_id,
                        signer,
                        cid,
                        &convo.sequencer_did,
                        actor_did,
                        None,
                        entry_seq,
                        earlier,
                        &auth_keys_by_did,
                    )?;
                    verified
                };
                let verified_ctrl = self.verify_control_entry_receipt(
                    &convo.sequencer_did,
                    cid,
                    entry,
                    entry_seq,
                    &verified,
                    &request_digest,
                )?;
                let conversation = match kind {
                    SignedMutationKind::Creation | SignedMutationKind::LeaveCancellation => {
                        &verified["conversationId"]
                    }
                    _ => &verified["prior"]["conversationId"],
                };
                if conversation.as_str() != Some(cid)
                    || ["next", "retired", "successor"].iter().any(|field| {
                        verified
                            .get(field)
                            .is_some_and(|coordinate| coordinate["conversationId"] != cid)
                    })
                {
                    return Err(MLSError::Cryptography(
                        "control entry is signed for a different conversation".into(),
                    ));
                }
                self.db.write_tx(|tx| {
                    match kind {
                        SignedMutationKind::LeaveRequest => {
                            let mut consent = verified.clone();
                            consent["issuedAtMs"] = entry["sequencerReceipt"]["issuedAtMs"].clone();
                            tx.put_account_meta(
                                &chat_wire::peer_membership::leave_key(cid, actor_did),
                                &consent.to_string(),
                                now_ms,
                            )?;
                        }
                        SignedMutationKind::LeaveCancellation => {
                            let key = chat_wire::peer_membership::leave_key(cid, actor_did);
                            if let Some(raw) = tx.get_account_meta(&key)? {
                                let pending: Value = serde_json::from_str(&raw)?;
                                if pending["leaveRequestId"] == verified["leaveRequestId"] {
                                    tx.delete_account_meta(&key)?;
                                }
                            }
                        }
                        _ => {}
                    }
                    if kind == SignedMutationKind::ResetRequest
                        && actor_did == self.normalized_did
                        && actor_dev == canonical_dev_id
                    {
                        tx.put_account_meta(
                            &chat_wire::verified_reset_request_key(cid),
                            &verified.to_string(),
                            now_ms,
                        )?;
                    }
                    if let Some(mut c) = tx.get_conversation(cid)? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        tx.upsert_conversation(&c)?;
                    }
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok(())
                })?;
                pass.max_seq = pass.max_seq.max(entry_seq);
                continue;
            }

            if let Some(
                kind @ (SignedMutationKind::CommitTransition
                | SignedMutationKind::LeafRecoveryFulfillment
                | SignedMutationKind::LeaveCommitFulfillment
                | SignedMutationKind::BatchMembershipFulfillment),
            ) = kind
            {
                let is_own_echo = actor_did == self.normalized_did && actor_dev == canonical_dev_id;
                // Actor labels are only a routing hint. The complete body, manifest and metadata
                // included, verifies first: an own echo under this device's signer, a peer's
                // under its signer's current leaf key. Nothing is read from the entry around it.
                let (verified_body, request_digest) = if is_own_echo {
                    chat_wire::verify_own_commit_body_and_digest(signed_req, signer.public())?
                } else {
                    let key = self.participant_leaf_key(
                        cid,
                        signed_req,
                        &flat_auth_keys,
                        canonical_dev_id,
                        signer,
                    )?;
                    chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, &key)?
                };
                let verified_ctrl = self.verify_control_entry_receipt(
                    &convo.sequencer_did,
                    cid,
                    entry,
                    entry_seq,
                    &verified_body,
                    &request_digest,
                )?;
                let body = &verified_body;
                if body["prior"]["conversationId"].as_str() != Some(cid)
                    || body["next"]["conversationId"].as_str() != Some(cid)
                {
                    return Err(MLSError::Cryptography(
                        "Commit is signed for a different conversation".into(),
                    ));
                }
                let commit_bytes_opt = body
                    .pointer("/commit/bytes")
                    .and_then(|b| chat_wire::json_bytes(b).ok());
                let snap_opt = body.get("metadataSnapshot");
                let next_opt = body
                    .get("next")
                    .and_then(|c| chat_wire::canonicalize_wire_coordinate(c, Some(cid)).ok());

                let recovered_leave =
                    if !is_own_echo && kind == SignedMutationKind::LeaveCommitFulfillment {
                        self.recover_prior_leave_request(
                            cid,
                            &convo.sequencer_did,
                            body,
                            entry_seq,
                            &flat_auth_keys,
                            canonical_dev_id,
                            signer,
                        )?
                    } else {
                        None
                    };
                let (self_removed, leaf_events) = self.db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok((false, Vec::new()));
                    };
                    // Another pass or this device's own answer applied this Commit while this page was
                    // in flight. Applying it again would put its older coordinate back over the
                    // control entries after it, which move `stateVersion` within the same epoch.
                    if entry_seq <= c.last_seq {
                        return Ok((false, Vec::new()));
                    }
                    self.evict_cached_group(&c.group_id);
                    if let Some((key, consent)) = &recovered_leave {
                        if tx.get_account_meta(key)?.is_none() {
                            tx.put_account_meta(key, &consent.to_string(), now_ms)?;
                        }
                    }
                    let mut removed_self = false;
                    let mut leaf_events: Vec<PlatformChangeEvent> = Vec::new();
                    let epoch_before_commit = c.epoch;
                    // This sync merges the Commit: a peer's, or an own one from its journal.
                    let mut merged = false;
                    if is_own_echo {
                        let transition_id = body["transitionId"].as_str().unwrap_or("");
                        let next = next_opt.as_ref().ok_or_else(|| {
                            MLSError::Cryptography("own Commit missing next coordinate".into())
                        })?;
                        let next_epoch = next["epoch"].as_u64().ok_or_else(|| {
                            MLSError::Cryptography("own Commit has invalid next epoch".into())
                        })?;
                        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                        let provider = self.hooks.openmls_provider(storage);
                        let mut group =
                            MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                                .map_err(|e| {
                                    MLSError::Internal(format!("load own Commit group: {e:?}"))
                                })?
                                .ok_or_else(|| MLSError::GroupNotFound {
                                    message: format!("own Commit group missing for {cid}"),
                                })?;
                        let next_generation = next["generation"].as_i64().ok_or_else(|| {
                            MLSError::Cryptography("own Commit has invalid next generation".into())
                        })?;
                        if next_generation < c.generation
                            || (next_generation == c.generation
                                && next_epoch < group.epoch().as_u64())
                        {
                            // A valid older echo may close a sequence gap after a later Commit
                            // is already durable. Retire its secrets without regressing state.
                            c.epoch = group.epoch().as_u64() as i64;
                            Self::prune_pending_commit_transitions(
                                tx,
                                cid,
                                c.generation,
                                c.epoch,
                                false,
                            )?;
                            c.last_seq = c.last_seq.max(entry_seq);
                            c.updated_at_ms = now_ms;
                            tx.upsert_conversation(&c)?;
                            self.enqueue_control_marker_in_tx(
                                tx,
                                cid,
                                verified_ctrl.as_ref(),
                                now_ms,
                            );
                            return Ok((false, Vec::new()));
                        }
                        if next_generation != c.generation {
                            return Err(MLSError::Cryptography(
                                "own Commit does not match the local generation".into(),
                            ));
                        }
                        if let Some(raw) = tx.get_pending_op("commit_transition", transition_id)? {
                            let pending: PendingCommitTransition = serde_json::from_str(&raw)
                                .map_err(|e| {
                                    MLSError::Internal(format!("parse pending commit: {e}"))
                                })?;
                            let commit_bytes = commit_bytes_opt.as_ref().ok_or_else(|| {
                                MLSError::Cryptography("own Commit missing commit bytes".into())
                            })?;
                            let digest: [u8; 32] = Sha256::digest(commit_bytes).into();
                            if pending.conversation_id != cid
                                || pending.transition_id != transition_id
                                || pending.commit_sha256 != digest
                                || &pending.next != next
                            {
                                return Err(MLSError::Cryptography(
                                    "pending commit does not match sequenced own Commit".into(),
                                ));
                            }
                            if group.epoch().as_u64() < next_epoch {
                                let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(
                                    &group, &provider,
                                )?;
                                if pending.prior["epoch"].as_u64() != Some(group.epoch().as_u64())
                                    || pending.prior["generation"].as_i64() != Some(c.generation)
                                    || chat_wire::json_bytes(&pending.prior["groupId"])?
                                        != c.group_id
                                    || chat_wire::json_bytes(&pending.prior["groupContextHash"])?
                                        != gch
                                    || chat_wire::json_bytes(&pending.prior["confirmationTag"])?
                                        != ctag
                                {
                                    return Err(MLSError::Cryptography(
                                        "pending commit does not match local prior MLS state"
                                            .into(),
                                    ));
                                }
                                pending.kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
                                merged = true;
                                group = MlsGroup::load(
                                    provider.storage(),
                                    &GroupId::from_slice(&c.group_id),
                                )
                                .map_err(|e| {
                                    MLSError::Internal(format!("reload recovered Commit: {e:?}"))
                                })?
                                .ok_or_else(|| {
                                    MLSError::GroupNotFound {
                                        message: format!(
                                            "recovered Commit group missing for {cid}"
                                        ),
                                    }
                                })?;
                                if group.epoch().as_u64() != next_epoch {
                                    return Err(MLSError::Cryptography(
                                        "pending commit batch did not restore its next epoch"
                                            .into(),
                                    ));
                                }
                                if let Some(target_did) = &pending.removed_participant_did {
                                    tx.put_account_meta(
                                        &format!("last_removed_member:{cid}"),
                                        target_did,
                                        now_ms,
                                    )?;
                                    tx.put_pending_op(
                                        super::live_plane::PARTICIPANT_REMOVAL_OP,
                                        &super::live_plane::participant_removal_key(
                                            cid, target_did,
                                        ),
                                        &super::live_plane::participant_removal_payload(
                                            cid, target_did,
                                        ),
                                        now_ms,
                                    )?;
                                }
                            }
                        } else if group.epoch().as_u64() < next_epoch {
                            return Err(MLSError::InvalidState(format!(
                                "unapplied own Commit {transition_id} has no recovery journal"
                            )));
                        }
                        if group.epoch().as_u64() == next_epoch {
                            let (gch, ctag) =
                                chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                            if next["generation"].as_i64() != Some(c.generation)
                                || chat_wire::json_bytes(&next["groupId"])? != c.group_id
                                || chat_wire::json_bytes(&next["groupContextHash"])? != gch
                                || chat_wire::json_bytes(&next["confirmationTag"])? != ctag
                            {
                                return Err(MLSError::Cryptography(
                                    "own Commit does not match recovered MLS state".into(),
                                ));
                            }
                        }
                        c.epoch = group.epoch().as_u64() as i64;
                    }
                    if !is_own_echo {
                        // A peer Commit applies only from its verified body: the MLS Commit for
                        // exactly the local epoch, sent by exactly the signed actor device, whose
                        // merged state the signed `next` names at `stateVersion + 1` in this
                        // generation.
                        let refused =
                            |what: &str| MLSError::Cryptography(format!("peer Commit: {what}"));
                        let commit_bytes = commit_bytes_opt
                            .as_ref()
                            .ok_or_else(|| refused("missing commit bytes"))?;
                        let next = next_opt
                            .as_ref()
                            .ok_or_else(|| refused("missing next coordinate"))?;
                        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                        let provider = self.hooks.openmls_provider(storage);
                        let mut group =
                            MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                                .ok_or_else(|| MLSError::GroupNotFound {
                                    message: format!("peer Commit group missing for {cid}"),
                                })?;
                        let proto = MlsMessageIn::tls_deserialize_exact(commit_bytes)
                            .map_err(|e| {
                                MLSError::Cryptography(format!("deserialize Commit: {e:?}"))
                            })?
                            .try_into_protocol_message()
                            .map_err(|e| {
                                MLSError::Cryptography(format!("commit protocol msg: {e:?}"))
                            })?;
                        if proto.epoch() != group.epoch() {
                            return Err(refused("not for the local MLS epoch"));
                        }
                        let retain_loser = crate::planted::is_planted_bug_active(
                            crate::planted::PlantedBug::P1KeepLoserStagedCommit,
                        ) && group.pending_commit().is_some();
                        let mut metadata_carry = None;
                        if !retain_loser {
                            // An added KeyPackage's lifetime is checked at the time the
                            // sequencer accepted this Commit (its I13 receipt, verified above),
                            // not on this device's clock. RFC 9420 Section 7.3 leaves the
                            // receiver's check optional because "the LeafNode might have expired
                            // in the time between when the message was sent and when it was
                            // received"; mls-ds keeps the entry, so a device syncing after the
                            // expiry would otherwise fail here on every sync.
                            let sequenced_at_ms = entry["sequencerReceipt"]["issuedAtMs"]
                                .as_i64()
                                .ok_or_else(|| refused("receipt has no issuance time"))?;
                            let processed = group
                                .process_message_with_lifetime_policy(
                                    &provider,
                                    proto,
                                    LeafNodeLifetimePolicy::VerifyAt(
                                        (sequenced_at_ms.max(0) as u64) / 1_000,
                                    ),
                                )
                                .map_err(|e| {
                                    MLSError::Cryptography(format!("process Commit: {e:?}"))
                                })?;
                            if processed.credential().serialized_content()
                                != format!("{actor_did}#{actor_dev}").as_bytes()
                            {
                                return Err(refused("MLS sender is not the signed actor device"));
                            }
                            let commit_sender = processed.sender().clone();
                            let ProcessedMessageContent::StagedCommitMessage(staged) =
                                processed.into_content()
                            else {
                                return Err(refused("not an MLS Commit"));
                            };
                            chat_wire::verify_staged_commit_slice_i4(
                                &group,
                                &commit_sender,
                                &staged,
                                &flat_auth_keys,
                            )?;
                            chat_wire::peer_membership::verify_staged_membership(
                                tx,
                                cid,
                                kind,
                                body,
                                &group,
                                &staged,
                                &provider,
                                sequenced_at_ms,
                            )?;
                            removed_self = staged.self_removed();
                            let mut newly_added_d1_leaves: Vec<(String, String, Vec<u8>)> =
                                Vec::new();
                            if !removed_self {
                                for add_prop in staged.add_proposals() {
                                    let leaf_node = add_prop.add_proposal().key_package().leaf_node();
                                    if let Ok((added_did, added_dev)) =
                                        crate::push::root_did_from_credential_bytes(
                                            leaf_node.credential().serialized_content(),
                                        )
                                    {
                                        newly_added_d1_leaves.push((
                                            added_did.clone(),
                                            added_dev.clone(),
                                            leaf_node.signature_key().as_slice().to_vec(),
                                        ));
                                        if added_did == self.normalized_did {
                                            if added_dev != canonical_dev_id {
                                                let expected_hex =
                                                    hex::encode(leaf_node.signature_key().as_slice());
                                                let recognized = tx.get_account_meta(&format!(
                                                    "recognized_own_device:{added_dev}"
                                                ))?;
                                                if recognized.as_deref() != Some(expected_hex.as_str())
                                                {
                                                    leaf_events.push(
                                                        PlatformChangeEvent::UnexpectedOwnLeafAdded {
                                                            conversation_id: cid.to_owned(),
                                                            device_id: added_dev,
                                                        },
                                                    );
                                                }
                                            }
                                        } else {
                                            leaf_events.push(PlatformChangeEvent::PeerDeviceAdded {
                                                conversation_id: cid.to_owned(),
                                                peer_did: added_did,
                                                device_id: added_dev,
                                            });
                                        }
                                    }
                                }
                                metadata_carry = snap_opt
                                    .map(|_| {
                                        self.metadata_snapshot_plaintext_for_carry_forward(
                                            tx,
                                            cid,
                                            &c.group_id,
                                            &mut group,
                                            &provider,
                                        )
                                    })
                                    .transpose()?;
                            }
                            group.merge_staged_commit(&provider, *staged).map_err(|e| {
                                MLSError::Cryptography(format!("merge_staged_commit: {e:?}"))
                            })?;
                            // A Commit removing this device merges as public state only
                            // (OpenMLS): the removed device never derives the new epoch's
                            // transcript hash and confirmation tag, so it checks the group and
                            // epoch `next` names. Every other device checks the full MLS state.
                            if !removed_self {
                                chat_wire::require_coordinate_names_group(next, &group, &provider)?;
                            } else if chat_wire::json_bytes(&next["groupId"])?
                                != group.group_id().as_slice()
                                || next["epoch"].as_u64() != Some(group.epoch().as_u64())
                            {
                                return Err(refused("next does not name the merged group"));
                            }
                            let stepped = body["prior"]["stateVersion"]
                                .as_i64()
                                .and_then(|version| version.checked_add(1));
                            if stepped.is_none()
                                || next["stateVersion"].as_i64() != stepped
                                || next["generation"].as_i64() != Some(c.generation)
                            {
                                return Err(refused(
                                    "next does not step stateVersion in this generation",
                                ));
                            }
                            c.epoch = group.epoch().as_u64() as i64;
                            merged = true;
                            if is_channel_entry_sync && !removed_self {
                                // Scheduled `D-1` (`Spec §6.4 #4`): mark each newly added leaf
                                // synchronously verified (already checked by
                                // `verify_staged_commit_slice_i4`) and drop removed leaves.
                                let d1_key = channel_scaling::channel_d1_state_key(cid);
                                let mut d1_state: ChannelD1VerificationState = tx
                                    .get_account_meta(&d1_key)?
                                    .and_then(|raw| serde_json::from_str(&raw).ok())
                                    .unwrap_or_default();
                                for (a_did, a_dev, a_key) in &newly_added_d1_leaves {
                                    d1_state.upsert_leaf(
                                        a_did,
                                        a_dev,
                                        a_key,
                                        ChannelD1LeafStatus::Verified,
                                        now_ms,
                                    );
                                }
                                let live_leaves: Vec<(String, String, Vec<u8>)> = group
                                    .members()
                                    .filter_map(|m| {
                                        crate::push::root_did_from_credential_bytes(
                                            m.credential.serialized_content(),
                                        )
                                        .ok()
                                        .map(|(d, dev)| (d, dev, m.signature_key))
                                    })
                                    .collect();
                                d1_state.sync_with_live_leaves(&live_leaves, now_ms);
                                tx.put_account_meta(
                                    &d1_key,
                                    &serde_json::to_string(&d1_state)?,
                                    now_ms,
                                )?;
                                tx.put_account_meta(
                                    &channel_scaling::channel_leaf_count_key(cid),
                                    &live_leaves.len().to_string(),
                                    now_ms,
                                )?;
                            }
                        }
                        if merged && !removed_self {
                            if let (Some(snap), Some(carry)) = (snap_opt, metadata_carry) {
                                let (m_epoch, m_ver, meta) = self
                                    .decrypt_verified_metadata_carry_for_epoch(
                                        carry, snap, &mut group, &provider,
                                    )?;
                                super::archive_policy::accept_snapshot(
                                    tx,
                                    cid,
                                    entry_seq,
                                    &meta,
                                    super::archive_policy::SnapshotPolicyAuthority::ExactCarry,
                                    now_ms,
                                )?;
                                let meta_row = chat_wire::group_metadata_row_from_v1(
                                    cid, m_ver, m_epoch, &meta, now_ms,
                                )?;
                                c.title = meta_row.title.clone();
                                tx.upsert_group_metadata(&meta_row)?;
                            }
                        }
                    }
                    let superseded = next_opt.as_ref().is_some_and(|next| {
                        next["generation"].as_i64().is_some_and(|generation| {
                            generation < c.generation
                                || (generation == c.generation
                                    && next["epoch"].as_i64().is_some_and(|epoch| epoch < c.epoch))
                        })
                    });
                    if !superseded {
                        if let Some(snap) = snap_opt {
                            if let Ok(snap_s) = serde_json::to_string(snap) {
                                tx.put_account_meta(
                                    &format!("metadata_snapshot_json:{cid}"),
                                    &snap_s,
                                    now_ms,
                                )?;
                            }
                        }
                        if let Some(nc) = &next_opt {
                            let s = serde_json::to_string(nc)
                                .map_err(|e| MLSError::Internal(e.to_string()))?;
                            tx.put_account_meta(&format!("conversation_coords:{cid}"), &s, now_ms)?;
                        }
                        // The Commit moved the coordinate: it consumed or superseded any
                        // leaf-recovery authorization, and ends the invitations of the
                        // participants it removes. Its verified manifest's participant effects
                        // reach the verified roster where this sync merges it.
                        tx.delete_account_meta(&chat_wire::leaf_recovery_authorization_key(cid))?;
                        let removed_dids = chat_wire::removed_participants(kind, body);
                        for did in &removed_dids {
                            tx.put_account_meta(
                                &chat_wire::invitation_closed_key(cid, did),
                                &entry_seq.to_string(),
                                now_ms,
                            )?;
                        }
                        if kind == SignedMutationKind::CommitTransition {
                            record_invite_link_removals(tx, cid, &removed_dids, entry_seq, now_ms)?;
                            record_removed_dids_in_timeline(
                                tx,
                                cid,
                                entry_seq,
                                &removed_dids,
                                now_ms,
                            )?;
                        } else if kind == SignedMutationKind::LeaveCommitFulfillment {
                            purge_pending_join_adds_for_dids(tx, cid, &removed_dids, now_ms)?;
                            record_removed_dids_in_timeline(
                                tx,
                                cid,
                                entry_seq,
                                &removed_dids,
                                now_ms,
                            )?;
                        } else if kind == SignedMutationKind::LeafRecoveryFulfillment {
                            if let Some(rec_id) = body["recoveryRequestId"].as_str() {
                                consume_verified_join_add(tx, cid, rec_id, now_ms)?;
                            }
                        } else if kind == SignedMutationKind::BatchMembershipFulfillment {
                            for rec_id in body
                                .pointer("/manifest/recoveryRequestIds")
                                .and_then(Value::as_array)
                                .into_iter()
                                .flatten()
                                .filter_map(Value::as_str)
                            {
                                consume_verified_join_add(tx, cid, rec_id, now_ms)?;
                            }
                            let batch_leave_ids: BTreeSet<&str> = body
                                .pointer("/manifest/leaveRequestIds")
                                .and_then(Value::as_array)
                                .into_iter()
                                .flatten()
                                .filter_map(Value::as_str)
                                .collect();
                            let mut voluntary_dids = Vec::new();
                            let mut admin_removed_dids = Vec::new();
                            for did in &removed_dids {
                                let lk = chat_wire::peer_membership::leave_key(cid, did);
                                let is_voluntary = tx
                                    .get_account_meta(&lk)?
                                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                                    .and_then(|v| {
                                        v["leaveRequestId"]
                                            .as_str()
                                            .map(|id| batch_leave_ids.contains(id))
                                    })
                                    .unwrap_or(false);
                                if is_voluntary {
                                    voluntary_dids.push(did.clone());
                                    tx.delete_account_meta(&lk)?;
                                } else {
                                    admin_removed_dids.push(did.clone());
                                }
                            }
                            if !voluntary_dids.is_empty() {
                                purge_pending_join_adds_for_dids(tx, cid, &voluntary_dids, now_ms)?;
                                record_removed_dids_in_timeline(
                                    tx,
                                    cid,
                                    entry_seq,
                                    &voluntary_dids,
                                    now_ms,
                                )?;
                            }
                            if !admin_removed_dids.is_empty() {
                                record_invite_link_removals(
                                    tx,
                                    cid,
                                    &admin_removed_dids,
                                    entry_seq,
                                    now_ms,
                                )?;
                                record_removed_dids_in_timeline(
                                    tx,
                                    cid,
                                    entry_seq,
                                    &admin_removed_dids,
                                    now_ms,
                                )?;
                            }
                        }
                        if is_channel_entry_sync {
                            if let Some(ref cbytes) = commit_bytes_opt {
                                if let Ok(ct_count) =
                                    channel_scaling::count_commit_update_path_ciphertexts(cbytes)
                                {
                                    tx.put_account_meta(
                                        &channel_scaling::channel_last_commit_ct_key(cid),
                                        &ct_count.to_string(),
                                        now_ms,
                                    )?;
                                }
                            }
                        }
                        if merged {
                            apply_verified_roster_effects(tx, cid, kind, body, now_ms)?;
                        }
                    }
                    if c.epoch > epoch_before_commit && !removed_self {
                        // This device applied the Commit itself: counters of the leaves that
                        // stay remain comparable across it.
                        let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                        let provider = self.hooks.openmls_provider(storage);
                        if let Some(group) =
                            MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                        {
                            super::send_counter::advance_send_counter_epoch_chain(
                                tx,
                                cid,
                                c.generation,
                                epoch_before_commit,
                                c.epoch,
                                &super::send_counter::group_leaf_devices(&group),
                                now_ms,
                            )?;
                            #[cfg(feature = "labyrinth")]
                            if is_channel_entry_sync {
                                // Pure signed-body determinism (`Spec §7.1`): never consult local
                                // wall-clock or post-commit revocation state when rolling eras so
                                // committer and every late-syncing receiver agree bit-for-bit.
                                let factors = super::channel_archive::extract_commit_era_factors(
                                    kind, body, false,
                                );
                                let _ = super::channel_archive::apply_channel_commit_era_tx(
                                    tx,
                                    &group,
                                    &provider,
                                    cid,
                                    c.generation.max(0) as u64,
                                    &factors,
                                    &self.normalized_did,
                                    now_ms,
                                )?;
                            }
                        }
                    }
                    // Epoch-key erasure is atomic with accepted MLS state and its cursor.
                    Self::prune_pending_commit_transitions(
                        tx,
                        cid,
                        c.generation,
                        c.epoch,
                        removed_self,
                    )?;
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)?;
                    self.enqueue_control_marker_in_tx(tx, cid, verified_ctrl.as_ref(), now_ms);
                    Ok((removed_self, leaf_events))
                })?;

                for event in leaf_events {
                    self.notify_change(event);
                }
                if self_removed {
                    pass.was_kicked = true;
                }
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            if is_application {
                let pending = pending_receipts.get(&entry_seq);
                let wire_message_id = body
                    .get("messageId")
                    .or_else(|| entry.get("messageId"))
                    .and_then(Value::as_str);
                if pending.is_some_and(|(mid, expected_entry_id)| {
                    wire_message_id.is_some_and(|wire| wire != mid.as_str())
                        || expected_entry_id.as_deref().is_some_and(|expected| {
                            entry.get("entryId").and_then(Value::as_str) != Some(expected)
                        })
                }) {
                    return Err(MLSError::Cryptography(
                        "entry differs from retained NSE message identity".into(),
                    ));
                }
                let msg_id = pending
                    .map(|(mid, _)| mid.as_str())
                    .or(wire_message_id)
                    .or_else(|| entry.get("entryId").and_then(Value::as_str))
                    .unwrap_or("");
                if msg_id.is_empty() {
                    return Err(MLSError::Cryptography(
                        "application entry has no message id".into(),
                    ));
                }

                let verified_application_body = if entry
                    .get("payloadPruned")
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    None
                } else {
                    let actor_did =
                        body.get("actorDid")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                MLSError::Cryptography(
                                    "applicationSendBody missing actorDid".into(),
                                )
                            })?;
                    let actor_device_id = body
                        .get("actorDeviceId")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            MLSError::Cryptography(
                                "applicationSendBody missing actorDeviceId".into(),
                            )
                        })?;
                    // Scheduled `D-1` JIT receive check (`Spec §6.4 #4`, `O12`): on `channel`,
                    // if the sender's PDS directory WAS proved (not transiently unavailable)
                    // and does NOT authorize `(actor_did, actor_device_id)` — OR the leaf is
                    // already marked `Failed` in `ChannelD1VerificationState` OR its MLS leaf
                    // signature key conflicts with the proved PDS key — quarantine the message
                    // without attributing or inserting it into `messages`, after verifying the
                    // entry's `I13` sequencer receipt.
                    let mut heal_d1_failed_leaf = false;
                    let channel_quarantine_reason: Option<String> = if is_channel_entry_sync
                        && !deleting_dids.contains(actor_did)
                    {
                        let d1_failed = self.db.read_tx(|tx| {
                            let d1_key = channel_scaling::channel_d1_state_key(cid);
                            let failed = tx
                                .get_account_meta(&d1_key)?
                                .and_then(|raw| {
                                    serde_json::from_str::<ChannelD1VerificationState>(&raw).ok()
                                })
                                .and_then(|st| {
                                    st.is_leaf_failed(actor_did, actor_device_id)
                                        .map(str::to_owned)
                                });
                            Ok(failed)
                        })?;
                        if let Some(unavail_err) = directories.unavailable.get(actor_did) {
                            // Transient network/HTTP errors (408/429/5xx) must NOT quarantine the
                            // message, mark the leaf Failed, or advance `last_seq`.
                            match unavail_err {
                                MLSError::Transport {
                                    status,
                                    retryable: true,
                                    message,
                                } => {
                                    return Err(MLSError::Transport {
                                        status: *status,
                                        retryable: true,
                                        message: message.clone(),
                                    });
                                }
                                MLSError::Internal(message)
                                    if !directories::is_account_gone(unavail_err) =>
                                {
                                    return Err(MLSError::Internal(message.clone()));
                                }
                                MLSError::InsufficientPermissions { operation: reason }
                                | MLSError::Cryptography(reason) => Some(format!(
                                    "O12: sender {actor_did}#{actor_device_id} PDS device proof failed: {reason}"
                                )),
                                _ => d1_failed,
                            }
                        } else {
                            match flat_auth_keys.iter().find(|key| {
                                key.did == actor_did && key.device_id == actor_device_id
                            }) {
                                None => Some(d1_failed.unwrap_or_else(|| {
                                    format!(
                                        "O12: sender {actor_did}#{actor_device_id} absent from proved PDS device directory"
                                    )
                                })),
                                Some(pds_key) => {
                                    let leaf_conflict = self.db.read_tx(|tx| {
                                        let Some(roster) = self.load_cached_group_roster(
                                            tx,
                                            &convo.group_id,
                                            convo.epoch,
                                        )? else {
                                            return Ok(false);
                                        };
                                        Ok(roster.leaves.iter().any(|(d, dev, sig)| {
                                            d == actor_did
                                                && dev == actor_device_id
                                                && sig.as_slice()
                                                    != pds_key.signature_public_key.as_slice()
                                        }))
                                    })?;
                                    if leaf_conflict {
                                        Some(format!(
                                            "O12: sender {actor_did}#{actor_device_id} MLS leaf key conflicts with PDS device key"
                                        ))
                                    } else {
                                        // Allow re-verification to heal a previously Failed leaf
                                        // once its PDS directory proves the matching key.
                                        if d1_failed.is_some() {
                                            heal_d1_failed_leaf = true;
                                        }
                                        None
                                    }
                                }
                            }
                        }
                    } else {
                        None
                    };
                    if heal_d1_failed_leaf {
                        if let Some(pds_key) = flat_auth_keys
                            .iter()
                            .find(|k| k.did == actor_did && k.device_id == actor_device_id)
                        {
                            let _ = self.db.write_tx(|tx| {
                                let d1_key = channel_scaling::channel_d1_state_key(cid);
                                let mut d1_state: ChannelD1VerificationState = tx
                                    .get_account_meta(&d1_key)?
                                    .and_then(|raw| serde_json::from_str(&raw).ok())
                                    .unwrap_or_default();
                                d1_state.upsert_leaf(
                                    actor_did,
                                    actor_device_id,
                                    &pds_key.signature_public_key,
                                    ChannelD1LeafStatus::Verified,
                                    now_ms,
                                );
                                tx.put_account_meta(
                                    &d1_key,
                                    &serde_json::to_string(&d1_state)?,
                                    now_ms,
                                )
                            });
                        }
                    }
                    if let Some(quarantine_reason) = channel_quarantine_reason {
                        let rcpt_val = entry
                                .get("sequencerReceipt")
                                .filter(|v| v.is_object())
                                .ok_or_else(|| {
                                    MLSError::Cryptography(format!(
                                        "I13: quarantined channel applicationEntry {msg_id} missing sequencerReceipt"
                                    ))
                                })?;
                        let entry_id = entry
                            .get("entryId")
                            .and_then(Value::as_str)
                            .unwrap_or(msg_id);
                        let kid = chat_wire::sequencer_receipt_kid(&convo.sequencer_did, rcpt_val)?;
                        let rcpt_sec1 = self
                            .resolve_sequencer_receipt_key(&convo.sequencer_did, kid)?
                            .ok_or_else(|| {
                                MLSError::Cryptography(format!(
                                    "I13: unable to resolve `{}` receipt method {kid}",
                                    convo.sequencer_did
                                ))
                            })?;
                        self.db.write_tx(|tx| {
                            let mut c = tx
                                .get_conversation(cid)?
                                .ok_or_else(|| MLSError::group_not_found(cid))?;
                            let verified = chat_wire::verify_pruned_application_receipt(
                                rcpt_val,
                                &rcpt_sec1,
                                &c.sequencer_did,
                                cid,
                                &c.group_id,
                                entry_id,
                                entry_seq,
                            )?;
                            if verified.generation != c.generation {
                                return Err(MLSError::Cryptography(
                                    "I13: quarantined channel entry receipt generation mismatch"
                                        .into(),
                                ));
                            }
                            let rec = ChannelD1QuarantineRecord {
                                conversation_id: cid.to_owned(),
                                seq: entry_seq,
                                entry_id: entry_id.to_owned(),
                                claimed_sender_did: actor_did.to_owned(),
                                claimed_device_id: actor_device_id.to_owned(),
                                reason: quarantine_reason.clone(),
                                recorded_at_ms: now_ms,
                            };
                            tx.put_account_meta(
                                &channel_scaling::channel_d1_quarantine_key(cid, entry_seq),
                                &serde_json::to_string(&rec)?,
                                now_ms,
                            )?;
                            let d1_key = channel_scaling::channel_d1_state_key(cid);
                            let mut d1_state: ChannelD1VerificationState = tx
                                .get_account_meta(&d1_key)?
                                .and_then(|raw| serde_json::from_str(&raw).ok())
                                .unwrap_or_default();
                            let leaf_sig = self
                                .load_cached_group_roster(tx, &c.group_id, c.epoch)?
                                .and_then(|r| {
                                    r.leaves.into_iter().find_map(|(d, dev, sig)| {
                                        (d == actor_did && dev == actor_device_id).then_some(sig)
                                    })
                                })
                                .unwrap_or_default();
                            d1_state.upsert_leaf(
                                actor_did,
                                actor_device_id,
                                &leaf_sig,
                                ChannelD1LeafStatus::Failed {
                                    reason: quarantine_reason.clone(),
                                },
                                now_ms,
                            );
                            tx.put_account_meta(
                                &d1_key,
                                &serde_json::to_string(&d1_state)?,
                                now_ms,
                            )?;
                            c.last_seq = c.last_seq.max(entry_seq);
                            c.updated_at_ms = now_ms;
                            tx.upsert_conversation(&c)?;
                            Ok(())
                        })?;
                        pass.max_seq = pass.max_seq.max(entry_seq);
                        continue;
                    }
                    let outer_key = flat_auth_keys
                        .iter()
                        .find(|key| key.did == actor_did && key.device_id == actor_device_id)
                        .ok_or_else(|| {
                            directories::missing_device_key(
                                "application outer sender key is not authorized",
                                actor_did,
                                actor_device_id,
                            )
                        })?;
                    let verified = verify_signed_mutation_body(
                        signed_req,
                        SignedMutationKind::ApplicationSend,
                        &outer_key.signature_public_key,
                    );
                    // A tampered application entry is unreadable here, before decryption,
                    // so the P9 plant (forced rejoin on an unreadable entry) fires here too.
                    #[cfg(feature = "sim")]
                    if verified.is_err()
                        && crate::planted::is_planted_bug_active(
                            crate::planted::PlantedBug::P9AutomatedForcedRejoinOnDecryptFailure,
                        )
                    {
                        self.plant_p9_automated_forced_rejoin(cid, canonical_dev_id, signer)?;
                    }
                    let verified = verified?;
                    if verified["actorDid"].as_str() != Some(actor_did)
                        || verified["actorDeviceId"].as_str() != Some(actor_device_id)
                        || verified["messageId"].as_str() != Some(msg_id)
                        || verified["prior"]["conversationId"].as_str() != Some(cid)
                        || entry
                            .get("conversationId")
                            .and_then(Value::as_str)
                            .is_some_and(|conversation| conversation != cid)
                    {
                        return Err(MLSError::Cryptography(
                            "signed application coordinates or sender mismatch".into(),
                        ));
                    }
                    Some(verified)
                };
                let outer_sender = verified_application_body.as_ref().and_then(|verified| {
                    Some((
                        verified["actorDid"].as_str()?,
                        verified["actorDeviceId"].as_str()?,
                    ))
                });
                let body = verified_application_body.as_ref().unwrap_or(body);

                // Erased on this device (unsent or deleted for me): the durable marker, not the
                // dropped evidence, recognises the entry. Its I13 receipt still verifies and
                // binds this seq and sender before the cursor moves; nothing is stored. A marker
                // covers only the sender it names.
                let any_marker = self
                    .db
                    .read_tx(|tx| super::message_erase::is_locally_erased(tx, cid, msg_id))?;
                if any_marker {
                    let rcpt_val = entry
                        .get("sequencerReceipt")
                        .filter(|v| v.is_object())
                        .ok_or_else(|| {
                            MLSError::Cryptography(format!(
                                "I13: erased applicationEntry {msg_id} missing sequencerReceipt"
                            ))
                        })?;
                    let entry_id = entry
                        .get("entryId")
                        .and_then(Value::as_str)
                        .unwrap_or(msg_id);
                    let kid = chat_wire::sequencer_receipt_kid(&convo.sequencer_did, rcpt_val)?;
                    let rcpt_sec1 = self
                        .resolve_sequencer_receipt_key(&convo.sequencer_did, kid)?
                        .ok_or_else(|| {
                            MLSError::Cryptography(format!(
                                "I13: unable to resolve `{}` receipt method {kid}",
                                convo.sequencer_did
                            ))
                        })?;
                    let send_counter = body.get("sendCounter").and_then(Value::as_u64);
                    let now_ms = self.hooks.now_ms();
                    let skipped = self.db.write_tx(|tx| {
                        let mut c = tx
                            .get_conversation(cid)?
                            .ok_or_else(|| MLSError::group_not_found(cid))?;
                        let verified = chat_wire::verify_pruned_application_receipt(
                            rcpt_val,
                            &rcpt_sec1,
                            &c.sequencer_did,
                            cid,
                            &c.group_id,
                            entry_id,
                            entry_seq,
                        )?;
                        if verified.generation != c.generation {
                            return Err(MLSError::Cryptography(
                                "I13: erased entry receipt generation mismatch".into(),
                            ));
                        }
                        if outer_sender.is_some_and(|(did, device)| {
                            did != verified.sender_did || device != verified.sender_device_id
                        }) {
                            return Err(MLSError::Cryptography(
                                "erased entry outer sender mismatch".into(),
                            ));
                        }
                        // A marker naming another sender does not cover this entry.
                        if !super::message_erase::is_erased_for(
                            tx,
                            cid,
                            msg_id,
                            &verified.sender_did,
                        )? {
                            return Ok(false);
                        }
                        let own_device = verified.sender_did == self.normalized_did
                            && verified.sender_device_id == canonical_dev_id;
                        if !own_device {
                            super::send_counter::record_peer_send_counter(
                                tx,
                                cid,
                                verified.generation,
                                verified.epoch,
                                &verified.sender_did,
                                &verified.sender_device_id,
                                send_counter,
                                entry_seq,
                                now_ms,
                            )?;
                        }
                        tx.delete_message_pending_op(NATIVE_ARCHIVE_RECEIPT_OP, cid, msg_id)?;
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        tx.upsert_conversation(&c)?;
                        Ok(true)
                    })?;
                    if skipped {
                        pass.max_seq = pass.max_seq.max(entry_seq);
                        pass.applied = pass.applied.saturating_add(1);
                        continue;
                    }
                }

                let already_have = self
                    .db
                    .read_tx(|tx| tx.get_conversation_message(cid, msg_id))?
                    .is_some();
                #[cfg(feature = "sim")]
                let already_have = already_have
                    && !(self.sim_reopened
                        && crate::planted::is_planted_bug_active(
                            crate::planted::PlantedBug::P12SkipMessageIdDedupeAfterCrashRestart,
                        ));
                let has_archive_evidence = self.db.read_tx(|tx| {
                    Ok(tx
                        .get_labyrinth_state(&format!("native.message:{cid}:{msg_id}"))?
                        .is_some())
                })?;
                if already_have && has_archive_evidence {
                    let receipt = entry
                        .get("sequencerReceipt")
                        .filter(|value| value.is_object())
                        .ok_or_else(|| {
                            MLSError::Cryptography(
                                "I13: cached application entry missing sequencerReceipt".into(),
                            )
                        })?;
                    let entry_id = entry
                        .get("entryId")
                        .and_then(Value::as_str)
                        .unwrap_or(msg_id);
                    // A verified signed body always names its counter; only a pruned entry,
                    // whose body is gone, completes without one.
                    let send_counter = body.get("sendCounter").and_then(Value::as_u64);
                    if verified_application_body.is_some() && send_counter.is_none() {
                        return Err(MLSError::Cryptography(
                            "applicationSendBody missing sendCounter".into(),
                        ));
                    }
                    self.finish_received_archive_evidence(
                        cid,
                        msg_id,
                        entry_seq,
                        entry_id,
                        receipt,
                        outer_sender,
                        send_counter,
                        canonical_dev_id,
                    )?;
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }
                // Enforce `I13` on every remaining path: the entry's own sequencer receipt.
                let rcpt_val = entry
                    .get("sequencerReceipt")
                    .filter(|v| v.is_object())
                    .ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "I13: applicationEntry {msg_id} at seq {entry_seq} missing sequencerReceipt"
                        ))
                    })?;
                let expected_rcpt_entry_id = entry
                    .get("entryId")
                    .and_then(|v| v.as_str())
                    .unwrap_or(msg_id);
                // The exact method the receipt's `kid` names, resolved outside `write_tx` (`I6`).
                let receipt_key = || -> Result<Vec<u8>, MLSError> {
                    let kid = chat_wire::sequencer_receipt_kid(&convo.sequencer_did, rcpt_val)?;
                    self.resolve_sequencer_receipt_key(&convo.sequencer_did, kid)?
                        .ok_or_else(|| {
                            MLSError::Cryptography(format!(
                                "I13: unable to resolve `{}` receipt method {kid}",
                                convo.sequencer_did
                            ))
                        })
                };
                if entry.get("payloadPruned").and_then(Value::as_bool) == Some(true) {
                    // Only the signed receipt remains: it must sequence exactly this entry.
                    let rcpt_sec1 = receipt_key()?;
                    self.db.write_tx(|tx| {
                        let mut c = tx
                            .get_conversation(cid)?
                            .ok_or_else(|| MLSError::group_not_found(cid))?;
                        let pruned = chat_wire::verify_pruned_application_receipt(
                            rcpt_val,
                            &rcpt_sec1,
                            &c.sequencer_did,
                            cid,
                            &c.group_id,
                            expected_rcpt_entry_id,
                            entry_seq,
                        )?;
                        if pruned.generation != c.generation {
                            return Err(MLSError::Cryptography(
                                "I13: pruned receipt generation mismatch".into(),
                            ));
                        }
                        let own_device = pruned.sender_did == self.normalized_did
                            && pruned.sender_device_id == canonical_dev_id;
                        if tx.get_conversation_message(cid, msg_id)?.is_none() {
                            // Pruned before this device ever held it: keep the signed receipt as
                            // durable evidence and show a neutral placeholder at its seq.
                            let evidence = chat_wire::UnavailableEntryEvidence {
                                version: 1,
                                conversation_id: cid.to_owned(),
                                message_id: msg_id.to_owned(),
                                entry_id: expected_rcpt_entry_id.to_owned(),
                                seq: entry_seq,
                                generation: pruned.generation,
                                epoch: pruned.epoch,
                                sender_did: pruned.sender_did.clone(),
                                sender_device_id: pruned.sender_device_id.clone(),
                                reason: chat_wire::PAYLOAD_PRUNED_REASON.to_owned(),
                                receipt: rcpt_val.clone(),
                                recorded_at_ms: now_ms,
                            };
                            tx.insert_message(&evidence.placeholder_row(&c.group_id, own_device)?)?;
                            tx.put_labyrinth_state(
                                &chat_wire::unavailable_message_key(cid, msg_id),
                                &serde_json::to_vec(&evidence)?,
                                now_ms,
                            )?;
                        }
                        if !own_device {
                            // Its counter is unknowable here: count the entry so the sender's
                            // next counter is still compared exactly, without inventing one.
                            super::send_counter::record_peer_send_counter(
                                tx,
                                cid,
                                pruned.generation,
                                pruned.epoch,
                                &pruned.sender_did,
                                &pruned.sender_device_id,
                                None,
                                entry_seq,
                                now_ms,
                            )?;
                        }
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        tx.upsert_conversation(&c)
                    })?;
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }

                let current = self
                    .db
                    .read_tx(|tx| tx.get_conversation(cid))?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                let peer_counter = if entry_seq > current.last_seq {
                    self.verify_application_prior_or_flag_fork(cid, entry_seq, body, || {
                        let leaf_key = self.participant_leaf_key(
                            cid,
                            signed_req,
                            &flat_auth_keys,
                            canonical_dev_id,
                            signer,
                        )?;
                        let aad =
                            canonical_application_aad_bytes(body.get("aad").ok_or_else(|| {
                                MLSError::Cryptography(
                                    "signed application body missing MLS AAD".into(),
                                )
                            })?)
                            .map_err(|error| {
                                MLSError::Cryptography(format!(
                                    "invalid signed application AAD: {error}"
                                ))
                            })?;
                        let (commitment, attestation) =
                            verify_application_aad_archive_evidence(&aad, cid, msg_id)?;
                        let sender_did = body["actorDid"].as_str().ok_or_else(|| {
                            MLSError::Cryptography("applicationSendBody missing actorDid".into())
                        })?;
                        let sender_device_id = body["actorDeviceId"].as_str().ok_or_else(|| {
                            MLSError::Cryptography(
                                "applicationSendBody missing actorDeviceId".into(),
                            )
                        })?;
                        if attestation.sender_did != sender_did
                            || attestation.sender_device_id != sender_device_id
                            || attestation.sender_transport_public_key.as_slice()
                                != leaf_key.as_slice()
                        {
                            return Err(MLSError::Cryptography(
                                "fork evidence sender is not the signed current leaf".into(),
                            ));
                        }
                        let epoch = body["prior"]["epoch"]
                            .as_i64()
                            .and_then(|epoch| u64::try_from(epoch).ok())
                            .ok_or_else(|| {
                                MLSError::Cryptography(
                                    "applicationSendBody prior epoch is invalid".into(),
                                )
                            })?;
                        let rcpt_sec1 = receipt_key()?;
                        let (receipt_seq, receipt_generation, _) =
                            chat_wire::parse_and_verify_i13_sequencer_receipt(
                                rcpt_val,
                                &rcpt_sec1,
                                &current.sequencer_did,
                                cid,
                                &current.group_id,
                                epoch,
                                expected_rcpt_entry_id,
                                msg_id,
                                &commitment,
                                Some(&attestation),
                            )?;
                        if i64::try_from(receipt_seq).ok() != Some(entry_seq) {
                            return Err(MLSError::Cryptography(format!(
                                "I13: receipt seq {receipt_seq} != entry seq {entry_seq}"
                            )));
                        }
                        if receipt_generation != current.generation.max(0) as u64 {
                            return Err(MLSError::Cryptography(
                                "I13: receipt generation mismatch".into(),
                            ));
                        }
                        Ok(())
                    })?;
                    let sender_did = body["actorDid"].as_str().unwrap_or_default();
                    let sender_device_id = body["actorDeviceId"].as_str().unwrap_or_default();
                    if sender_did == self.normalized_did && sender_device_id == canonical_dev_id {
                        None
                    } else {
                        let send_counter = body["sendCounter"].as_u64().ok_or_else(|| {
                            MLSError::Cryptography("applicationSendBody missing sendCounter".into())
                        })?;
                        let generation = body["prior"]["generation"].as_i64().ok_or_else(|| {
                            MLSError::Cryptography(
                                "applicationSendBody prior missing generation".into(),
                            )
                        })?;
                        let epoch = body["prior"]["epoch"].as_i64().ok_or_else(|| {
                            MLSError::Cryptography("applicationSendBody prior missing epoch".into())
                        })?;
                        self.db.read_tx(|tx| {
                            super::send_counter::check_peer_send_counter(
                                tx,
                                cid,
                                generation,
                                epoch,
                                sender_did,
                                sender_device_id,
                                send_counter,
                            )
                        })?;
                        Some((
                            generation,
                            epoch,
                            sender_did.to_owned(),
                            sender_device_id.to_owned(),
                            send_counter,
                        ))
                    }
                } else {
                    None
                };

                let app_obj = body
                    .get("applicationMessage")
                    .or_else(|| entry.get("applicationMessage"))
                    .unwrap_or(entry);
                let ct_bytes = chat_wire::json_bytes(
                    app_obj
                        .get("bytes")
                        .or_else(|| entry.get("ciphertext"))
                        .ok_or_else(|| {
                            MLSError::invalid_input("applicationMessageEntry missing bytes")
                        })?,
                )?;

                if crate::planted::is_planted_bug_active(
                    crate::planted::PlantedBug::P13AdvanceSeqCursorBeforeDurableStore,
                ) {
                    self.db.write_tx(|tx| {
                        if let Some(mut c) = tx.get_conversation(cid)? {
                            c.last_seq = c.last_seq.max(entry_seq);
                            c.updated_at_ms = now_ms;
                            tx.upsert_conversation(&c)?;
                        }
                        Ok(())
                    })?;
                    return Err(MLSError::Internal(
                        "sim planted P13: interrupted after durable cursor advance before message storage"
                            .to_string(),
                    ));
                }
                if let Some(raw) = self
                    .db
                    .read_tx(|tx| tx.get_message_pending_op("application_send", cid, msg_id))?
                {
                    let pending: super::live_plane::PendingApplicationSend =
                        serde_json::from_str(&raw)
                            .map_err(|e| MLSError::Internal(format!("parse pending send: {e}")))?;
                    let reserved_ciphertext = STANDARD
                        .decode(&pending.archive.mls_ciphertext_b64)
                        .map_err(|e| MLSError::Internal(format!("pending send ciphertext: {e}")))?;
                    if pending.archive.conversation_id != cid
                        || pending.archive.sender_did != self.normalized_did
                        || pending.archive.sender_device_id != canonical_dev_id
                        || ct_bytes != reserved_ciphertext
                    {
                        return Err(MLSError::Cryptography(
                            "pending send does not match sequenced application ciphertext".into(),
                        ));
                    }
                    // Own MLS ciphertext is not decryptable. Recover only from the exact durable
                    // send journal, with the same I13 receipt verification as a successful send.
                    self.finish_application_send(
                        pending,
                        rcpt_val,
                        expected_rcpt_entry_id,
                        Some(entry_seq),
                        true,
                    )?;
                    self.notify_change(PlatformChangeEvent::MessagesUpdated {
                        conversation_id: cid.to_string(),
                    });
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }
                let rcpt_sec1 = receipt_key()?;
                // Set only when OpenMLS can never open this current-epoch entry for this device.
                let mut undecryptable = None;
                let decrypt_result = self.db.write_tx(|tx| {
                    let mut c = tx
                        .get_conversation(cid)?
                        .ok_or_else(|| MLSError::group_not_found(cid))?;
                    if let Some((generation, epoch, sender_did, sender_device_id, send_counter)) =
                        &peer_counter
                    {
                        super::send_counter::record_peer_send_counter(
                            tx,
                            cid,
                            *generation,
                            *epoch,
                            sender_did,
                            sender_device_id,
                            Some(*send_counter),
                            entry_seq,
                            now_ms,
                        )?;
                    }
                    let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                    let provider = self.hooks.openmls_provider(storage);
                    let msg_in = MlsMessageIn::tls_deserialize_exact(&ct_bytes).map_err(|e| {
                        MLSError::Cryptography(format!("deserialize app msg: {e:?}"))
                    })?;
                    let proto = msg_in
                        .try_into_protocol_message()
                        .map_err(|e| MLSError::Cryptography(format!("app protocol msg: {e:?}")))?;
                    let msg_epoch = proto.epoch().as_u64() as i64;
                    let already_missing_msg = tx.get_conversation_message(cid, msg_id)?.is_none();
                    // No group, no roster to authenticate against: never store, advance or ACK.
                    let (
                        processed,
                        aad_bytes,
                        sender_did_owned,
                        sender_dev_id_owned,
                        member_sig_key,
                        expected_member_dids,
                    ) = self
                        .with_cached_group(
                            &c.group_id,
                            || {
                                MlsGroup::load(
                                    provider.storage(),
                                    &GroupId::from_slice(&c.group_id),
                                )
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))
                            },
                            |group| {
                                let current_epoch = proto.epoch() == group.epoch();
                                let eligible_for_gap =
                                    current_epoch && entry_seq > c.last_seq && already_missing_msg;
                                let processed =
                                    group.process_message(&provider, proto).map_err(|e| {
                                        if eligible_for_gap {
                                            undecryptable = chat_wire::permanent_decrypt_failure(&e)
                                                .map(|reason| (reason, msg_epoch));
                                        }
                                        MLSError::Cryptography(format!("decrypt app msg: {e:?}"))
                                    })?;
                                let sender_cred = processed.credential().clone();
                                let aad_bytes = processed.aad().to_vec();
                                let signed_aad = canonical_application_aad_bytes(
                                    body.get("aad").ok_or_else(|| {
                                        MLSError::Cryptography(
                                            "signed application body missing MLS AAD".into(),
                                        )
                                    })?,
                                )
                                .map_err(|error| {
                                    MLSError::Cryptography(format!(
                                        "invalid signed application AAD: {error}"
                                    ))
                                })?;
                                if signed_aad != aad_bytes {
                                    return Err(MLSError::Cryptography(
                                        "decrypted MLS AAD differs from signed outer application AAD"
                                            .into(),
                                    ));
                                }

                                // Verify sender leaf binding against PDS `blue.catbird.chat.device` (`I4`)!
                                let (s_did_owned, s_dev_owned) = {
                                    let sender_id_str =
                                        std::str::from_utf8(sender_cred.serialized_content())
                                            .map_err(|_| {
                                                MLSError::Cryptography(
                                                    "non-UTF8 credential".to_string(),
                                                )
                                            })?;
                                    let (s_did, s_dev) =
                                        sender_id_str.split_once('#').ok_or_else(|| {
                                            MLSError::Cryptography(
                                                "unscoped credential".to_string(),
                                            )
                                        })?;
                                    if body["actorDid"].as_str() != Some(s_did)
                                        || body["actorDeviceId"].as_str() != Some(s_dev)
                                    {
                                        return Err(MLSError::Cryptography(
                                            "verified outer sender differs from decrypted MLS sender"
                                                .into(),
                                        ));
                                    }
                                    (s_did.to_owned(), s_dev.to_owned())
                                };
                                let member = group
                                    .members()
                                    .find(|m| {
                                        m.credential.serialized_content()
                                            == sender_cred.serialized_content()
                                    })
                                    .ok_or_else(|| {
                                        MLSError::Cryptography(
                                            "I4: applicationMessage sender leaf not in group roster"
                                                .to_string(),
                                        )
                                    })?;
                                chat_wire::verify_leaf_slice_i4(
                                    member.credential.serialized_content(),
                                    member.signature_key.as_slice(),
                                    &flat_auth_keys,
                                )?;
                                let member_sig_key = member.signature_key.clone();
                                let expected_member_dids: Vec<String> = group
                                    .members()
                                    .map(|m| {
                                        root_did_from_credential_bytes(
                                            m.credential.serialized_content(),
                                        )
                                        .map(|(did, _)| did)
                                    })
                                    .collect::<Result<std::collections::BTreeSet<_>, _>>()?
                                    .into_iter()
                                    .collect();
                                Ok((
                                    processed,
                                    aad_bytes,
                                    s_did_owned,
                                    s_dev_owned,
                                    member_sig_key,
                                    expected_member_dids,
                                ))
                            },
                        )?
                        .ok_or_else(|| MLSError::group_not_found(cid))?;
                    let sender_did = sender_did_owned.as_str();
                    let sender_dev_id = sender_dev_id_owned.as_str();

                    let ProcessedMessageContent::ApplicationMessage(app_msg) =
                        processed.into_content()
                    else {
                        return Err(MLSError::Cryptography(
                            "expected ApplicationMessage".to_string(),
                        ));
                    };
                    let plaintext = app_msg.into_bytes();
                    let (parsed, verified_commitment_opt, original_sender_attestation) =
                        extract_classified_body_and_verify_aad(&plaintext, &aad_bytes)?;
                    let json_str = parsed.canonical_json;
                    let is_displayable = parsed.is_displayable;
                    let verified_commitment = verified_commitment_opt.ok_or_else(|| {
                        MLSError::Cryptography(
                            "I13: applicationEntry missing verified AAD archiveCommitment"
                                .to_string(),
                        )
                    })?;
                    let original_sender_attestation =
                        original_sender_attestation.ok_or_else(|| {
                            MLSError::Cryptography(
                                "application message missing original sender archive attestation"
                                    .into(),
                            )
                        })?;
                    if original_sender_attestation.sender_did != sender_did
                        || original_sender_attestation.sender_device_id != sender_dev_id
                        || original_sender_attestation
                            .sender_transport_public_key
                            .as_slice()
                            != member_sig_key.as_slice()
                    {
                        return Err(MLSError::Cryptography(
                            "original sender attestation differs from decrypted MLS sender leaf"
                                .into(),
                        ));
                    }

                    let (rcpt_seq, rcpt_generation, archived_receipt_json) =
                        chat_wire::parse_and_verify_i13_sequencer_receipt(
                            rcpt_val,
                            &rcpt_sec1,
                            &c.sequencer_did,
                            cid,
                            &c.group_id,
                            msg_epoch.max(0) as u64,
                            expected_rcpt_entry_id,
                            msg_id,
                            &verified_commitment,
                            Some(&original_sender_attestation),
                        )?;
                    if rcpt_seq as i64 != entry_seq {
                        return Err(MLSError::Cryptography(format!(
                            "I13: receipt seq {rcpt_seq} != entry seq {entry_seq}"
                        )));
                    }
                    if is_channel_entry_sync {
                        let d1_key = channel_scaling::channel_d1_state_key(cid);
                        if let Some(raw) = tx.get_account_meta(&d1_key)? {
                            if let Ok(mut d1_state) =
                                serde_json::from_str::<ChannelD1VerificationState>(&raw)
                            {
                                d1_state.upsert_leaf(
                                    sender_did,
                                    sender_dev_id,
                                    member_sig_key.as_slice(),
                                    ChannelD1LeafStatus::Verified,
                                    now_ms,
                                );
                                tx.put_account_meta(
                                    &d1_key,
                                    &serde_json::to_string(&d1_state)?,
                                    now_ms,
                                )?;
                            }
                        }
                    }
                    // The receipt's generation is not signed: bind it to the local conversation
                    // so retained evidence only ever carries an authenticated generation.
                    if rcpt_generation != c.generation.max(0) as u64 {
                        return Err(MLSError::Cryptography(
                            "I13: receipt generation mismatch".into(),
                        ));
                    }
                    if crate::client::deletion_authority::suppress_local_frame(
                        tx,
                        cid,
                        sender_did,
                        sender_dev_id,
                        entry_seq,
                        rcpt_val["issuedAtMs"].as_i64(),
                    )? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        return tx.upsert_conversation(&c);
                    }
                    // An edit of a message erased here for the same sender: verified above,
                    // stored nowhere (no row, evidence or witness copy carries its new text).
                    if super::message_erase::is_frame_erased(
                        tx, cid, msg_id, sender_did, &json_str,
                    )? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        return tx.upsert_conversation(&c);
                    }
                    // §5.4 postPolicy verification against immutable MLS control-log role at
                    // `entry_seq`: live violation still advances MLS ratchet, per-sender counter,
                    // and `last_seq` above so the conversation never wedges.
                    if !evaluate_channel_post_policy_in_tx(
                        tx, cid, sender_did, entry_seq, msg_id, now_ms,
                    )? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = now_ms;
                        return tx.upsert_conversation(&c);
                    }
                    let inner =
                        crate::messaging::receive::PrivateMessagePlaintextEnvelope::from_padded_bytes(
                            &plaintext,
                        )?;
                    let canonical_frame = String::from_utf8(inner.canonical_payload_bytes)
                        .map_err(|e| MLSError::Cryptography(format!("archive frame UTF-8: {e}")))?;
                    serde_json::from_str::<crate::orchestrator::MLSMessagePayload>(
                        &canonical_frame,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("archive frame payload: {e}")))?;
                    let archive = QueuedLabyrinthArchivePayload {
                        version: 1,
                        message_id: msg_id.to_owned(),
                        conversation_id: cid.to_owned(),
                        group_id_hex: hex::encode(&c.group_id),
                        epoch: msg_epoch,
                        expected_member_dids,
                        seq: entry_seq,
                        sender_did: sender_did.to_owned(),
                        sender_device_id: sender_dev_id.to_owned(),
                        sequencer_did: c.sequencer_did.clone(),
                        space_uri: c.space_uri.clone(),
                        plaintext_json: json_str.clone(),
                        labyrinth_frame_json: canonical_frame,
                        mls_ciphertext_b64: STANDARD.encode(&ct_bytes),
                        frame_nonce_b64: Some(STANDARD.encode(inner.frame_nonce)),
                        sequencer_receipt_json: Some(archived_receipt_json),
                        original_sender_attestation_json: Some(
                            serde_json::to_string(&original_sender_attestation).map_err(
                                |error| {
                                    MLSError::Internal(format!(
                                        "serialize original sender archive attestation: {error}"
                                    ))
                                },
                            )?,
                        ),
                        created_at_ms: now_ms,
                    };
                    tx.put_labyrinth_state(
                        &format!("native.message:{cid}:{msg_id}"),
                        &serde_json::to_vec(&archive)?,
                        now_ms,
                    )?;
                    super::archive_policy::observe_frame(tx, &archive)?;
                    tx.put_labyrinth_state(
                        &format!("push.verified_receipt:{cid}:{msg_id}"),
                        b"1",
                        now_ms,
                    )?;
                    // Witness copy: Partridge v1 (`direct`/`group`) witnesses unconditionally;
                    // Partridge v2 (`channel`) uses deterministic `k=2` recent-sender sampling.
                    self.maybe_enqueue_witness_archive_tx(tx, &c, &archive, now_ms)?;

                    tx.insert_message(&MessageRow {
                        message_id: msg_id.to_string(),
                        conversation_id: cid.to_string(),
                        group_id: c.group_id.clone(),
                        epoch: msg_epoch,
                        seq: entry_seq,
                        sender_did: sender_did.to_string(),
                        sender_device_id: sender_dev_id.to_string(),
                        plaintext_json: json_str,
                        created_at_ms: now_ms,
                        is_own: sender_did == self.normalized_did,
                    })?;
                    c.last_seq = c.last_seq.max(entry_seq);
                    if sender_did != self.normalized_did && is_displayable {
                        c.unread_count = c.unread_count.saturating_add(1);
                    }
                    c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&c)
                });
                #[cfg(feature = "sim")]
                if decrypt_result.is_err()
                    && crate::planted::is_planted_bug_active(
                        crate::planted::PlantedBug::P9AutomatedForcedRejoinOnDecryptFailure,
                    )
                {
                    self.plant_p9_automated_forced_rejoin(cid, canonical_dev_id, signer)?;
                }
                if let (Err(error), Some((reason, epoch))) = (&decrypt_result, undecryptable) {
                    // Never fail-stop or force a rejoin here: later entries, Commits above all,
                    // must still apply. The failed attempt rolled back; record the gap instead.
                    tracing::warn!(
                        conversation_id = cid,
                        seq = entry_seq,
                        reason,
                        %error,
                        "recording permanently undecryptable application entry"
                    );
                    let notified = self.record_undecryptable_entry(
                        &chat_wire::UndecryptableEntryEvidence {
                            version: 1,
                            conversation_id: cid.to_owned(),
                            message_id: msg_id.to_owned(),
                            entry_id: expected_rcpt_entry_id.to_owned(),
                            seq: entry_seq,
                            epoch,
                            sender_did: body["actorDid"].as_str().unwrap_or_default().to_owned(),
                            sender_device_id: body["actorDeviceId"]
                                .as_str()
                                .unwrap_or_default()
                                .to_owned(),
                            send_counter: peer_counter
                                .as_ref()
                                .map(|(_, _, _, _, send_counter)| *send_counter),
                            reason: reason.to_owned(),
                            recorded_at_ms: now_ms,
                        },
                        &body["aad"],
                        rcpt_val,
                        &rcpt_sec1,
                        &flat_auth_keys,
                    )?;
                    if !notified {
                        self.notify_change(PlatformChangeEvent::MessagesUpdated {
                            conversation_id: cid.to_string(),
                        });
                    }
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }
                decrypt_result?;

                self.notify_change(PlatformChangeEvent::MessagesUpdated {
                    conversation_id: cid.to_string(),
                });
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            return Err(MLSError::Cryptography(format!(
                "unexpected conversation entry kind {kind:?}"
            )));
        }

        Ok(())
    }

    #[cfg(feature = "sim")]
    fn plant_p9_automated_forced_rejoin(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<(), MLSError> {
        let convo_uuid = uuid::Uuid::parse_str(cid)
            .map_err(|e| MLSError::Internal(format!("invalid conversation UUID: {e}")))?;
        let prior_coords = self.load_or_build_conversation_coords(cid)?;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;
        let transition_uuid = self.hooks.uuid_v4();
        let transition_id = transition_uuid.to_string();
        let (_, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let now_ms = self.hooks.now_ms();

        let maybe_rejoin = self.db.write_tx(|tx| {
            let Some(mut convo) = tx.get_conversation(cid)? else {
                return Ok(None);
            };
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let Some(mut old_group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group for P9: {e:?}")))?
            else {
                return Ok(None);
            };
            let metadata_carry = self.metadata_snapshot_plaintext_for_carry_forward(
                tx,
                cid,
                &convo.group_id,
                &mut old_group,
                &provider,
            )?;

            let group_info_bytes = old_group
                .export_group_info(provider.crypto(), signer, true)
                .map_err(|e| MLSError::Cryptography(format!("P9 export_group_info: {e:?}")))?
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("P9 serialize GroupInfo: {e:?}")))?;
            old_group
                .delete(provider.storage())
                .map_err(|e| MLSError::Internal(format!("P9 delete_group: {e:?}")))?;

            let MlsMessageBodyIn::GroupInfo(verifiable_group_info) =
                MlsMessageIn::tls_deserialize_exact(&group_info_bytes)
                    .map_err(|e| MLSError::Cryptography(format!("P9 parse GroupInfo: {e:?}")))?
                    .extract()
            else {
                return Err(MLSError::Internal("P9 non-GroupInfo".into()));
            };
            let aad_prior = chat_wire::build_aad_prior_coordinate(
                &convo_uuid,
                &convo.group_id,
                prior_gen,
                prior_sv,
                prior_epoch as i64,
                &prior_gch,
                &prior_ctag,
            );
            let commit_aad_val = json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                "generation": prior_gen,
                "transitionId": STANDARD.encode(transition_uuid.as_bytes()),
                "prior": aad_prior,
            });
            let commit_aad_bytes = canonical_commit_aad_bytes(&commit_aad_val)
                .map_err(|e| MLSError::Cryptography(format!("P9 commit AAD: {e}")))?;
            let scoped_id = format!("{}#{}", self.normalized_did, canonical_dev_id);
            let caps = Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[crate::CLEAN_CHAT_CIPHERSUITE]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            );
            self.evict_cached_group(&convo.group_id);
            let (mut group, bundle) = MlsGroup::external_commit_builder()
                .with_config(build_join_config())
                .with_aad(commit_aad_bytes)
                .skip_lifetime_validation()
                .build_group(
                    &provider,
                    verifiable_group_info,
                    CredentialWithKey {
                        credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                        signature_key: signer.public().into(),
                    },
                )
                .map_err(|e| MLSError::Cryptography(format!("P9 external build_group: {e:?}")))?
                .leaf_node_parameters(
                    LeafNodeParameters::builder()
                        .with_capabilities(caps)
                        .build(),
                )
                .load_psks(provider.storage())
                .map_err(|e| MLSError::Cryptography(format!("P9 external load_psks: {e:?}")))?
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|e| MLSError::Cryptography(format!("P9 external build: {e:?}")))?
                .finalize(&provider)
                .map_err(|e| MLSError::Cryptography(format!("P9 external finalize: {e:?}")))?;
            let commit_bytes = bundle
                .commit()
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("P9 serialize external commit: {e:?}")))?;
            let next_epoch = group.epoch().as_u64();
            let (next_gch, next_ctag) =
                chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            let carried_snap = self.reencrypt_metadata_snapshot_for_epoch(
                metadata_carry,
                &mut group,
                &provider,
                &convo.group_id,
                &convo_uuid,
                prior_gen,
                next_epoch,
                &next_gch,
                &next_ctag,
            )?;
            convo.epoch = next_epoch as i64;
            convo.updated_at_ms = now_ms;
            tx.upsert_conversation(&convo)?;
            Ok(Some((
                convo.group_id,
                commit_aad_val,
                commit_bytes,
                next_epoch,
                next_gch,
                next_ctag,
                carried_snap,
            )))
        })?;

        if let Some((group_id, aad, commit_bytes, next_epoch, next_gch, next_ctag, snap)) =
            maybe_rejoin
        {
            let next_coords = json!({
                "conversationId": cid,
                "generation": prior_gen,
                "stateVersion": prior_sv + 1,
                "groupId": { "$bytes": STANDARD.encode(&group_id) },
                "epoch": next_epoch,
                "groupContextHash": { "$bytes": STANDARD.encode(next_gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(next_ctag) },
                "lifecycle": "active",
            });
            let commit_sha256: [u8; 32] = Sha256::digest(&commit_bytes).into();
            let body = json!({
                "$type": "blue.catbird.chat.defs#commitTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-COMMIT\0",
                "transitionId": transition_id,
                "idempotencyKey": transition_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "signedAt": self.hooks.now_rfc3339_millis(),
                "prior": prior_coords,
                "next": next_coords,
                "aad": aad,
                "manifest": {
                    "participantChanges": [],
                    "leafChanges": [],
                },
                "commit": {
                    "framing": "mlsMessage",
                    "contentType": "publicMessageCommit",
                    "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                    "sha256": STANDARD.encode(commit_sha256),
                },
                "metadataSnapshot": snap,
            });
            let _ = self.submit_signed_chat_op(
                canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::SubmitTransition,
                &body,
                signer,
            );
        }
        Ok(())
    }

    /// Coalesce a contiguous prefix of normal inbound peer `ApplicationSend` entries into one
    /// FULL-synchronous `db.write_tx` using per-entry `SAVEPOINT`s (`I6`, `I7`, `I13`).
    ///
    /// Pre-verifies outer Ed25519 signatures and resolves sequencer receipt keys strictly outside
    /// `write_tx` (`I6`). Any special case (erased message, NSE pre-decrypted duplicate, own send
    /// journal, fork/coordinate mismatch, planted sim bug, or decrypt/receipt error) stops the
    /// batch cleanly at that exact entry boundary after committing the applied prefix so the main
    /// single-entry loop handles that entry with 100% unchanged semantics.
    #[allow(clippy::too_many_arguments)]
    fn try_apply_inbound_application_batch(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        sequencer_did: &str,
        remaining_entries: &[Value],
        start_expected_seq: i64,
        has_pending_receipt: impl Fn(i64) -> bool,
        flat_auth_keys: &[AuthorizedPeerDeviceKey],
    ) -> Result<usize, MLSError> {
        if crate::planted::is_planted_bug_active(
            crate::planted::PlantedBug::P9AutomatedForcedRejoinOnDecryptFailure,
        ) || crate::planted::is_planted_bug_active(
            crate::planted::PlantedBug::P13AdvanceSeqCursorBeforeDurableStore,
        ) {
            return Ok(0);
        }
        #[cfg(feature = "sim")]
        if self.sim_reopened
            && crate::planted::is_planted_bug_active(
                crate::planted::PlantedBug::P12SkipMessageIdDedupeAfterCrashRestart,
            )
        {
            return Ok(0);
        }

        let is_channel_batch = self
            .db
            .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{cid}")))?
            .as_deref()
            == Some("channel");
        if is_channel_batch {
            // Let channel inbound application messages run through the single-entry path so JIT
            // `D-1` verification, `O12` quarantine, and `ChannelD1VerificationState` updates apply
            // cleanly on every message.
            return Ok(0);
        }

        struct PreparedInboundApp<'a> {
            entry_seq: i64,
            msg_id: &'a str,
            expected_rcpt_entry_id: &'a str,
            rcpt_val: &'a Value,
            rcpt_sec1: Vec<u8>,
            verified_body: Value,
            prior: Value,
            prior_epoch: i64,
            prior_gen: i64,
            actor_did: String,
            actor_dev_id: String,
            send_counter: u64,
            ct_bytes: Vec<u8>,
        }

        let mut prepared = Vec::new();
        let mut expected_seq = start_expected_seq;
        let mut cached_kid_sec1: Option<(String, Vec<u8>)> = None;

        for entry in remaining_entries {
            let Some(entry_seq) = entry.get("seq").and_then(Value::as_i64).filter(|s| *s >= 1)
            else {
                break;
            };
            if entry_seq != expected_seq || has_pending_receipt(entry_seq) {
                break;
            }
            let label = entry.get("$type").and_then(Value::as_str);
            let signed_req = entry.get("signedRequest").unwrap_or(entry);
            let raw_body = signed_req.get("body").unwrap_or(signed_req);
            let body_type = raw_body.get("$type").and_then(Value::as_str).unwrap_or("");
            let is_application = label.map_or(
                body_type == SignedMutationKind::ApplicationSend.type_id(),
                |lbl| lbl == crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
            );
            if !is_application || entry.get("payloadPruned").and_then(Value::as_bool) == Some(true)
            {
                break;
            }
            let msg_id = raw_body
                .get("messageId")
                .or_else(|| entry.get("messageId"))
                .or_else(|| entry.get("entryId"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if msg_id.is_empty() {
                break;
            }
            let (Some(actor_did), Some(actor_dev_id)) = (
                raw_body.get("actorDid").and_then(Value::as_str),
                raw_body.get("actorDeviceId").and_then(Value::as_str),
            ) else {
                break;
            };
            if actor_did == self.normalized_did && actor_dev_id == canonical_dev_id {
                break;
            }
            let Some(outer_key) = flat_auth_keys
                .iter()
                .find(|k| k.did == actor_did && k.device_id == actor_dev_id)
            else {
                break;
            };
            let Ok(verified_body) = verify_signed_mutation_body(
                signed_req,
                SignedMutationKind::ApplicationSend,
                &outer_key.signature_public_key,
            ) else {
                break;
            };
            if verified_body["actorDid"].as_str() != Some(actor_did)
                || verified_body["actorDeviceId"].as_str() != Some(actor_dev_id)
                || verified_body["messageId"].as_str() != Some(msg_id)
                || verified_body["prior"]["conversationId"].as_str() != Some(cid)
                || entry
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .is_some_and(|conversation| conversation != cid)
            {
                break;
            }
            let Ok(prior) =
                chat_wire::canonicalize_wire_coordinate(&verified_body["prior"], Some(cid))
            else {
                break;
            };
            let (Some(prior_epoch), Some(prior_gen), Some(send_counter)) = (
                prior["epoch"].as_i64(),
                prior["generation"].as_i64(),
                verified_body["sendCounter"].as_u64(),
            ) else {
                break;
            };
            let Some(rcpt_val) = entry.get("sequencerReceipt").filter(|v| v.is_object()) else {
                break;
            };
            let Ok(kid) = chat_wire::sequencer_receipt_kid(sequencer_did, rcpt_val) else {
                break;
            };
            let rcpt_sec1 = if let Some((ref cached_kid, ref sec1)) = cached_kid_sec1 {
                if cached_kid == kid {
                    sec1.clone()
                } else {
                    match self.resolve_sequencer_receipt_key(sequencer_did, kid) {
                        Ok(Some(sec1)) => {
                            cached_kid_sec1 = Some((kid.to_owned(), sec1.clone()));
                            sec1
                        }
                        _ => break,
                    }
                }
            } else {
                match self.resolve_sequencer_receipt_key(sequencer_did, kid) {
                    Ok(Some(sec1)) => {
                        cached_kid_sec1 = Some((kid.to_owned(), sec1.clone()));
                        sec1
                    }
                    _ => break,
                }
            };
            let app_obj = verified_body
                .get("applicationMessage")
                .or_else(|| entry.get("applicationMessage"))
                .unwrap_or(entry);
            let Some(raw_ct_field) = app_obj.get("bytes").or_else(|| entry.get("ciphertext"))
            else {
                break;
            };
            let Ok(ct_bytes) = chat_wire::json_bytes(raw_ct_field) else {
                break;
            };
            let expected_rcpt_entry_id = entry
                .get("entryId")
                .and_then(Value::as_str)
                .unwrap_or(msg_id);

            prepared.push(PreparedInboundApp {
                entry_seq,
                msg_id,
                expected_rcpt_entry_id,
                rcpt_val,
                rcpt_sec1,
                verified_body,
                prior,
                prior_epoch,
                prior_gen,
                actor_did: actor_did.to_owned(),
                actor_dev_id: actor_dev_id.to_owned(),
                send_counter,
                ct_bytes,
            });
            let Some(next_seq) = expected_seq.checked_add(1) else {
                break;
            };
            expected_seq = next_seq;
        }

        if prepared.is_empty() {
            return Ok(0);
        }

        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            let Some(mut c) = tx.get_conversation(cid)? else {
                return Ok(0);
            };
            let local_coords_opt: Option<(i64, Value, Vec<u8>, Vec<u8>)> =
                if let Some(raw) = tx.get_account_meta(&format!("conversation_coords:{cid}"))? {
                    let parsed: Value = serde_json::from_str(&raw)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                    let canon = chat_wire::canonicalize_wire_coordinate(&parsed, Some(cid))?;
                    let l_epoch = canon["epoch"]
                        .as_i64()
                        .ok_or_else(|| MLSError::Internal("local coordinate missing epoch".into()))?;
                    let l_hash = chat_wire::json_bytes(&canon["groupContextHash"])?;
                    let l_tag = chat_wire::json_bytes(&canon["confirmationTag"])?;
                    Some((l_epoch, canon["generation"].clone(), l_hash, l_tag))
                } else {
                    None
                };
            let c_group_hex = hex::encode(&c.group_id);
            let mut applied = 0usize;

            for prep in &prepared {
                if prep.entry_seq <= c.last_seq {
                    break;
                }
                if super::message_erase::is_locally_erased(tx, cid, prep.msg_id)?
                    || tx.get_conversation_message(cid, prep.msg_id)?.is_some()
                    || tx.get_message_pending_op("application_send", cid, prep.msg_id)?.is_some()
                {
                    break;
                }
                if let Some((l_epoch, ref l_gen, ref l_hash, ref l_tag)) = local_coords_opt {
                    if prep.prior_epoch > l_epoch {
                        break;
                    }
                    if prep.prior_epoch == l_epoch {
                        if prep.prior["generation"] != *l_gen {
                            break;
                        }
                        let Ok(p_hash) = chat_wire::json_bytes(&prep.prior["groupContextHash"])
                        else {
                            break;
                        };
                        let Ok(p_tag) = chat_wire::json_bytes(&prep.prior["confirmationTag"])
                        else {
                            break;
                        };
                        if p_hash != *l_hash || p_tag != *l_tag {
                            break;
                        }
                    }
                }
                if super::send_counter::check_peer_send_counter(
                    tx,
                    cid,
                    prep.prior_gen,
                    prep.prior_epoch,
                    &prep.actor_did,
                    &prep.actor_dev_id,
                    prep.send_counter,
                )
                .is_err()
                {
                    break;
                }

                tx.conn()
                    .prepare_cached("SAVEPOINT app_batch_sp;")
                    .and_then(|mut s| s.execute([]))
                    .map_err(|e| map_rusqlite_err("SAVEPOINT app_batch_sp", &e))?;

                let mut entry_c = c.clone();
                let step_res = (|| -> Result<(), MLSError> {
                    if super::send_counter::has_own_receipt_mismatch_at_entry(
                        tx,
                        cid,
                        prep.entry_seq,
                        Some(prep.msg_id),
                    )? {
                        super::send_counter::check_own_receipt_at_entry(
                            tx,
                            cid,
                            prep.entry_seq,
                            Some(prep.msg_id),
                            now_ms,
                        )?;
                    }
                    super::send_counter::record_peer_send_counter(
                        tx,
                        cid,
                        prep.prior_gen,
                        prep.prior_epoch,
                        &prep.actor_did,
                        &prep.actor_dev_id,
                        Some(prep.send_counter),
                        prep.entry_seq,
                        now_ms,
                    )?;
                    let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                    let provider = self.hooks.openmls_provider(storage);
                    let msg_in = MlsMessageIn::tls_deserialize_exact(&prep.ct_bytes).map_err(
                        |e| MLSError::Cryptography(format!("deserialize app msg: {e:?}")),
                    )?;
                    let proto = msg_in
                        .try_into_protocol_message()
                        .map_err(|e| MLSError::Cryptography(format!("app protocol msg: {e:?}")))?;
                    let msg_epoch = proto.epoch().as_u64() as i64;
                    let (
                        processed,
                        aad_bytes,
                        sender_did_owned,
                        sender_dev_id_owned,
                        member_sig_key,
                        expected_member_dids,
                    ) = self
                        .with_cached_group(
                            &entry_c.group_id,
                            || {
                                MlsGroup::load(
                                    provider.storage(),
                                    &GroupId::from_slice(&entry_c.group_id),
                                )
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))
                            },
                            |group| {
                                let processed =
                                    group.process_message(&provider, proto).map_err(|e| {
                                        MLSError::Cryptography(format!("decrypt app msg: {e:?}"))
                                    })?;
                                let sender_cred = processed.credential().clone();
                                let aad_bytes = processed.aad().to_vec();
                                let signed_aad = canonical_application_aad_bytes(
                                    prep.verified_body.get("aad").ok_or_else(|| {
                                        MLSError::Cryptography(
                                            "signed application body missing MLS AAD".into(),
                                        )
                                    })?,
                                )
                                .map_err(|error| {
                                    MLSError::Cryptography(format!(
                                        "invalid signed application AAD: {error}"
                                    ))
                                })?;
                                if signed_aad != aad_bytes {
                                    return Err(MLSError::Cryptography(
                                        "decrypted MLS AAD differs from signed outer application AAD"
                                            .into(),
                                    ));
                                }
                                let (s_did_owned, s_dev_owned) = {
                                    let sender_id_str =
                                        std::str::from_utf8(sender_cred.serialized_content())
                                            .map_err(|_| {
                                                MLSError::Cryptography(
                                                    "non-UTF8 credential".to_string(),
                                                )
                                            })?;
                                    let (s_did, s_dev) =
                                        sender_id_str.split_once('#').ok_or_else(|| {
                                            MLSError::Cryptography(
                                                "unscoped credential".to_string(),
                                            )
                                        })?;
                                    if s_did != prep.actor_did || s_dev != prep.actor_dev_id {
                                        return Err(MLSError::Cryptography(
                                            "verified outer sender differs from decrypted MLS sender"
                                                .into(),
                                        ));
                                    }
                                    (s_did.to_owned(), s_dev.to_owned())
                                };
                                let member = group
                                    .members()
                                    .find(|m| {
                                        m.credential.serialized_content()
                                            == sender_cred.serialized_content()
                                    })
                                    .ok_or_else(|| {
                                        MLSError::Cryptography(
                                            "I4: applicationMessage sender leaf not in group roster"
                                                .to_string(),
                                        )
                                    })?;
                                chat_wire::verify_leaf_slice_i4(
                                    member.credential.serialized_content(),
                                    member.signature_key.as_slice(),
                                    flat_auth_keys,
                                )?;
                                let member_sig_key = member.signature_key.clone();
                                let expected_member_dids: Vec<String> = group
                                    .members()
                                    .map(|m| {
                                        root_did_from_credential_bytes(
                                            m.credential.serialized_content(),
                                        )
                                        .map(|(did, _)| did)
                                    })
                                    .collect::<Result<std::collections::BTreeSet<_>, _>>()?
                                    .into_iter()
                                    .collect();
                                Ok((
                                    processed,
                                    aad_bytes,
                                    s_did_owned,
                                    s_dev_owned,
                                    member_sig_key,
                                    expected_member_dids,
                                ))
                            },
                        )?
                        .ok_or_else(|| MLSError::group_not_found(cid))?;
                    let sender_did = sender_did_owned.as_str();
                    let sender_dev_id = sender_dev_id_owned.as_str();

                    let ProcessedMessageContent::ApplicationMessage(app_msg) =
                        processed.into_content()
                    else {
                        return Err(MLSError::Cryptography(
                            "expected ApplicationMessage".to_string(),
                        ));
                    };
                    let plaintext = app_msg.into_bytes();
                    let (parsed, verified_commitment_opt, original_sender_attestation) =
                        extract_classified_body_and_verify_aad(&plaintext, &aad_bytes)?;
                    let json_str = parsed.canonical_json;
                    let is_displayable = parsed.is_displayable;
                    let verified_commitment = verified_commitment_opt.ok_or_else(|| {
                        MLSError::Cryptography(
                            "I13: applicationEntry missing verified AAD archiveCommitment"
                                .to_string(),
                        )
                    })?;
                    let original_sender_attestation =
                        original_sender_attestation.ok_or_else(|| {
                            MLSError::Cryptography(
                                "application message missing original sender archive attestation"
                                    .into(),
                            )
                        })?;
                    if original_sender_attestation.sender_did != sender_did
                        || original_sender_attestation.sender_device_id != sender_dev_id
                        || original_sender_attestation
                            .sender_transport_public_key
                            .as_slice()
                            != member_sig_key.as_slice()
                    {
                        return Err(MLSError::Cryptography(
                            "original sender attestation differs from decrypted MLS sender leaf"
                                .into(),
                        ));
                    }

                    let (rcpt_seq, rcpt_generation, archived_receipt_json) =
                        chat_wire::parse_and_verify_i13_sequencer_receipt(
                            prep.rcpt_val,
                            &prep.rcpt_sec1,
                            &entry_c.sequencer_did,
                            cid,
                            &entry_c.group_id,
                            msg_epoch.max(0) as u64,
                            prep.expected_rcpt_entry_id,
                            prep.msg_id,
                            &verified_commitment,
                            Some(&original_sender_attestation),
                        )?;
                    if rcpt_seq as i64 != prep.entry_seq {
                        return Err(MLSError::Cryptography(format!(
                            "I13: receipt seq {rcpt_seq} != entry seq {}",
                            prep.entry_seq
                        )));
                    }
                    if rcpt_generation != entry_c.generation.max(0) as u64 {
                        return Err(MLSError::Cryptography(
                            "I13: receipt generation mismatch".into(),
                        ));
                    }
                    if crate::client::deletion_authority::suppress_local_frame(
                        tx,
                        cid,
                        sender_did,
                        sender_dev_id,
                        prep.entry_seq,
                        prep.rcpt_val["issuedAtMs"].as_i64(),
                    )? {
                        entry_c.last_seq = entry_c.last_seq.max(prep.entry_seq);
                        entry_c.updated_at_ms = now_ms;
                        return tx.upsert_conversation(&entry_c);
                    }
                    if super::message_erase::is_frame_erased(
                        tx,
                        cid,
                        prep.msg_id,
                        sender_did,
                        &json_str,
                    )? {
                        entry_c.last_seq = entry_c.last_seq.max(prep.entry_seq);
                        entry_c.updated_at_ms = now_ms;
                        return tx.upsert_conversation(&entry_c);
                    }
                    if !evaluate_channel_post_policy_in_tx(
                        tx,
                        cid,
                        sender_did,
                        prep.entry_seq,
                        prep.msg_id,
                        now_ms,
                    )? {
                        entry_c.last_seq = entry_c.last_seq.max(prep.entry_seq);
                        entry_c.updated_at_ms = now_ms;
                        return tx.upsert_conversation(&entry_c);
                    }
                    let inner =
                        crate::messaging::receive::PrivateMessagePlaintextEnvelope::from_padded_bytes(
                            &plaintext,
                        )?;
                    let canonical_frame = String::from_utf8(inner.canonical_payload_bytes)
                        .map_err(|e| MLSError::Cryptography(format!("archive frame UTF-8: {e}")))?;
                    serde_json::from_str::<crate::orchestrator::MLSMessagePayload>(
                        &canonical_frame,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("archive frame payload: {e}")))?;
                    let archive = QueuedLabyrinthArchivePayload {
                        version: 1,
                        message_id: prep.msg_id.to_owned(),
                        conversation_id: cid.to_owned(),
                        group_id_hex: c_group_hex.clone(),
                        epoch: msg_epoch,
                        expected_member_dids,
                        seq: prep.entry_seq,
                        sender_did: sender_did.to_owned(),
                        sender_device_id: sender_dev_id.to_owned(),
                        sequencer_did: entry_c.sequencer_did.clone(),
                        space_uri: entry_c.space_uri.clone(),
                        plaintext_json: json_str.clone(),
                        labyrinth_frame_json: canonical_frame,
                        mls_ciphertext_b64: STANDARD.encode(&prep.ct_bytes),
                        frame_nonce_b64: Some(STANDARD.encode(inner.frame_nonce)),
                        sequencer_receipt_json: Some(archived_receipt_json),
                        original_sender_attestation_json: Some(
                            serde_json::to_string(&original_sender_attestation).map_err(
                                |error| {
                                    MLSError::Internal(format!(
                                        "serialize original sender archive attestation: {error}"
                                    ))
                                },
                            )?,
                        ),
                        created_at_ms: now_ms,
                    };
                    tx.put_labyrinth_state(
                        &format!("native.message:{cid}:{}", prep.msg_id),
                        &serde_json::to_vec(&archive)?,
                        now_ms,
                    )?;
                    super::archive_policy::observe_frame(tx, &archive)?;
                    tx.put_labyrinth_state(
                        &format!("push.verified_receipt:{cid}:{}", prep.msg_id),
                        b"1",
                        now_ms,
                    )?;
                    self.maybe_enqueue_witness_archive_tx(tx, &entry_c, &archive, now_ms)?;
                    tx.insert_message(&MessageRow {
                        message_id: prep.msg_id.to_string(),
                        conversation_id: cid.to_string(),
                        group_id: entry_c.group_id.clone(),
                        epoch: msg_epoch,
                        seq: prep.entry_seq,
                        sender_did: sender_did.to_string(),
                        sender_device_id: sender_dev_id.to_string(),
                        plaintext_json: json_str,
                        created_at_ms: now_ms,
                        is_own: sender_did == self.normalized_did,
                    })?;
                    entry_c.last_seq = entry_c.last_seq.max(prep.entry_seq);
                    if sender_did != self.normalized_did && is_displayable {
                        entry_c.unread_count = entry_c.unread_count.saturating_add(1);
                    }
                    entry_c.updated_at_ms = now_ms;
                    tx.upsert_conversation(&entry_c)
                })();

                match step_res {
                    Ok(()) => {
                        tx.conn()
                            .prepare_cached("RELEASE SAVEPOINT app_batch_sp;")
                            .and_then(|mut s| s.execute([]))
                            .map_err(|e| map_rusqlite_err("RELEASE SAVEPOINT app_batch_sp", &e))?;
                        c = entry_c;
                        applied += 1;
                    }
                    Err(_) => {
                        let _ = tx.conn().execute_batch(
                            "ROLLBACK TO SAVEPOINT app_batch_sp; RELEASE SAVEPOINT app_batch_sp;",
                        );
                        self.evict_cached_group(&c.group_id);
                        break;
                    }
                }
            }

            Ok(applied)
        })
    }

    /// Reconcile a single known conversation using 1-RTT `getEntries?includeState=true` (`WP-2`),
    /// falling back to full [`Self::sync`] only when the conversation is not yet locally tracked.
    pub fn sync_conversation(&self, conversation_id: &str) -> Result<u32, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let parsed_uuid = uuid::Uuid::parse_str(conversation_id.trim())
            .map_err(|_| MLSError::invalid_input("conversation_id must be a UUIDv4"))?;
        if parsed_uuid.get_version() != Some(uuid::Version::Random)
            || parsed_uuid.get_variant() != uuid::Variant::RFC4122
        {
            return Err(MLSError::invalid_input("conversation_id must be a UUIDv4"));
        }
        let cid = parsed_uuid.hyphenated().to_string();
        let Some(canonical_dev_id) = self.canonical_uuid_v4_device_id() else {
            return Ok(0);
        };
        let Some(convo) = self.db.read_tx(|tx| tx.get_conversation(&cid))? else {
            return self.sync_untracked_conversation(&cid, &canonical_dev_id);
        };
        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        let retired_keys = self.all_retired_device_keys()?;
        let applied = self.sync_one_conversation(
            &canonical_dev_id,
            &signer,
            auth_generation,
            &convo,
            false,
            None,
            false,
            &retired_keys,
        )?;
        if applied > 0 {
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(applied)
    }

    /// Consume a live `subscribeEvents` WebSocket JSON frame (`eventEnvelope` or bare event),
    /// applying contiguous inline `messageAvailableEvent.entry` pushes in **0 HTTP RTTs** (`WP-1`).
    ///
    /// Verifies the outer `CATBIRD-CHAT-MESSAGE\0` Ed25519 signature, `I4` PDS device directory,
    /// OpenMLS ciphertext + AAD binding, and `I13` ES256 `sequencerReceipt` before persisting or
    /// enqueueing Labyrinth archive copies. Falls back to 1-RTT [`Self::sync_conversation`] when
    /// `entry` is omitted, when `seq > last_seq + 1` (sequence gap), or when epoch/generation
    /// coordinates require control-transition reconciliation.
    pub fn apply_realtime_event_json(&self, frame_json: &str) -> Result<u32, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let Some(canonical_dev_id) = self.canonical_uuid_v4_device_id() else {
            return Ok(0);
        };
        let mut value: Value = serde_json::from_str(frame_json)
            .map_err(|e| MLSError::invalid_input(format!("invalid realtime event JSON: {e}")))?;
        if value.get("payload").is_some() {
            if let Some(env_type) = value.get("$type").and_then(Value::as_str) {
                if env_type != "blue.catbird.chat.defs#eventEnvelope" {
                    return Err(MLSError::invalid_input("unknown event envelope $type"));
                }
            }
            for cursor_field in ["previousCursor", "cursor"] {
                let Some(c_str) = value.get(cursor_field).and_then(Value::as_str) else {
                    return Err(MLSError::invalid_input(format!(
                        "eventEnvelope missing {cursor_field}"
                    )));
                };
                if !(1..=512).contains(&c_str.len()) {
                    return Err(MLSError::invalid_input("invalid event cursor length"));
                }
            }
            if value.get("createdAt").and_then(Value::as_str).is_none() {
                return Err(MLSError::invalid_input("eventEnvelope missing createdAt"));
            }
            value = value["payload"].take();
        }

        let event_type = value
            .get("$type")
            .and_then(Value::as_str)
            .ok_or_else(|| MLSError::invalid_input("realtime event missing $type"))?;

        match event_type {
            "blue.catbird.chat.defs#typingEvent"
            | "blue.catbird.chat.defs#watermarkEvent"
            | "blue.catbird.chat.defs#welcomeDispositionEvent" => Ok(0),
            "blue.catbird.chat.defs#messageAvailableEvent" => {
                let raw_cid = value
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::invalid_input("messageAvailableEvent missing conversationId")
                    })?;
                let parsed_uuid = uuid::Uuid::parse_str(raw_cid.trim()).map_err(|_| {
                    MLSError::invalid_input("messageAvailableEvent conversationId must be a UUIDv4")
                })?;
                if parsed_uuid.get_version() != Some(uuid::Version::Random)
                    || parsed_uuid.get_variant() != uuid::Variant::RFC4122
                {
                    return Err(MLSError::invalid_input(
                        "messageAvailableEvent conversationId must be a UUIDv4",
                    ));
                }
                let cid = parsed_uuid.hyphenated().to_string();
                let event_seq = value
                    .get("seq")
                    .and_then(Value::as_i64)
                    .filter(|s| (1..=crate::chat_v2::ids::MAX_SAFE_INTEGER).contains(s))
                    .ok_or_else(|| {
                        MLSError::invalid_input(
                            "messageAvailableEvent seq must be a positive safe integer",
                        )
                    })?;
                if self.is_conversation_closed(&cid)? {
                    return Ok(0);
                }

                let (convo_opt, has_pending_receipt, local_coords_raw) = self.db.read_tx(|tx| {
                    let convo = tx.get_conversation(&cid)?;
                    let has_pending: bool = tx
                        .conn()
                        .prepare_cached(
                            "SELECT EXISTS( \
                                 SELECT 1 FROM pending_ops \
                                  WHERE op_kind = ?1 \
                                    AND message_conversation = ?2 \
                                    AND CASE WHEN json_valid(payload_json) THEN \
                                        json_type(payload_json, '$.conversation_id') = 'text' \
                                        AND json_type(payload_json, '$.seq') = 'integer' \
                                        AND json_extract(payload_json, '$.seq') <= ?3 \
                                    ELSE 0 END \
                             );",
                        )
                        .and_then(|mut s| {
                            s.query_row(
                                rusqlite::params![NATIVE_ARCHIVE_RECEIPT_OP, &cid, event_seq],
                                |row| row.get(0),
                            )
                        })
                        .map_err(|e| map_rusqlite_err("live push pending_ops check", &e))?;
                    let coords = tx.get_account_meta(&format!("conversation_coords:{cid}"))?;
                    Ok((convo, has_pending, coords))
                })?;

                let Some(convo) = convo_opt else {
                    return self.sync();
                };
                if self.is_retired(&convo)? {
                    return self.sync_conversation(&cid);
                }
                if event_seq <= convo.last_seq && !has_pending_receipt {
                    return Ok(0);
                }

                let Some(raw_entry) = value.get("entry").filter(|v| !v.is_null()) else {
                    return self.sync_conversation(&cid);
                };
                if !raw_entry.is_object() {
                    return Err(MLSError::invalid_input(
                        "messageAvailableEvent.entry must be an object",
                    ));
                }
                if raw_entry.get("conversationId").and_then(Value::as_str) != Some(cid.as_str()) {
                    return Err(MLSError::Cryptography(
                        "messageAvailableEvent.entry conversationId mismatch".into(),
                    ));
                }
                if raw_entry.get("seq").and_then(Value::as_i64) != Some(event_seq) {
                    return Err(MLSError::Cryptography(
                        "messageAvailableEvent.entry seq mismatch".into(),
                    ));
                }
                if raw_entry
                    .get("$type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t != crate::chat_v2::wire::APPLICATION_ENTRY_KIND)
                {
                    return Err(MLSError::invalid_input(
                        "messageAvailableEvent.entry must be applicationEntry",
                    ));
                }

                let mut entry_obj = raw_entry.clone();
                if let Some(top_rcpt) = value.get("sequencerReceipt").filter(|v| !v.is_null()) {
                    if !top_rcpt.is_object() {
                        return Err(MLSError::invalid_input(
                            "messageAvailableEvent.sequencerReceipt must be an object",
                        ));
                    }
                    if let Some(inner_rcpt) =
                        entry_obj.get("sequencerReceipt").filter(|v| !v.is_null())
                    {
                        if inner_rcpt != top_rcpt {
                            return Err(MLSError::Cryptography(
                                "messageAvailableEvent top-level sequencerReceipt disagrees with entry.sequencerReceipt"
                                    .into(),
                            ));
                        }
                    }
                    if let Some(map) = entry_obj.as_object_mut() {
                        map.insert("sequencerReceipt".to_string(), top_rcpt.clone());
                    }
                }

                let expected_next_seq = convo.last_seq.max(0).saturating_add(1);
                if event_seq != expected_next_seq
                    || has_pending_receipt
                    || entry_obj.get("payloadPruned").and_then(Value::as_bool) == Some(true)
                {
                    return self.sync_conversation(&cid);
                }

                if !entry_obj
                    .get("sequencerReceipt")
                    .is_some_and(Value::is_object)
                {
                    return Err(MLSError::Cryptography(
                        "I13: inline messageAvailableEvent entry missing sequencerReceipt".into(),
                    ));
                }
                let signed_req = entry_obj.get("signedRequest").ok_or_else(|| {
                    MLSError::Cryptography("inline applicationEntry missing signedRequest".into())
                })?;
                let raw_body = signed_req.get("body").ok_or_else(|| {
                    MLSError::Cryptography(
                        "inline applicationEntry signedRequest missing body".into(),
                    )
                })?;
                let actor_did = raw_body
                    .get("actorDid")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MLSError::Cryptography("inline applicationSendBody missing actorDid".into())
                    })?;
                let actor_dev_id = raw_body
                    .get("actorDeviceId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "inline applicationSendBody missing actorDeviceId".into(),
                        )
                    })?;
                let msg_id = raw_body
                    .get("messageId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "inline applicationSendBody missing messageId".into(),
                        )
                    })?;

                if actor_did == self.normalized_did && actor_dev_id == canonical_dev_id {
                    return self.sync_conversation(&cid);
                }

                let special_local_state = self.db.read_tx(|tx| {
                    Ok(super::message_erase::is_locally_erased(tx, &cid, msg_id)?
                        || tx.get_conversation_message(&cid, msg_id)?.is_some()
                        || tx
                            .get_message_pending_op("application_send", &cid, msg_id)?
                            .is_some())
                })?;
                if special_local_state {
                    return self.sync_conversation(&cid);
                }

                // The entry pass decides about a sender without a current key: its device may have
                // been removed only after the sequencer accepted this entry.
                let auth_keys = self
                    .fresh_or_fetch_authorized_pds_device_keys(actor_did, actor_dev_id)
                    .unwrap_or_default();
                let Some(outer_key) = auth_keys
                    .iter()
                    .find(|k| k.did == actor_did && k.device_id == actor_dev_id)
                else {
                    return self.sync_conversation(&cid);
                };
                let verified_body = verify_signed_mutation_body(
                    signed_req,
                    SignedMutationKind::ApplicationSend,
                    &outer_key.signature_public_key,
                )?;
                if verified_body["actorDid"].as_str() != Some(actor_did)
                    || verified_body["actorDeviceId"].as_str() != Some(actor_dev_id)
                    || verified_body["messageId"].as_str() != Some(msg_id)
                    || verified_body["prior"]["conversationId"].as_str() != Some(cid.as_str())
                {
                    return Err(MLSError::Cryptography(
                        "inline applicationEntry outer body field mismatch".into(),
                    ));
                }

                let prior =
                    chat_wire::canonicalize_wire_coordinate(&verified_body["prior"], Some(&cid))?;
                if prior["generation"].as_i64() != Some(convo.generation)
                    || prior["epoch"].as_i64() != Some(convo.epoch)
                {
                    return self.sync_conversation(&cid);
                }
                if let Some(raw_coords) = local_coords_raw {
                    let parsed: Value = serde_json::from_str(&raw_coords)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                    let canon = chat_wire::canonicalize_wire_coordinate(&parsed, Some(&cid))?;
                    if canon["epoch"].as_i64() == Some(convo.epoch)
                        && (canon["generation"] != prior["generation"]
                            || chat_wire::json_bytes(&canon["groupContextHash"])?
                                != chat_wire::json_bytes(&prior["groupContextHash"])?
                            || chat_wire::json_bytes(&canon["confirmationTag"])?
                                != chat_wire::json_bytes(&prior["confirmationTag"])?)
                    {
                        return self.sync_conversation(&cid);
                    }
                }

                if crate::planted::is_planted_bug_active(
                    crate::planted::PlantedBug::P9AutomatedForcedRejoinOnDecryptFailure,
                ) || crate::planted::is_planted_bug_active(
                    crate::planted::PlantedBug::P13AdvanceSeqCursorBeforeDurableStore,
                ) {
                    return self.sync_conversation(&cid);
                }

                let applied = self.try_apply_inbound_application_batch(
                    &cid,
                    &canonical_dev_id,
                    &convo.sequencer_did,
                    std::slice::from_ref(&entry_obj),
                    event_seq,
                    |_| false,
                    &auth_keys,
                )?;
                if applied == 0 {
                    return Err(MLSError::Cryptography(
                        "WP-1 inline messageAvailableEvent failed MLS decrypt or I13 receipt verification"
                            .into(),
                    ));
                }

                self.notify_change(PlatformChangeEvent::MessagesUpdated {
                    conversation_id: cid,
                });
                self.notify_change(PlatformChangeEvent::ConversationsUpdated);
                Ok(applied as u32)
            }
            "blue.catbird.chat.defs#conversationChangedEvent"
            | "blue.catbird.chat.defs#leafRecoveryEvent"
            | "blue.catbird.chat.defs#leaveRequestEvent"
            | "blue.catbird.chat.defs#resetRequestedEvent" => {
                let raw_cid = value
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::invalid_input("conversation event missing conversationId")
                    })?;
                self.sync_conversation(raw_cid)
            }
            "blue.catbird.chat.defs#joinRequestEvent" => {
                let kind = value
                    .get("kind")
                    .and_then(Value::as_str)
                    .filter(|k| {
                        matches!(
                            *k,
                            "requested" | "approved" | "rejected" | "withdrawn" | "linkRevoked"
                        )
                    })
                    .ok_or_else(|| {
                        MLSError::invalid_input("joinRequestEvent missing or invalid kind")
                    })?
                    .to_owned();
                let raw_cid = value
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::invalid_input("joinRequestEvent missing conversationId")
                    })?;
                let cid = crate::chat_v2::ids::CanonicalUuid::parse(raw_cid.trim())
                    .map_err(|_| {
                        MLSError::invalid_input("joinRequestEvent conversationId must be a UUIDv4")
                    })?
                    .to_string();
                if let Some(raw_link_id) = value
                    .get("inviteLinkId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    let _ = crate::chat_v2::ids::CanonicalUuid::parse(raw_link_id.trim()).map_err(
                        |_| {
                            MLSError::invalid_input(
                                "joinRequestEvent inviteLinkId must be a UUIDv4",
                            )
                        },
                    )?;
                }
                let raw_req_id = value
                    .get("joinRequestId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::invalid_input("joinRequestEvent missing joinRequestId")
                    })?;
                let join_request_id = crate::chat_v2::ids::CanonicalUuid::parse(raw_req_id.trim())
                    .map_err(|_| {
                        MLSError::invalid_input("joinRequestEvent joinRequestId must be a UUIDv4")
                    })?
                    .to_string();
                let raw_seq_did = value
                    .get("sequencerDid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::invalid_input("joinRequestEvent missing sequencerDid")
                    })?;
                let _ = crate::chat_v2::ids::BareDid::parse(raw_seq_did.trim()).map_err(|_| {
                    MLSError::invalid_input("joinRequestEvent sequencerDid must be a bare DID")
                })?;
                let raw_requester_did = value
                    .get("requesterDid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::invalid_input("joinRequestEvent missing requesterDid")
                    })?;
                let requester_did = crate::chat_v2::ids::BareDid::parse(raw_requester_did.trim())
                    .map_err(|_| {
                        MLSError::invalid_input("joinRequestEvent requesterDid must be a bare DID")
                    })?
                    .to_string();

                let is_self_approved = kind == "approved" && requester_did == self.normalized_did;
                self.notify_change(PlatformChangeEvent::JoinRequestsUpdated {
                    conversation_id: cid,
                    kind,
                    join_request_id,
                });
                self.notify_change(PlatformChangeEvent::ConversationsUpdated);
                // Requesters are not entitled to `getEntries` before admission (`Spec §5.6`).
                // Only trigger full `sync()` when *our own* request was approved so we fetch our
                // pending Welcome; other kinds stay off `getEntries`.
                if is_self_approved {
                    self.sync()
                } else {
                    Ok(1)
                }
            }
            "blue.catbird.chat.defs#welcomeAvailableEvent" => self.sync_available_welcome(
                value.get("conversationId").and_then(Value::as_str),
                value.get("welcomeId").and_then(Value::as_str),
                &canonical_dev_id,
            ),
            "blue.catbird.chat.defs#conversationClosedEvent"
            | "blue.catbird.chat.defs#accessEndedEvent" => self.sync(),
            _ => Err(MLSError::invalid_input(format!(
                "unknown realtime event $type: {event_type}"
            ))),
        }
    }

    /// A conversation event for `cid`, which this device does not track yet. A full
    /// [`Self::sync`] pages the whole inventory, reads every conversation and opens one of the
    /// few inventory sessions mls-ds grants a device, so the two events of an ordinary group
    /// invitation are answered from `cid`'s own state instead:
    /// - this account's invitation is pending: it is accepted, exactly as the inventory item
    ///   would be ([`Self::sync_inventory_item`]);
    /// - this account is active and this device's own add request is still open at that
    ///   coordinate: nothing is owed yet;
    /// - this account is active and the coordinate moved past that request: its Welcome is
    ///   fetched ([`Self::sync_available_welcome`]).
    ///
    /// Anything else (a direct conversation, a new device of an active participant, a state
    /// this device may not read) takes the full sync.
    fn sync_untracked_conversation(
        &self,
        cid: &str,
        canonical_dev_id: &str,
    ) -> Result<u32, MLSError> {
        let Ok((signer, auth_generation)) = self.load_enrolled_signer_and_auth_gen() else {
            return self.sync();
        };
        let Ok(resp) = self.query_signed_chat_ds(
            "blue.catbird.chat.getConversationState",
            &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
            canonical_dev_id,
            &signer,
        ) else {
            return self.sync();
        };
        let state = &resp["state"];
        let kind = state
            .get("conversationKind")
            .or_else(|| state.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("group");
        if !matches!(kind, "group" | "channel") {
            return self.sync();
        }
        let me = state["participants"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p["userDid"].as_str() == Some(self.normalized_did.as_str()));
        match me.and_then(|p| p["status"].as_str()) {
            Some("pending") if me.is_some_and(|p| p.get("invitationProvenance").is_some()) => {
                // On `group`, prove every member's device directory alongside acceptance so the
                // Welcome join reuses them. On `channel`, skip eager directory prefetch to uphold
                // Scheduled `D-1` without join storm (`Spec §6.4 #4`).
                let members: Vec<&str> = if kind == "group" {
                    let mut set: BTreeSet<&str> = state["participants"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|p| p["status"].as_str() == Some("active"))
                        .filter_map(|p| p["userDid"].as_str())
                        .collect();
                    set.insert(self.normalized_did.as_str());
                    set.into_iter().collect()
                } else {
                    Vec::new()
                };
                let accepted = std::thread::scope(|scope| {
                    if !members.is_empty() {
                        scope.spawn(|| {
                            if let Err(error) = self.verify_admission_directories(&members) {
                                tracing::debug!(cid, %error, "early device directory proof failed");
                            }
                        });
                    }
                    let mut owed = Vec::new();
                    self.sync_inventory_item(
                        canonical_dev_id,
                        &signer,
                        auth_generation,
                        cid,
                        state,
                        &mut owed,
                    )
                    .map(|_| self.notify_change(PlatformChangeEvent::ConversationsUpdated))
                });
                accepted?;
                Ok(0)
            }
            Some("active") => {
                let now_ms = self.hooks.now_ms();
                let holds_leaf = state["leaves"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|leaf| {
                        leaf["userDid"].as_str() == Some(self.normalized_did.as_str())
                            && leaf["deviceId"] == canonical_dev_id
                    });
                let own_request = self
                    .db
                    .read_tx(|tx| tx.get_account_meta(&chat_wire::own_leaf_recovery_key(cid)))?
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
                let own_request_superseded = own_request.as_ref().is_some_and(|record| {
                    chat_wire::own_leaf_recovery_superseded_by_own_leaf(record, holds_leaf)
                });
                let is_channel = state
                    .get("conversationKind")
                    .or_else(|| state.get("kind"))
                    .and_then(Value::as_str)
                    == Some("channel")
                    || self
                        .db
                        .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{cid}")))?
                        .as_deref()
                        == Some("channel");
                let own_request_open = !own_request_superseded
                    && own_request.as_ref().is_some_and(|record| {
                        chat_wire::own_leaf_recovery_open_for_kind(
                            record,
                            &state["coordinates"],
                            cid,
                            now_ms,
                            is_channel,
                        )
                    });
                let own_request_unexpired = own_request.as_ref().is_some_and(|record| {
                    record["expiresAtMs"]
                        .as_i64()
                        .is_some_and(|expires| now_ms < expires)
                });
                if own_request_open {
                    Ok(0)
                } else if own_request_unexpired {
                    // The coordinate moved past (or fulfilled) this device's request: try its
                    // pending Welcome first without a full account sync. If a leaf already exists
                    // with no deliverable Welcome, fall through to `self.sync()` for `replace`.
                    let n = self.sync_available_welcome(Some(cid), None, canonical_dev_id)?;
                    if own_request_superseded
                        && self.db.read_tx(|tx| tx.get_conversation(cid))?.is_none()
                    {
                        self.sync()
                    } else {
                        Ok(n)
                    }
                } else {
                    self.sync()
                }
            }
            _ => self.sync(),
        }
    }

    /// A Welcome announced for `raw_cid`. When this device already recorded that conversation's
    /// kind (its invitation or an earlier inventory named it), only that conversation's pending
    /// Welcome is fetched and joined, then its entries are read; no other conversation is acted
    /// on or read. This still opens one inventory session. An unknown conversation takes the full [`Self::sync`]. A Welcome this process
    /// already handled (`welcome_id`) fetches nothing.
    fn sync_available_welcome(
        &self,
        raw_cid: Option<&str>,
        welcome_id: Option<&str>,
        canonical_dev_id: &str,
    ) -> Result<u32, MLSError> {
        if let (Some(welcome_id), Ok(handled)) = (welcome_id, self.handled_welcomes.lock()) {
            if handled.contains(welcome_id) {
                return Ok(0);
            }
        }
        let Some(cid) = raw_cid
            .and_then(|raw| crate::chat_v2::ids::CanonicalUuid::parse(raw.trim()).ok())
            .map(|cid| cid.to_string())
        else {
            return self.sync();
        };
        let kind_known = self.db.read_tx(|tx| {
            Ok(tx
                .get_account_meta(&format!("conversation_kind:{cid}"))?
                .is_some())
        })?;
        if !kind_known {
            return self.sync();
        }
        let Ok((signer, auth_generation)) = self.load_enrolled_signer_and_auth_gen() else {
            return self.sync();
        };
        // mls-ds serves pending Welcomes only inside a conversation-inventory session, which
        // the inventory's first page opens. That page's items are not acted on here.
        let Some(page) = self.query_inventory_page(
            &[
                ("actorDeviceId", canonical_dev_id),
                ("limit", "100"),
                ("supportedProtocolVersions", "1"),
                ("supportedProtocolVersions", "2"),
            ],
            canonical_dev_id,
            &signer,
        )?
        else {
            return Err(MLSError::InvalidState("RateLimited".into()));
        };
        let Some(inventory_session_id) = page
            .get("inventorySessionId")
            .and_then(Value::as_str)
            .filter(|sid| !sid.is_empty())
        else {
            return self.sync();
        };
        let mut welcomed = BTreeSet::new();
        let mut failures = Vec::new();
        let mut applied = self.sync_pending_welcomes(
            canonical_dev_id,
            &signer,
            auth_generation,
            Some(inventory_session_id),
            Some(&cid),
            &mut welcomed,
            &mut failures,
        )?;
        if failures.is_empty() && welcomed.contains(&cid) {
            if let Some(convo) = self.db.read_tx(|tx| tx.get_conversation(&cid))? {
                let retired_keys = self.all_retired_device_keys()?;
                match self.sync_one_conversation(
                    canonical_dev_id,
                    &signer,
                    auth_generation,
                    &convo,
                    true,
                    None,
                    false,
                    &retired_keys,
                ) {
                    Ok(count) => applied = applied.saturating_add(count),
                    Err(error) => failures.push(ConversationSyncFailure {
                        conversation_id: cid.clone(),
                        error: Box::new(error),
                    }),
                }
            }
        }
        if applied > 0 || !failures.is_empty() {
            self.notify_change(PlatformChangeEvent::ConversationsUpdated);
        }
        if failures.is_empty() {
            Ok(applied)
        } else {
            Err(MLSError::SyncIncomplete { applied, failures })
        }
    }

    fn record_completed_inventory_session(
        &self,
        inventory_session_id: &str,
        snapshot_event_cursor: &str,
        expires_at_ms: i64,
    ) {
        if let Ok(mut guard) = self.latest_inventory_session.lock() {
            let preserve = guard.as_ref().filter(|existing| {
                existing.inventory_session_id == inventory_session_id
                    && existing.snapshot_event_cursor == snapshot_event_cursor
            });
            let (welcomes_consumed, recovery_consumed, applied) = preserve
                .map(|existing| {
                    (
                        existing.welcomes_consumed,
                        existing.recovery_consumed,
                        existing.applied,
                    )
                })
                .unwrap_or((false, false, false));
            *guard = Some(super::native_client::CachedInventorySession {
                inventory_session_id: inventory_session_id.to_owned(),
                snapshot_event_cursor: snapshot_event_cursor.to_owned(),
                expires_at_ms,
                welcomes_consumed,
                recovery_consumed,
                applied,
            });
        }
    }

    fn mark_inventory_session_applied(&self, inventory_session_id: &str) {
        if let Ok(mut guard) = self.latest_inventory_session.lock() {
            if let Some(session) = guard.as_mut() {
                if session.inventory_session_id == inventory_session_id {
                    session.applied = true;
                }
            }
        }
    }

    fn mark_inventory_welcomes_consumed(&self, inventory_session_id: &str) {
        if let Ok(mut guard) = self.latest_inventory_session.lock() {
            if let Some(session) = guard.as_mut() {
                if session.inventory_session_id == inventory_session_id {
                    session.welcomes_consumed = true;
                }
            }
        }
    }

    fn mark_inventory_recovery_consumed(&self, inventory_session_id: &str) {
        if let Ok(mut guard) = self.latest_inventory_session.lock() {
            if let Some(session) = guard.as_mut() {
                if session.inventory_session_id == inventory_session_id {
                    session.recovery_consumed = true;
                }
            }
        }
    }

    fn clear_cached_inventory_session(&self) {
        if let Ok(mut guard) = self.latest_inventory_session.lock() {
            *guard = None;
        }
    }

    /// The latest inventory session whose items and Welcomes `sync()` applied, while it has
    /// at least 30 seconds left. Only such a session may anchor a subscription cursor.
    fn applied_live_inventory_session(
        &self,
    ) -> Option<super::native_client::CachedInventorySession> {
        let now_ms = self.hooks.now_ms();
        self.latest_inventory_session
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .filter(|session| session.applied)
            .filter(|session| now_ms.saturating_add(30_000) < session.expires_at_ms)
    }

    /// Run a full `sync()` and return the inventory session it applied.
    ///
    /// A subscription delivers only events after its cursor. Everything recorded before the
    /// cursor (a group invitation, a Welcome, a message sent while the stream was down) is
    /// reached only through inventory, `getPendingWelcomes` and per-conversation entries,
    /// which `sync()` applies under the usual verification. A per-conversation failure is
    /// left on the server for a later sync and does not hold back the subscription; a
    /// failure of the inventory or Welcome reads does, because their snapshot cursor would
    /// skip what they did not apply.
    fn sync_for_subscription(
        &self,
    ) -> Result<super::native_client::CachedInventorySession, MLSError> {
        let outcome = self.sync();
        if let Some(session) = self.applied_live_inventory_session() {
            if let Err(error) = &outcome {
                tracing::warn!(%error, "sync before subscribing completed with failures");
            }
            return Ok(session);
        }
        match outcome {
            Err(error) => Err(error),
            Ok(_) => Err(MLSError::InvalidState("InventorySessionUnavailable".into())),
        }
    }

    fn drain_inventory_domain_for_session(
        &self,
        nsid: &'static str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        inventory_session_id: &str,
    ) -> Result<(), MLSError> {
        let mut page_cursor: Option<String> = None;
        let mut pagination =
            crate::orchestrator::pagination::PaginationGuard::for_conversations(nsid);
        loop {
            let mut params = vec![
                ("actorDeviceId", canonical_dev_id),
                ("inventorySessionId", inventory_session_id),
                ("limit", "100"),
                ("supportedProtocolVersions", "1"),
                ("supportedProtocolVersions", "2"),
            ];
            if let Some(cursor) = page_cursor.as_deref() {
                params.push(("pageCursor", cursor));
            }
            let resp = self.query_signed_chat_ds(nsid, &params, canonical_dev_id, signer)?;
            let next_cursor = match resp.get("nextPageCursor") {
                None | Some(Value::Null) => None,
                Some(Value::String(v)) if !v.is_empty() => Some(v.clone()),
                _ => {
                    return Err(MLSError::Cryptography(format!(
                        "{nsid} has an invalid continuation cursor"
                    )));
                }
            };
            let item_count = resp
                .get("items")
                .or_else(|| resp.get("welcomes"))
                .or_else(|| resp.get("deliveries"))
                .or_else(|| resp.get("requests"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            pagination
                .observe_page(item_count, next_cursor.as_deref())
                .map_err(|error| MLSError::Cryptography(error.to_string()))?;
            match next_cursor {
                Some(next) => page_cursor = Some(next),
                None => return Ok(()),
            }
        }
    }

    fn mint_subscription_ticket_for_session(
        &self,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        session: &mut super::native_client::CachedInventorySession,
    ) -> Result<String, MLSError> {
        const TICKET_NSID: &str = "blue.catbird.chat.getSubscriptionTicket";
        const MAX_TICKET_RESPONSE_BYTES: usize = 16_384;

        if !session.welcomes_consumed {
            self.drain_inventory_domain_for_session(
                "blue.catbird.chat.getPendingWelcomes",
                canonical_dev_id,
                signer,
                &session.inventory_session_id,
            )?;
            session.welcomes_consumed = true;
            self.mark_inventory_welcomes_consumed(&session.inventory_session_id);
        }
        if !session.recovery_consumed {
            self.drain_inventory_domain_for_session(
                "blue.catbird.chat.getLeafRecoveryInbox",
                canonical_dev_id,
                signer,
                &session.inventory_session_id,
            )?;
            session.recovery_consumed = true;
            self.mark_inventory_recovery_consumed(&session.inventory_session_id);
        }

        let body = serde_json::to_vec(&json!({
            "actorDeviceId": canonical_dev_id,
            "inventorySessionId": session.inventory_session_id,
            "eventCursor": session.snapshot_event_cursor,
            "supportedProtocolVersions": ["1", "2"],
        }))
        .map_err(|e| MLSError::Internal(format!("encode getSubscriptionTicket body: {e}")))?;

        let canonical_query = chat_wire::canonical_query_string(&[
            ("eventCursor", session.snapshot_event_cursor.as_str()),
            ("inventorySessionId", session.inventory_session_id.as_str()),
        ]);
        let mut headers = chat_wire::build_chat_read_headers(
            TICKET_NSID,
            &canonical_query,
            &self.normalized_did,
            canonical_dev_id,
            signer,
            self.hooks.now_ms(),
        )?;
        headers.push(super::PlatformHttpHeader {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        });

        let url = format!("{}/xrpc/{TICKET_NSID}", self.ds_base());
        let resp = self.transport.execute_http(super::PlatformHttpRequest {
            method: "POST".to_string(),
            url: url.clone(),
            headers,
            body: Some(body),
        })?;
        if resp.status >= 400 {
            return Err(super::live_plane::chat_response_error(
                format_args!("POST {url}"),
                &resp,
            ));
        }
        if resp.body.is_empty() || resp.body.len() > MAX_TICKET_RESPONSE_BYTES {
            return Err(MLSError::Internal(format!(
                "getSubscriptionTicket response size {} out of bounds",
                resp.body.len()
            )));
        }
        let parsed: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse getSubscriptionTicket JSON: {e}")))?;
        let ticket = parsed
            .get("ticket")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MLSError::Internal("getSubscriptionTicket missing ticket".into()))?;
        let expires_at = parsed
            .get("expiresAt")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let fallback_endpoint =
            format!("{}/xrpc/blue.catbird.chat.subscribeEvents", self.ds_base());
        let raw_endpoint = parsed
            .get("endpoint")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_endpoint);
        let mut ws_url = url::Url::parse(raw_endpoint)
            .map_err(|e| MLSError::InvalidState(format!("invalid subscription endpoint: {e}")))?;
        let ws_scheme = match ws_url.scheme() {
            "ws" | "http" => "ws",
            "wss" | "https" => "wss",
            other => {
                return Err(MLSError::InvalidState(format!(
                    "unsupported subscription endpoint scheme: {other}"
                )));
            }
        };
        ws_url
            .set_scheme(ws_scheme)
            .map_err(|_| MLSError::InvalidState("failed to normalize ws endpoint scheme".into()))?;
        for (key, value) in [
            ("cursor", session.snapshot_event_cursor.as_str()),
            ("ticket", ticket),
        ] {
            if !ws_url.query_pairs().any(|(name, _)| name == key) {
                ws_url.query_pairs_mut().append_pair(key, value);
            }
        }
        serde_json::to_string(&json!({
            "wsUrl": ws_url.as_str(),
            "endpoint": raw_endpoint,
            "ticket": ticket,
            "cursor": session.snapshot_event_cursor,
            "expiresAt": expires_at,
        }))
        .map_err(|e| MLSError::Internal(format!("serialize subscription ticket output: {e}")))
    }

    /// Mint a one-use `blue.catbird.chat.subscribeEvents` WebSocket ticket JSON bundle
    /// (`{"wsUrl","endpoint","ticket","cursor","expiresAt"}`).
    ///
    /// Reuses the most recent live `getConversations` inventory session that `sync()` applied
    /// (consuming its `getPendingWelcomes` and `getLeafRecoveryInbox` domains once as required
    /// by `mls-ds`) so reconnects do not mint redundant 15-minute `inventory_sessions` rows.
    /// With no such session, or when the server refuses the cached one (it expired, or the
    /// server restarted), a full `sync()` runs first, so nothing recorded before the new
    /// session's snapshot cursor is skipped by the stream.
    pub fn prepare_subscription_ticket(&self) -> Result<String, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let canonical_dev_id = self.canonical_uuid_v4_device_id().ok_or_else(|| {
            MLSError::invalid_input("subscription ticket requires UUIDv4 device_id")
        })?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let (mut session, from_cache) = match self.applied_live_inventory_session() {
            Some(cached) => (cached, true),
            None => (self.sync_for_subscription()?, false),
        };
        match self.mint_subscription_ticket_for_session(&canonical_dev_id, &signer, &mut session) {
            Ok(json) => Ok(json),
            Err(error)
                if from_cache
                    && matches!(
                        &error,
                        MLSError::InvalidState(code)
                            if matches!(
                                code.as_str(),
                                "InventorySessionExpired"
                                    | "InventorySessionMismatch"
                                    | "InventoryIncomplete"
                                    | "CursorExpired"
                                    | "InvalidCursor"
                                    | "InvalidTicket"
                                    | "InvalidRequest"
                            )
                    ) =>
            {
                self.clear_cached_inventory_session();
                let mut fresh = self.sync_for_subscription()?;
                self.mint_subscription_ticket_for_session(&canonical_dev_id, &signer, &mut fresh)
            }
            Err(error) => Err(error),
        }
    }

    /// Decode and apply one WebSocket frame from `blue.catbird.chat.subscribeEvents`.
    ///
    /// Accepts both canonical ATProto DAG-CBOR binary frames (`{"op": 1, "t": ...}` + body)
    /// emitted by `mls-ds` and UTF-8 JSON frames. Benign keepalive/unknown operations return
    /// `Ok(0)`; server stream error frames (`op == -1`) return `Err(MLSError::InvalidState(...))`
    /// so the caller closes and reconnects with a fresh ticket.
    pub fn apply_realtime_event_frame(&self, frame_bytes: &[u8]) -> Result<u32, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        if frame_bytes.is_empty() {
            return Err(MLSError::invalid_input("empty realtime event frame"));
        }
        if frame_bytes.len() > petrel_core::subscription::MAXIMUM_FRAME_BYTES {
            return Err(MLSError::invalid_input(
                "realtime event frame exceeds maximum size",
            ));
        }
        if frame_bytes
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            == Some(b'{')
        {
            let text = std::str::from_utf8(frame_bytes).map_err(|e| {
                MLSError::invalid_input(format!("invalid UTF-8 realtime event frame: {e}"))
            })?;
            return self.apply_realtime_event_json(text);
        }
        let decoded = petrel_core::subscription::decode_frame_with(
            frame_bytes,
            Some("blue.catbird.chat.defs"),
        )
        .map_err(|e| MLSError::invalid_input(format!("invalid realtime DAG-CBOR frame: {e}")))?;
        match decoded {
            petrel_core::subscription::SubscriptionFrame::UnknownOperation { .. } => Ok(0),
            petrel_core::subscription::SubscriptionFrame::Error { error, message } => {
                if matches!(
                    error.as_str(),
                    "CursorExpired"
                        | "InvalidTicket"
                        | "InventorySessionExpired"
                        | "InventorySessionMismatch"
                ) {
                    self.clear_cached_inventory_session();
                }
                let detail = match message {
                    Some(msg) if !msg.is_empty() => {
                        format!("SubscriptionStreamError:{error}:{msg}")
                    }
                    _ => format!("SubscriptionStreamError:{error}"),
                };
                Err(MLSError::InvalidState(detail))
            }
            petrel_core::subscription::SubscriptionFrame::Message {
                message_type,
                payload,
                ..
            } => {
                if matches!(
                    message_type.as_str(),
                    "blue.catbird.chat.defs#info"
                        | "blue.catbird.chat.subscribeEvents#info"
                        | "#info"
                ) {
                    return Ok(0);
                }
                let mut json_value = petrel_value_to_chat_json(&payload, 0)?;
                if let Some(inner) = json_value.get_mut("payload").and_then(Value::as_object_mut) {
                    if let Some(raw_type) = inner.get("$type").and_then(Value::as_str) {
                        if raw_type.starts_with('#') {
                            let full = format!("blue.catbird.chat.defs{raw_type}");
                            inner.insert("$type".to_string(), Value::String(full));
                        }
                    }
                }
                let json_str = serde_json::to_string(&json_value).map_err(|e| {
                    MLSError::Internal(format!("serialize realtime event JSON: {e}"))
                })?;
                self.apply_realtime_event_json(&json_str)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Phase 2 Scalable MLS Channels: Batched Membership Fulfillment Committer
    // (`signedBatchMembershipFulfillment`, `Spec §6.3 #1–#3`) & Scheduled `D-1`
    // Background Backlog (`Spec §6.4 #4`)
    // -----------------------------------------------------------------------

    /// Return the deterministic-jitter committer delay (ms) for this device in `conversation_id`
    /// at the current epoch (`0 ms` for `<= 10` leaves, `0..=3,000 ms` for `> 10` leaves, zero
    /// desktop/daemon priority — `Spec §6.3 #3`).
    pub fn committer_fulfillment_delay_ms(&self, conversation_id: &str) -> Result<u64, MLSError> {
        let canonical_dev_id = self.live_device_id()?;
        self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(conversation_id)? else {
                return Ok(0);
            };
            let leaf_count = self
                .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                .map(|r| r.leaves.len())
                .unwrap_or(0);
            Ok(channel_scaling::compute_committer_jitter_delay_ms(
                conversation_id,
                convo.epoch.max(0) as u64,
                &canonical_dev_id,
                leaf_count,
            ))
        })
    }

    /// Return current `D-1` verification progress for a channel (`Spec §6.4 #4`).
    ///
    /// A channel is marked `fully_verified == true` ONLY once every leaf in the live MLS tree
    /// (including silent pre-join leaves) has passed PDS verification with zero pending and zero
    /// failed/conflicting proofs.
    pub fn get_channel_verification_progress(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelVerificationProgress, MLSError> {
        let now_ms = self.hooks.now_ms();
        self.db.read_tx(|tx| {
            let d1_key = channel_scaling::channel_d1_state_key(conversation_id);
            let mut state: ChannelD1VerificationState = tx
                .get_account_meta(&d1_key)?
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            if let Some(convo) = tx.get_conversation(conversation_id)? {
                if let Some(roster) =
                    self.load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                {
                    state.sync_with_live_leaves(&roster.leaves, now_ms);
                }
            }
            Ok(state.to_progress(conversation_id))
        })
    }

    /// Advance the bounded 5-way background `D-1` verification backlog for a channel, prioritizing
    /// recently active senders first and verifying silent pre-join leaves (`Spec §6.4 #4`).
    ///
    /// Any leaf whose key is missing or conflicts with its proved PDS `blue.catbird.chat.device`
    /// directory is marked `Failed` (preventing `fully_verified` from becoming `true` and
    /// quarantining future messages from that leaf under `O12`).
    pub fn advance_channel_d1_verification_backlog(
        &self,
        conversation_id: &str,
        max_dids: Option<u32>,
    ) -> Result<ChannelVerificationProgress, MLSError> {
        let now_ms = self.hooks.now_ms();
        let batch_cap = max_dids
            .map(|v| (v as usize).max(1))
            .unwrap_or(channel_scaling::CHANNEL_D1_BACKLOG_CONCURRENCY);

        let (mut d1_state, pending_dids) = self.db.read_tx(|tx| {
            let d1_key = channel_scaling::channel_d1_state_key(conversation_id);
            let mut state: ChannelD1VerificationState = tx
                .get_account_meta(&d1_key)?
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            if let Some(convo) = tx.get_conversation(conversation_id)? {
                if let Some(roster) =
                    self.load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                {
                    state.sync_with_live_leaves(&roster.leaves, now_ms);
                }
            }
            let mut recent_sender_seq: BTreeMap<String, i64> = BTreeMap::new();
            let mut stmt = tx
                .conn()
                .prepare_cached(
                    "SELECT sender_did, MAX(seq) FROM messages \
                     WHERE conversation_id = ?1 GROUP BY sender_did",
                )
                .map_err(|e| map_rusqlite_err("prepare recent channel senders", &e))?;
            let rows = stmt
                .query_map([conversation_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(|e| map_rusqlite_err("query recent channel senders", &e))?;
            for row in rows {
                let (did, max_seq) =
                    row.map_err(|e| map_rusqlite_err("read recent channel sender", &e))?;
                recent_sender_seq.insert(did, max_seq);
            }
            let next_dids = state.prioritized_pending_dids(&recent_sender_seq, batch_cap);
            Ok((state, next_dids))
        })?;

        if pending_dids.is_empty() {
            let progress = d1_state.to_progress(conversation_id);
            let _ = self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &channel_scaling::channel_d1_state_key(conversation_id),
                    &serde_json::to_string(&d1_state)?,
                    now_ms,
                )
            });
            return Ok(progress);
        }

        // Strictly outside SQLite write tx (`I6`), strictly bounded to 5 concurrent PDS proofs.
        let results = prefetch::bounded_parallel_map(
            &pending_dids,
            channel_scaling::CHANNEL_D1_BACKLOG_CONCURRENCY,
            |did| self.fetch_and_cache_authorized_pds_device_keys(did),
        );
        let retired = self.retired_device_keys(pending_dids.iter().map(String::as_str))?;

        let verify_now_ms = self.hooks.now_ms();
        for (did, res) in pending_dids.iter().zip(results) {
            let (authorized_keys, authoritative_failure): (
                Vec<AuthorizedPeerDeviceKey>,
                Option<String>,
            ) = match res {
                Ok(keys) => (keys, None),
                Err(MLSError::InsufficientPermissions { operation: reason })
                | Err(MLSError::Cryptography(reason)) => (Vec::new(), Some(reason)),
                Err(_) => {
                    // Transient PDS error: keep leaves `Pending` so `fully_verified` stays `false`
                    // and a later pass retries.
                    continue;
                }
            };
            for rec in d1_state.leaves.values_mut() {
                if rec.did != *did {
                    continue;
                }
                let matched_active = authorized_keys.iter().any(|k| {
                    k.did == rec.did
                        && k.device_id == rec.device_id
                        && hex::encode(&k.signature_public_key)
                            .eq_ignore_ascii_case(&rec.signature_key_hex)
                });
                let matched_retired = hex::decode(&rec.signature_key_hex)
                    .ok()
                    .is_some_and(|raw| retired.holds_leaf(&rec.did, &rec.device_id, &raw));
                if matched_active || matched_retired {
                    rec.status = ChannelD1LeafStatus::Verified;
                } else {
                    let detail = authoritative_failure
                        .as_deref()
                        .unwrap_or("absent or conflicting with PDS blue.catbird.chat.device");
                    rec.status = ChannelD1LeafStatus::Failed {
                        reason: format!(
                            "O12: silent/pre-join leaf {}#{} failed D-1 verification: {detail}",
                            rec.did, rec.device_id
                        ),
                    };
                }
                rec.updated_at_ms = verify_now_ms;
            }
        }

        let progress = d1_state.to_progress(conversation_id);
        self.db.write_tx(|tx| {
            tx.put_account_meta(
                &channel_scaling::channel_d1_state_key(conversation_id),
                &serde_json::to_string(&d1_state)?,
                verify_now_ms,
            )
        })?;
        Ok(progress)
    }

    /// Return all `O12` quarantined inbound channel message records ordered by sequence number.
    pub fn list_channel_d1_quarantined_entries(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<ChannelD1QuarantineRecord>, MLSError> {
        let prefix = channel_scaling::channel_d1_quarantine_prefix(conversation_id);
        let like_pattern = format!("{prefix}%");
        self.db.read_tx(|tx| {
            let mut stmt = tx
                .conn()
                .prepare_cached(
                    "SELECT value_json FROM account_meta WHERE key LIKE ?1 ORDER BY key ASC",
                )
                .map_err(|e| map_rusqlite_err("prepare list channel d1 quarantine", &e))?;
            let rows = stmt
                .query_map([&like_pattern], |row| row.get::<_, String>(0))
                .map_err(|e| map_rusqlite_err("query list channel d1 quarantine", &e))?;
            let mut out = Vec::new();
            for row in rows {
                let raw = row.map_err(|e| map_rusqlite_err("read channel d1 quarantine", &e))?;
                if let Ok(rec) = serde_json::from_str::<ChannelD1QuarantineRecord>(&raw) {
                    out.push(rec);
                }
            }
            Ok(out)
        })
    }

    /// Channel batched membership fulfillment committer (`Spec §6.3 #1–#3`):
    /// - Deterministic-jitter committer spreading (`0..=3,000 ms` for channels `> 10` leaves;
    ///   zero desktop/daemon priority).
    /// - Bundles `1..=64` open recovery requests (`joinAdd`, generation-scoped `add`/`replace`)
    ///   and voluntary `requestLeave`s into one Commit per batch under
    ///   `signedBatchMembershipFulfillment`, strictly separating `JoinAddOnly` batches from
    ///   `SiblingAndMaintenance` batches (`D-2`/`O13`).
    /// - Omits inline `RatchetTree` extension `2`, emits compact `0xFF01` `rosterHash`, and signs
    ///   `sharedEncryptedGroupInfoSha256` + per-delivery `encryptedGroupSecretsSha256`.
    fn fulfill_channel_membership_batches_with_state(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_generation: i64,
        prefetched_state: Option<Value>,
    ) -> Result<u32, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let closed = self.is_conversation_closed(cid)?;
        let local = self.local_coordinates(cid)?;
        let Some(prior_coords) = local.filter(|_| !closed) else {
            return Ok(0);
        };
        let prior_generation = prior_coords["generation"].as_i64().unwrap_or(-1);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);

        let (roster, invite_links, leaves, leaves_with_keys) = self.db.read_tx(|tx| {
            let roster = stored_roster(tx, cid)?;
            let invite_links = stored_invite_links(tx, cid)?;
            let Some(convo) = tx.get_conversation(cid)? else {
                return Ok((roster, invite_links, Vec::new(), Vec::new()));
            };
            let Some(group_roster) = self
                .load_cached_group_roster(tx, &convo.group_id, convo.epoch)?
                .filter(|r| r.is_active)
            else {
                return Ok((roster, invite_links, Vec::new(), Vec::new()));
            };
            let mut pairs = Vec::with_capacity(group_roster.leaves.len());
            let mut keyed = Vec::with_capacity(group_roster.leaves.len());
            for (did, dev, key_bytes) in group_roster.leaves {
                if let Ok(pk) = <[u8; 32]>::try_from(key_bytes.as_slice()) {
                    keyed.push((did.clone(), dev.clone(), pk));
                }
                pairs.push((did, dev));
            }
            Ok((roster, invite_links, pairs, keyed))
        })?;
        if !leaves
            .iter()
            .any(|(did, dev)| *did == self.normalized_did && dev == canonical_dev_id)
        {
            return Ok(0);
        }

        let resp = match prefetched_state {
            Some(snapshot) => snapshot,
            None => match self.query_signed_chat_ds(
                "blue.catbird.chat.getConversationState",
                &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
                canonical_dev_id,
                signer,
            ) {
                Ok(resp) => resp,
                Err(MLSError::InvalidState(code))
                    if matches!(
                        code.as_str(),
                        "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                    ) =>
                {
                    return Ok(0)
                }
                Err(err) => return Err(err),
            },
        };

        let state_obj = resp.get("state").unwrap_or(&resp);
        let state_coords =
            chat_wire::canonicalize_wire_coordinate(&state_obj["coordinates"], Some(cid))?;
        if state_coords != prior_coords {
            return Ok(0);
        }

        // Collect all validated recovery candidates (with verified KeyPackage bytes & refs).
        struct VerifiedBatchRecovery {
            candidate: PendingRecoveryCandidate,
            authorization: Value,
            requester_key: Vec<u8>,
            kp_bytes: Vec<u8>,
            kp_ref: Vec<u8>,
        }

        let mut verified_recoveries: BTreeMap<String, VerifiedBatchRecovery> = BTreeMap::new();
        let mut recovery_candidates: Vec<PendingRecoveryCandidate> = Vec::new();
        let mut cached_own_devices: Option<Value> = None;

        for request in resp["pendingLeafRecoveryRequests"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if request["requesterDeviceStatus"].as_str() == Some("pending_approval")
                || request["deviceStatus"].as_str() == Some("pending_approval")
                || request["status"].as_str() == Some("pending_approval")
            {
                continue;
            }
            let (Some(req_id), Some(did), Some(device), Some(kind_str)) = (
                request["recoveryRequestId"].as_str(),
                request["requesterDid"].as_str(),
                request["requesterDeviceId"].as_str(),
                request["recoveryKind"].as_str(),
            ) else {
                continue;
            };
            let Some(batch_kind) = BatchRecoveryKind::parse(kind_str) else {
                continue;
            };
            if did == self.normalized_did && device == canonical_dev_id {
                continue;
            }
            let Ok(requester_key) = self.admission_device_key(did, device) else {
                continue;
            };
            if self
                .db
                .read_tx(|tx| {
                    tx.get_account_meta(&super::did_resolution::did_identity_changed_key(did))
                })?
                .is_some()
            {
                continue;
            }
            if did == self.normalized_did {
                if cached_own_devices.is_none() {
                    cached_own_devices = Some(self.query_signed_chat_ds(
                        "blue.catbird.chat.getOwnDevices",
                        &[("actorDeviceId", canonical_dev_id), ("limit", "100")],
                        canonical_dev_id,
                        signer,
                    )?);
                }
                let own_ok = cached_own_devices
                    .as_ref()
                    .and_then(|r| r.get("items"))
                    .and_then(Value::as_array)
                    .and_then(|items| {
                        items
                            .iter()
                            .map(|item| item.get("device").unwrap_or(item))
                            .find(|d| d["deviceId"].as_str() == Some(device))
                    })
                    .is_some_and(|d| {
                        d["status"].as_str() == Some("active")
                            && d["verificationTier"].as_str() == Some("verified")
                            && chat_wire::json_bytes(&d["signaturePublicKey"])
                                .is_ok_and(|k| k == requester_key)
                    });
                if !own_ok {
                    continue;
                }
            }
            let authorization = match batch_kind {
                BatchRecoveryKind::JoinAdd => {
                    let Some(join_auth) = invite_links.pending_join_adds.get(req_id) else {
                        continue;
                    };
                    if join_auth.bound_generation != prior_generation
                        || join_auth.requester_did != did
                        || join_auth.requester_device_id != device
                    {
                        continue;
                    }
                    if leaves.iter().any(|(d, dev)| d == did && dev == device) {
                        continue;
                    }
                    if let Some(ref verified_roster) = roster {
                        if !chat_wire::roster_active(Some(verified_roster), did) {
                            continue;
                        }
                    }
                    // Mandatory §5.5 OD-1A check on channel `joinAdd`!
                    let Ok((Some(binding), role_at_origin, seq_did)) =
                        self.load_channel_binding_and_sequencer(cid)
                    else {
                        continue;
                    };
                    let ws_transport = crate::workspaces::WorkspaceHostTransport::new(
                        std::sync::Arc::clone(&self.transport),
                        self.normalized_did.clone(),
                        self.pds_base(),
                    );
                    let host_pair = match self.load_workspace_host_hint(&binding.group_did)? {
                        Some(hint) => Ok(hint),
                        None => ws_transport
                            .resolve_group_host(&binding.group_did)
                            .map(|r| {
                                let _ = self.cache_workspace_host_hint(
                                    &binding.group_did,
                                    &r.host_origin,
                                    &r.host_did,
                                );
                                (r.host_origin, r.host_did)
                            }),
                    };
                    let Ok((host_origin, host_did)) = host_pair else {
                        continue;
                    };
                    let decision = crate::workspaces::GroupRosterReconciler::new()
                        .verify_join_add_admission(
                            &ws_transport,
                            &host_origin,
                            &host_did,
                            &binding,
                            role_at_origin.as_deref(),
                            cid,
                            &seq_did,
                            did,
                        );
                    if !matches!(
                        decision,
                        crate::workspaces::JoinAddAdmissionDecision::Admitted { .. }
                    ) {
                        continue;
                    }
                    chat_wire::join_add_authorization(join_auth)
                }
                BatchRecoveryKind::Add | BatchRecoveryKind::Replace => {
                    if request["signedRequest"].is_null() {
                        continue;
                    }
                    let Ok(body) = verify_signed_mutation_body(
                        &request["signedRequest"],
                        SignedMutationKind::LeafRecoveryRequest,
                        &requester_key,
                    ) else {
                        continue;
                    };
                    let Ok(authorization) =
                        chat_wire::leaf_recovery_request_authorization(&body, cid)
                    else {
                        continue;
                    };
                    // Channel `add`/`replace` are generation-scoped (`Spec §6.3 #2`).
                    if authorization["boundCoordinate"]["generation"].as_i64()
                        != Some(prior_generation)
                    {
                        continue;
                    }
                    let holds_leaf = leaves.iter().any(|(d, dev)| d == did && dev == device);
                    if batch_kind == BatchRecoveryKind::Replace && !holds_leaf {
                        continue;
                    }
                    if batch_kind == BatchRecoveryKind::Add && holds_leaf {
                        continue;
                    }
                    let verified_admission = self.db.read_tx(|tx| {
                        tx.get_account_meta(&chat_wire::verified_participant_admission_key(
                            cid, did,
                        ))
                    })?;
                    let verified_proof_kind = if batch_kind == BatchRecoveryKind::Add {
                        self.verify_leaf_recovery_admission_proof(
                            canonical_dev_id,
                            &authorization,
                            did,
                            device,
                            &requester_key,
                            &leaves_with_keys,
                        )
                        .ok()
                        .flatten()
                    } else {
                        None
                    };
                    let own_sibling_ok =
                        if did == self.normalized_did && batch_kind == BatchRecoveryKind::Add {
                            let expected_hex = hex::encode(&requester_key);
                            let locally_recognized = self
                                .db
                                .read_tx(|tx| {
                                    tx.get_account_meta(&format!("recognized_own_device:{device}"))
                                })?
                                .is_some_and(|s| s.eq_ignore_ascii_case(&expected_hex));
                            locally_recognized
                                || matches!(
                                    verified_proof_kind,
                                    Some(VerifiedAdmissionProofKind::RecoveryChainProof)
                                )
                        } else {
                            true
                        };
                    if !own_sibling_ok
                        || !chat_wire::recovery_request_entitled(
                            &authorization,
                            &leaves,
                            roster.as_ref(),
                            verified_admission.is_some(),
                            verified_proof_kind.is_some(),
                            &self.normalized_did,
                            canonical_dev_id,
                        )
                    {
                        continue;
                    }
                    // Enforce live `org.atgrp.members` + `org.atgrp.policy` on plain `add` too.
                    if batch_kind == BatchRecoveryKind::Add {
                        let channel_binding_ctx = match self.channel_admission_binding(cid) {
                            Ok(ctx) => ctx,
                            Err(err) => {
                                tracing::warn!(
                                    cid,
                                    %err,
                                    "§5.5 OD-1A: failed to load channel binding; failing closed on batch add fulfillment"
                                );
                                continue;
                            }
                        };
                        if let Some((binding, role_at_origin, seq_did)) = channel_binding_ctx {
                            let ws_transport = crate::workspaces::WorkspaceHostTransport::new(
                                std::sync::Arc::clone(&self.transport),
                                self.normalized_did.clone(),
                                self.pds_base(),
                            );
                            let host_pair =
                                match self.load_workspace_host_hint(&binding.group_did)? {
                                    Some(hint) => Ok(hint),
                                    None => ws_transport
                                        .resolve_group_host(&binding.group_did)
                                        .map(|r| {
                                            let _ = self.cache_workspace_host_hint(
                                                &binding.group_did,
                                                &r.host_origin,
                                                &r.host_did,
                                            );
                                            (r.host_origin, r.host_did)
                                        }),
                                };
                            let Ok((host_origin, host_did)) = host_pair else {
                                continue;
                            };
                            let decision = crate::workspaces::GroupRosterReconciler::new()
                                .verify_join_add_admission(
                                    &ws_transport,
                                    &host_origin,
                                    &host_did,
                                    &binding,
                                    role_at_origin.as_deref(),
                                    cid,
                                    &seq_did,
                                    did,
                                );
                            if !matches!(
                                decision,
                                crate::workspaces::JoinAddAdmissionDecision::Admitted { .. }
                            ) {
                                continue;
                            }
                        }
                    }
                    authorization
                }
            };
            let Ok((kp_bytes, kp_ref)) = chat_wire::authorized_recovery_reservation_for_kind(
                &authorization,
                request,
                &state_obj["coordinates"],
                &prior_coords,
                cid,
                true,
            ) else {
                continue;
            };
            let candidate = PendingRecoveryCandidate {
                recovery_request_id: req_id.to_owned(),
                requester_did: did.to_owned(),
                requester_device_id: device.to_owned(),
                recovery_kind: batch_kind,
                requested_at: request["requestedAt"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            };
            recovery_candidates.push(candidate.clone());
            verified_recoveries.insert(
                req_id.to_owned(),
                VerifiedBatchRecovery {
                    candidate,
                    authorization,
                    requester_key,
                    kp_bytes,
                    kp_ref,
                },
            );
        }

        // Collect eligible generation-scoped voluntary `requestLeave` candidates on `channel`.
        let now_ms = self.hooks.now_ms();
        let mut leave_candidates: Vec<PendingLeaveCandidate> = Vec::new();
        for req in resp["pendingLeaveRequests"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if req["status"].as_str() != Some("pending") {
                continue;
            }
            let (Some(leave_id), Some(requester_did)) =
                (req["leaveRequestId"].as_str(), req["requesterDid"].as_str())
            else {
                continue;
            };
            if requester_did == self.normalized_did {
                continue;
            }
            if let Some(exp) = req["expiresAt"].as_str() {
                if chrono::DateTime::parse_from_rfc3339(exp)
                    .is_ok_and(|dt| dt.timestamp_millis() <= now_ms)
                {
                    continue;
                }
            }
            let Ok(req_prior) = chat_wire::canonicalize_wire_coordinate(&req["prior"], Some(cid))
            else {
                continue;
            };
            if req_prior["generation"].as_i64() != Some(prior_generation) {
                continue;
            }
            if let Some(ref verified_roster) = roster {
                if !chat_wire::roster_active(Some(verified_roster), requester_did) {
                    continue;
                }
                if verified_roster[requester_did]["role"] == "admin"
                    && !verified_roster
                        .as_object()
                        .into_iter()
                        .flatten()
                        .any(|(other, row)| {
                            other != requester_did
                                && row["status"] == "active"
                                && row["role"] == "admin"
                        })
                {
                    continue;
                }
            }
            if !leaves.iter().any(|(d, _)| d == requester_did) {
                continue;
            }
            // Require a locally verified, unexpired `leaveRequest` consent record matching this
            // exact `leaveRequestId` and generation before accepting a server-listed candidate.
            let has_verified_consent = self.db.read_tx(|tx| {
                let Some(raw) = tx
                    .get_account_meta(&chat_wire::peer_membership::leave_key(cid, requester_did))?
                else {
                    return Ok(false);
                };
                let Ok(consent) = serde_json::from_str::<Value>(&raw) else {
                    return Ok(false);
                };
                let age_ok = consent["issuedAtMs"]
                    .as_i64()
                    .and_then(|issued| now_ms.checked_sub(issued))
                    .is_some_and(|age| (0..86_400_000).contains(&age));
                Ok(age_ok
                    && consent["leaveRequestId"].as_str() == Some(leave_id)
                    && consent["actorDid"].as_str() == Some(requester_did)
                    && consent["prior"]["generation"].as_i64() == Some(prior_generation))
            })?;
            if !has_verified_consent {
                continue;
            }
            leave_candidates.push(PendingLeaveCandidate {
                leave_request_id: leave_id.to_owned(),
                requester_did: requester_did.to_owned(),
                requested_at: req["requestedAt"].as_str().unwrap_or_default().to_owned(),
            });
        }

        let batches = channel_scaling::plan_membership_fulfillment_batches(
            recovery_candidates,
            leave_candidates,
            Vec::new(),
            channel_scaling::MAX_BATCH_MEMBERSHIP_ITEMS,
        );
        let ready_key = channel_scaling::channel_committer_spread_ready_key(cid, prior_epoch);
        if batches.is_empty() {
            // Clear any previously armed spread window so future work arriving later in this
            // epoch gets a fresh deterministic jitter window instead of firing immediately.
            let has_armed = self
                .db
                .read_tx(|tx| Ok(tx.get_account_meta(&ready_key)?.is_some()))?;
            if has_armed {
                self.db.write_tx(|tx| tx.delete_account_meta(&ready_key))?;
            }
            return Ok(0);
        }

        // Deterministic-jitter committer spreading (`Spec §6.3 #3`, zero desktop/daemon priority):
        // arm and enforce ONLY after confirming real pending batch work exists (`!batches.is_empty()`),
        // so idle syncs in the same epoch never pre-expire the spread window for a later join burst.
        let jitter_ms = channel_scaling::compute_committer_jitter_delay_ms(
            cid,
            prior_epoch,
            canonical_dev_id,
            leaves.len(),
        );
        if jitter_ms > 0 {
            let spread_now_ms = self.hooks.now_ms();
            let ready_at = self.db.read_tx(|tx| {
                Ok(tx
                    .get_account_meta(&ready_key)?
                    .and_then(|raw| raw.parse::<i64>().ok()))
            })?;
            match ready_at {
                None => {
                    let target = spread_now_ms.saturating_add(jitter_ms as i64);
                    self.db.write_tx(|tx| {
                        tx.put_account_meta(&ready_key, &target.to_string(), spread_now_ms)
                    })?;
                    return Ok(0);
                }
                Some(target) if spread_now_ms < target => {
                    return Ok(0);
                }
                Some(_) => {}
            }
        }

        // Execute the first planned batch for this coordinate (subsequent sync passes or loop
        // iterations advance cleanly to remaining batches at the new coordinate).
        let batch: &PlannedMembershipBatch = &batches[0];
        let batch_kinds: Vec<BatchRecoveryKind> =
            batch.recoveries.iter().map(|r| r.recovery_kind).collect();
        channel_scaling::validate_batch_composition(&batch_kinds)?;

        let convo_uuid = uuid::Uuid::parse_str(cid)
            .map_err(|e| MLSError::invalid_input(format!("conversation id: {e}")))?;
        let transition_uuid = self.hooks.uuid_v4();
        let transition_id = transition_uuid.to_string();
        let welcome_id = self.hooks.uuid_v4().to_string();
        let now_ms = self.hooks.now_ms();
        let now_secs = (now_ms.max(0) as u64) / 1_000;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_group_id = chat_wire::json_bytes(&prior_coords["groupId"])?;
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;

        let built = self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(cid)? else {
                return Ok(None);
            };
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            let storage = OpenMlsKvStorage::new(&overlay);
            let provider = self.hooks.openmls_provider(storage);
            let Some(mut group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            else {
                return Ok(None);
            };
            if !group.is_active()
                || convo.generation != prior_gen
                || convo.group_id != prior_group_id
                || group.epoch().as_u64() != prior_epoch
            {
                return Ok(None);
            }
            let (local_gch, local_ctag) =
                chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            if local_gch.as_slice() != prior_gch.as_slice()
                || local_ctag.as_slice() != prior_ctag.as_slice()
            {
                return Ok(None);
            }

            let mut remove_indices: Vec<LeafNodeIndex> = Vec::new();
            let mut add_kps: Vec<KeyPackage> = Vec::new();
            // `(did, device, rank, json_entry)` for strict canonical sorting (`peer_membership.rs`).
            let mut leaf_change_rows: Vec<(String, String, u8, Value)> = Vec::new();
            let mut participant_changes: Vec<Value> = Vec::new();
            let mut fulfilled_recovery_ids: Vec<String> = Vec::new();
            let mut fulfilled_leave_ids: Vec<String> = Vec::new();
            let mut delivery_meta: Vec<(String, String, String, Vec<u8>)> = Vec::new();

            for rec in &batch.recoveries {
                let Some(vr) = verified_recoveries.get(&rec.recovery_request_id) else {
                    continue;
                };
                let Ok(parsed_kp) = MlsMessageIn::tls_deserialize_exact(&vr.kp_bytes) else {
                    tracing::warn!(
                        cid,
                        req_id = %rec.recovery_request_id,
                        "skipping batch recovery with undecodable KeyPackage"
                    );
                    continue;
                };
                let MlsMessageBodyIn::KeyPackage(kp_in) = parsed_kp.extract() else {
                    continue;
                };
                let Ok(validated_kp) = crate::sim_hooks::validate_key_package_at(
                    kp_in,
                    provider.crypto(),
                    ProtocolVersion::Mls10,
                    now_secs,
                ) else {
                    tracing::warn!(
                        cid,
                        req_id = %rec.recovery_request_id,
                        "skipping batch recovery with invalid or expired KeyPackage"
                    );
                    continue;
                };
                if chat_wire::require_recovery_key_package(
                    &vr.authorization,
                    &validated_kp,
                    &vr.kp_ref,
                    &vr.requester_key,
                    &provider,
                )
                .is_err()
                {
                    tracing::warn!(
                        cid,
                        req_id = %rec.recovery_request_id,
                        "skipping batch recovery whose KeyPackage fails authorization check"
                    );
                    continue;
                }
                let target_identity = format!(
                    "{}#{}",
                    vr.candidate.requester_did, vr.candidate.requester_device_id
                );
                let held: Vec<LeafNodeIndex> = group
                    .members()
                    .filter(|m| m.credential.serialized_content() == target_identity.as_bytes())
                    .map(|m| m.index)
                    .collect();
                match vr.candidate.recovery_kind {
                    BatchRecoveryKind::Replace => {
                        if held.len() != 1 {
                            continue;
                        }
                        remove_indices.push(held[0]);
                        leaf_change_rows.push((
                            vr.candidate.requester_did.clone(),
                            vr.candidate.requester_device_id.clone(),
                            0,
                            json!({
                                "$type": "blue.catbird.chat.defs#removeLeaf",
                                "userDid": vr.candidate.requester_did,
                                "deviceId": vr.candidate.requester_device_id,
                            }),
                        ));
                    }
                    BatchRecoveryKind::JoinAdd | BatchRecoveryKind::Add => {
                        if !held.is_empty() {
                            continue;
                        }
                    }
                }
                add_kps.push(validated_kp);
                fulfilled_recovery_ids.push(vr.candidate.recovery_request_id.clone());
                leaf_change_rows.push((
                    vr.candidate.requester_did.clone(),
                    vr.candidate.requester_device_id.clone(),
                    1,
                    json!({
                        "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                        "userDid": vr.candidate.requester_did,
                        "deviceId": vr.candidate.requester_device_id,
                        "recoveryRequestId": vr.candidate.recovery_request_id,
                        "keyPackageRef": { "$bytes": STANDARD.encode(&vr.kp_ref) },
                    }),
                ));
                delivery_meta.push((
                    vr.candidate.requester_did.clone(),
                    vr.candidate.requester_device_id.clone(),
                    vr.candidate.recovery_request_id.clone(),
                    vr.kp_ref.clone(),
                ));
            }

            for leave in &batch.leaves {
                let prefix = format!("{}#", leave.requester_did);
                let mut matched_any = false;
                for m in group.members() {
                    if let Ok(id_str) = std::str::from_utf8(m.credential.serialized_content()) {
                        if let Some(dev_part) = id_str.strip_prefix(&prefix) {
                            matched_any = true;
                            remove_indices.push(m.index);
                            leaf_change_rows.push((
                                leave.requester_did.clone(),
                                dev_part.to_owned(),
                                0,
                                json!({
                                    "$type": "blue.catbird.chat.defs#removeLeaf",
                                    "userDid": leave.requester_did,
                                    "deviceId": dev_part,
                                }),
                            ));
                        }
                    }
                }
                if matched_any {
                    fulfilled_leave_ids.push(leave.leave_request_id.clone());
                    participant_changes.push(json!({
                        "$type": "blue.catbird.chat.defs#removeParticipant",
                        "userDid": leave.requester_did,
                    }));
                }
            }

            if leaf_change_rows.is_empty() {
                return Ok(None);
            }
            // Enforce `mls-ds` `enforce_did_array(object, "participantChanges", "userDid")`:
            // strictly ascending `userDid` UTF-8 bytes and unique.
            participant_changes.sort_by(|a, b| {
                a["userDid"]
                    .as_str()
                    .unwrap_or("")
                    .as_bytes()
                    .cmp(b["userDid"].as_str().unwrap_or("").as_bytes())
            });
            participant_changes.dedup_by(|a, b| a["userDid"].as_str() == b["userDid"].as_str());
            leaf_change_rows.sort_by(|a, b| {
                a.0.as_bytes()
                    .cmp(b.0.as_bytes())
                    .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
                    .then_with(|| a.2.cmp(&b.2))
            });
            leaf_change_rows.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
            let leaf_changes: Vec<Value> = leaf_change_rows.into_iter().map(|r| r.3).collect();

            let metadata_carry = self.metadata_snapshot_plaintext_for_carry_forward(
                tx,
                cid,
                &convo.group_id,
                &mut group,
                &provider,
            )?;
            let aad_prior = chat_wire::build_aad_prior_coordinate(
                &convo_uuid,
                &convo.group_id,
                prior_gen,
                prior_sv,
                prior_epoch as i64,
                &prior_gch,
                &prior_ctag,
            );
            let commit_aad_val = json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                "generation": prior_gen,
                "transitionId": STANDARD.encode(transition_uuid.as_bytes()),
                "prior": aad_prior,
            });
            let commit_aad_bytes = canonical_commit_aad_bytes(&commit_aad_val)
                .map_err(|e| MLSError::Cryptography(format!("canonical_commit_aad_bytes: {e}")))?;

            // Compute post-batch roster for compact `0xFF01` `rosterHash` (if leaving participants
            // are removed in the same Commit, reflect that in the attested hash!).
            let mut post_roster = roster.clone();
            if let Some(ref mut r) = post_roster {
                if let Some(obj) = r.as_object_mut() {
                    for p in &participant_changes {
                        if let Some(d) = p["userDid"].as_str() {
                            obj.remove(d);
                        }
                    }
                }
            }
            let active_invite_links = stored_invite_links(tx, cid)?.active_sorted();
            let has_adds = !add_kps.is_empty();
            if has_adds && post_roster.is_none() {
                return Err(MLSError::InvalidState(format!(
                    "channel {cid} has no verified roster to attest for a joiner"
                )));
            }
            if has_adds && !fulfilled_leave_ids.is_empty() {
                // A leave opens a new era, which only the merged Commit can derive, so a joiner in
                // the same Commit could not be told which era it joined.
                return Err(MLSError::InvalidState(format!(
                    "channel {cid} batch mixes joins with leaves"
                )));
            }
            #[cfg(feature = "labyrinth")]
            let (batch_era_json, batch_ff03_cbor) = {
                let batch_has_join_add = batch
                    .recoveries
                    .iter()
                    .any(|r| r.recovery_kind == BatchRecoveryKind::JoinAdd);
                let batch_has_sibling_or_replace = batch.recoveries.iter().any(|r| {
                    matches!(
                        r.recovery_kind,
                        BatchRecoveryKind::Add | BatchRecoveryKind::Replace
                    )
                });
                if has_adds {
                    let (era_att, ff03) =
                        super::channel_archive::build_channel_welcome_extensions_read(
                            tx,
                            cid,
                            prior_gen.max(0) as u64,
                            prior_epoch.saturating_add(1),
                            batch_has_join_add,
                            batch_has_sibling_or_replace,
                            now_ms.max(0) as u64,
                        )?;
                    (Some(serde_json::to_value(era_att)?), ff03)
                } else {
                    (None, None)
                }
            };
            #[cfg(not(feature = "labyrinth"))]
            let (batch_era_json, batch_ff03_cbor): (Option<Value>, Option<Vec<u8>>) = (None, None);
            let attestation = if let Some(ref verified_roster) = post_roster {
                let roster_hash = channel_scaling::compute_canonical_roster_hash_from_roster_value(
                    verified_roster,
                )?;
                chat_wire::recovery_attestation_extension_compact_with_channel_era(
                    cid,
                    prior_gen,
                    &roster_hash,
                    super::archive_policy::current_enabled(tx, cid)?,
                    Some(&active_invite_links),
                    batch_era_json,
                )?
            } else {
                chat_wire::recovery_attestation_extension_with_invite_links(
                    cid,
                    prior_gen,
                    None,
                    super::archive_policy::current_enabled(tx, cid)?,
                    Some(&active_invite_links),
                )?
            };

            group.set_aad(commit_aad_bytes);
            let mut builder = group
                .commit_builder()
                .propose_removals(remove_indices)
                .propose_adds(add_kps)
                .force_self_update(true)
                .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now_secs))
                .load_psks(provider.storage())
                .map_err(|e| MLSError::Cryptography(format!("batch commit: {e:?}")))?
                .use_ratchet_tree_extension(false);
            if has_adds {
                let mut group_info_exts = vec![attestation];
                if let Some(ff03_cbor) = batch_ff03_cbor {
                    group_info_exts.push(chat_wire::history_keyring_transfer_extension(ff03_cbor));
                }
                builder = builder
                    .create_group_info_with_extensions(group_info_exts)
                    .map_err(|e| MLSError::Cryptography(format!("batch attestation: {e:?}")))?;
            }
            let bundle = builder
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|e| MLSError::Cryptography(format!("batch build commit: {e:?}")))?
                .stage_commit(&provider)
                .map_err(|e| MLSError::Cryptography(format!("batch stage commit: {e:?}")))?;
            let welcome_bytes_opt =
                if has_adds {
                    let w = bundle.to_welcome_msg().ok_or_else(|| {
                        MLSError::Cryptography("batch Commit with Adds produced no Welcome".into())
                    })?;
                    Some(w.tls_serialize_detached().map_err(|e| {
                        MLSError::Internal(format!("serialize batch welcome: {e:?}"))
                    })?)
                } else {
                    None
                };
            let commit_bytes = bundle
                .into_commit()
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize batch commit: {e:?}")))?;
            group
                .merge_pending_commit(&provider)
                .map_err(|e| MLSError::Cryptography(format!("merge batch commit: {e:?}")))?;
            group.set_aad(Vec::new());

            let next_epoch = group.epoch().as_u64();
            let (next_gch, next_ctag) =
                chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            let carried_snap = self.reencrypt_metadata_snapshot_for_epoch(
                metadata_carry,
                &mut group,
                &provider,
                &convo.group_id,
                &convo_uuid,
                prior_gen,
                next_epoch,
                &next_gch,
                &next_ctag,
            )?;
            drop(provider);
            let kv_batch = overlay.into_batch();
            Ok(Some((
                kv_batch,
                convo.group_id,
                commit_aad_val,
                commit_bytes,
                welcome_bytes_opt,
                leaf_changes,
                participant_changes,
                fulfilled_recovery_ids,
                fulfilled_leave_ids,
                delivery_meta,
                next_epoch,
                next_gch,
                next_ctag,
                carried_snap,
            )))
        })?;

        let Some((
            kv_batch,
            group_id,
            commit_aad_val,
            commit_bytes,
            welcome_bytes_opt,
            leaf_changes,
            participant_changes,
            fulfilled_recovery_ids,
            fulfilled_leave_ids,
            delivery_meta,
            next_epoch,
            next_gch,
            next_ctag,
            carried_snap,
        )) = built
        else {
            return Ok(0);
        };

        let mut manifest_obj = serde_json::Map::new();
        manifest_obj.insert(
            "participantChanges".to_owned(),
            Value::Array(participant_changes.clone()),
        );
        manifest_obj.insert("leafChanges".to_owned(), Value::Array(leaf_changes));
        if !fulfilled_recovery_ids.is_empty() {
            manifest_obj.insert(
                "recoveryRequestIds".to_owned(),
                Value::Array(
                    fulfilled_recovery_ids
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if !fulfilled_leave_ids.is_empty() {
            manifest_obj.insert(
                "leaveRequestIds".to_owned(),
                Value::Array(
                    fulfilled_leave_ids
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if let Some(ref welcome_bytes) = welcome_bytes_opt {
            let parsed = channel_scaling::parse_welcome_wire_components(welcome_bytes)?;
            let egs_hash_by_ref: BTreeMap<&[u8], [u8; 32]> = parsed
                .secrets
                .iter()
                .map(|s| (s.key_package_ref.as_slice(), s.sha256))
                .collect();
            let mut deliveries = Vec::with_capacity(delivery_meta.len());
            for (r_did, r_dev, req_id, kp_ref) in &delivery_meta {
                let egs_sha = egs_hash_by_ref.get(kp_ref.as_slice()).ok_or_else(|| {
                    MLSError::Cryptography(
                        "batch Welcome missing EncryptedGroupSecrets for delivery".into(),
                    )
                })?;
                deliveries.push(json!({
                    "recipientDid": r_did,
                    "recipientDeviceId": r_dev,
                    "recoveryRequestId": req_id,
                    "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
                    "encryptedGroupSecretsSha256": STANDARD.encode(egs_sha),
                }));
            }
            manifest_obj.insert(
                "welcomeBundle".to_owned(),
                json!({
                    "welcomeId": welcome_id,
                    "framing": "mlsMessage",
                    "contentType": "welcome",
                    "opaqueWelcome": { "$bytes": STANDARD.encode(welcome_bytes) },
                    "sharedEncryptedGroupInfoSha256": STANDARD.encode(parsed.shared_encrypted_group_info_sha256),
                    "deliveries": deliveries,
                }),
            );
        }

        let next_coords = json!({
            "conversationId": cid,
            "generation": prior_gen,
            "stateVersion": prior_sv + 1,
            "groupId": { "$bytes": STANDARD.encode(&group_id) },
            "epoch": next_epoch,
            "groupContextHash": { "$bytes": STANDARD.encode(next_gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&next_ctag) },
            "lifecycle": "active",
        });
        let commit_sha256: [u8; 32] = Sha256::digest(&commit_bytes).into();
        let fulfill_body = json!({
            "$type": "blue.catbird.chat.defs#batchMembershipFulfillmentBody",
            "signatureDomain": "CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL\0",
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "signedAt": self.hooks.now_rfc3339_millis(),
            "prior": prior_coords,
            "next": next_coords,
            "aad": commit_aad_val,
            "manifest": Value::Object(manifest_obj),
            "commit": {
                "framing": "mlsMessage",
                "contentType": "publicMessageCommit",
                "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                "sha256": STANDARD.encode(commit_sha256),
            },
            "metadataSnapshot": carried_snap.clone(),
        });

        let kv_batch = self.persist_pending_commit_transition(PendingCommitTransition {
            conversation_id: cid.to_owned(),
            transition_id: transition_id.clone(),
            commit_sha256,
            prior: prior_coords.clone(),
            next: next_coords.clone(),
            kv_batch,
            removed_participant_did: None,
        })?;
        let (resp_val, sent) = match self.submit_own_control(
            canonical_dev_id,
            auth_generation,
            CanonicalOperation::SubmitTransition,
            &fulfill_body,
            signer,
        ) {
            Ok(answered) => answered,
            Err(e) if e.is_stale_coordinates() => {
                self.db
                    .write_tx(|tx| tx.delete_pending_op("commit_transition", &transition_id))?;
                return Ok(0);
            }
            Err(e) => return Err(e),
        };
        let authoritative_seq = verify_own_answer(
            &resp_val,
            &sent,
            cid,
            crate::chat_v2::wire::BATCH_MEMBERSHIP_FULFILLMENT_ENTRY_KIND,
        )?;
        let coords_str = serde_json::to_string(&next_coords)?;
        let snap_str = serde_json::to_string(&carried_snap)?;
        let total_items = (fulfilled_recovery_ids.len() + fulfilled_leave_ids.len()).max(1) as u32;
        self.db.write_tx(|tx| {
            for rec_id in &fulfilled_recovery_ids {
                consume_verified_join_add(tx, cid, rec_id, now_ms)?;
            }
            for p in &participant_changes {
                if let Some(d) = p["userDid"].as_str() {
                    tx.delete_account_meta(&chat_wire::peer_membership::leave_key(cid, d))?;
                }
            }
            let current = tx.get_conversation(cid)?;
            if let Some(c) = &current {
                // Behind unseen entries, or already applied by a sync: change nothing here.
                if authoritative_seq != c.last_seq.saturating_add(1) {
                    return Ok(());
                }
            }
            kv_batch.apply(&RusqliteKvBackend(tx.conn()))?;
            self.evict_cached_group(&group_id);
            if !participant_changes.is_empty() {
                apply_verified_roster_effects(
                    tx,
                    cid,
                    SignedMutationKind::BatchMembershipFulfillment,
                    &fulfill_body,
                    now_ms,
                )?;
            }
            if let Some(mut c) = current {
                if (next_epoch as i64) > c.epoch {
                    let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                    let provider = self.hooks.openmls_provider(storage);
                    if let Some(group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        super::send_counter::advance_send_counter_epoch_chain(
                            tx,
                            cid,
                            c.generation,
                            c.epoch,
                            next_epoch as i64,
                            &super::send_counter::group_leaf_devices(&group),
                            now_ms,
                        )?;
                        let live_leaves: Vec<(String, String, Vec<u8>)> = group
                            .members()
                            .filter_map(|m| {
                                root_did_from_credential_bytes(m.credential.serialized_content())
                                    .ok()
                                    .map(|(d, dev)| (d, dev, m.signature_key))
                            })
                            .collect();
                        let d1_key = channel_scaling::channel_d1_state_key(cid);
                        let mut d1_state: ChannelD1VerificationState = tx
                            .get_account_meta(&d1_key)?
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_default();
                        for (r_did, r_dev, _, _) in &delivery_meta {
                            if let Some((_, _, sig)) = live_leaves
                                .iter()
                                .find(|(d, dev, _)| d == r_did && dev == r_dev)
                            {
                                d1_state.upsert_leaf(
                                    r_did,
                                    r_dev,
                                    sig,
                                    ChannelD1LeafStatus::Verified,
                                    now_ms,
                                );
                            }
                        }
                        d1_state.sync_with_live_leaves(&live_leaves, now_ms);
                        tx.put_account_meta(&d1_key, &serde_json::to_string(&d1_state)?, now_ms)?;
                        tx.put_account_meta(
                            &channel_scaling::channel_leaf_count_key(cid),
                            &live_leaves.len().to_string(),
                            now_ms,
                        )?;
                        #[cfg(feature = "labyrinth")]
                        {
                            let factors = super::channel_archive::extract_commit_era_factors(
                                SignedMutationKind::BatchMembershipFulfillment,
                                &fulfill_body,
                                false,
                            );
                            let _ = super::channel_archive::apply_channel_commit_era_tx(
                                tx,
                                &group,
                                &provider,
                                cid,
                                c.generation.max(0) as u64,
                                &factors,
                                &self.normalized_did,
                                now_ms,
                            )?;
                        }
                    }
                }
                c.epoch = next_epoch as i64;
                c.last_seq = authoritative_seq;
                c.updated_at_ms = now_ms;
                tx.upsert_conversation(&c)?;
            }
            tx.put_account_meta(&format!("metadata_snapshot_json:{cid}"), &snap_str, now_ms)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &coords_str, now_ms)?;
            tx.put_account_meta(
                &channel_scaling::channel_own_sent_since_update_key(cid),
                "0",
                now_ms,
            )?;
            tx.put_account_meta(
                &channel_scaling::channel_last_path_update_ms_key(cid),
                &now_ms.to_string(),
                now_ms,
            )?;
            tx.delete_account_meta(&channel_scaling::channel_join_self_update_due_key(
                cid, prior_gen,
            ))?;
            tx.delete_account_meta(&ready_key)?;
            Self::prune_pending_commit_transitions(tx, cid, prior_gen, next_epoch as i64, false)?;
            Ok(())
        })?;
        Ok(total_items)
    }
}

/// Convert a DAG-CBOR-decoded `petrel_core::Value` into Catbird's canonical chat read-JSON
/// representation.
///
/// `petrel_core::Value`'s `serde::Serialize` emits unpadded base64 (`STANDARD_NO_PAD`) inside
/// `{"$bytes": ...}`, whereas `mls-ds` HTTP JSON (`encode_canonical_generated_chat_json_v1`) and
/// `direct_request::normalize_read_presentation` require canonical padded `STANDARD` base64.
/// Converting `petrel_core::Value::Bytes` directly emits padded `STANDARD` base64 for every CBOR
/// byte string while still rejecting ambiguous single-key `$bytes`/`$link` CBOR maps.
fn petrel_value_to_chat_json(value: &petrel_core::Value, depth: usize) -> Result<Value, MLSError> {
    if depth > 64 {
        return Err(MLSError::invalid_input(
            "realtime DAG-CBOR frame exceeds nesting depth limit",
        ));
    }
    match value {
        petrel_core::Value::Null => Ok(Value::Null),
        petrel_core::Value::Bool(flag) => Ok(Value::Bool(*flag)),
        petrel_core::Value::Integer(number) => Ok(Value::Number((*number).into())),
        petrel_core::Value::String(text) => Ok(Value::String(text.clone())),
        petrel_core::Value::Bytes(bytes) => Ok(json!({ "$bytes": STANDARD.encode(bytes) })),
        petrel_core::Value::Link(cid) => Ok(json!({ "$link": cid.to_string() })),
        petrel_core::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(petrel_value_to_chat_json(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        petrel_core::Value::Object(map) => {
            if map.len() == 1 {
                if let Some((key, _)) = map.iter().next() {
                    if key == "$bytes" || key == "$link" {
                        return Err(MLSError::invalid_input(format!(
                            "realtime DAG-CBOR object whose only field is `{key}` is ambiguous in JSON"
                        )));
                    }
                }
            }
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, item) in map.iter() {
                out.insert(key.clone(), petrel_value_to_chat_json(item, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        petrel_core::Value::Float(_) => Err(MLSError::invalid_input(
            "realtime DAG-CBOR frame must not contain floating-point numbers",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        apply_verified_roster_effects, clear_roster_baseline, record_account_deletion, store_roster,
    };
    use crate::chat_v2::transcript::SignedMutationKind;
    use crate::client::chat_wire;
    use crate::storage::{LabyrinthQueueRow, MessageRow, MlsAccountDb, OpenMode};
    use serde_json::json;

    #[test]
    fn account_deletion_retains_queued_witness_copies_and_evidence() {
        const CID: &str = "conversation";
        let dir = tempfile::tempdir().unwrap();
        let db = MlsAccountDb::open_native(dir.path().join("witness.db"), &[7; 32], OpenMode::App)
            .unwrap();
        db.write_tx(|tx| {
            for (seq, (id, sender)) in [("m-alice", "did:plc:alice"), ("m-bob", "did:plc:bob")]
                .into_iter()
                .enumerate()
            {
                tx.insert_message(&MessageRow {
                    message_id: id.into(),
                    conversation_id: CID.into(),
                    group_id: vec![1; 32],
                    epoch: 1,
                    seq: seq as i64 + 1,
                    sender_did: sender.into(),
                    sender_device_id: "device".into(),
                    plaintext_json: "{}".into(),
                    created_at_ms: 1,
                    is_own: false,
                })?;
                tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                    item_id: id.into(),
                    conversation_id: CID.into(),
                    group_id_hex: "01".into(),
                    seq: seq as i64 + 1,
                    payload_bytes: b"{}".to_vec(),
                    created_at_ms: 1,
                })?;
                tx.put_labyrinth_state(&format!("native.message:{CID}:{id}"), b"{}", 1)?;
            }
            record_account_deletion(tx, CID, "did:plc:alice", 9, 1)
        })
        .unwrap();
        db.read_tx(|tx| {
            let queued: Vec<String> = tx
                .list_labyrinth_queue(None, 10)?
                .into_iter()
                .map(|row| row.item_id)
                .collect();
            assert_eq!(queued, ["m-alice", "m-bob"]);
            assert!(tx
                .get_labyrinth_state(&format!("native.message:{CID}:m-alice"))?
                .is_some());
            assert!(tx
                .get_labyrinth_state(&format!("native.message:{CID}:m-bob"))?
                .is_some());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn replacing_roster_baseline_clears_stale_admission_markers() {
        const CID: &str = "baseline-replacement";
        const ALICE: &str = "did:plc:alice";
        const BOB: &str = "did:plc:bob";
        let dir = tempfile::tempdir().unwrap();
        let db = MlsAccountDb::open_native(dir.path().join("roster.db"), &[8; 32], OpenMode::App)
            .unwrap();
        db.write_tx(|tx| {
            store_roster(
                tx,
                CID,
                &json!({
                    "did:plc:alice": {"role": "admin", "status": "active"},
                    "did:plc:bob": {"role": "member", "status": "active"},
                }),
                1,
            )?;
            store_roster(
                tx,
                CID,
                &json!({"did:plc:alice": {"role": "admin", "status": "active"}}),
                2,
            )
        })
        .unwrap();
        db.read_tx(|tx| {
            assert!(tx
                .get_account_meta(&chat_wire::verified_participant_admission_key(CID, ALICE))?
                .is_some());
            assert!(tx
                .get_account_meta(&chat_wire::verified_participant_admission_key(CID, BOB))?
                .is_none());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn clearing_roster_baseline_clears_admission_markers() {
        const CID: &str = "baseline-cleared";
        const ALICE: &str = "did:plc:alice";
        let dir = tempfile::tempdir().unwrap();
        let db = MlsAccountDb::open_native(dir.path().join("clear.db"), &[7; 32], OpenMode::App)
            .unwrap();
        db.write_tx(|tx| {
            store_roster(
                tx,
                CID,
                &json!({"did:plc:alice": {"role": "admin", "status": "active"}}),
                1,
            )?;
            clear_roster_baseline(tx, CID)
        })
        .unwrap();
        db.read_tx(|tx| {
            assert!(tx
                .get_account_meta(&chat_wire::conversation_roster_key(CID))?
                .is_none());
            assert!(tx
                .get_account_meta(&chat_wire::verified_participant_admission_key(CID, ALICE))?
                .is_none());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn verified_removal_clears_participant_admission_marker() {
        const CID: &str = "participant-removal";
        const BOB: &str = "did:plc:bob";
        let dir = tempfile::tempdir().unwrap();
        let db = MlsAccountDb::open_native(dir.path().join("removal.db"), &[9; 32], OpenMode::App)
            .unwrap();
        db.write_tx(|tx| {
            store_roster(
                tx,
                CID,
                &json!({
                    "did:plc:alice": {"role": "admin", "status": "active"},
                    "did:plc:bob": {"role": "member", "status": "active"},
                }),
                1,
            )?;
            apply_verified_roster_effects(
                tx,
                CID,
                SignedMutationKind::PolicyTransition,
                &json!({"participantChanges": [{
                    "$type": "blue.catbird.chat.defs#removeParticipant",
                    "userDid": BOB,
                }]}),
                2,
            )
        })
        .unwrap();
        db.read_tx(|tx| {
            let roster = tx
                .get_account_meta(&chat_wire::conversation_roster_key(CID))?
                .unwrap();
            let roster: serde_json::Value = serde_json::from_str(&roster)?;
            assert!(roster.get(BOB).is_none());
            assert!(tx
                .get_account_meta(&chat_wire::verified_participant_admission_key(CID, BOB))?
                .is_none());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn petrel_value_to_chat_json_pads_cbor_bytes_for_normalize_read_presentation() {
        let mut map = petrel_core::Map::new();
        map.insert("sig64".into(), petrel_core::Value::Bytes(vec![0xAB; 64]));
        map.insert("hash32".into(), petrel_core::Value::Bytes(vec![0xCD; 32]));
        map.insert("one".into(), petrel_core::Value::Bytes(vec![0x01]));
        map.insert("empty".into(), petrel_core::Value::Bytes(Vec::new()));
        let converted = super::petrel_value_to_chat_json(&petrel_core::Value::Object(map), 0)
            .expect("convert CBOR bytes");
        assert_eq!(
            converted["sig64"]["$bytes"].as_str(),
            Some(
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, vec![0xAB; 64])
                    .as_str()
            )
        );
        assert!(converted["sig64"]["$bytes"]
            .as_str()
            .unwrap()
            .ends_with("=="));
        assert!(converted["hash32"]["$bytes"]
            .as_str()
            .unwrap()
            .ends_with('='));
        assert_eq!(converted["one"]["$bytes"].as_str(), Some("AQ=="));
        assert_eq!(converted["empty"]["$bytes"].as_str(), Some(""));

        let mut ambiguous = petrel_core::Map::new();
        ambiguous.insert("$bytes".into(), petrel_core::Value::String("AQ==".into()));
        assert!(
            super::petrel_value_to_chat_json(&petrel_core::Value::Object(ambiguous), 0).is_err(),
            "raw CBOR map with sole key $bytes must be rejected"
        );
    }
}

#[cfg(test)]
#[path = "live_sync_unit_tests.rs"]
mod live_sync_unit_tests;
