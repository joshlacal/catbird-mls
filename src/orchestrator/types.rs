use chrono::{DateTime, Utc};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[cfg(feature = "legacy-orchestrator")]
use super::event_observer::EngineEvent;
#[cfg(feature = "legacy-orchestrator")]
pub use super::projection_commit::{
    AliasRetirementAuthority, ConversationProjectionCommitMode,
    ConversationProjectionCommitOutcome, ConversationProjectionCommitRequest,
    ProjectionLifecycleFence,
};

mod base64_bytes {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(serde::de::Error::custom)
    }
}

/// A DID (Decentralized Identifier) string, e.g. "did:plc:abc123"
pub type DID = String;

/// Hex-encoded group ID
pub type GroupId = String;

/// Stable conversation identifier (survives group resets).
pub type ConversationId = String;

/// Internal identity pair resolved from an authoritative conversation record.
///
/// The stable `conversation_id` is used for delivery-service and persistence
/// operations. Only `group_id` may cross into MLS cryptographic operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedConversationContext {
    pub conversation_id: ConversationId,
    pub group_id: GroupId,
}

pub(crate) fn normalize_group_state(states: &mut HashMap<GroupId, GroupState>, state: GroupState) {
    states.retain(|key, existing| {
        key == &state.group_id || existing.conversation_id != state.conversation_id
    });
    states.insert(state.group_id.clone(), state);
}

impl ResolvedConversationContext {
    pub(crate) fn group_id_bytes(&self) -> crate::orchestrator::error::Result<Vec<u8>> {
        hex::decode(&self.group_id).map_err(|_| {
            crate::orchestrator::error::OrchestratorError::InvalidInput(
                "Invalid hex group ID".into(),
            )
        })
    }

    pub(crate) fn group_state<'a>(
        &self,
        states: &'a HashMap<GroupId, GroupState>,
    ) -> Option<&'a GroupState> {
        states
            .get(&self.group_id)
            .filter(|state| {
                state.conversation_id == self.conversation_id && state.group_id == self.group_id
            })
            .or_else(|| {
                states.get(&self.conversation_id).filter(|state| {
                    state.conversation_id == self.conversation_id && state.group_id == self.group_id
                })
            })
    }

    pub(crate) fn group_state_mut<'a>(
        &self,
        states: &'a mut HashMap<GroupId, GroupState>,
    ) -> Option<&'a mut GroupState> {
        let key = if states.get(&self.group_id).is_some_and(|state| {
            state.conversation_id == self.conversation_id && state.group_id == self.group_id
        }) {
            &self.group_id
        } else if states.get(&self.conversation_id).is_some_and(|state| {
            state.conversation_id == self.conversation_id && state.group_id == self.group_id
        }) {
            &self.conversation_id
        } else {
            return None;
        };
        states.get_mut(key)
    }
}

/// A view of an MLS conversation, mirroring the server's ConvoView.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationView {
    pub group_id: GroupId,
    /// Stable conversation identifier (survives group resets).
    /// May differ from `group_id` after a group reset.
    pub conversation_id: ConversationId,
    pub epoch: u64,
    pub members: Vec<MemberView>,
    pub metadata: Option<ConversationMetadata>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    /// Base DID of the DS currently sequencing this conversation
    /// (ADR-010 D4). Routing does NOT consult this yet (WS-4 rung 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequencer_did: Option<String>,
    /// Authenticated canonical policy snapshot. It never proves MLS admission;
    /// its immutable epoch may precede a verified local native epoch overlay.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::atproto::json::serialize_padded"
    )]
    pub canonical_state: Option<crate::atproto::chat::defs::ConversationState>,
}

/// Native-fetched authorized inventory snapshot scoped to a single batch execution.
#[derive(Clone, Debug)]
pub struct AuthorizedInventorySnapshot {
    pub owner_instance_id: u64,
    pub execution_id: u64,
    pub session_id: String,
    pub event_cursor: String,
    pub expires_at: Option<String>,
    pub items: Vec<serde_json::Value>,
    pub conversations: HashMap<String, ConversationView>,
    pub user_did: String,
    pub device_id: String,
}

impl AuthorizedInventorySnapshot {
    pub fn contains_conversation(&self, convo_id: &str) -> bool {
        if self.conversations.contains_key(convo_id) {
            return true;
        }
        self.items.iter().any(|item| {
            let state = item.get("state").unwrap_or(item);
            let cid = state
                .get("coordinates")
                .and_then(|c| c.get("conversationId"))
                .and_then(|v| v.as_str())
                .or_else(|| item.get("conversationId").and_then(|v| v.as_str()));
            cid == Some(convo_id)
        })
    }
}

/// Native-fetched authorized recovery inbox snapshot scoped to a single batch execution.
#[derive(Clone, Debug)]
pub struct AuthorizedRecoveryInboxSnapshot {
    pub owner_instance_id: u64,
    pub execution_id: u64,
    pub session_id: String,
    pub event_cursor: String,
    pub expires_at: Option<String>,
    pub items: Vec<serde_json::Value>,
    pub user_did: String,
    pub device_id: String,
}

impl AuthorizedRecoveryInboxSnapshot {
    pub fn find_open_request(
        &self,
        convo_id: &str,
        user_did: &str,
        device_id: &str,
        recovery_kind: &str,
        coordinate: Option<&serde_json::Value>,
    ) -> Option<serde_json::Value> {
        for item in &self.items {
            let request = item.get("recovery").unwrap_or(item);
            if request["conversationId"].as_str() == Some(convo_id)
                && request["requesterDid"].as_str() == Some(user_did)
                && request["requesterDeviceId"].as_str() == Some(device_id)
                && request["recoveryKind"].as_str() == Some(recovery_kind)
                && request["status"] == "open"
                && request["recoveryRequestId"]
                    .as_str()
                    .is_some_and(|id| crate::chat_v2::ids::uuid::CanonicalUuid::parse(id).is_ok())
                && request["expiresAt"]
                    .as_str()
                    .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                    .is_some_and(|expires| expires > chrono::Utc::now())
            {
                if let Some(coord) = coordinate {
                    if let Ok(req_coord) = super::lifecycle::lifecycle_coordinates(
                        &request["boundCoordinate"],
                        convo_id,
                    ) {
                        if &req_coord != coord {
                            continue;
                        }
                    }
                }
                return Some(request.clone());
            }
        }
        None
    }
}

/// A member within a conversation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberView {
    pub did: DID,
    pub role: MemberRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MemberRole {
    Admin,
    Member,
}

/// Conversation metadata (name, description, avatar).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    pub avatar_url: Option<String>,
}

/// Delivery status for a message across federated DSes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    /// All remote DSes acknowledged receipt.
    DeliveredToAll,
    /// Some but not all remote DSes acknowledged.
    Partial { acked_count: i32, total_count: i32 },
    /// No acknowledgments received yet.
    Pending,
    /// All members are on the same DS; no federation needed.
    LocalOnly,
}

/// A decrypted MLS message ready for display.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub conversation_id: ConversationId,
    pub sender_did: DID,
    pub text: String,
    pub timestamp: DateTime<Utc>,
    pub epoch: u64,
    pub sequence_number: u64,
    /// Whether this message was sent by the local user.
    pub is_own: bool,
    /// Delivery status from federated DSes, if known.
    pub delivery_status: Option<DeliveryStatus>,
    /// Full JSON payload for rich embeds. Raw UTF-8 fallback messages leave this empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<String>,
}

impl Message {
    pub fn payload(&self) -> Option<MLSMessagePayload> {
        self.payload_json
            .as_ref()
            .and_then(|json| serde_json::from_str::<MLSMessagePayload>(json).ok())
    }

    pub fn image_embed(&self) -> Option<MLSImageEmbed> {
        self.payload().and_then(|payload| payload.image_embed())
    }

    pub fn has_displayable_body(&self) -> bool {
        !self.text.trim().is_empty() || self.image_embed().is_some()
    }
}

/// Response from the delivery service after sending a message.
#[derive(Debug, Clone)]
pub struct SendMessageResponse {
    pub message_id: String,
    pub seq: u64,
    pub epoch: u64,
}

/// The state of an MLS group tracked locally.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupState {
    pub group_id: GroupId,
    pub conversation_id: ConversationId,
    pub epoch: u64,
    pub members: Vec<DID>,
}

/// Sync cursor for paginated server fetches.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncCursor {
    pub conversations_cursor: Option<String>,
    pub messages_cursor: Option<String>,
}

/// Persisted per-conversation rejoin-backoff snapshot (WS-5.4, invariant E7).
///
/// This is the cross-platform RecoveryTracker persistence schema; the Swift
/// twin (WS-6.4) MUST persist the same fields with the same units so restart
/// cannot reset backoff on either platform. All timestamps are Unix epoch
/// milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedRecoveryBackoff {
    pub conversation_id: ConversationId,
    /// Consecutive failed rejoin attempts.
    pub failed_rejoin_count: u32,
    /// When the most recent rejoin attempt happened (epoch ms). Entries older
    /// than `constants::RECOVERY_BACKOFF_TTL` are ignored on hydration.
    pub last_attempt_at_ms: i64,
    /// When the maxed-out rejoin lockout expires (epoch ms). `None` when the
    /// conversation has not exhausted `MAX_REJOIN_ATTEMPTS`.
    pub quarantined_until_ms: Option<i64>,
}

/// Persisted RecoveryTracker state returned by
/// [`crate::orchestrator::MLSStorageBackend::get_recovery_state`] on startup
/// (WS-5.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedRecoveryState {
    pub entries: Vec<PersistedRecoveryBackoff>,
    /// Last rejoin attempt on ANY conversation (epoch ms). Hydrating this
    /// honors the remaining `MIN_REJOIN_INTERVAL`, never extends it.
    pub last_global_rejoin_attempt_at_ms: Option<i64>,
}

/// Persisted intent row for an in-progress `force_delete_local` (WS-5.3).
///
/// Written before the MLS-layer and storage deletes, cleared after both
/// succeed; the startup reconcile sweep finishes any delete that a crash
/// interrupted in between.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLocalDelete {
    pub conversation_id: ConversationId,
    /// Hex group id bound to the conversation when the delete started, so the
    /// sweep can drop the MLS group even after the conversation row is gone.
    pub group_id_hex: Option<GroupId>,
}

/// Diagnostics summary from the Rust-owned startup reconcile pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupReconcileReport {
    pub scanned: u32,
    pub healthy: u32,
    pub needs_rejoin: u32,
    pub reset_pending: u32,
    pub unrecoverable_local: u32,
}

/// Diagnostics summary from a Rust-owned deferred-recovery sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredRecoveryReport {
    pub scanned: u32,
    pub attempted: u32,
    pub recovered: u32,
    pub skipped: u32,
    pub failed: u32,
    #[serde(default)]
    pub waiting: u32,
}

/// Projection of orchestrator/local-group health into the client recovery vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConversationRecoveryState {
    Healthy,
    EpochBehind,
    GroupMissing,
    NeedsRejoin,
    Recovering,
    UnrecoverableLocal,
    ResetPending,
}

/// Result of checking whether one conversation is ready for open/send work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationReadyResult {
    pub recovery_state: ConversationRecoveryState,
    pub epoch: Option<u64>,
    pub send_allowed: bool,
}

/// Fault-injection result for deleting only local OpenMLS group state while
/// preserving the server conversation projection for Rust-owned recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugWipeLocalGroupResult {
    pub conversation_id: ConversationId,
    pub group_id: Option<GroupId>,
    pub deleted_local_group: bool,
}

#[cfg(feature = "legacy-orchestrator")]
#[derive(Debug, Clone)]
pub struct MessageProcessingResult {
    pub message: Option<Message>,
    pub events: Vec<EngineEvent>,
}

/// Result of recording a server reset event into local deferred-recovery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResetRecordOutcome {
    /// The reset event was recorded and local deferred-recovery state changed.
    Recorded,
    /// The incoming reset generation was already recorded or superseded.
    StaleOrDuplicate,
    /// The event targets the group this client already has locally.
    SelfEchoNoOp,
}

/// Information about a registered device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub mls_did: DID,
    pub device_uuid: String,
    pub created_at: Option<DateTime<Utc>>,
    pub key_id: Option<String>,
    pub signature_public_key: Option<Vec<u8>>,
    pub auth_generation: Option<i64>,
    pub status: Option<String>,
    pub available_package_count: Option<u32>,
    pub reserved_package_count: Option<u32>,
}

/// State of a conversation from the orchestrator's perspective.
///
/// This is the Rust-orchestrator internal enum; it is *not* the 7-state
/// client-layer machine from spec §8.1. See `CLAUDE.md` ("Layering: Rust 5
/// states vs spec 7 states") for the mapping.
///
/// `ResetPending` is carried here (rather than derived on the platform side)
/// so the orchestrator's Phase-1 recovery path (spec §8.5) can schedule the
/// External Commit against the *new* group id handed down by the server's
/// `GroupResetEvent`. It must survive orchestrator restart — platform
/// storage backends should persist the payload (hex-encoded group id +
/// reset_generation + millis-since-epoch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConversationState {
    Initializing,
    Active,
    ForkDetected,
    NeedsRejoin,
    /// An authenticated MLS Commit removed this exact device leaf, or this
    /// device's accepted zero-leaf account exit proved no sending access.
    /// History and old crypto remain available; automatic rejoin and sends stop.
    /// This does not imply that the account left the conversation.
    DeviceRemoved,
    /// A verified signed close retired this conversation; retained history is read-only.
    Closed,
    /// The server has reset the group (quorum-based auto-reset, spec §8.6).
    /// The orchestrator must delete local MLS state and join the new group.
    ResetPending {
        /// The new MLS group id handed down by the server, hex-encoded.
        /// After successful adoption, `group_states[convo_id].group_id`
        /// becomes this value.
        new_group_id: String,
        /// Server reset generation counter (monotonic per conversation).
        reset_generation: i32,
        /// When the GroupResetEvent was observed locally, as Unix
        /// milliseconds. Stored as i64 (rather than SystemTime) so the
        /// wire format is portable across platforms and wasm32.
        notified_at_ms: i64,
    },
    /// Layer 3 quarantine: the orchestrator has classified one or more
    /// recent failures as caused by a peer's malformed commit / framing /
    /// validation, not by local state loss. Entering this state suppresses
    /// every auto-rejoin / External-Commit path on this conversation, so
    /// that one buggy peer cannot drag healthy clients into an epoch storm.
    /// Sends are blocked; reads continue to work. Exits via:
    ///   1. `groupResetEvent` from the server (transitions to `ResetPending`),
    ///   2. a healthy peer commit merging successfully (transitions to
    ///      `Active`), or
    ///   3. user-confirmed manual reset.
    ///
    /// Stored on disk via `MLSStorageBackend::mark_quarantined` so the
    /// state survives orchestrator restart. `since_ms` is Unix milliseconds
    /// (i64) - same portability rationale as `ResetPending.notified_at_ms`,
    /// keeps the wire format wasm32-compatible.
    Quarantined {
        reason: QuarantineReason,
        since_ms: i64,
    },
    Failed,
}

impl ConversationState {
    /// Short string tag used for logs, FFI bridges, and storage keys.
    pub fn tag(&self) -> &'static str {
        match self {
            ConversationState::Initializing => "initializing",
            ConversationState::Active => "active",
            ConversationState::ForkDetected => "fork_detected",
            ConversationState::NeedsRejoin => "needs_rejoin",
            ConversationState::DeviceRemoved => "device_removed",
            ConversationState::Closed => "closed",
            ConversationState::ResetPending { .. } => "reset_pending",
            ConversationState::Quarantined { .. } => "quarantined",
            ConversationState::Failed => "failed",
        }
    }
}

/// Why a conversation was quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    /// One peer produced 3 or more peer-bad failures (Signal C).
    PeerBadCommit,
    /// 2 or more distinct peers produced peer-bad failures within 60s.
    MultiPeerBadCommits,
    /// 3 or more distinct message IDs failed framing within 120s (Signal D).
    RepeatedFramingFailures,
    /// Two sequencer receipts for the same `(conversation, epoch)` carried
    /// different commit hashes (cryptographic proof of sequencer equivocation).
    SequencerEquivocation,
}

impl QuarantineReason {
    pub fn tag(&self) -> &'static str {
        match self {
            QuarantineReason::PeerBadCommit => "peer_bad_commit",
            QuarantineReason::MultiPeerBadCommits => "multi_peer_bad_commits",
            QuarantineReason::RepeatedFramingFailures => "repeated_framing_failures",
            QuarantineReason::SequencerEquivocation => "sequencer_equivocation",
        }
    }
}

/// Why a conversation exited quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineExitReason {
    /// A healthy peer's commit merged successfully.
    PeerCommitSucceeded,
    /// Server pushed a groupResetEvent; transitioned to ResetPending.
    ServerReset,
    /// User explicitly tapped Reset conversation in the UI.
    UserConfirmedReset,
}

impl QuarantineExitReason {
    pub fn tag(&self) -> &'static str {
        match self {
            QuarantineExitReason::PeerCommitSucceeded => "peer_commit_succeeded",
            QuarantineExitReason::ServerReset => "server_reset",
            QuarantineExitReason::UserConfirmedReset => "user_confirmed_reset",
        }
    }
}

/// Snapshot of a conversation quarantine state, returned to FFI clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineState {
    pub reason: QuarantineReason,
    pub since_ms: i64,
    /// DIDs of peers Signal C identified. Empty when only Signal D tripped.
    pub suspected_dids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ForkDetectionState {
    pub detected_at_epoch: u64,
    pub readd_attempts: u32,
}

/// How the local user joined a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinMethod {
    Creator,
    Welcome,
    ExternalCommit,
}

// ---------------------------------------------------------------------------
// Sender-side three-phase commit API (task #44)
//
// These types describe the orchestrator-side `stage_commit` / `confirm_commit`
// / `discard_pending` surface. The existing atomic `add_members` /
// `remove_members` / `swap_members` / `update_group_metadata` methods are
// preserved as thin wrappers that call this API internally — platforms
// migrate at their own pace.
// ---------------------------------------------------------------------------

/// The kind of commit to stage. Each variant corresponds to an existing atomic
/// method; the data carried is exactly what that method needs to construct a
/// pending commit via `MlsCryptoContext`.
#[derive(Debug, Clone)]
pub enum CommitKind {
    /// Add new members from their key packages.
    AddMembers {
        member_dids: Vec<DID>,
        key_packages: Vec<crate::KeyPackageData>,
    },
    /// Remove members by their DID (converted to identity bytes internally).
    RemoveMembers { member_dids: Vec<DID> },
    /// Atomically swap membership in a single commit: remove the listed DIDs
    /// and add new members from key packages.
    SwapMembers {
        remove_dids: Vec<DID>,
        add_dids: Vec<DID>,
        add_key_packages: Vec<crate::KeyPackageData>,
    },
    /// GroupContextExtensions commit that updates the encrypted metadata blob
    /// (name / description / avatar hash, serialized as JSON).
    UpdateMetadata { group_info_extension: Vec<u8> },
}

/// Opaque handle returned by `stage_commit`. Carries the group id and a
/// per-orchestrator monotonic nonce so that stale handles (e.g. already
/// confirmed or discarded) are rejected cleanly instead of silently operating
/// on an unrelated pending commit that happens to land in the same group slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedCommitHandle {
    /// Hex-encoded group ID (same wire shape as everywhere else in the
    /// orchestrator).
    pub group_id: GroupId,
    /// Nonce uniquely identifying this staged commit. Platforms treat it as
    /// opaque.
    pub nonce: u64,
}

/// Plan returned from `stage_commit`. Contains everything a platform needs to
/// send the commit to the delivery service before calling `confirm_commit`.
#[derive(Debug, Clone)]
pub struct CommitPlan {
    /// Handle to pass back to `confirm_commit` or `discard_pending`.
    pub handle: StagedCommitHandle,
    /// Serialized MLS commit message — send this to the DS.
    pub commit_bytes: Vec<u8>,
    /// Serialized MLS Welcome message, if any. Populated for `AddMembers`
    /// and `SwapMembers` (only when new members were added); `None`
    /// otherwise.
    pub welcome_bytes: Option<Vec<u8>>,
    /// Exported GroupInfo for the *pre-merge* group state. Platforms can
    /// cache it or forward it in the same request — the orchestrator will
    /// re-export and publish the post-merge GroupInfo after confirm.
    pub group_info: Vec<u8>,
    /// Epoch before the commit is merged (i.e. the current local epoch
    /// when staging).
    pub source_epoch: u64,
    /// Epoch the group will advance to once the commit is confirmed. By
    /// MLS construction this is `source_epoch + 1`.
    pub target_epoch: u64,
    /// Confirmation tag of the staged `target_epoch` state, when the MLS
    /// provider exposes it. A transition's `next` coordinate must carry this,
    /// never the source epoch's tag.
    pub next_confirmation_tag: Option<Vec<u8>>,
    /// SHA-256 of the staged `target_epoch` GroupContext, when exposed.
    pub next_group_context_hash: Option<Vec<u8>>,
}

/// Summary returned from `confirm_commit` after the pending commit is merged
/// locally.
#[derive(Debug, Clone)]
pub struct ConfirmedCommit {
    /// Post-merge epoch (authoritative, read back from MLS).
    pub new_epoch: u64,
    /// Derived metadata key for the new epoch, if the platform's
    /// `MlsCryptoContext` exposes one. The current trait's
    /// `merge_pending_commit` returns a bare `u64`; this field is wired for
    /// future extension and is always `None` today. Kept as part of the
    /// public surface so platforms don't need to re-bind when the metadata
    /// plumbing lands.
    pub metadata_key: Option<Vec<u8>>,
    /// JSON-serialized `MetadataReference` from the group's AppDataDictionary,
    /// if present for the new epoch. See comment on `metadata_key`.
    pub metadata_reference: Option<String>,
}

/// Result from processing an external commit on the server.
#[derive(Debug, Clone)]
pub struct ProcessExternalCommitResult {
    pub epoch: u64,
    pub rejoined_at: String,
    /// Sequencer receipt for the external commit, if the server returned one.
    pub receipt: Option<SequencerReceipt>,
}

/// Result of adding members to a group on the server.
#[derive(Debug, Clone)]
pub struct AddMembersServerResult {
    pub success: bool,
    pub new_epoch: u64,
    /// Sequencer receipt for the commit, if the server returned one.
    pub receipt: Option<SequencerReceipt>,
}

/// Result of creating a conversation on the server.
#[derive(Debug, Clone)]
pub struct CreateConversationResult {
    pub conversation: ConversationView,
    pub commit_data: Option<Vec<u8>>,
    pub welcome_data: Option<Vec<u8>>,
}

/// Paginated list of conversations from the server.
#[derive(Debug, Clone)]
pub struct ConversationListPage {
    pub conversations: Vec<ConversationView>,
    pub cursor: Option<String>,
}

/// Key package reference as returned by the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackageRef {
    pub did: DID,
    pub key_package_data: Vec<u8>,
    pub hash: Option<String>,
    pub cipher_suite: String,
}

/// Key package stats from the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackageStats {
    pub available: u32,
    pub total: u32,
}

/// Result from syncing key package hashes with the server.
#[derive(Debug, Clone)]
pub struct KeyPackageSyncResult {
    pub orphaned_count: u32,
    pub deleted_count: u32,
}

/// Response from a sequencer failover request.
#[derive(Debug, Clone)]
pub struct RequestFailoverResponse {
    pub new_sequencer_did: String,
    pub convo_id: String,
    pub epoch: i32,
}

/// Desync severity for recovery decisions.
#[derive(Debug, Clone)]
pub enum DesyncSeverity {
    None,
    Minor {
        local_count: u32,
        server_count: u32,
        difference: u32,
    },
    Severe {
        local_count: u32,
        server_count: u32,
        difference: u32,
    },
}

/// Incoming message envelope from the delivery service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingEnvelope {
    /// Exact canonical control row; consumed by shared verification before cursor advancement.
    #[serde(default)]
    pub canonical_entry_json: Option<String>,
    pub conversation_id: ConversationId,
    pub sender_did: DID,
    pub ciphertext: Vec<u8>,
    pub timestamp: DateTime<Utc>,
    /// Server-assigned message ID for deduplication.
    pub server_message_id: Option<String>,
    /// Canonical append-log position. None is reserved for legacy transports.
    #[serde(default)]
    pub server_sequence: Option<u64>,
    /// Server-reported epoch for the message, when available.
    pub server_epoch: Option<u64>,
}

/// Encrypted reaction to a message (add or remove emoji).
/// Matches the iOS `MLSReactionPayload` Codable struct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MLSReactionPayload {
    pub message_id: String,
    pub emoji: String,
    pub action: ReactionAction,
}

/// Whether a reaction is being added or removed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ReactionAction {
    Add,
    Remove,
}

/// Reply reference targeting an earlier message in the same conversation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MLSReplyPayload {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_text: Option<String>,
}

/// MLS message payload format, matching the iOS Catbird app's MLSMessagePayload.
///
/// All MLS application messages are JSON-encoded using this envelope so that
/// messages are interoperable across Catbird clients (iOS, macOS, catmos).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MLSMessagePayload {
    pub version: u32,
    pub message_type: MLSMessageType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embed: Option<MLSEmbedData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<MLSReplyPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reaction: Option<MLSReactionPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_ack: Option<MLSDeliveryAckPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_request: Option<MLSRecoveryRequestPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsend: Option<MLSUnsendPayload>,
}

/// Message type discriminator, matching iOS MLSMessageType.
///
/// The `Unknown` variant is a forward-compat catch-all for message types
/// a newer client may send. Such payloads are never displayable and must
/// never round-trip as raw JSON into a `Message.text`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MLSMessageType {
    Text,
    Reaction,
    ReadReceipt,
    Typing,
    AdminRoster,
    AdminAction,
    System,
    DeliveryAck,
    RecoveryRequest,
    Unsend,
    #[serde(other)]
    Unknown,
}

/// Authenticated live message retraction — emitted by the original sender so live
/// peers erase their local copy immediately without waiting for archive restore.
/// Serializes as `{"messageId": "..."}` matching `/unsend/messageId`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MLSUnsendPayload {
    pub message_id: String,
}

/// Delivery acknowledgement — emitted after a device successfully decrypts
/// a message. Matches the iOS `MLSDeliveryAckPayload` Codable struct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MLSDeliveryAckPayload {
    pub message_id: String,
}

/// Message-level recovery request — emitted when a recipient device fails to
/// decrypt or missed a specific message. Distinct from MLS group recovery
/// (epoch/tree divergence). Matches iOS `MLSMessageRecoveryRequestPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MLSRecoveryRequestPayload {
    pub message_id: String,
    pub epoch: i64,
    pub sequence_number: i64,
}

/// Rich embed wrapper matching Catbird's wire format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MLSEmbedData {
    #[serde(rename = "type")]
    pub kind: String,
    pub data: serde_json::Value,
}

impl MLSEmbedData {
    /// A navigation reference only; sending revalidates its signed invitation.
    pub fn group_invitation(
        reference: super::GroupInvitationReference,
    ) -> Result<Self, serde_json::Error> {
        let embed = Self {
            kind: "groupInvitation".into(),
            data: serde_json::to_value(reference)?,
        };
        embed.checked_group_invitation()?;
        Ok(embed)
    }

    pub fn checked_group_invitation(
        &self,
    ) -> Result<Option<super::GroupInvitationReference>, serde_json::Error> {
        if self.kind != "groupInvitation" {
            return Ok(None);
        }
        let reference: super::GroupInvitationReference = serde_json::from_value(self.data.clone())?;
        use crate::chat_v2::ids::{BareDid, CanonicalUuid};
        if reference.authority_did != "did:web:chat.catbird.blue"
            || CanonicalUuid::parse(&reference.conversation_id).is_err()
            || CanonicalUuid::parse(&reference.invitation_transition_id).is_err()
            || CanonicalUuid::parse(&reference.invited_by_device_id).is_err()
            || BareDid::parse(&reference.invited_by_did).is_err()
            || BareDid::parse(&reference.recipient_did).is_err()
            || reference.invited_by_did == reference.recipient_did
        {
            return Err(serde::de::Error::custom(
                "Invalid group invitation reference",
            ));
        }
        Ok(Some(reference))
    }

    pub fn image(image: MLSImageEmbed) -> Result<Self, serde_json::Error> {
        Ok(Self {
            kind: "image".to_string(),
            data: serde_json::to_value(image)?,
        })
    }

    pub fn as_image(&self) -> Option<MLSImageEmbed> {
        if self.kind != "image" {
            return None;
        }
        serde_json::from_value(self.data.clone()).ok()
    }

    pub fn audio(audio: MLSAudioEmbed) -> Result<Self, serde_json::Error> {
        Ok(Self {
            kind: "audio".to_string(),
            data: serde_json::to_value(audio)?,
        })
    }

    pub fn as_audio(&self) -> Option<MLSAudioEmbed> {
        if self.kind != "audio" {
            return None;
        }
        serde_json::from_value(self.data.clone()).ok()
    }
}

/// First-class encrypted voice message attachment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub struct MLSAudioEmbed {
    pub blob_id: String,
    #[serde(with = "base64_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub iv: Vec<u8>,
    pub sha256: String,
    pub content_type: String,
    pub size: u64,
    pub duration_ms: u64,
    pub waveform: Vec<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript: Option<String>,
}

/// First-class encrypted image attachment. Mirrors the iOS Codable layout.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct MLSImageEmbed {
    pub blob_id: String,
    #[serde(with = "base64_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub iv: Vec<u8>,
    pub sha256: String,
    pub content_type: String,
    pub size: usize,
    pub width: u32,
    pub height: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blurhash: Option<String>,
}

impl MLSMessagePayload {
    /// Create a system message payload (e.g., history boundary markers).
    pub fn system(content_key: &str) -> Self {
        Self {
            version: 1,
            message_type: MLSMessageType::System,
            text: Some(content_key.to_string()),
            embed: None,
            reply_to: None,
            reaction: None,
            delivery_ack: None,
            recovery_request: None,
            unsend: None,
        }
    }

    /// Create a text message payload.
    pub fn text(content: &str) -> Self {
        Self {
            version: 1,
            message_type: MLSMessageType::Text,
            text: Some(content.to_string()),
            embed: None,
            reply_to: None,
            reaction: None,
            delivery_ack: None,
            recovery_request: None,
            unsend: None,
        }
    }

    /// Create a text message with an embed payload.
    pub fn text_with_embed(content: &str, embed: MLSEmbedData) -> Self {
        Self::text_with_embed_and_reply(content, embed, None)
    }

    /// Create a text message with an embed payload and optional reply reference.
    pub fn text_with_embed_and_reply(
        content: &str,
        embed: MLSEmbedData,
        reply_to: Option<MLSReplyPayload>,
    ) -> Self {
        Self {
            version: 1,
            message_type: MLSMessageType::Text,
            text: Some(content.to_string()),
            embed: Some(embed),
            reply_to,
            reaction: None,
            delivery_ack: None,
            recovery_request: None,
            unsend: None,
        }
    }

    /// Create a text reply payload referencing an earlier message.
    pub fn reply(content: &str, reply_to: MLSReplyPayload) -> Self {
        Self {
            version: 1,
            message_type: MLSMessageType::Text,
            text: Some(content.to_string()),
            embed: None,
            reply_to: Some(reply_to),
            reaction: None,
            delivery_ack: None,
            recovery_request: None,
            unsend: None,
        }
    }

    /// Create a reaction payload (add or remove emoji on a message).
    pub fn reaction(message_id: &str, emoji: &str, action: ReactionAction) -> Self {
        Self {
            version: 1,
            message_type: MLSMessageType::Reaction,
            text: None,
            embed: None,
            reply_to: None,
            reaction: Some(MLSReactionPayload {
                message_id: message_id.to_string(),
                emoji: emoji.to_string(),
                action,
            }),
            delivery_ack: None,
            recovery_request: None,
            unsend: None,
        }
    }

    /// Create a live unsend control payload targeting an earlier message.
    pub fn unsend(message_id: &str) -> Self {
        Self {
            version: 1,
            message_type: MLSMessageType::Unsend,
            text: None,
            embed: None,
            reply_to: None,
            reaction: None,
            delivery_ack: None,
            recovery_request: None,
            unsend: Some(MLSUnsendPayload {
                message_id: message_id.to_string(),
            }),
        }
    }

    /// Encode to JSON bytes for MLS encryption.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        self.checked_group_invitation()?;
        serde_json::to_vec(self)
    }

    /// Decode from JSON bytes after MLS decryption. Invitation references are
    /// preserved as typed navigation data and never execute an acceptance.
    pub fn decode(data: &[u8]) -> Result<Self, serde_json::Error> {
        let payload: Self = serde_json::from_slice(data)?;
        if payload.checked_group_invitation()?.is_some() {
            crate::chat_v2::transcript::decode_strict_json(data).map_err(|_| {
                <serde_json::Error as serde::de::Error>::custom(
                    "Ambiguous group invitation envelope",
                )
            })?;
        }
        Ok(payload)
    }

    pub fn checked_group_invitation(
        &self,
    ) -> Result<Option<super::GroupInvitationReference>, serde_json::Error> {
        let reference = self
            .embed
            .as_ref()
            .map(MLSEmbedData::checked_group_invitation)
            .transpose()?
            .flatten();
        if reference.is_some()
            && (self.version != 1
                || self.message_type != MLSMessageType::Text
                || self
                    .text
                    .as_ref()
                    .is_none_or(|text| text.trim().is_empty() || text.len() > crate::chat_v2::transcript::direct_request::MAX_REQUEST_TEXT_UTF8_BYTES)
                || self.reply_to.is_some()
                || self.reaction.is_some()
                || self.delivery_ack.is_some()
                || self.recovery_request.is_some())
        {
            return Err(serde::de::Error::custom(
                "Group invitation notes require a text-only message envelope",
            ));
        }
        Ok(reference)
    }

    pub fn image_embed(&self) -> Option<MLSImageEmbed> {
        self.embed.as_ref().and_then(MLSEmbedData::as_image)
    }

    pub fn audio_embed(&self) -> Option<MLSAudioEmbed> {
        self.embed.as_ref().and_then(MLSEmbedData::as_audio)
    }

    pub fn display_text(&self) -> String {
        if let Some(text) = &self.text {
            if !text.is_empty() {
                return text.clone();
            }
            // Empty text with image embed → return empty (image carries content)
            if self.image_embed().is_some() || self.embed.is_none() {
                return text.clone();
            }
        }
        if self.audio_embed().is_some() {
            return "🎤 Voice message".to_string();
        }
        if self.embed.is_some() {
            return "[Attachment]".to_string();
        }
        String::new()
    }

    pub fn is_displayable(&self) -> bool {
        match self.message_type {
            MLSMessageType::Text => {
                !self.display_text().trim().is_empty()
                    || self.image_embed().is_some()
                    || self.audio_embed().is_some()
            }
            MLSMessageType::System => true,
            // Control/meta message types are never rendered to the user.
            MLSMessageType::Reaction
            | MLSMessageType::ReadReceipt
            | MLSMessageType::Typing
            | MLSMessageType::AdminRoster
            | MLSMessageType::AdminAction
            | MLSMessageType::DeliveryAck
            | MLSMessageType::RecoveryRequest
            | MLSMessageType::Unsend
            | MLSMessageType::Unknown => false,
        }
    }

    pub fn is_known_control(&self) -> bool {
        matches!(
            self.message_type,
            MLSMessageType::Reaction
                | MLSMessageType::ReadReceipt
                | MLSMessageType::Typing
                | MLSMessageType::AdminRoster
                | MLSMessageType::AdminAction
                | MLSMessageType::DeliveryAck
                | MLSMessageType::RecoveryRequest
                | MLSMessageType::Unsend
        )
    }

    /// Extract the display text from a payload, with fallback for raw UTF-8.
    pub fn extract_text(data: &[u8]) -> Option<String> {
        if data.is_empty() {
            return None;
        }
        // Try JSON payload first
        if let Ok(payload) = Self::decode(data) {
            return Some(payload.display_text());
        }
        // Fallback: treat as raw UTF-8 text (legacy / other clients)
        String::from_utf8(data.to_vec()).ok()
    }
}

/// Cryptographic receipt from the sequencer proving a specific commit was
/// assigned to a specific epoch. Used for equivocation detection.
///
/// Mirrors `mls-ds::federation::receipt::SequencerReceipt` so clients can
/// verify receipts offline and detect conflicting epoch assignments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencerReceipt {
    pub convo_id: String,
    pub epoch: i32,
    /// Lease term of the sequencer that issued this receipt.
    pub sequencer_term: u64,
    /// SHA-256 hash of the commit ciphertext.
    pub commit_hash: Vec<u8>,
    /// DID of the sequencer that issued this receipt.
    pub sequencer_did: String,
    /// Unix timestamp (seconds) when the receipt was issued.
    pub issued_at: i64,
    /// ES256 signature over the canonical receipt bytes.
    pub signature: Vec<u8>,
}

impl SequencerReceipt {
    /// Verify the receipt signature against the sequencer's public key.
    ///
    /// Reconstructs the canonical byte representation and checks the ES256
    /// signature. Returns `true` if the signature is valid.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> bool {
        // Same canonical bytes format as mls-ds:
        // "CATBIRD-RECEIPT-V1:" || len(convo_id) || convo_id || epoch || sequencer_term || commit_hash || len(sequencer_did) || sequencer_did || issued_at
        let mut canonical = Vec::with_capacity(
            19 + 4
                + self.convo_id.len()
                + 4
                + 8
                + self.commit_hash.len()
                + 4
                + self.sequencer_did.len()
                + 8,
        );
        canonical.extend_from_slice(b"CATBIRD-RECEIPT-V1:");
        canonical.extend_from_slice(&(self.convo_id.len() as u32).to_le_bytes());
        canonical.extend_from_slice(self.convo_id.as_bytes());
        canonical.extend_from_slice(&self.epoch.to_be_bytes());
        canonical.extend_from_slice(&self.sequencer_term.to_be_bytes());
        canonical.extend_from_slice(&self.commit_hash);
        canonical.extend_from_slice(&(self.sequencer_did.len() as u32).to_le_bytes());
        canonical.extend_from_slice(self.sequencer_did.as_bytes());
        canonical.extend_from_slice(&self.issued_at.to_be_bytes());

        let Ok(sig) = Signature::from_slice(&self.signature) else {
            return false;
        };
        verifying_key.verify(&canonical, &sig).is_ok()
    }

    /// Check if two receipts for the same (convo_id, epoch) have different
    /// commit hashes, which would prove sequencer equivocation.
    pub fn detect_equivocation(&self, other: &SequencerReceipt) -> bool {
        self.convo_id == other.convo_id
            && self.epoch == other.epoch
            && self.commit_hash != other.commit_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequencer_receipt_verification_binds_server_canonical_term() {
        use p256::ecdsa::{signature::Signer, SigningKey};

        let signing_key = SigningKey::from_slice(&[7_u8; 32]).expect("valid fixed test key");
        let convo_id = "convo-term-bound";
        let epoch = 42_i32;
        let sequencer_term = 9_u64;
        let commit_hash = vec![0xAB; 32];
        let sequencer_did = "did:web:sequencer.example";
        let issued_at = 1_725_000_000_i64;

        // Independently reproduce the mls-ds receipt signer contract:
        // domain || len(convo) || convo || epoch || term || hash ||
        // len(sequencer DID) || sequencer DID || issued-at.
        let mut canonical = Vec::new();
        canonical.extend_from_slice(b"CATBIRD-RECEIPT-V1:");
        canonical.extend_from_slice(&(convo_id.len() as u32).to_le_bytes());
        canonical.extend_from_slice(convo_id.as_bytes());
        canonical.extend_from_slice(&epoch.to_be_bytes());
        canonical.extend_from_slice(&sequencer_term.to_be_bytes());
        canonical.extend_from_slice(&commit_hash);
        canonical.extend_from_slice(&(sequencer_did.len() as u32).to_le_bytes());
        canonical.extend_from_slice(sequencer_did.as_bytes());
        canonical.extend_from_slice(&issued_at.to_be_bytes());
        let signature: p256::ecdsa::Signature = signing_key.sign(&canonical);

        let mut receipt = SequencerReceipt {
            convo_id: convo_id.into(),
            epoch,
            sequencer_term,
            commit_hash,
            sequencer_did: sequencer_did.into(),
            issued_at,
            signature: signature.to_bytes().to_vec(),
        };

        assert!(receipt.verify(signing_key.verifying_key()));

        receipt.sequencer_term += 1;
        assert!(
            !receipt.verify(signing_key.verifying_key()),
            "changing only the sequencer term must invalidate the server signature"
        );
    }

    #[test]
    fn payload_json_matches_ios_format() {
        let payload = MLSMessagePayload::text("hello");
        let json = serde_json::to_string(&payload).unwrap();
        // Must match iOS MLSMessagePayload Codable output exactly
        assert_eq!(json, r#"{"version":1,"messageType":"text","text":"hello"}"#);
    }

    #[test]
    fn payload_roundtrip() {
        let payload = MLSMessagePayload::text("test message");
        let bytes = payload.encode().unwrap();
        let decoded = MLSMessagePayload::decode(&bytes).unwrap();
        assert_eq!(decoded.text.unwrap(), "test message");
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.message_type, MLSMessageType::Text);
        assert!(decoded.embed.is_none());
    }

    #[test]
    fn extract_text_json_payload() {
        let json = r#"{"version":1,"messageType":"text","text":"from ios"}"#;
        assert_eq!(
            MLSMessagePayload::extract_text(json.as_bytes()),
            Some("from ios".to_string())
        );
    }

    #[test]
    fn extract_text_raw_utf8_fallback() {
        let raw = b"raw text message";
        assert_eq!(
            MLSMessagePayload::extract_text(raw),
            Some("raw text message".to_string())
        );
    }

    #[test]
    fn extract_text_invalid_bytes() {
        let invalid = &[0xFF, 0xFE, 0xFD];
        assert_eq!(MLSMessagePayload::extract_text(invalid), None);
    }

    #[test]
    fn extract_text_empty_payload() {
        assert_eq!(MLSMessagePayload::extract_text(&[]), None);
    }

    #[test]
    fn image_embed_matches_ios_json_shape() {
        let payload = MLSMessagePayload::text_with_embed(
            "",
            MLSEmbedData::image(MLSImageEmbed {
                blob_id: "blob-123".to_string(),
                key: vec![1, 2, 3, 4],
                iv: vec![5, 6, 7, 8],
                sha256: "deadbeef".to_string(),
                content_type: "image/jpeg".to_string(),
                size: 1234,
                width: 640,
                height: 480,
                alt_text: Some("cat".to_string()),
                blurhash: None,
            })
            .unwrap(),
        );

        let json = serde_json::to_string(&payload).unwrap();
        let actual: serde_json::Value = serde_json::from_str(&json).unwrap();
        let expected: serde_json::Value = serde_json::from_str(
            r#"{"version":1,"messageType":"text","text":"","embed":{"type":"image","data":{"blob_id":"blob-123","key":"AQIDBA==","iv":"BQYHCA==","sha256":"deadbeef","content_type":"image/jpeg","size":1234,"width":640,"height":480,"alt_text":"cat"}}}"#,
        )
        .unwrap();
        assert_eq!(actual, expected);

        let decoded = MLSMessagePayload::decode(json.as_bytes()).unwrap();
        let image = decoded.image_embed().unwrap();
        assert_eq!(image.blob_id, "blob-123");
        assert_eq!(image.key, vec![1, 2, 3, 4]);
        assert_eq!(image.iv, vec![5, 6, 7, 8]);
    }

    #[test]
    fn audio_embed_roundtrip() {
        let audio = MLSAudioEmbed {
            blob_id: "audio-456".to_string(),
            key: vec![10, 20, 30],
            iv: vec![40, 50, 60],
            sha256: "abc123".to_string(),
            content_type: "audio/ogg; codecs=opus".to_string(),
            size: 9876,
            duration_ms: 3500,
            waveform: vec![0.0, 0.5, 1.0, 0.3],
            transcript: Some("Hello world".to_string()),
        };

        let payload =
            MLSMessagePayload::text_with_embed("", MLSEmbedData::audio(audio.clone()).unwrap());

        let bytes = payload.encode().unwrap();
        let decoded = MLSMessagePayload::decode(&bytes).unwrap();
        let decoded_audio = decoded.audio_embed().unwrap();
        assert_eq!(decoded_audio.blob_id, "audio-456");
        assert_eq!(decoded_audio.duration_ms, 3500);
        assert_eq!(decoded_audio.waveform, vec![0.0, 0.5, 1.0, 0.3]);
        assert_eq!(decoded_audio.transcript.as_deref(), Some("Hello world"));
    }

    #[test]
    fn delivery_ack_decodes_without_falling_through() {
        // iOS emits {"version":1,"messageType":"deliveryAck","deliveryAck":{"messageId":"..."}}
        // Rust must decode this as MLSMessageType::DeliveryAck, not fall through the
        // `Err(_)` branch in messaging.rs and stringify it as raw JSON into Message.text.
        let json =
            r#"{"version":1,"messageType":"deliveryAck","deliveryAck":{"messageId":"abc-123"}}"#;
        let decoded = MLSMessagePayload::decode(json.as_bytes()).expect("must decode");
        assert_eq!(decoded.message_type, MLSMessageType::DeliveryAck);
        assert!(!decoded.is_displayable());
        assert!(decoded.is_known_control());
        let ack = decoded.delivery_ack.expect("ack payload present");
        assert_eq!(ack.message_id, "abc-123");
    }

    #[test]
    fn recovery_request_decodes_without_falling_through() {
        let json = r#"{"version":1,"messageType":"recoveryRequest","recoveryRequest":{"messageId":"msg-1","epoch":42,"sequenceNumber":7}}"#;
        let decoded = MLSMessagePayload::decode(json.as_bytes()).expect("must decode");
        assert_eq!(decoded.message_type, MLSMessageType::RecoveryRequest);
        assert!(!decoded.is_displayable());
        assert!(decoded.is_known_control());
        let req = decoded.recovery_request.expect("recovery payload present");
        assert_eq!(req.message_id, "msg-1");
        assert_eq!(req.epoch, 42);
        assert_eq!(req.sequence_number, 7);
    }

    #[test]
    fn reaction_is_known_control_but_not_displayable() {
        let payload = MLSMessagePayload::reaction("msg-1", "👍", ReactionAction::Add);

        assert_eq!(payload.message_type, MLSMessageType::Reaction);
        assert!(!payload.is_displayable());
        assert!(payload.is_known_control());
        assert!(payload.display_text().is_empty());
    }

    #[test]
    fn unsend_is_known_control_not_displayable_and_matches_pointer_layout() {
        let payload = MLSMessagePayload::unsend("msg-unsend-1");
        assert_eq!(payload.message_type, MLSMessageType::Unsend);
        assert!(!payload.is_displayable());
        assert!(payload.is_known_control());
        assert!(payload.display_text().is_empty());

        let encoded = payload.encode().expect("encode unsend");
        let value: serde_json::Value = serde_json::from_slice(&encoded).expect("json");
        assert_eq!(value["messageType"], "unsend");
        assert_eq!(
            value.pointer("/unsend/messageId"),
            Some(&serde_json::json!("msg-unsend-1"))
        );

        let decoded = MLSMessagePayload::decode(&encoded).expect("decode unsend");
        assert_eq!(decoded.message_type, MLSMessageType::Unsend);
        assert_eq!(
            decoded.unsend,
            Some(MLSUnsendPayload {
                message_id: "msg-unsend-1".to_string()
            })
        );
        assert!(!decoded.is_displayable());
        assert!(decoded.is_known_control());
    }

    #[test]
    fn unknown_message_type_falls_through_to_catch_all() {
        // A future client emits a brand-new messageType we don't know about.
        // Serde must accept it via #[serde(other)] and is_displayable() must
        // return false so the orchestrator drops it instead of echoing raw JSON.
        let json = r#"{"version":1,"messageType":"brandNewFutureType","text":"should not render"}"#;
        let decoded = MLSMessagePayload::decode(json.as_bytes()).expect("must decode");
        assert_eq!(decoded.message_type, MLSMessageType::Unknown);
        assert!(!decoded.is_displayable());
        assert!(!decoded.is_known_control());
    }

    #[test]
    fn audio_embed_display_text() {
        let audio = MLSAudioEmbed {
            blob_id: "a".to_string(),
            key: vec![],
            iv: vec![],
            sha256: String::new(),
            content_type: "audio/ogg; codecs=opus".to_string(),
            size: 100,
            duration_ms: 1000,
            waveform: vec![],
            transcript: None,
        };
        let payload = MLSMessagePayload::text_with_embed("", MLSEmbedData::audio(audio).unwrap());
        assert_eq!(payload.display_text(), "🎤 Voice message");
        assert!(payload.is_displayable());
    }

    fn resolved_context_fixture() -> (ResolvedConversationContext, GroupState) {
        let context = ResolvedConversationContext {
            conversation_id: "stable-conversation".to_string(),
            group_id: "mutable-group".to_string(),
        };
        let state = GroupState {
            conversation_id: context.conversation_id.clone(),
            group_id: context.group_id.clone(),
            epoch: 7,
            members: vec![],
        };
        (context, state)
    }

    #[test]
    fn resolved_context_finds_exact_state_under_both_supported_cache_keys() {
        let (context, state) = resolved_context_fixture();
        for key in [&context.group_id, &context.conversation_id] {
            let mut states = std::collections::HashMap::new();
            states.insert(key.clone(), state.clone());

            assert_eq!(
                context.group_state(&states).map(|state| state.epoch),
                Some(state.epoch)
            );
            context
                .group_state_mut(&mut states)
                .expect("exact state")
                .epoch = 8;
            assert_eq!(
                context.group_state(&states).map(|state| state.epoch),
                Some(8)
            );
        }
    }

    #[test]
    fn resolved_context_rejects_mismatched_state_at_supported_cache_key() {
        let (context, mut state) = resolved_context_fixture();
        state.conversation_id = "attacker-conversation".to_string();
        let mut states = std::collections::HashMap::from([(context.group_id.clone(), state)]);

        assert!(context.group_state(&states).is_none());
        assert!(context.group_state_mut(&mut states).is_none());
    }

    #[test]
    fn resolved_context_falls_back_to_exact_legacy_state_when_group_key_is_stale() {
        let (context, state) = resolved_context_fixture();
        let stale = GroupState {
            conversation_id: context.conversation_id.clone(),
            group_id: "stale-group".to_string(),
            epoch: 3,
            members: vec![],
        };
        let mut states = std::collections::HashMap::from([
            (context.group_id.clone(), stale),
            (context.conversation_id.clone(), state),
        ]);

        assert_eq!(
            context.group_state(&states).map(|state| state.epoch),
            Some(7)
        );
        context
            .group_state_mut(&mut states)
            .expect("exact legacy state")
            .epoch = 8;
        assert_eq!(states[&context.conversation_id].epoch, 8);
    }

    #[test]
    fn normalized_group_state_replaces_all_stale_entries_for_conversation() {
        let stale = GroupState {
            conversation_id: "stable-conversation".to_string(),
            group_id: "old-group".to_string(),
            epoch: 3,
            members: vec![],
        };
        let current = GroupState {
            conversation_id: "stable-conversation".to_string(),
            group_id: "current-group".to_string(),
            epoch: 7,
            members: vec![],
        };
        let unrelated = GroupState {
            conversation_id: "other-conversation".to_string(),
            group_id: "other-group".to_string(),
            epoch: 1,
            members: vec![],
        };
        let mut states = std::collections::HashMap::from([
            ("old-group".to_string(), stale),
            ("stable-conversation".to_string(), current.clone()),
            ("other-group".to_string(), unrelated),
        ]);

        normalize_group_state(&mut states, current);

        assert_eq!(states.len(), 2);
        assert!(states.contains_key("current-group"));
        assert!(states.contains_key("other-group"));
        assert!(!states.contains_key("old-group"));
        assert!(!states.contains_key("stable-conversation"));
    }
}

#[cfg(test)]
mod group_invitation_note_payload_tests {
    use super::*;
    fn note() -> MLSMessagePayload {
        let reference = super::super::GroupInvitationReference {
            authority_did: "did:web:chat.catbird.blue".into(),
            conversation_id: "11111111-1111-4111-9111-111111111111".into(),
            invitation_transition_id: "22222222-2222-4222-9222-222222222222".into(),
            invited_by_did: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".into(),
            invited_by_device_id: "33333333-3333-4333-9333-333333333333".into(),
            recipient_did: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".into(),
        };
        MLSMessagePayload::text_with_embed(
            "A literal <b>invitation</b> https://example.invalid",
            MLSEmbedData::group_invitation(reference).unwrap(),
        )
    }
    #[test]
    fn group_invitation_note_roundtrip_preserves_literal_text_and_exact_reference() {
        let original = note();
        let decoded = MLSMessagePayload::decode(&original.encode().unwrap()).unwrap();
        assert_eq!(decoded.display_text(), original.text.unwrap());
        assert_eq!(
            decoded
                .checked_group_invitation()
                .unwrap()
                .unwrap()
                .recipient_did,
            "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert!(decoded.image_embed().is_none());
        assert!(decoded.audio_embed().is_none());
    }
    #[test]
    fn group_invitation_note_rejects_extra_fields_unknown_authority_and_control_envelopes() {
        let mut n = note();
        n.embed.as_mut().unwrap().data["accept"] = serde_json::json!(true);
        assert!(n.encode().is_err());
        let mut n = note();
        n.embed.as_mut().unwrap().data["authorityDid"] =
            serde_json::json!("did:web:untrusted.invalid");
        assert!(n.encode().is_err());
        let mut n = note();
        n.message_type = MLSMessageType::AdminAction;
        assert!(n.encode().is_err());
        let mut n = note();
        n.text = Some(
            "x".repeat(crate::chat_v2::transcript::direct_request::MAX_REQUEST_TEXT_UTF8_BYTES + 1),
        );
        assert!(n.encode().is_err());
        let raw = String::from_utf8(note().encode().unwrap())
            .unwrap()
            .replacen("{", "{\"version\":1,", 1);
        assert!(MLSMessagePayload::decode(raw.as_bytes()).is_err());
    }
}
