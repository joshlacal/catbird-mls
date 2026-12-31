//! Unified `CatbirdMlsClient` SDK (`Spec §6.3`, `G2`, `D3`, `D4`, `I8`, `I9`, `I15`, `I16`).
//!
//! Single Rust SDK surface shared across iOS/macOS (`CatbirdMLSCore`), Android (`mlsffi`),
//! Tauri desktop (`catmos`), CLI (`catmos-cli`), `BIRDaemon`, and (via shared DTOs +
//! `WasmMlsClient`) browser WASM (`catbird-mls-web`).

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod archive_policy;
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod caches;
pub mod channel_archive;
pub mod channel_scaling;
pub mod chat_wire;
pub mod config;
#[cfg(not(target_arch = "wasm32"))]
mod declaration_proof;
pub mod deletion_authority;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod did_resolution;
pub mod did_url;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod hardened_http;
pub mod history_gaps;
pub mod invite_link;
#[cfg(not(target_arch = "wasm32"))]
mod live_invite_links;
#[cfg(not(target_arch = "wasm32"))]
mod live_plane;
#[cfg(not(target_arch = "wasm32"))]
mod live_sync;
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) mod message_erase;
#[cfg(all(not(target_arch = "wasm32"), feature = "labyrinth"))]
mod missed_history;
#[cfg(not(target_arch = "wasm32"))]
mod own_device_trust;
pub mod partridge_leaf_ext;
pub mod qr_rendezvous;
#[cfg(not(target_arch = "wasm32"))]
mod request_key_refill;
pub mod send_counter;
pub mod sequencer_migration;
pub mod spaces_gate;
pub mod traits;
pub mod witness;

use crate::error::MLSError;
use serde::{Deserialize, Serialize};

pub use crate::groups::lifecycle::MemberRole;
pub use channel_archive::{
    build_get_channel_archive_page_query, channel_archive_writer_key_id,
    channel_archive_writer_signing_bytes, detect_scrollback_seq_gaps,
    should_clear_shard_records_on_voluntary_leave, CachedChannelArchiveToken,
    ChannelArchiveFlushReport, ChannelArchiveIndexerConfig, ChannelEraShardFaultConfig,
    ChannelEraStateDto, ChannelHistoryVisibilityDto, ChannelScrollbackPage,
    ChannelScrollbackSource, IndexedEraLinkWire, ParsedIndexedEraLink,
    PartridgeV2GoldenVectorReport, VerifiedChannelArchiveMessage,
    CHANNEL_ARCHIVE_DEFAULT_PAGE_LIMIT, CHANNEL_ARCHIVE_ITEMS_HASH_DOMAIN_V1,
    CHANNEL_ARCHIVE_MAX_PAGE_LIMIT, CHANNEL_ARCHIVE_TOKEN_MAX_TTL_SECS,
    CHANNEL_ARCHIVE_WRITER_SIG_DOMAIN_V1,
};
#[cfg(feature = "labyrinth")]
pub use channel_archive::{
    build_put_channel_archive_batch_json, compute_channel_archive_batch_sha256,
    extract_commit_era_factors, parse_get_channel_archive_page_response,
    sealed_message_from_atproto_json, sealed_message_to_atproto_json,
    verify_and_open_channel_archive_item, verify_partridge_v2_golden_vectors_json,
    ParsedChannelArchivePageWire, ParsedIndexedArchiveEntry,
};
pub use channel_scaling::{
    compute_canonical_roster_hash, compute_canonical_roster_hash_from_roster_value,
    compute_committer_jitter_delay_ms, compute_join_self_update_delay_ms,
    count_commit_update_path_ciphertexts, evaluate_tree_healing_lottery,
    extract_ratchet_tree_occupancy, occupancy_leaf_has_blank_ancestor,
    parse_welcome_wire_components, plan_membership_fulfillment_batches,
    ratchet_tree_leaf_has_blank_ancestor, rebuild_single_recipient_welcome,
    roster_value_from_paginated_participants, select_dormant_leaves_for_batch_cleanup,
    should_run_channel_pcs_self_update, validate_batch_composition,
    verify_rebuilt_batch_welcome_components, AdminRemovalCandidate, BatchRecoveryKind,
    ChannelD1LeafRecord, ChannelD1LeafStatus, ChannelD1QuarantineRecord,
    ChannelD1VerificationState, ChannelNotificationMode, ChannelRosterLeaf,
    ChannelRosterParticipant, ChannelVerificationProgress, PaginatedRosterPage,
    ParsedWelcomeComponents, ParsedWelcomeSecret, PendingLeaveCandidate, PendingRecoveryCandidate,
    PlannedBatchKind, PlannedMembershipBatch, CHANNEL_CONTENT_FREE_WAKE_LEAF_THRESHOLD,
    CHANNEL_D1_BACKLOG_CONCURRENCY, CHANNEL_DEFAULT_MENTIONS_MEMBER_THRESHOLD,
    CHANNEL_DORMANT_LEAF_INACTIVE_DAYS, CHANNEL_INVITE_DENIAL_AUTO_ROTATE_THRESHOLD,
    CHANNEL_PCS_MAX_ACTIVE_AGE_MS, CHANNEL_PCS_MAX_SENT_MESSAGES, COMMITTER_SPREAD_LEAF_THRESHOLD,
    COMMITTER_SPREAD_MAX_DELAY_MS, JOIN_HEALING_SELF_UPDATE_MAX_DELAY_MS,
    JOIN_HEALING_SELF_UPDATE_MIN_DELAY_MS, MAX_BATCH_MEMBERSHIP_ITEMS, MAX_ROSTER_PAGES,
    MAX_ROSTER_SNAPSHOT_RESTARTS, OUT_OF_BAND_RATCHET_TREE_THRESHOLD_BYTES, ROSTER_HASH_DOMAIN,
    TREE_HEALING_CIPHERTEXT_THRESHOLD, TREE_HEALING_DEFAULT_RATE_LIMIT_MS,
};
pub use chat_wire::{
    PendingDirectRequestState, PendingDirectRequestStatus, PendingGroupCreationState,
    PendingGroupCreationStatus,
};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use live_plane::{verified_device_directory_digest, verified_device_directory_key};

#[cfg(not(target_arch = "wasm32"))]
pub use config::wipe_pre_cutover_local_artifacts;
pub use config::{
    account_db_path, account_did_hash_hex, normalize_account_did, CatbirdMlsClientConfig,
    PreCutoverWipeReport,
};
pub use history_gaps::{HistoryGapKind, HistoryGapRecord, HistoryGapStatus};
pub use partridge_leaf_ext::{
    apply_partridge_leaf_ext_to_group_config_builder, apply_partridge_leaf_ext_to_kp_builder,
    clean_chat_capabilities, decode_partridge_genesis_id, decode_partridge_leaf_ext_snapshot,
    derive_partridge_epoch_pk_hash, derive_partridge_genesis_id, encode_partridge_genesis_id,
    encode_partridge_leaf_ext_snapshot, enforce_partridge_mailbox_key_floor_fields,
    extract_leaf_partridge_epoch_floor, extract_peer_mls_tree_epoch_floor,
    extract_peer_mls_tree_epoch_floor_across_groups, leaf_node_parameters_for_partridge,
    max_witness_epoch_floor, merge_peer_partridge_epoch_floors, partridge_epoch_floor_extension,
    partridge_epoch_floor_extension_type, partridge_genesis_id_key,
    partridge_leaf_ext_snapshot_key, partridge_leaf_extensions, partridge_leaf_refresh_needed_key,
    partridge_witness_epoch_floor_key, PartridgeEpochFloorExt, PartridgeFloorRollbackError,
    PartridgeLocalAnchor, MAX_EPOCH_FLOOR, PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN,
    PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE, PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION,
};
#[cfg(feature = "labyrinth")]
pub use partridge_leaf_ext::{
    enforce_partridge_mailbox_key_floor, enforce_partridge_mailbox_key_floor_with_genesis,
    verify_loaded_message_mls_binding,
};
pub use qr_rendezvous::{
    classify_and_validate_channel_url, compute_offer_digest, PartridgeAppHandoff,
    QrRendezvousChannelKind, QrRendezvousHandoffFrame, QrRendezvousInitiator,
    QrRendezvousKemAccept, QrRendezvousOffer, QrRendezvousQrPayload, QrRendezvousResponder,
    RendezvousChannelCreated, RendezvousHandoffBundle, RendezvousPollResult,
};
pub use sequencer_migration::{
    canonical_sequencer_did, extract_reset_activation_migration,
    extract_reset_request_new_sequencer_did, resolve_sequencer_precedence,
    sequencer_equivocation_key, sequencer_migration_prior_key, sequencer_term_key,
    ResetSequencerMigration, SequencerCandidate, SequencerEquivocationAlert,
    SequencerPrecedenceDecision,
};
#[cfg(not(target_arch = "wasm32"))]
pub use spaces_gate::probe_and_check_spaces_eligibility;
pub use spaces_gate::{
    evaluate_spaces_eligibility, SpacesEligibilityInput, SpacesEligibilityStatus,
    SpacesUnavailableReason, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
pub use traits::{
    PlatformChangeEvent, PlatformChangeObserver, PlatformHttpHeader, PlatformHttpRequest,
    PlatformHttpResponse, PlatformKeyStore, PlatformTransport,
};
pub use witness::{
    build_witness_actor_url, cross_check_devices_against_witness, validate_witness_endpoint,
    WitnessActorHead, WitnessActorSnapshot, WitnessAnomaly, WitnessChatDevice,
    WitnessCrossCheckReport, WitnessMailboxHead,
};

/// Invite-link admission mode (`open` vs `approvalRequired`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum InviteLinkModeDto {
    Open,
    ApprovalRequired,
}

impl From<invite_link::InviteLinkMode> for InviteLinkModeDto {
    fn from(mode: invite_link::InviteLinkMode) -> Self {
        match mode {
            invite_link::InviteLinkMode::Open => Self::Open,
            invite_link::InviteLinkMode::ApprovalRequired => Self::ApprovalRequired,
        }
    }
}

impl From<InviteLinkModeDto> for invite_link::InviteLinkMode {
    fn from(mode: InviteLinkModeDto) -> Self {
        match mode {
            InviteLinkModeDto::Open => Self::Open,
            InviteLinkModeDto::ApprovalRequired => Self::ApprovalRequired,
        }
    }
}

/// Validated metadata extracted from a `#fragment` invite link URL without exposing `inviteSecret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ParsedInviteLinkDto {
    pub invite_link_id: String,
    pub sequencer_did: String,
    pub canonical_url: String,
}

/// Parse and strictly validate a `#fragment` invite link URL or raw fragment (`Spec §5.1`).
///
/// Accepts `https://catbird.blue/join#...`, `https://catmos.catbird.blue/join#...`,
/// `blue.catbird://join#...` (with surrounding whitespace, paired `<...>` wrappers,
/// scheme/host casing, and optional trailing slash), or a bare canonical base64url
/// fragment. Fails closed on any other origin, query string, or malformed input.
pub fn parse_invite_link_url(
    raw_url_or_fragment: &str,
) -> Result<ParsedInviteLinkDto, crate::error::MLSError> {
    let trimmed = raw_url_or_fragment.trim();
    let payload = if invite_link::strip_invite_url_wrapper(trimmed).contains("://") {
        invite_link::decode_invite_link_url(trimmed)?
    } else {
        invite_link::decode_invite_link_fragment(trimmed)?
    };
    let canonical_url = invite_link::encode_invite_link_url(
        &payload.invite_link_id,
        &payload.invite_secret,
        &payload.sequencer_did,
    )?;
    Ok(ParsedInviteLinkDto {
        invite_link_id: payload.invite_link_id,
        sequencer_did: payload.sequencer_did,
        canonical_url,
    })
}

/// Input parameters for creating a zero-trust group invite link (`Spec §5.2`, `§5.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct CreateInviteLinkInput {
    pub conversation_id: String,
    pub mode: InviteLinkModeDto,
    #[serde(default)]
    pub allowed_dids: Option<Vec<String>>,
    #[serde(default)]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub replace_invite_link_id: Option<String>,
    #[serde(default)]
    pub preview_title: Option<String>,
    #[serde(default)]
    pub preview_description: Option<String>,
    #[serde(default)]
    pub inviter_handle: Option<String>,
}

/// Active-admin view of a group invite link, enriched with `invite_url` when the admin's
/// `inviteSecret` is available locally or via `OwnerMailbox` (`Spec §5.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct InviteLinkInfo {
    pub invite_link_id: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    pub generation: i64,
    pub created_seq: i64,
    pub created_by_did: String,
    pub created_by_device_id: String,
    pub invite_key_id: String,
    pub mode: InviteLinkModeDto,
    pub allowed_dids: Option<Vec<String>>,
    pub max_uses: Option<u32>,
    pub use_count: u32,
    pub expires_at: Option<String>,
    pub status: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub revoked_by_did: Option<String>,
    pub replaced_by_invite_link_id: Option<String>,
    pub invite_url: Option<String>,
}

/// Decrypted invite-link preview returned by `preview_invite_link` (`Spec §5.2`, `I14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct InviteLinkPreviewInfo {
    pub invite_link_id: String,
    pub sequencer_did: String,
    pub active: bool,
    pub inactive_reason: Option<String>,
    pub mode: Option<InviteLinkModeDto>,
    pub conversation_id: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub inviter_handle: Option<String>,
    pub member_count: Option<u32>,
    pub expires_at: Option<String>,
    pub restricted_by_allowlist: bool,
}

/// Outcome of `redeem_invite_link` (`blue.catbird.chat.defs#redeemInviteLinkOutcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum RedeemInviteLinkOutcomeDto {
    JoinedAwaitingLeaf,
    JoinRequested,
    AlreadyParticipant,
}

/// Admin view of an off-coordinate `approvalRequired` join request (`Spec §5.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestInfo {
    pub join_request_id: String,
    pub conversation_id: String,
    pub invite_link_id: String,
    pub requester_did: String,
    pub requester_device_id: String,
    pub recovery_request_id: String,
    pub status: String,
    pub requested_at: String,
    pub expires_at: String,
    pub resolved_at: Option<String>,
    pub resolved_by_did: Option<String>,
    pub verified_redemption: bool,
}

/// Requester's home-DS view of their own `approvalRequired` join request (`D1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct OwnJoinRequestInfo {
    pub join_request_id: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    pub invite_link_id: String,
    pub status: String,
    pub requested_at: String,
    pub resolved_at: Option<String>,
}

/// Result returned by `redeem_invite_link`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct RedeemInviteLinkResult {
    pub outcome: RedeemInviteLinkOutcomeDto,
    pub conversation_id: String,
    pub sequencer_did: String,
    pub invite_link_id: String,
    pub recovery_request_id: Option<String>,
    pub join_request: Option<JoinRequestInfo>,
}

/// Result returned by `resolve_join_request` (`approve` or `reject`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ResolveJoinRequestResult {
    pub join_request: JoinRequestInfo,
    pub approved: bool,
    pub fulfilled_welcome: bool,
}

/// Enrollment receipt returned when a device enrolls on its home `mls-ds` + Spaces (`D4`, `I15`, `I16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct EnrollmentReceipt {
    pub account_did: String,
    pub account_did_hash: String,
    pub device_id: String,
    pub signature_public_key: Vec<u8>,
    pub direct_request_kp_bytes: Vec<u8>,
    pub recovery_kp_bytes: Vec<u8>,
    pub mailbox_space_uri: String,
    pub labyrinth_backup_enabled: bool,
}

/// Signed `blue.catbird.chat.registerPushGateway` payload minted with the enrolled Ed25519
/// device key (`CATBIRD-CHAT-PUSH-GATEWAY\0 || DAG-CBOR(...)`, `D2`, `M-F06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct SignedPushGatewayRegistration {
    pub device_id: String,
    pub key_id: String,
    pub auth_generation: i64,
    pub gateway_url: String,
    pub app_id: String,
    pub push_key: String,
    pub enabled: bool,
    pub signed_at: String,
    pub signature_bytes: Vec<u8>,
    pub request_json: String,
}

/// A member unexpectedly dropped during a mailbox epoch rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct LabyrinthRotationExclusion {
    pub device_key_hex: Option<String>,
    pub reason: String,
    pub recovery_method: Option<String>,
}

/// Labyrinth 1.1 backup & recovery status (`D4`, `Spec §6.7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct LabyrinthBackupStatus {
    // The owner's intent to back up: it gates queueing and flushing. It says nothing about
    // whether an archive exists on the server; see `archive_established`. (A plain comment:
    // a doc comment here would change the generated bindings of an existing field.)
    pub backup_enabled: bool,
    /// True once this device has opened or created the account's archive on the server: a
    /// session verified the mailbox Space with its device and epoch records. Never reset.
    /// Until then `epoch_seq` and `active_device_ids` are first-open placeholders.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = false))]
    pub archive_established: bool,
    pub mailbox_space_uri: String,
    pub has_recovery_code: bool,
    pub has_passkey_prf: bool,
    /// A rotation minted a replacement code that still needs to be saved or
    /// replaced by the account owner. Durable across app restarts.
    #[serde(default)]
    pub recovery_needs_attention: bool,
    /// Identifies the recovery receipt minted on this device. Zero identifies older state.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = 0))]
    pub recovery_generation: u64,
    pub epoch_seq: u64,
    pub active_device_ids: Vec<String>,
    /// Advisory only: this restored keychain/passkey method passed its
    /// client-clock freshness window but remains valid until rotation.
    #[serde(default)]
    pub recovery_method_stale: bool,
    /// Recovery/device members unexpectedly excluded by the latest rotation.
    #[serde(default)]
    pub rotation_exclusions: Vec<LabyrinthRotationExclusion>,
    /// Epoch head durably queued for PDS + directory publication.
    #[serde(default)]
    pub pending_directory_epoch: Option<u64>,
    /// True after a publication retry failed; archive items remain queued.
    #[serde(default)]
    pub directory_publication_stalled: bool,
    /// Number of app-start/sync publication attempts observed by this device.
    #[serde(default)]
    pub directory_publication_retry_count: u64,
    /// Last retry failure, cleared once both directory publications succeed.
    #[serde(default)]
    pub directory_publication_error: Option<String>,
}

/// Independent account-archive presence used before offering fresh genesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct LabyrinthRecoveryPresence {
    pub local_state: bool,
    pub mailbox_epoch: bool,
    pub pds_head: bool,
    pub ds_head: bool,
    pub requires_recovery: bool,
}

/// Honest outcome of a Labyrinth outbox flush attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum LabyrinthFlushState {
    /// At least one archive mutation or refresh actually synchronized with the server.
    Flushed,
    /// Archive is already established and fresh; no network write was needed.
    IdleFresh,
    /// Backup is enabled, but no remote archive session exists yet and the outbox is empty.
    NotEstablished,
    /// Backup is turned off for this account.
    Disabled,
}

/// Result of `flush_labyrinth_queue_report`, distinguishing real server writes from no-op skips.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct LabyrinthFlushReport {
    pub state: LabyrinthFlushState,
    pub flushed_count: u32,
}

/// Summary of an archived conversation discovered in `OwnerMailbox` or conversation Spaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct ArchivedThreadSummary {
    pub conversation_id: String,
    pub sender_history: bool,
    pub owner_archive: bool,
}

/// List of archived conversations (including left conversations) plus any unreachable sequencers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct ArchivedThreadList {
    pub threads: Vec<ArchivedThreadSummary>,
    pub incomplete_sequencer_dids: Vec<String>,
}

/// One displayable recovery code and the local receipt needed to acknowledge it.
#[derive(uniffi::Record)]
#[cfg(not(target_arch = "wasm32"))]
pub struct GeneratedRecoveryCode {
    pub code: String,
    pub recovery_generation: u64,
}

/// One verified virtual recovery method in the account's current epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct LabyrinthRecoveryMethodInfo {
    pub vdevice_id: Vec<u8>,
    pub mechanism: String,
    pub device_key: Vec<u8>,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
    pub stale_at_ms: Option<u64>,
    pub stale_now: bool,
    pub revoked: bool,
}

/// A Labyrinth-only revocation result that does not discard a fresh code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct LabyrinthRevocationOutcome {
    pub status: LabyrinthBackupStatus,
    pub rekeyed_recovery_code: Option<String>,
    pub rekeyed_passkey_ids: Vec<Vec<u8>>,
}

impl core::fmt::Debug for LabyrinthRevocationOutcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LabyrinthRevocationOutcome")
            .field("status", &self.status)
            .field(
                "rekeyed_recovery_code",
                &self.rekeyed_recovery_code.as_ref().map(|_| "<redacted>"),
            )
            .field("rekeyed_passkey_ids", &self.rekeyed_passkey_ids)
            .finish()
    }
}

/// Enrolled-device offer for 6-digit hybrid PQ `CPace + ML-KEM-768` device pairing (`I16`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OtcPairingOffer {
    pub six_digit_code: String,
    pub formatted_code: String,
}

impl core::fmt::Debug for OtcPairingOffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtcPairingOffer")
            .field("six_digit_code", &"<redacted>")
            .field("formatted_code", &"<redacted>")
            .finish()
    }
}

/// Completed hybrid PQ `CPace + ML-KEM-768` OTC handshake transcript (`I16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OtcPairingCompletion {
    pub session_id: Vec<u8>,
    pub initiator_mlkem768_ek_len: u32,
    pub responder_mlkem768_ct_len: u32,
    pub new_epoch_seq: u64,
}

/// Initiator session handle returned when a new device writes an `otcSession` offer into `OwnerMailbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OtcInitiatedSession {
    pub session_id_hex: String,
    pub expires_at_ms: i64,
    pub initiator_mlkem768_ek_len: u32,
}

/// Pending (unanswered, unexpired) remote OTC pairing request discovered in `OwnerMailbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct PendingOtcSessionInfo {
    pub session_id_hex: String,
    pub initiator_device_key_pubkey: Vec<u8>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Initiated live 2-device OTC pairing with a freshly generated 6-digit code (`I16`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OtcInitiatedPairing {
    pub session_id_hex: String,
    pub six_digit_code: String,
    pub formatted_code: String,
    pub expires_at_ms: i64,
    pub initiator_mlkem768_ek_len: u32,
}

impl core::fmt::Debug for OtcInitiatedPairing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtcInitiatedPairing")
            .field("session_id_hex", &self.session_id_hex)
            .field("six_digit_code", &"<redacted>")
            .field("formatted_code", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("initiator_mlkem768_ek_len", &self.initiator_mlkem768_ek_len)
            .finish()
    }
}

/// Non-destructive poll outcome while waiting for an existing device to approve OTC pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum OtcPairingPollOutcome {
    WaitingForApproval,
    Expired,
    Completed { completion: OtcPairingCompletion },
}

/// Unified account device inventory entry combining `mls-ds` `getOwnDevices` and `OwnerMailbox` device metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct RegisteredDeviceInfo {
    pub device_id: String,
    pub device_name: Option<String>,
    pub signature_public_key: Vec<u8>,
    pub key_id: String,
    pub auth_generation: i64,
    pub status: String,
    pub created_at: String,
    pub last_active_at: Option<String>,
    pub dormant_at: Option<String>,
    pub labyrinth_device_key_hex: Option<String>,
    pub is_current_device: bool,
    /// An active PDS/DS device not explicitly recognized on this client, or a directory mismatch.
    pub unrecognized: bool,
    /// An active sibling whose DS and PDS keys agree and which was already in the account's
    /// proved PDS device directory when this device enrolled. A UI hint: never recognition.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = false))]
    pub predates_this_device: bool,
    /// An active sibling whose DS and PDS keys agree and whose verified leaf-recovery
    /// fulfillment admitted this device to a conversation. A UI hint: never recognition.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = false))]
    pub admitted_this_device: bool,
}

/// Per-step result of unified `revoke_device`, including atomic recovery-method rotation outputs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct DeviceRevocationReport {
    pub target_device_id: String,
    pub ds_revoked: bool,
    /// Identifies the recovery receipt minted on this device. Zero identifies older state.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = 0))]
    pub recovery_generation: u64,
    pub groups_updated: u32,
    pub labyrinth_rotated: bool,
    pub new_epoch_seq: Option<u64>,
    pub pds_record_deleted: bool,
    pub rekeyed_recovery_code: Option<String>,
    pub rekeyed_passkey_ids: Vec<Vec<u8>>,
}

impl core::fmt::Debug for DeviceRevocationReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceRevocationReport")
            .field("target_device_id", &self.target_device_id)
            .field("ds_revoked", &self.ds_revoked)
            .field("groups_updated", &self.groups_updated)
            .field("labyrinth_rotated", &self.labyrinth_rotated)
            .field("new_epoch_seq", &self.new_epoch_seq)
            .field("pds_record_deleted", &self.pds_record_deleted)
            .field(
                "rekeyed_recovery_code",
                &self.rekeyed_recovery_code.as_ref().map(|_| "<redacted>"),
            )
            .field("rekeyed_passkey_ids", &self.rekeyed_passkey_ids)
            .finish()
    }
}

/// Safety-number & 72-hour hold metadata for a peer mailbox full-chain reset (`repin_peer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct PeerRepinProposalInfo {
    pub did: String,
    pub previous_seq: Option<u64>,
    pub old_safety_number: Option<String>,
    pub offered_seq: u64,
    pub offered_head_hex: String,
    pub safety_number: String,
    pub eligible_at_ms: i64,
    pub hold_remaining_ms: i64,
}

/// Outcome of `CatbirdMlsClient::leave_conversation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct LeaveConversationOutcome {
    pub left_immediately: bool,
    pub leave_request_id: Option<String>,
    pub rearchived_messages: u32,
}

/// Encrypted conversation attachment uploaded into the conversation Space (`"{spaceURI}|{repoDID}|{cid}"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct UploadedConversationAttachment {
    pub locator: String,
    pub space_uri: String,
    pub repo_did: String,
    pub cid: String,
    pub rkey: String,
    pub symmetric_key: Vec<u8>,
    pub iv: Vec<u8>,
    pub ciphertext_sha256: Vec<u8>,
    pub ciphertext_size: u64,
    pub mime_type: String,
}

/// Verified and decrypted conversation attachment downloaded from the conversation Space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct DownloadedConversationAttachment {
    pub plaintext: Vec<u8>,
    pub mime_type: Option<String>,
}

/// Encrypted voice message attachment encoded to Opus-in-OGG, encrypted once, and uploaded into
/// the conversation Space.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct UploadedVoiceAttachment {
    pub locator: String,
    pub space_uri: String,
    pub repo_did: String,
    pub cid: String,
    pub rkey: String,
    pub symmetric_key: Vec<u8>,
    pub iv: Vec<u8>,
    pub ciphertext_sha256: Vec<u8>,
    pub ciphertext_size: u64,
    pub mime_type: String,
    pub duration_ms: u64,
    pub waveform: Vec<f32>,
}

/// Preview image in a shared public Bluesky post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OutgoingPostImage {
    pub thumb: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fullsize: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
}

/// Public post reference and optional snapshot, matching Catbird MLSPostEmbed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OutgoingPostAttachment {
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub author_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_avatar: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub like_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repost_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub images: Option<Vec<OutgoingPostImage>>,
}

/// Typed encrypted image attachment metadata for outgoing messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OutgoingImageAttachment {
    pub blob_id: String,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub sha256: String,
    pub content_type: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub alt_text: Option<String>,
    pub blurhash: Option<String>,
}

/// Typed encrypted voice message attachment metadata for outgoing messages.
/// Field names and types match [`crate::voice::VoicePrepareResult`] (`key`, `iv`, `sha256`,
/// `duration_ms`, `waveform`, `size`) plus upload metadata (`blob_id`, `content_type`, `transcript`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OutgoingVoiceAttachment {
    pub blob_id: String,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub sha256: String,
    pub content_type: String,
    pub size: u64,
    pub duration_ms: u64,
    pub waveform: Vec<f32>,
    pub transcript: Option<String>,
}

/// Typed reply reference targeting an earlier message in the same conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct OutgoingReplyReference {
    pub message_id: String,
    pub sender_did: Option<String>,
    pub preview_text: Option<String>,
}

/// Whether an outgoing reaction adds or removes an emoji on the target message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum OutgoingReactionAction {
    Add,
    Remove,
}

impl From<OutgoingReactionAction> for crate::orchestrator::ReactionAction {
    fn from(action: OutgoingReactionAction) -> Self {
        match action {
            OutgoingReactionAction::Add => Self::Add,
            OutgoingReactionAction::Remove => Self::Remove,
        }
    }
}

/// Typed outgoing chat message payload exported over UniFFI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum OutgoingMessagePayload {
    Text {
        text: String,
    },
    Image {
        caption: Option<String>,
        image: OutgoingImageAttachment,
        reply_to: Option<OutgoingReplyReference>,
    },
    Voice {
        caption: Option<String>,
        voice: OutgoingVoiceAttachment,
        reply_to: Option<OutgoingReplyReference>,
    },
    Reply {
        text: String,
        reply_to: OutgoingReplyReference,
    },
    Reaction {
        target_message_id: String,
        emoji: String,
        action: OutgoingReactionAction,
    },
    Post {
        caption: String,
        post: OutgoingPostAttachment,
    },
}

fn validate_attachment_crypto(
    kind: &str,
    blob_id: &str,
    key: &[u8],
    iv: &[u8],
    sha256: &str,
    content_type: &str,
    size: u64,
) -> Result<(), MLSError> {
    if blob_id.trim().is_empty() {
        return Err(MLSError::invalid_input(format!(
            "{kind} attachment blob_id must not be empty"
        )));
    }
    if key.len() != 32 {
        return Err(MLSError::invalid_input(format!(
            "{kind} attachment key must be 32 bytes (AES-256), got {}",
            key.len()
        )));
    }
    if iv.len() != 12 {
        return Err(MLSError::invalid_input(format!(
            "{kind} attachment iv must be 12 bytes (AES-GCM nonce), got {}",
            iv.len()
        )));
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MLSError::invalid_input(format!(
            "{kind} attachment sha256 must be a 64-character hex string"
        )));
    }
    if content_type.trim().is_empty() {
        return Err(MLSError::invalid_input(format!(
            "{kind} attachment content_type must not be empty"
        )));
    }
    if size == 0 {
        return Err(MLSError::invalid_input(format!(
            "{kind} attachment size must be greater than zero"
        )));
    }
    Ok(())
}

fn validate_reply_reference(
    reply_to: &OutgoingReplyReference,
) -> Result<crate::orchestrator::types::MLSReplyPayload, MLSError> {
    if reply_to.message_id.trim().is_empty() {
        return Err(MLSError::invalid_input(
            "reply target message_id must not be empty",
        ));
    }
    if reply_to
        .sender_did
        .as_ref()
        .is_some_and(|did| did.trim().is_empty())
    {
        return Err(MLSError::invalid_input(
            "reply sender_did must not be empty when provided",
        ));
    }
    Ok(crate::orchestrator::types::MLSReplyPayload {
        message_id: reply_to.message_id.clone(),
        sender_did: reply_to.sender_did.clone(),
        preview_text: reply_to.preview_text.clone(),
    })
}

impl OutgoingMessagePayload {
    /// Validate this typed payload and build the canonical [`crate::orchestrator::MLSMessagePayload`]
    /// wire envelope before any MLS state or local database mutation occurs.
    pub fn to_mls_payload(&self) -> Result<crate::orchestrator::MLSMessagePayload, MLSError> {
        use crate::orchestrator::types::{
            MLSAudioEmbed, MLSEmbedData, MLSImageEmbed, MLSMessagePayload,
        };

        match self {
            Self::Text { text } => Ok(MLSMessagePayload::text(text)),
            Self::Post { caption, post } => {
                // Only public app.bsky.feed.post references belong in a shared post.
                let uri = crate::chat_v2::content::RestrictedAtUri::parse(&post.uri)
                    .map_err(|_| MLSError::invalid_input("invalid post URI"))?;
                if !post.author_did.starts_with("did:")
                    || uri.authority() != post.author_did
                    || uri.collection() != "app.bsky.feed.post"
                {
                    return Err(MLSError::invalid_input("post must belong to its author"));
                }
                let embed = MLSEmbedData {
                    kind: "post".into(),
                    data: serde_json::to_value(post)
                        .map_err(|e| MLSError::Internal(format!("serialize post embed: {e}")))?,
                };
                Ok(MLSMessagePayload::text_with_embed(caption, embed))
            }
            Self::Image {
                caption,
                image,
                reply_to,
            } => {
                validate_attachment_crypto(
                    "image",
                    &image.blob_id,
                    &image.key,
                    &image.iv,
                    &image.sha256,
                    &image.content_type,
                    image.size,
                )?;
                if image.width == 0 || image.height == 0 {
                    return Err(MLSError::invalid_input(
                        "image attachment width and height must be greater than zero",
                    ));
                }
                let size = usize::try_from(image.size).map_err(|_| {
                    MLSError::invalid_input("image attachment size exceeds platform limits")
                })?;
                let reply_payload = reply_to
                    .as_ref()
                    .map(validate_reply_reference)
                    .transpose()?;
                let embed = MLSEmbedData::image(MLSImageEmbed {
                    blob_id: image.blob_id.clone(),
                    key: image.key.clone(),
                    iv: image.iv.clone(),
                    sha256: image.sha256.clone(),
                    content_type: image.content_type.clone(),
                    size,
                    width: image.width,
                    height: image.height,
                    alt_text: image.alt_text.clone(),
                    blurhash: image.blurhash.clone(),
                })
                .map_err(|e| MLSError::Internal(format!("serialize image embed: {e}")))?;
                Ok(MLSMessagePayload::text_with_embed_and_reply(
                    caption.as_deref().unwrap_or(""),
                    embed,
                    reply_payload,
                ))
            }
            Self::Voice {
                caption,
                voice,
                reply_to,
            } => {
                validate_attachment_crypto(
                    "voice",
                    &voice.blob_id,
                    &voice.key,
                    &voice.iv,
                    &voice.sha256,
                    &voice.content_type,
                    voice.size,
                )?;
                if voice.duration_ms == 0 {
                    return Err(MLSError::invalid_input(
                        "voice attachment duration_ms must be greater than zero",
                    ));
                }
                if voice
                    .waveform
                    .iter()
                    .any(|sample| !sample.is_finite() || *sample < 0.0 || *sample > 1.0)
                {
                    return Err(MLSError::invalid_input(
                        "voice attachment waveform samples must be finite values in 0.0..=1.0",
                    ));
                }
                let reply_payload = reply_to
                    .as_ref()
                    .map(validate_reply_reference)
                    .transpose()?;
                let embed = MLSEmbedData::audio(MLSAudioEmbed {
                    blob_id: voice.blob_id.clone(),
                    key: voice.key.clone(),
                    iv: voice.iv.clone(),
                    sha256: voice.sha256.clone(),
                    content_type: voice.content_type.clone(),
                    size: voice.size,
                    duration_ms: voice.duration_ms,
                    waveform: voice.waveform.clone(),
                    transcript: voice.transcript.clone(),
                })
                .map_err(|e| MLSError::Internal(format!("serialize audio embed: {e}")))?;
                Ok(MLSMessagePayload::text_with_embed_and_reply(
                    caption.as_deref().unwrap_or(""),
                    embed,
                    reply_payload,
                ))
            }
            Self::Reply { text, reply_to } => {
                if text.trim().is_empty() {
                    return Err(MLSError::invalid_input("reply text must not be empty"));
                }
                let reply_payload = validate_reply_reference(reply_to)?;
                Ok(MLSMessagePayload::reply(text, reply_payload))
            }
            Self::Reaction {
                target_message_id,
                emoji,
                action,
            } => {
                if target_message_id.trim().is_empty() {
                    return Err(MLSError::invalid_input(
                        "reaction target_message_id must not be empty",
                    ));
                }
                if emoji.trim().is_empty() {
                    return Err(MLSError::invalid_input("reaction emoji must not be empty"));
                }
                if emoji.len() > 64 {
                    return Err(MLSError::invalid_input(
                        "reaction emoji exceeds 64-byte maximum length",
                    ));
                }
                Ok(MLSMessagePayload::reaction(
                    target_message_id,
                    emoji,
                    (*action).into(),
                ))
            }
        }
    }
}

/// Decrypted `OwnerMailbox` `readState` record (`MAX` CRDT).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct MailboxReadStateRecord {
    pub conversation_id: String,
    pub read_through_seq: u64,
    pub updated_at: String,
}

/// Durable outbox envelope persisted in `labyrinth_queue.payload_bytes` atomically inside
/// `CatbirdMlsClient::send_message`'s `write_tx` (`Spec §5 I6`, `[CB-30]`, `[CB-22]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct QueuedLabyrinthArchivePayload {
    pub version: u8,
    pub message_id: String,
    pub conversation_id: String,
    pub group_id_hex: String,
    pub epoch: i64,
    /// Authenticated MLS account roster at send time, never replaced by a flush-time roster.
    pub expected_member_dids: Vec<String>,
    pub seq: i64,
    pub sender_did: String,
    pub sender_device_id: String,
    pub sequencer_did: String,
    pub space_uri: Option<String>,
    pub plaintext_json: String,
    pub labyrinth_frame_json: String,
    pub mls_ciphertext_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_nonce_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequencer_receipt_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sender_attestation_json: Option<String>,
    pub created_at_ms: i64,
}

/// Conversation participant paired with verified role and membership status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ConversationMemberInfo {
    pub did: String,
    pub role: MemberRole,
    pub status: String,
}

/// Verified metadata for a registered WebAuthn passkey virtual-device bundle (`U3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct PasskeyBundleView {
    pub vdevice_id: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub rp_id: Option<String>,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// Summary of an explicit user-triggered Partridge Hard Shred Compaction Cut (`Workstream D §2`).
///
/// Rust-only (non-UniFFI) report returned by [`CatbirdMlsClient::hard_shred_partridge_vault`].
#[cfg(feature = "labyrinth")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartridgeHardShredReport {
    /// New compaction-cut epoch `k + 1` (`encrypted_prev_root = None`).
    pub new_epoch: u64,
    /// Number of pre-cut local epoch root rows zeroized and deleted from SQLCipher.
    pub evicted_pre_cut_root_count: usize,
    /// Number of active local MLS conversations marked with `partridge_leaf_refresh_needed:{cid}`.
    pub marked_conversations_for_leaf_refresh: usize,
    /// Updated `0xFF02` `PartridgeEpochFloorExt` persisted for Epoch `k + 1` (if genesis ID known).
    pub new_leaf_ext: Option<PartridgeEpochFloorExt>,
    /// Fresh recovery code minted in `new_epoch` when active recovery methods were re-targeted.
    pub rekeyed_recovery_code: Option<String>,
    /// Virtual device IDs of passkey recovery methods invalidated/re-keyed by the cut.
    pub rekeyed_passkeys: Vec<Vec<u8>>,
    /// Members dropped during the compaction-cut epoch rotation.
    pub exclusions: Vec<LabyrinthRotationExclusion>,
}

/// Canonical personal mailbox Space URI for an account (`Spec §6.4`, `D4`).
pub fn personal_mailbox_space_uri(account_did: &str) -> String {
    let candidate = format!("at:space/{account_did}/blue.catbird.partridge.mailbox/self");
    petrel_spaces::SpaceRef::parse(&candidate)
        .map(|u| u.as_str().to_owned())
        .unwrap_or(candidate)
}

/// Generate a 40-character GF(32) Labyrinth recovery code and derive its 16-byte virtual device ID (`Spec §6.7`, `D4`).
#[cfg(feature = "labyrinth")]
pub fn generate_recovery_code_vdevice(
    normalized_did: &str,
) -> Result<(String, [u8; 16]), crate::error::MLSError> {
    let code = labyrinth::recovery_code::RecoveryCode::generate()
        .map_err(|e| crate::error::MLSError::Cryptography(format!("generate RecoveryCode: {e}")))?;
    let (vdev_id, _vdev_key) = code.derive(normalized_did);
    Ok((code.format_grouped(), vdev_id))
}

/// Verify a 40-character GF(32) recovery code (up to 3-character erasure/typo correction) against `expected_vdev_id`.
#[cfg(feature = "labyrinth")]
pub fn verify_recovery_code_vdevice(
    normalized_did: &str,
    recovery_code_input: &str,
    expected_vdev_id: Option<&[u8]>,
) -> Result<[u8; 16], crate::error::MLSError> {
    let candidates = labyrinth::recovery_code::RecoveryCode::candidates(recovery_code_input)
        .map_err(|_| {
            crate::error::MLSError::invalid_input("invalid 40-character Labyrinth recovery code")
        })?;
    for candidate in candidates {
        let (cand_id, _cand_key) = candidate.derive(normalized_did);
        if match expected_vdev_id {
            Some(exp) => exp == cand_id.as_slice(),
            None => true,
        } {
            return Ok(cand_id);
        }
    }
    Err(crate::error::MLSError::insufficient_permissions(
        "recovery code does not match enrolled Labyrinth virtual device",
    ))
}

/// Generate a 6-digit One-Time Code (`OTC`) offer (`I16` hybrid `CPace + ML-KEM-768`).
#[cfg(feature = "labyrinth")]
pub fn generate_otc_offer() -> Result<OtcPairingOffer, crate::error::MLSError> {
    let code = labyrinth::otc::OneTimeCode::generate()
        .map_err(|e| crate::error::MLSError::Cryptography(format!("generate OneTimeCode: {e}")))?;
    Ok(OtcPairingOffer {
        six_digit_code: code.as_str().to_string(),
        formatted_code: code.format_grouped(),
    })
}

/// Execute the full hybrid PQ `CPace + ephemeral ML-KEM-768` handshake (`I16`) for `six_digit_code`.
#[cfg(feature = "labyrinth")]
pub fn execute_pq_otc_handshake(
    normalized_did: &str,
    six_digit_code: &str,
    expected_digits: Option<&str>,
    new_epoch_seq: u64,
) -> Result<OtcPairingCompletion, crate::error::MLSError> {
    let parsed = labyrinth::otc::OneTimeCode::parse(six_digit_code)
        .map_err(|_| crate::error::MLSError::invalid_input("invalid 6-digit OTC code"))?;
    let (initiator, init_msg) = labyrinth::otc::Initiator::start(&parsed, normalized_did)
        .map_err(|e| crate::error::MLSError::Cryptography(format!("OTC Initiator::start: {e}")))?;
    let ek_len = init_msg.ek_otc.len() as u32;
    let sid = init_msg.sid.to_vec();

    let responder_code = match expected_digits {
        Some(stored) => labyrinth::otc::OneTimeCode::parse(stored)
            .map_err(|e| crate::error::MLSError::Internal(format!("stored OTC invalid: {e}")))?,
        None => parsed,
    };
    let mut responder = labyrinth::otc::Responder::new(responder_code, normalized_did);
    let (resp_msg, resp_key) = responder.respond(&init_msg).map_err(|e| {
        crate::error::MLSError::Cryptography(format!("OTC Responder::respond: {e}"))
    })?;
    let ct_len = resp_msg.kem_ct.len() as u32;
    let init_key = initiator
        .finish(&resp_msg)
        .map_err(|e| crate::error::MLSError::Cryptography(format!("OTC Initiator::finish: {e}")))?;
    if init_key.as_bytes() != resp_key.as_bytes() {
        return Err(crate::error::MLSError::insufficient_permissions(
            "hybrid PQ CPace + ML-KEM-768 OTC code mismatch",
        ));
    }
    Ok(OtcPairingCompletion {
        session_id: sid,
        initiator_mlkem768_ek_len: ek_len,
        responder_mlkem768_ct_len: ct_len,
        new_epoch_seq,
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn all_local_conversation_ids(
    db: &crate::storage::MlsAccountDb,
) -> Result<Vec<String>, crate::error::MLSError> {
    db.read_tx(|tx| {
        let mut statement = tx
            .conn()
            .prepare("SELECT conversation_id FROM conversations")
            .map_err(|error| crate::error::MLSError::Internal(error.to_string()))?;
        let ids = statement
            .query_map([], |row| row.get(0))
            .map_err(|error| crate::error::MLSError::Internal(error.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| crate::error::MLSError::Internal(error.to_string()))?;
        Ok(ids)
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod native_client {
    use std::path::PathBuf;
    use std::sync::Arc;

    use crate::sync_primitives::{AtomicBool, AtomicU64, Ordering, StdMutex as Mutex};

    use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use openmls::prelude::tls_codec::Serialize as TlsSerialize;
    use openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_traits::signatures::Signer as _;
    use openmls_traits::OpenMlsProvider;
    use rusqlite::OptionalExtension as _;
    use serde::Serialize;
    use sha2::{Digest as _, Sha256};
    use zeroize::Zeroizing;

    #[cfg(feature = "labyrinth")]
    use super::chat_wire;
    use super::PasskeyBundleView;
    #[cfg(feature = "voice")]
    use super::UploadedVoiceAttachment;
    use crate::error::MLSError;
    use crate::groups::lifecycle::MemberRole;
    use crate::groups::metadata_v1::SpaceAvatarPointer;
    use crate::keychain::KeychainAccess;
    use crate::push::AuthorizedPeerDeviceKey;
    use crate::requests::c33::{
        validate_direct_request_key_package_lifetime, DIRECT_REQUEST_KP_MIN_LIFETIME_SECS,
        RECOVERY_KP_MAX_LIFETIME_SECS,
    };
    use crate::storage::{
        BackgroundCheckpointReport, ConversationRow, GroupMetadataRow, LabyrinthQueueRow,
        MessageRow, MlsAccountDb, MutationJournalRow, OpenMlsKvStorage, OpenMode, RequestRow,
        RusqliteKvBackend,
    };
    use crate::sync::reconcile::persist_entries_then_acknowledge_sync;

    use super::{
        account_db_path, account_did_hash_hex, normalize_account_did, personal_mailbox_space_uri,
        wipe_pre_cutover_local_artifacts, ArchivedThreadList, CatbirdMlsClientConfig,
        DeviceRevocationReport, DownloadedConversationAttachment, EnrollmentReceipt,
        GeneratedRecoveryCode, LabyrinthBackupStatus, LabyrinthFlushReport, LabyrinthFlushState,
        LabyrinthRecoveryMethodInfo, LabyrinthRecoveryPresence, LabyrinthRevocationOutcome,
        MailboxReadStateRecord, OtcInitiatedPairing, OtcInitiatedSession, OtcPairingCompletion,
        OtcPairingOffer, OtcPairingPollOutcome, OutgoingImageAttachment, OutgoingMessagePayload,
        OutgoingReactionAction, OutgoingReplyReference, OutgoingVoiceAttachment,
        PeerRepinProposalInfo, PendingOtcSessionInfo, PlatformChangeEvent, PlatformChangeObserver,
        PlatformHttpHeader, PlatformHttpRequest, PlatformKeyStore, PlatformTransport,
        PreCutoverWipeReport, QueuedLabyrinthArchivePayload, RegisteredDeviceInfo,
        SignedPushGatewayRegistration, SpacesEligibilityStatus, UploadedConversationAttachment,
    };
    #[cfg(feature = "labyrinth")]
    use super::{
        ArchivedThreadSummary, LabyrinthRotationExclusion, PartridgeHardShredReport,
        PlatformHttpResponse,
    };

    const CIPHERSUITE: Ciphersuite = crate::CLEAN_CHAT_CIPHERSUITE;
    /// How long a PDS that answered the `getSpace` probe as Spaces-capable stays cached.
    const SPACES_PROBE_POSITIVE_TTL_MS: i64 = super::caches::SPACES_PROBE_POSITIVE_TTL_MS;
    const ACK_ENTRIES_SIGNATURE_DOMAIN: &[u8] = b"CATBIRD-CHAT-ACK-ENTRIES\0";
    const PUSH_GATEWAY_SIGNATURE_DOMAIN: &[u8] = b"CATBIRD-CHAT-PUSH-GATEWAY\0";

    #[derive(Serialize)]
    struct AckTranscriptPayload<'a> {
        #[serde(rename = "keyId")]
        key_id: &'a str,
        #[serde(rename = "upToSeq")]
        up_to_seq: i64,
        #[serde(rename = "signedAt")]
        signed_at: &'a str,
        generation: i64,
        #[serde(rename = "actorDeviceId")]
        actor_device_id: String,
        #[serde(rename = "authGeneration")]
        auth_generation: i64,
        #[serde(rename = "conversationId")]
        conversation_id: String,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct PushGatewayTranscriptPayload<'a> {
        app_id: &'a str,
        auth_generation: i64,
        device_id: String,
        enabled: bool,
        gateway_url: &'a str,
        key_id: &'a str,
        push_key: &'a str,
        signed_at: &'a str,
    }

    struct ClientKeychainBridge {
        keystore: Arc<dyn PlatformKeyStore>,
    }

    #[async_trait::async_trait]
    impl KeychainAccess for ClientKeychainBridge {
        async fn read(&self, key: String) -> Result<Option<Vec<u8>>, MLSError> {
            self.keystore.load_signature_keypair(key)
        }

        async fn write(&self, key: String, value: Vec<u8>) -> Result<(), MLSError> {
            self.keystore.store_signature_keypair(key, value)
        }

        async fn delete(&self, _key: String) -> Result<(), MLSError> {
            Ok(())
        }
    }

    impl crate::keychain::SyncKeychainAccess for ClientKeychainBridge {
        fn read_sync(&self, key: String) -> Result<Option<Vec<u8>>, MLSError> {
            self.keystore.load_signature_keypair(key)
        }

        fn write_sync(&self, key: String, value: Vec<u8>) -> Result<(), MLSError> {
            self.keystore.store_signature_keypair(key, value)
        }

        fn delete_sync(&self, _key: String) -> Result<(), MLSError> {
            Ok(())
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) struct CachedGroupRoster {
        pub group_state_bytes: Vec<u8>,
        pub is_active: bool,
        pub active_dids: Vec<String>,
        pub leaves: Vec<(String, String, Vec<u8>)>,
        /// Per-root-DID `0xFF02` `PartridgeEpochFloorExt` values extracted from active leaves
        /// during `load_cached_group_roster_shared`, or `Err(reason)` if any active leaf for that
        /// peer carried a malformed `0xFF02` extension (preserved fail-closed without breaking
        /// roster lookups for unaffected peers).
        pub partridge_epoch_floors: std::collections::BTreeMap<
            String,
            Result<Vec<super::partridge_leaf_ext::PartridgeEpochFloorExt>, String>,
        >,
    }

    #[cfg(test)]
    thread_local! {
        static TEST_ROSTER_COLD_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(test)]
    pub(crate) fn reset_test_roster_cold_loads() {
        TEST_ROSTER_COLD_LOADS.with(|c| c.set(0));
    }

    #[cfg(test)]
    pub(crate) fn test_roster_cold_loads() -> usize {
        TEST_ROSTER_COLD_LOADS.with(|c| c.get())
    }

    /// The new device's half of a live one-time-code pairing, held until it completes,
    /// expires or is cancelled.
    #[cfg(feature = "labyrinth")]
    pub(crate) struct PendingOtcInitiator {
        pub session_id_hex: String,
        pub initiator: labyrinth::otc::Initiator,
        pub initiator_mlkem768_ek_len: u32,
        pub code_digest: [u8; 32],
        /// Digest of the one responder reply this session has been finished against.
        /// Completion may be retried against that reply only: finishing against a second
        /// reply would give whoever controls the mailbox another guess at the code.
        pub finished_reply_digest: Option<[u8; 32]>,
        /// Expiry timestamp (Unix ms) enforced across process restarts (`P1 A2`).
        pub expires_at_ms: i64,
    }

    #[cfg(feature = "labyrinth")]
    pub(crate) const MISSING_ATPROTO_KEM_STATE: &str = "native.missing_atproto_kem_at_ms";

    #[derive(Clone, Debug)]
    pub(crate) struct CachedInventorySession {
        pub(crate) inventory_session_id: String,
        pub(crate) snapshot_event_cursor: String,
        pub(crate) expires_at_ms: i64,
        pub(crate) welcomes_consumed: bool,
        pub(crate) recovery_consumed: bool,
        /// `sync()` applied this session's inventory items and pending Welcomes, so nothing
        /// before `snapshot_event_cursor` is left for a subscription to skip.
        pub(crate) applied: bool,
    }

    /// A verified PDS device directory (`I4`): the authorized devices, and each retired key
    /// with its exclusive archive-validity cutoff. `None` means the repository is gone.
    pub(crate) type VerifiedDeviceDirectory =
        Option<(Vec<AuthorizedPeerDeviceKey>, Vec<([u8; 32], u64)>)>;

    /// Unified per-account MLS + Labyrinth SDK client (`Spec §6.3`).
    #[derive(uniffi::Object)]
    pub struct CatbirdMlsClient {
        pub(crate) config: CatbirdMlsClientConfig,
        pub(crate) normalized_did: String,
        account_did_hash: String,
        db_path: PathBuf,
        pub(crate) db: Arc<MlsAccountDb>,
        keystore: Arc<dyn PlatformKeyStore>,
        pub(crate) transport: Arc<dyn PlatformTransport>,
        observer: Option<Arc<dyn PlatformChangeObserver>>,
        pub(crate) hooks: crate::sim_hooks::SimClientHooks,
        #[cfg(feature = "sim")]
        pub(crate) sim_reopened: bool,
        cached_group_titles: Arc<Mutex<std::collections::HashMap<String, String>>>,
        /// Hot `MlsGroup` state for send + receive; own control mutations, rollback, and external `I7` commits evict it.
        cached_groups: Arc<Mutex<std::collections::HashMap<Vec<u8>, MlsGroup>>>,
        /// Epoch-scoped `(group_id, epoch)` leaf/member cache validated against `SCOPE_GROUP_STATE`.
        cached_group_rosters:
            Arc<Mutex<std::collections::HashMap<(Vec<u8>, i64), CachedGroupRoster>>>,
        /// The enabled Labyrinth session reused across archive operations (`B1`); evicted on an
        /// external `I7` commit, a vault change, a transport-key change, or any failed operation.
        #[cfg(feature = "labyrinth")]
        cached_native_session: Arc<
            super::caches::NativeSessionCache<
                crate::labyrinth::LabyrinthSession,
                Arc<NativeArchiveGateway>,
            >,
        >,
        /// Last positive `I15` PDS Spaces probe `(pds_endpoint, probed_at_ms)`, kept 5 min. Only
        /// the unauthenticated `getSpace` capability answer is cached, and only when the PDS
        /// supports Spaces, so a PDS that gains Spaces is seen on the next check; granted
        /// scopes are evaluated on every call. Per handle, so per account.
        spaces_probe_cache: super::caches::SpacesProbeCache,
        /// Cached deserialized `enrolled_signer_json -> Arc<SignatureKeyPair>`.
        cached_enrolled_signer: Arc<Mutex<Option<(String, Arc<SignatureKeyPair>)>>>,
        /// Short-TTL (`60s`) in-memory cache of verified `I4` PDS device keys `(fetched_at_ms, keys)`.
        pub(crate) cached_pds_device_keys:
            Arc<Mutex<std::collections::HashMap<String, (i64, Vec<AuthorizedPeerDeviceKey>)>>>,
        // Serialize a signed inventory read with recording its server-directed retry deadline.
        pub(super) inventory_read_lock: Mutex<()>,
        // Most recent completed `getConversations` inventory session, reused by
        // `prepare_subscription_ticket` without minting redundant 15m server sessions.
        pub(super) latest_inventory_session: Mutex<Option<CachedInventorySession>>,
        // A simultaneous wake or manual refresh can share an in-flight deferred entry pass.
        pub(super) deferred_entries_lock: Mutex<()>,
        // Serialize automatic and reactive KeyPackage replenishment so overlapping syncs never
        // upload duplicate batches.
        pub(super) kp_replenish_lock: Mutex<()>,
        // Monotonic counter incremented on every successful `replenish_key_packages` upload so
        // reactive `KeyPackageUnavailable` recovery detects concurrent uploads without clock races.
        pub(super) kp_replenish_epoch: AtomicU64,
        #[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
        outbox_flush_lock: Mutex<()>,
        /// Per-conversation send mutexes serializing `send_message_live` across encrypt + HTTP
        /// submit + finish so concurrent sends/retries never invert per-sender ratchet generations
        /// relative to server `seq` (`P1-4a`).
        pub(super) conversation_send_locks:
            Mutex<std::collections::HashMap<String, Arc<Mutex<()>>>>,
        #[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
        pub(super) pending_otc_offer_digits: Mutex<Option<zeroize::Zeroizing<String>>>,
        #[cfg(feature = "labyrinth")]
        pending_otc_initiator: Mutex<Option<PendingOtcInitiator>>,
        #[cfg(feature = "labyrinth")]
        pub(super) space_auth_cache: Arc<NativeSpaceAuthCache>,
        #[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
        pub(crate) channel_era_shard_fault:
            Mutex<super::channel_archive::ChannelEraShardFaultConfig>,
        /// Verified PDS device directories reused for 60 seconds by archive and Circle checks
        /// and by `list_devices`. Every fresh `I4` directory read refreshes its entry.
        pub(super) verified_device_directories:
            Arc<super::caches::VerifiedDirectoryCache<VerifiedDeviceDirectory>>,
        /// Own device IDs already reported through `UnrecognizedOwnDeviceDetected` by this
        /// handle, so one device raises one security event per session.
        pub(super) reported_unrecognized_own_devices: Mutex<std::collections::BTreeSet<String>>,
        /// Welcomes this process already joined or acknowledged, by `welcomeId`, so the event
        /// that announces one of them fetches nothing.
        pub(super) handled_welcomes: Mutex<std::collections::BTreeSet<String>>,
        /// Rollout gate for emitting the `0xFF02` `partridge_epoch_floor` `LeafNode` extension
        /// (`Workstream D §1a`). Enabled by default whenever a local `PartridgeEpochFloorExt`
        /// snapshot is present; can be disabled for pre-`0xFF02` server rollouts.
        emit_partridge_leaf_ext: AtomicBool,
        /// Optional approving personal member DID (`Session.member` when `"Acting as @group via @member"`).
        /// Whenever `Some(_)`, this client handle represents an Atmosphere Group OAuth session and
        /// MUST NEVER enroll devices or perform MLS leaf operations (`Spec §3.2`, `§9.2`).
        session_member_did: Mutex<Option<String>>,
        wipe_report: PreCutoverWipeReport,
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        offline_archive_for_test: bool,
    }

    impl CatbirdMlsClient {
        /// Open `<storage_root>/catbird-mls/<sha256(normalized_did)>.db` (`OpenMode::App`),
        /// wiping pre-cutover `.sqlite`/`.lease`/`accounts.json` files (`I8`, `Spec §9 Step 5`)
        /// and enabling Labyrinth backup metadata by default (`D4`).
        pub fn open(
            config: CatbirdMlsClientConfig,
            keystore: Arc<dyn PlatformKeyStore>,
            transport: Arc<dyn PlatformTransport>,
            observer: Option<Arc<dyn PlatformChangeObserver>>,
        ) -> Result<Arc<Self>, MLSError> {
            Self::open_with_hooks(
                config,
                keystore,
                transport,
                observer,
                crate::sim_hooks::SimClientHooks::system_default(),
            )
        }

        /// Open a `CatbirdMlsClient` with explicit OAuth `Session.member` context (`Spec §9.2`).
        /// When `approving_member_did` is `Some(_)`, the handle represents a group session and
        /// refuses all MLS enrollment / leaf operations, directing hosts to route MLS ops to the
        /// approving personal member account.
        pub fn open_for_session(
            config: CatbirdMlsClientConfig,
            approving_member_did: Option<String>,
            keystore: Arc<dyn PlatformKeyStore>,
            transport: Arc<dyn PlatformTransport>,
            observer: Option<Arc<dyn PlatformChangeObserver>>,
        ) -> Result<Arc<Self>, MLSError> {
            let client = Self::open(config, keystore, transport, observer)?;
            client.set_session_member_did(approving_member_did)?;
            Ok(client)
        }

        /// Update the active session's `Session.member` approving personal DID (`None` for a
        /// personal session, `Some(member_did)` for an `"Acting as @group via @member"` session).
        pub fn set_session_member_did(
            &self,
            approving_member_did: Option<String>,
        ) -> Result<(), MLSError> {
            let normalized = match approving_member_did.as_deref().map(str::trim) {
                Some(raw) if !raw.is_empty() => Some(normalize_account_did(raw)?),
                _ => None,
            };
            let mut guard = self
                .session_member_did
                .lock()
                .map_err(|_| MLSError::lock_poisoned("CatbirdMlsClient.session_member_did"))?;
            *guard = normalized;
            Ok(())
        }

        /// Return the approving personal member DID if this handle is a group session.
        pub fn approving_member_did(&self) -> Option<String> {
            self.session_member_did
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
        }

        /// Whether this handle represents an Atmosphere Group OAuth session (`Session.member != nil`).
        pub fn is_group_session(&self) -> bool {
            self.approving_member_did().is_some()
        }

        /// Resolve how MLS operations should be routed for this client's session (`Spec §9.2`).
        pub fn session_mls_routing(
            &self,
        ) -> Result<crate::workspaces::MlsSessionRouting, MLSError> {
            crate::workspaces::resolve_mls_actor_identity(
                &crate::workspaces::SessionIdentityContext {
                    session_did: self.normalized_did.clone(),
                    approving_member_did: self.approving_member_did(),
                },
            )
        }

        /// Hard guard refusing MLS enrollment / leaf operations on group sessions (`Spec §3.2`, `§9.2`).
        pub(crate) fn require_personal_session_for_mls_ops(&self) -> Result<(), MLSError> {
            let _ = crate::workspaces::require_personal_mls_identity(
                &crate::workspaces::SessionIdentityContext {
                    session_did: self.normalized_did.clone(),
                    approving_member_did: self.approving_member_did(),
                },
            )?;
            Ok(())
        }

        /// Construct an FFI-ready [`crate::workspaces::WorkspaceClient`] bound to this MLS client.
        pub fn workspace_client(self: &Arc<Self>) -> crate::workspaces::WorkspaceClient {
            crate::workspaces::WorkspaceClient::with_mls_client(Arc::clone(self))
        }

        /// Deterministic simulation constructor injecting [`crate::sim_hooks::SimClientHooks`]
        /// (`SimClock` + `SimEntropy`) while preserving `CatbirdMlsClient::open` unchanged.
        pub fn open_with_hooks(
            config: CatbirdMlsClientConfig,
            keystore: Arc<dyn PlatformKeyStore>,
            transport: Arc<dyn PlatformTransport>,
            observer: Option<Arc<dyn PlatformChangeObserver>>,
            hooks: crate::sim_hooks::SimClientHooks,
        ) -> Result<Arc<Self>, MLSError> {
            Self::open_internal(
                config,
                keystore,
                transport,
                observer,
                hooks,
                false,
                OpenMode::App,
            )
        }

        /// Open with explicit [`OpenMode`] (`App` or `PushExtension`) and hooks, enabling
        /// multi-process App-Group SQLCipher WAL coordination (e.g. iOS main app + Share Extension).
        pub fn open_with_hooks_and_mode(
            config: CatbirdMlsClientConfig,
            keystore: Arc<dyn PlatformKeyStore>,
            transport: Arc<dyn PlatformTransport>,
            observer: Option<Arc<dyn PlatformChangeObserver>>,
            hooks: crate::sim_hooks::SimClientHooks,
            open_mode: OpenMode,
        ) -> Result<Arc<Self>, MLSError> {
            Self::open_internal(
                config, keystore, transport, observer, hooks, false, open_mode,
            )
        }

        /// Space-only test harness. Never available in production builds or selected by device ID.
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        pub fn open_offline_archive_for_test(
            config: CatbirdMlsClientConfig,
            keystore: Arc<dyn PlatformKeyStore>,
            transport: Arc<dyn PlatformTransport>,
            observer: Option<Arc<dyn PlatformChangeObserver>>,
        ) -> Result<Arc<Self>, MLSError> {
            Self::open_offline_archive_with_hooks_for_test(
                config,
                keystore,
                transport,
                observer,
                crate::sim_hooks::SimClientHooks::system_default(),
            )
        }

        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        pub fn open_offline_archive_with_hooks_for_test(
            config: CatbirdMlsClientConfig,
            keystore: Arc<dyn PlatformKeyStore>,
            transport: Arc<dyn PlatformTransport>,
            observer: Option<Arc<dyn PlatformChangeObserver>>,
            hooks: crate::sim_hooks::SimClientHooks,
        ) -> Result<Arc<Self>, MLSError> {
            Self::open_internal(
                config,
                keystore,
                transport,
                observer,
                hooks,
                true,
                OpenMode::App,
            )
        }

        fn open_internal(
            mut config: CatbirdMlsClientConfig,
            keystore: Arc<dyn PlatformKeyStore>,
            transport: Arc<dyn PlatformTransport>,
            observer: Option<Arc<dyn PlatformChangeObserver>>,
            hooks: crate::sim_hooks::SimClientHooks,
            offline_archive_for_test: bool,
            open_mode: OpenMode,
        ) -> Result<Arc<Self>, MLSError> {
            if !offline_archive_for_test {
                let device = uuid::Uuid::parse_str(config.device_id.trim())
                    .map_err(|_| MLSError::invalid_input("device_id must be a UUIDv4"))?;
                if device.get_version() != Some(uuid::Version::Random)
                    || device.get_variant() != uuid::Variant::RFC4122
                {
                    return Err(MLSError::invalid_input("device_id must be a UUIDv4"));
                }
                config.device_id = device.hyphenated().to_string();
            }
            let normalized_did = normalize_account_did(&config.account_did)?;
            let account_did_hash = account_did_hash_hex(&normalized_did)?;
            let storage_root_path = PathBuf::from(&config.storage_root);
            let wipe_report = wipe_pre_cutover_local_artifacts(&storage_root_path)?;
            let db_path = account_db_path(&storage_root_path, &normalized_did)?;

            let raw_key = Zeroizing::new(keystore.load_or_create_db_key(account_did_hash.clone())?);
            let db_key_32: Zeroizing<[u8; 32]> =
                Zeroizing::new(<[u8; 32]>::try_from(raw_key.as_slice()).map_err(|_| {
                    MLSError::invalid_input(
                        "PlatformKeyStore::load_or_create_db_key must return exactly 32 bytes",
                    )
                })?);

            let db = Arc::new(MlsAccountDb::open_native(&db_path, &db_key_32, open_mode)?);
            db.write_tx(|tx| {
                super::live_sync::live_integrity::migrate_opening_deletions(tx, hooks.now_ms())
            })?;
            let keychain_bridge: Arc<dyn crate::keychain::SyncKeychainAccess> =
                Arc::new(ClientKeychainBridge {
                    keystore: Arc::clone(&keystore),
                });
            db.set_sync_keychain(keychain_bridge);
            #[cfg(feature = "sim")]
            let sim_reopened = db.read_tx(|tx| Ok(tx.get_account_meta("owner_did")?.is_some()))?;

            let cached_group_titles = Arc::new(Mutex::new(std::collections::HashMap::new()));
            let cached_groups = Arc::new(Mutex::new(std::collections::HashMap::new()));
            let cached_group_rosters = Arc::new(Mutex::new(std::collections::HashMap::new()));
            let cached_enrolled_signer = Arc::new(Mutex::new(None));
            #[cfg(feature = "labyrinth")]
            let cached_native_session = Arc::new(super::caches::NativeSessionCache::new());
            let cached_pds_device_keys = Arc::new(Mutex::new(std::collections::HashMap::new()));
            #[cfg(feature = "labyrinth")]
            let space_auth_cache = Arc::new(NativeSpaceAuthCache::default());
            let verified_device_directories =
                Arc::new(super::caches::VerifiedDirectoryCache::new());
            {
                // Hold `Weak` references in the DB eviction hook so `db` -> hook ->
                // `cached_native_session` -> `NativeArchiveGateway`/`NativeArchiveVault` -> `db`
                // cannot form a reference cycle that leaks `MlsAccountDb` and SQLCipher heap.
                let titles_ref = Arc::downgrade(&cached_group_titles);
                let groups_ref = Arc::downgrade(&cached_groups);
                let rosters_ref = Arc::downgrade(&cached_group_rosters);
                let signer_ref = Arc::downgrade(&cached_enrolled_signer);
                #[cfg(feature = "labyrinth")]
                let native_session_ref = Arc::downgrade(&cached_native_session);
                let pds_keys_ref = Arc::downgrade(&cached_pds_device_keys);
                #[cfg(feature = "labyrinth")]
                let space_auth_ref = Arc::downgrade(&space_auth_cache);
                let directories_ref = Arc::downgrade(&verified_device_directories);
                db.register_cache_eviction_hook(Arc::new(move || {
                    if let Some(titles_ref) = titles_ref.upgrade() {
                        if let Ok(mut guard) = titles_ref.lock() {
                            guard.clear();
                        }
                    }
                    if let Some(groups_ref) = groups_ref.upgrade() {
                        if let Ok(mut guard) = groups_ref.lock() {
                            guard.clear();
                        }
                    }
                    if let Some(rosters_ref) = rosters_ref.upgrade() {
                        if let Ok(mut guard) = rosters_ref.lock() {
                            guard.clear();
                        }
                    }
                    if let Some(signer_ref) = signer_ref.upgrade() {
                        if let Ok(mut guard) = signer_ref.lock() {
                            *guard = None;
                        }
                    }
                    #[cfg(feature = "labyrinth")]
                    if let Some(native_session_ref) = native_session_ref.upgrade() {
                        native_session_ref.evict_from_db_hook();
                    }
                    if let Some(pds_keys_ref) = pds_keys_ref.upgrade() {
                        if let Ok(mut guard) = pds_keys_ref.lock() {
                            guard.clear();
                        }
                    }
                    #[cfg(feature = "labyrinth")]
                    if let Some(space_auth_ref) = space_auth_ref.upgrade() {
                        space_auth_ref.clear();
                    }
                    if let Some(directories_ref) = directories_ref.upgrade() {
                        directories_ref.clear();
                    }
                }));
            }

            // Initialize encrypted account_meta (`owner_did` lives inside the encrypted DB,
            // never in an unencrypted `accounts.json` per I8) and default D4 Labyrinth state.
            let mailbox_uri = personal_mailbox_space_uri(&normalized_did);
            let now_ms = hooks.now_ms();
            db.write_tx(|tx| {
                tx.put_account_meta("owner_did", &normalized_did, now_ms)?;
                tx.put_account_meta("device_id", &config.device_id, now_ms)?;
                tx.put_account_meta("home_ds_did", &config.home_ds_did, now_ms)?;
                if tx.get_labyrinth_state("status_json")?.is_none() {
                    let initial = LabyrinthBackupStatus {
                        backup_enabled: true,
                        archive_established: false,
                        mailbox_space_uri: mailbox_uri.clone(),
                        has_recovery_code: false,
                        has_passkey_prf: false,
                        recovery_needs_attention: false,
                        recovery_generation: 0,
                        epoch_seq: 1,
                        active_device_ids: vec![config.device_id.clone()],
                        recovery_method_stale: false,
                        rotation_exclusions: Vec::new(),
                        pending_directory_epoch: None,
                        directory_publication_stalled: false,
                        directory_publication_retry_count: 0,
                        directory_publication_error: None,
                    };
                    let bytes = serde_json::to_vec(&initial).map_err(|e| {
                        MLSError::Internal(format!("serialize initial LabyrinthBackupStatus: {e}"))
                    })?;
                    tx.put_labyrinth_state("status_json", &bytes, now_ms)?;
                }
                Ok(())
            })?;

            let client = Arc::new(Self {
                config,
                normalized_did,
                account_did_hash,
                db_path,
                db,
                keystore,
                transport,
                observer,
                hooks,
                #[cfg(feature = "sim")]
                sim_reopened,
                cached_group_titles,
                cached_groups,
                cached_group_rosters,
                cached_enrolled_signer,
                #[cfg(feature = "labyrinth")]
                cached_native_session,
                cached_pds_device_keys,
                spaces_probe_cache: super::caches::SpacesProbeCache::new(),
                inventory_read_lock: Mutex::new(()),
                latest_inventory_session: Mutex::new(None),
                deferred_entries_lock: Mutex::new(()),
                kp_replenish_lock: Mutex::new(()),
                kp_replenish_epoch: AtomicU64::new(0),
                outbox_flush_lock: Mutex::new(()),
                conversation_send_locks: Mutex::new(std::collections::HashMap::new()),
                pending_otc_offer_digits: Mutex::new(None),
                #[cfg(feature = "labyrinth")]
                pending_otc_initiator: Mutex::new(None),
                #[cfg(feature = "labyrinth")]
                space_auth_cache,
                channel_era_shard_fault: Mutex::new(
                    super::channel_archive::ChannelEraShardFaultConfig::default(),
                ),
                verified_device_directories,
                reported_unrecognized_own_devices: Mutex::new(std::collections::BTreeSet::new()),
                handled_welcomes: Mutex::new(std::collections::BTreeSet::new()),
                emit_partridge_leaf_ext: AtomicBool::new(true),
                session_member_did: Mutex::new(None),
                wipe_report,
                #[cfg(any(test, feature = "test-utils", feature = "sim"))]
                offline_archive_for_test,
            });
            Ok(client)
        }

        fn notify(&self, event: PlatformChangeEvent) {
            if let Some(ref obs) = self.observer {
                obs.on_change(event);
            }
        }

        pub(crate) fn notify_change(&self, event: PlatformChangeEvent) {
            self.notify(event);
        }

        pub(super) fn conversation_send_lock(
            &self,
            conversation_id: &str,
        ) -> Result<Arc<Mutex<()>>, MLSError> {
            let mut locks = self
                .conversation_send_locks
                .lock()
                .map_err(|_| MLSError::lock_poisoned("CatbirdMlsClient.conversation_send_locks"))?;
            Ok(Arc::clone(
                locks
                    .entry(conversation_id.to_owned())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            ))
        }

        /// Configure or clear the optional read-only `catbird-firehose` witness endpoint
        /// (`GET /witness/v1/actor?did=...`, `P0 S4`).
        pub fn set_witness_endpoint(&self, endpoint: Option<String>) -> Result<(), MLSError> {
            if self.is_handle_closed() {
                return Err(MLSError::ContextClosed);
            }
            let now_ms = self.hooks.now_ms();
            match endpoint {
                Some(raw) if !raw.trim().is_empty() => {
                    let normalized = super::witness::validate_witness_endpoint(&raw)?;
                    self.db.write_tx(|tx| {
                        tx.put_account_meta(
                            super::witness::WITNESS_ENDPOINT_META_KEY,
                            &normalized,
                            now_ms,
                        )
                    })
                }
                _ => self.db.write_tx(|tx| {
                    tx.delete_account_meta(super::witness::WITNESS_ENDPOINT_META_KEY)
                }),
            }
        }

        /// Best-effort read-only witness cross-check for `did` against its verified PDS device
        /// map. Returns `WitnessCrossCheckReport::default()` (`witness_available = false`) if no
        /// witness endpoint is configured or the witness is unreachable.
        pub fn cross_check_witness_for_did(
            &self,
            did: &str,
            pds_devices: &std::collections::BTreeMap<String, Vec<u8>>,
        ) -> Result<super::witness::WitnessCrossCheckReport, MLSError> {
            let endpoint = self
                .db
                .read_tx(|tx| tx.get_account_meta(super::witness::WITNESS_ENDPOINT_META_KEY))?;
            let Some(endpoint) = endpoint.filter(|s| !s.trim().is_empty()) else {
                return Ok(super::witness::WitnessCrossCheckReport::default());
            };
            let Some(snapshot) = super::witness::query_witness_actor_best_effort(
                &endpoint,
                did,
                self.transport.as_ref(),
            ) else {
                return Ok(super::witness::WitnessCrossCheckReport::default());
            };
            let report =
                super::witness::cross_check_devices_against_witness(did, pds_devices, &snapshot);
            if let Some(witness_floor) =
                super::partridge_leaf_ext::max_witness_epoch_floor(&snapshot)
            {
                let _ = self.db.write_tx(|tx| {
                    super::partridge_leaf_ext::persist_partridge_witness_epoch_floor_monotonic(
                        tx,
                        did,
                        witness_floor,
                        self.hooks.now_ms(),
                    )?;
                    Ok(())
                });
            }
            if report.anomalies_detected {
                if let Ok(summary_json) = serde_json::to_string(&report) {
                    let _ = self.db.write_tx(|tx| {
                        tx.put_account_meta(
                            &super::witness::witness_anomaly_meta_key(did),
                            &summary_json,
                            self.hooks.now_ms(),
                        )
                    });
                }
            }
            Ok(report)
        }

        /// Toggle emission of the `0xFF02` `partridge_epoch_floor` MLS `LeafNode` extension
        /// (`Workstream D §1a`). Defaults to `true` (emitted whenever a local Partridge snapshot
        /// exists); set to `false` when talking to pre-`0xFF02` delivery services.
        pub fn set_partridge_leaf_ext_emission(&self, enabled: bool) {
            self.emit_partridge_leaf_ext
                .store(enabled, Ordering::Release);
        }

        /// Whether `0xFF02` `partridge_epoch_floor` `LeafNode` extension emission is enabled.
        pub fn partridge_leaf_ext_emission_enabled(&self) -> bool {
            self.emit_partridge_leaf_ext.load(Ordering::Acquire)
        }

        pub(crate) fn own_partridge_leaf_ext_for_emission(
            &self,
            tx: &crate::storage::SqlReadTx<'_>,
        ) -> Result<Option<super::partridge_leaf_ext::PartridgeEpochFloorExt>, MLSError> {
            if !self.partridge_leaf_ext_emission_enabled() {
                return Ok(None);
            }
            super::partridge_leaf_ext::load_partridge_leaf_ext_snapshot(tx, &self.normalized_did)
        }

        pub(crate) fn own_partridge_leaf_node_parameters(
            &self,
            tx: &crate::storage::SqlReadTx<'_>,
        ) -> Result<(LeafNodeParameters, Option<u64>), MLSError> {
            let ext = self.own_partridge_leaf_ext_for_emission(tx)?;
            let floor = ext.as_ref().map(|e| e.epoch_floor);
            let params =
                super::partridge_leaf_ext::leaf_node_parameters_for_partridge(ext.as_ref())?;
            Ok((params, floor))
        }

        /// Read this account's currently persisted `0xFF02` [`PartridgeEpochFloorExt`] snapshot.
        pub fn own_partridge_epoch_floor_ext(
            &self,
        ) -> Result<Option<super::partridge_leaf_ext::PartridgeEpochFloorExt>, MLSError> {
            self.db.read_tx(|tx| {
                super::partridge_leaf_ext::load_partridge_leaf_ext_snapshot(
                    tx,
                    &self.normalized_did,
                )
            })
        }

        /// Persist this account's monotonic `0xFF02` [`PartridgeEpochFloorExt`] snapshot in
        /// `account_meta` (`partridge_genesis_id:{did}` + `partridge_leaf_ext_snapshot:{did}`).
        ///
        /// If `ext.epoch_floor` strictly advances over the prior snapshot, marks every active
        /// local MLS conversation with `partridge_leaf_refresh_needed:{cid}` and returns the
        /// number of conversations marked.
        pub fn set_own_partridge_epoch_floor_ext(
            &self,
            ext: &super::partridge_leaf_ext::PartridgeEpochFloorExt,
        ) -> Result<usize, MLSError> {
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                let bumped = super::partridge_leaf_ext::persist_own_partridge_epoch_floor_ext_tx(
                    tx,
                    &self.normalized_did,
                    ext,
                    now_ms,
                )?;
                if bumped {
                    super::partridge_leaf_ext::mark_active_conversations_for_leaf_refresh_tx(
                        tx,
                        ext.epoch_floor,
                        now_ms,
                    )
                } else {
                    Ok(0)
                }
            })
        }

        /// Mark every active (non-retired, non-closed) local MLS conversation as needing a
        /// lightweight `self_update` LeafNode refresh at `epoch_floor`.
        pub fn mark_active_conversations_for_partridge_leaf_refresh(
            &self,
            epoch_floor: u64,
        ) -> Result<usize, MLSError> {
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                super::partridge_leaf_ext::mark_active_conversations_for_leaf_refresh_tx(
                    tx,
                    epoch_floor,
                    now_ms,
                )
            })
        }

        /// List active conversation IDs currently marked with `partridge_leaf_refresh_needed:{cid}`.
        pub fn pending_partridge_leaf_refresh_conversations(
            &self,
        ) -> Result<Vec<String>, MLSError> {
            self.db.read_tx(|tx| {
                let convos = tx.list_conversations(None, 10_000)?;
                let mut out = Vec::new();
                for convo in convos {
                    let key = super::partridge_leaf_ext::partridge_leaf_refresh_needed_key(
                        &convo.conversation_id,
                    );
                    if tx.get_account_meta(&key)?.is_some() {
                        out.push(convo.conversation_id);
                    }
                }
                Ok(out)
            })
        }

        /// Extract `peer_did`'s highest verified `0xFF02` `PartridgeEpochFloorExt` from the active
        /// MLS group of `conversation_id`, failing closed on malformed or conflicting leaves.
        pub fn extract_peer_mls_tree_epoch_floor_for_conversation(
            &self,
            conversation_id: &str,
            peer_did: &str,
        ) -> Result<Option<super::partridge_leaf_ext::PartridgeEpochFloorExt>, MLSError> {
            self.db.read_tx(|tx| {
                let Some(convo) = tx.get_conversation(conversation_id)? else {
                    return Ok(None);
                };
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                let Some(group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                else {
                    return Ok(None);
                };
                super::partridge_leaf_ext::extract_peer_mls_tree_epoch_floor(&group, peer_did)
            })
        }

        /// Extract `peer_did`'s highest verified `0xFF02` `PartridgeEpochFloorExt` merged across
        /// all active (non-retired, non-closed) local MLS groups, failing closed on malformed or
        /// conflicting leaves.
        pub fn extract_peer_mls_tree_epoch_floor_across_groups(
            &self,
            peer_did: &str,
        ) -> Result<Option<super::partridge_leaf_ext::PartridgeEpochFloorExt>, MLSError> {
            self.db.read_tx(|tx| {
                Self::extract_peer_mls_tree_epoch_floor_across_groups_shared(
                    &self.cached_group_rosters,
                    &self.hooks,
                    tx,
                    peer_did,
                )
            })
        }

        pub(crate) fn cache_title_if_present(&self, conversation_id: &str, title: &Option<String>) {
            if let Some(ref t) = title {
                if let Ok(mut guard) = self.cached_group_titles.lock() {
                    guard.insert(conversation_id.to_string(), t.clone());
                }
            }
        }

        pub(crate) fn parse_or_cache_enrolled_signer(
            &self,
            signer_json: &str,
        ) -> Result<Arc<SignatureKeyPair>, MLSError> {
            if let Ok(guard) = self.cached_enrolled_signer.lock() {
                if let Some((ref cached_raw, ref cached_kp)) = *guard {
                    if cached_raw == signer_json {
                        return Ok(Arc::clone(cached_kp));
                    }
                }
            }
            let kp: SignatureKeyPair = serde_json::from_str(signer_json)
                .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?;
            let arc_kp = Arc::new(kp);
            if let Ok(mut guard) = self.cached_enrolled_signer.lock() {
                *guard = Some((signer_json.to_owned(), Arc::clone(&arc_kp)));
            }
            Ok(arc_kp)
        }

        /// Execute a send or receive operation against the hot in-memory `MlsGroup` after
        /// `write_tx` checked `I7`. Any error evicts `group_id` so rolled-back SQLite ratchet
        /// mutations never leave stale in-memory state.
        pub(crate) fn with_cached_group<R>(
            &self,
            group_id: &[u8],
            load: impl FnOnce() -> Result<Option<MlsGroup>, MLSError>,
            operation: impl FnOnce(&mut MlsGroup) -> Result<R, MLSError>,
        ) -> Result<Option<R>, MLSError> {
            let mut groups = self
                .cached_groups
                .lock()
                .map_err(|_| MLSError::lock_poisoned("CatbirdMlsClient.cached_groups"))?;
            if !groups.contains_key(group_id) {
                let Some(group) = load()? else {
                    return Ok(None);
                };
                groups.insert(group_id.to_vec(), group);
            }
            let res = operation(groups.get_mut(group_id).expect("group just loaded"));
            if res.is_err() {
                groups.remove(group_id);
            }
            res.map(Some)
        }

        pub(crate) fn with_cached_sender_group<R>(
            &self,
            group_id: &[u8],
            load: impl FnOnce() -> Result<Option<MlsGroup>, MLSError>,
            operation: impl FnOnce(&mut MlsGroup) -> Result<R, MLSError>,
        ) -> Result<Option<R>, MLSError> {
            self.with_cached_group(group_id, load, operation)
        }

        pub(crate) fn evict_cached_group(&self, group_id: &[u8]) {
            if let Ok(mut groups) = self.cached_groups.lock() {
                groups.remove(group_id);
            }
            if let Ok(mut rosters) = self.cached_group_rosters.lock() {
                rosters.retain(|(gid, _), _| gid.as_slice() != group_id);
            }
        }

        /// Own writes do not advance SQLite `data_version`; accepted control operations
        /// invalidate cached group state whenever MLS group epochs/rosters mutate.
        pub(crate) fn clear_cached_groups(&self) {
            if let Ok(mut groups) = self.cached_groups.lock() {
                groups.clear();
            }
            if let Ok(mut rosters) = self.cached_group_rosters.lock() {
                rosters.clear();
            }
        }

        /// Load `(is_active, active_dids, leaves)` for `(group_id, epoch)` inside an active
        /// SQLite snapshot (`tx`), validating `SCOPE_GROUP_STATE` via a single cached PK probe
        /// and serving the parsed X-Wing `TreeSync` roster from memory on cache hit.
        pub(crate) fn load_cached_group_roster(
            &self,
            tx: &crate::storage::SqlReadTx<'_>,
            group_id: &[u8],
            epoch: i64,
        ) -> Result<Option<CachedGroupRoster>, MLSError> {
            Self::load_cached_group_roster_shared(
                &self.cached_group_rosters,
                &self.hooks,
                tx,
                group_id,
                epoch,
            )
        }

        pub(crate) fn load_cached_group_roster_shared(
            cached_group_rosters: &Mutex<
                std::collections::HashMap<(Vec<u8>, i64), CachedGroupRoster>,
            >,
            hooks: &crate::sim_hooks::SimClientHooks,
            tx: &crate::storage::SqlReadTx<'_>,
            group_id: &[u8],
            epoch: i64,
        ) -> Result<Option<CachedGroupRoster>, MLSError> {
            let mls_gid = openmls::group::GroupId::from_slice(group_id);
            let gid_key = serde_json::to_vec(&mls_gid)
                .map_err(|e| MLSError::Internal(format!("serialize group_id key: {e}")))?;
            let Some(state_bytes) = crate::storage::KvBackend::kv_get(
                &crate::storage::RusqliteKvBackend(tx.conn()),
                openmls_traits::storage::CURRENT_VERSION,
                crate::storage::SCOPE_GROUP_STATE,
                &gid_key,
            )
            .map_err(|e| MLSError::Internal(format!("probe group_state: {e}")))?
            else {
                return Ok(None);
            };

            let cache_key = (group_id.to_vec(), epoch);
            if let Ok(guard) = cached_group_rosters.lock() {
                if let Some(existing) = guard.get(&cache_key) {
                    if existing.group_state_bytes == state_bytes {
                        return Ok(Some(existing.clone()));
                    }
                }
            }

            #[cfg(test)]
            TEST_ROSTER_COLD_LOADS.with(|c| c.set(c.get().saturating_add(1)));

            let storage =
                crate::storage::OpenMlsKvStorage::new(crate::storage::RusqliteKvBackend(tx.conn()));
            let provider = hooks.openmls_provider(storage);
            let Some(group) = MlsGroup::load(provider.storage(), &mls_gid)
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            else {
                return Ok(None);
            };
            let is_active = group.is_active();
            let mut active_set = std::collections::BTreeSet::new();
            let mut leaves = Vec::new();
            let mut partridge_epoch_floors: std::collections::BTreeMap<
                String,
                Result<Vec<super::partridge_leaf_ext::PartridgeEpochFloorExt>, String>,
            > = std::collections::BTreeMap::new();
            for member in group.members() {
                let (did, device) = crate::push::root_did_from_credential_bytes(
                    member.credential.serialized_content(),
                )?;
                if let Some(leaf) = group.public_group().leaf(member.index) {
                    match super::partridge_leaf_ext::extract_leaf_partridge_epoch_floor(leaf) {
                        Ok(Some(ext)) => {
                            let entry = partridge_epoch_floors
                                .entry(did.clone())
                                .or_insert_with(|| Ok(Vec::new()));
                            if let Ok(list) = entry {
                                list.push(ext);
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            let msg = match err {
                                MLSError::InvalidState(msg) => msg,
                                other => other.to_string(),
                            };
                            partridge_epoch_floors.insert(did.clone(), Err(msg));
                        }
                    }
                }
                active_set.insert(did.clone());
                leaves.push((did, device, member.signature_key));
            }
            let roster = CachedGroupRoster {
                group_state_bytes: state_bytes,
                is_active,
                active_dids: active_set.into_iter().collect(),
                leaves,
                partridge_epoch_floors,
            };
            if group.epoch().as_u64() as i64 == epoch {
                if let Ok(mut guard) = cached_group_rosters.lock() {
                    guard.insert(cache_key, roster.clone());
                }
            }
            Ok(Some(roster))
        }

        /// Extract `peer_did`'s highest verified `0xFF02` `PartridgeEpochFloorExt` merged across
        /// all active (non-retired, non-closed) local MLS groups using `cached_group_rosters`
        /// validated against `SCOPE_GROUP_STATE` inside `tx`.
        pub(crate) fn extract_peer_mls_tree_epoch_floor_across_groups_shared(
            cached_group_rosters: &Mutex<
                std::collections::HashMap<(Vec<u8>, i64), CachedGroupRoster>,
            >,
            hooks: &crate::sim_hooks::SimClientHooks,
            tx: &crate::storage::SqlReadTx<'_>,
            peer_did: &str,
        ) -> Result<Option<super::partridge_leaf_ext::PartridgeEpochFloorExt>, MLSError> {
            let target_root =
                crate::orchestrator::credential_binding::credential_root_did(peer_did);
            let convos = tx.list_conversations(None, 10_000)?;
            let mut entries = Vec::new();
            for convo in convos {
                let cid = &convo.conversation_id;
                // Partridge v2 `channel` conversations never gate on `0xFF02` (`Spec §7.2`).
                if tx
                    .get_account_meta(&format!("conversation_kind:{cid}"))?
                    .as_deref()
                    == Some("channel")
                {
                    continue;
                }
                if tx
                    .get_account_meta(&format!("retired_conversation:{cid}"))?
                    .is_some()
                    || tx
                        .get_account_meta(&format!("conversation_closed:{cid}"))?
                        .is_some()
                {
                    continue;
                }
                let Ok(Some(roster)) = Self::load_cached_group_roster_shared(
                    cached_group_rosters,
                    hooks,
                    tx,
                    &convo.group_id,
                    convo.epoch,
                ) else {
                    continue;
                };
                if let Some(peer_floors) = roster.partridge_epoch_floors.get(target_root) {
                    match peer_floors {
                        Ok(exts) => entries.extend(exts.iter().copied()),
                        Err(msg) => return Err(MLSError::InvalidState(msg.clone())),
                    }
                }
            }
            super::partridge_leaf_ext::merge_peer_partridge_epoch_floors(target_root, entries)
        }

        pub fn account_did(&self) -> &str {
            &self.normalized_did
        }

        pub fn account_did_hash(&self) -> &str {
            &self.account_did_hash
        }

        pub fn db_path(&self) -> &std::path::Path {
            &self.db_path
        }

        pub fn db(&self) -> &Arc<MlsAccountDb> {
            &self.db
        }

        #[doc(hidden)]
        pub fn transport_handle(&self) -> &Arc<dyn PlatformTransport> {
            &self.transport
        }

        /// Forget every reused PDS device directory, as if the reuse window had passed, so
        /// the next `I4` read proves each account afresh. For tests of that fresh read.
        #[doc(hidden)]
        pub fn expire_verified_device_directories(&self) {
            self.verified_device_directories.clear();
        }

        #[cfg(feature = "labyrinth")]
        #[doc(hidden)]
        pub fn has_parked_native_session(&self) -> bool {
            self.cached_native_session.has_parked_session()
        }

        #[cfg(feature = "labyrinth")]
        #[doc(hidden)]
        pub fn has_native_epoch_sync_mark(&self) -> bool {
            self.cached_native_session.has_epoch_sync_mark()
        }

        pub fn sim_hooks(&self) -> &crate::sim_hooks::SimClientHooks {
            &self.hooks
        }

        /// Returns `true` when this client's SQLite connection is currently inside any transaction
        /// (`!conn.is_autocommit()`), using safe `rusqlite::Connection::is_autocommit()`.
        pub fn is_in_transaction(&self) -> bool {
            self.db.is_in_transaction()
        }

        /// Returns `true` when this client's SQLite connection is inside a `BEGIN IMMEDIATE` write transaction (`I6`).
        pub fn is_in_write_transaction(&self) -> bool {
            self.db.is_in_write_transaction()
        }

        /// Obtain a cloneable [`crate::sim_hooks::TxAutocommitProbe`] bound to this client's database (`I6`).
        pub fn autocommit_probe(&self) -> crate::sim_hooks::TxAutocommitProbe {
            self.db.autocommit_probe()
        }

        pub fn pre_cutover_wipe_report(&self) -> &PreCutoverWipeReport {
            &self.wipe_report
        }

        /// Check `I15` Spaces capability on the user's PDS and granted OAuth scopes.
        pub fn check_spaces_eligibility(
            &self,
            granted_oauth_scopes: &[String],
        ) -> Result<SpacesEligibilityStatus, MLSError> {
            let pds_supports_spaces = self.pds_supports_spaces_cached()?;
            let status = super::spaces_gate::evaluate_spaces_with_probe(
                &self.normalized_did,
                &self.config.pds_endpoint,
                granted_oauth_scopes,
                pds_supports_spaces,
            );
            self.notify(PlatformChangeEvent::SpacesEligibilityChanged {
                eligible: status.eligible,
            });
            Ok(status)
        }

        /// The PDS Spaces capability probe, served from `spaces_probe_cache` inside its TTL.
        /// Launch checks eligibility several times in a row (coordinator open, MLS init,
        /// `enroll_device`); only the first pays the `getSpace` round trip. A transport error is
        /// never cached, and neither is a "no Spaces" answer.
        fn pds_supports_spaces_cached(&self) -> Result<bool, MLSError> {
            let endpoint = super::spaces_gate::validated_pds_endpoint(&self.config.pds_endpoint)?;
            self.spaces_probe_cache.get_or_probe(
                &endpoint,
                SPACES_PROBE_POSITIVE_TTL_MS,
                || self.hooks.now_ms(),
                |ep| super::spaces_gate::probe_pds_supports_spaces(ep, self.transport.as_ref()),
            )
        }

        #[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
        /// Forget the cached PDS Spaces probe so the next eligibility check asks the PDS again.
        pub(crate) fn clear_spaces_probe_cache(&self) {
            self.spaces_probe_cache.clear();
        }

        /// Enroll this device (`I15` Spaces gate + `I16` `X-Wing` KeyPackages + `D4` Labyrinth default-on + live `mls-ds` & PDS publication).
        ///
        /// Idempotent: an enrolled device keeps its signer. Its MLS leaves, the Labyrinth archive
        /// session (transport key) and the `mls-ds` device row are bound to it, and `mls-ds` has no
        /// key rotation: a new signing key is a new device ID.
        pub fn enroll_device(
            &self,
            granted_oauth_scopes: &[String],
        ) -> Result<EnrollmentReceipt, MLSError> {
            // Keep the native Rust API compatible, but reserve the legacy marker
            // for a decision made by our own enrollment checks.
            self.enroll_device_checked(granted_oauth_scopes)
                .map_err(|err| match err {
                    MLSError::EnrollmentDeviceIdentityMismatch => {
                        MLSError::InvalidState("EnrollmentDeviceIdentityMismatch".into())
                    }
                    MLSError::InvalidState(code) if code == "EnrollmentDeviceIdentityMismatch" => {
                        MLSError::Internal("Unverified device enrollment refusal".into())
                    }
                    other => other,
                })
        }

        /// Keep local identity checks distinct from untrusted protocol error strings.
        pub(crate) fn enroll_device_checked(
            &self,
            granted_oauth_scopes: &[String],
        ) -> Result<EnrollmentReceipt, MLSError> {
            // Review Focus #3 (`Spec §3.2`, `§9.2`): Atmosphere Group DIDs and group sessions
            // MUST NEVER enroll in MLS or publish `blue.catbird.chat.device` records.
            let session_ctx = crate::workspaces::SessionIdentityContext {
                session_did: self.normalized_did.clone(),
                approving_member_did: self.approving_member_did(),
            };
            let _ = crate::workspaces::require_personal_mls_identity(&session_ctx)?;
            let ws_transport = crate::workspaces::WorkspaceHostTransport::new(
                Arc::clone(&self.transport),
                self.normalized_did.clone(),
                self.pds_base(),
            );
            let _ = crate::workspaces::guard_against_group_did_mls_enrollment(
                &ws_transport,
                &session_ctx,
                None,
            )?;

            let eligibility = self.check_spaces_eligibility(granted_oauth_scopes)?;
            if !eligibility.eligible {
                return Err(MLSError::insufficient_permissions(eligibility.user_message));
            }
            // Enrollment writes this device's PDS record; no cached directory may hide it.
            let _directory_change = self.own_device_directory_change();

            let now_secs = self.hooks.now_secs();
            let now_ms = self.hooks.now_ms();
            let direct_not_after = now_secs + DIRECT_REQUEST_KP_MIN_LIFETIME_SECS + 3600;
            validate_direct_request_key_package_lifetime(now_secs, direct_not_after)?;
            let recovery_not_after = now_secs + RECOVERY_KP_MAX_LIFETIME_SECS;

            let scoped_identity = format!("{}#{}", self.normalized_did, self.config.device_id);
            let mailbox_space_uri = personal_mailbox_space_uri(&self.normalized_did);
            let keychain_key = format!("mls-signer:{}", self.account_did_hash);
            let prior_keychain_signer =
                self.keystore.load_signature_keypair(keychain_key.clone())?;

            let (signer, signer_bytes, direct_kp_bytes, recovery_kp_bytes) =
                self.db.write_tx(|tx| {
                    if tx
                        .get_account_meta("scoped_identity")?
                        .is_some_and(|identity| identity != scoped_identity)
                    {
                        return Err(MLSError::EnrollmentDeviceIdentityMismatch);
                    }
                    let signer = match tx.get_account_meta("enrolled_signer_json")? {
                        Some(raw) => serde_json::from_str::<SignatureKeyPair>(&raw)
                            .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?,
                        None => self
                            .hooks
                            .signature_keypair(CIPHERSUITE.signature_algorithm())?,
                    };
                    let signer_bytes = serde_json::to_vec(&signer)
                        .map_err(|e| MLSError::Internal(format!("serialize signer: {e}")))?;
                    let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                    let provider = self.hooks.openmls_provider(storage);
                    signer.store(provider.storage()).map_err(|e| {
                        MLSError::Internal(format!("store signer in openmls_kv: {e:?}"))
                    })?;

                    let cred = BasicCredential::new(scoped_identity.clone().into_bytes());
                    let cred_with_key = CredentialWithKey {
                        credential: cred.into(),
                        signature_key: signer.public().into(),
                    };

                    let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
                    let direct_kp =
                        super::partridge_leaf_ext::apply_partridge_leaf_ext_to_kp_builder(
                            KeyPackage::builder().key_package_lifetime(Lifetime::init(
                                now_secs.saturating_sub(60),
                                direct_not_after,
                            )),
                            own_partridge_ext.as_ref(),
                        )?
                        .build(CIPHERSUITE, &provider, &signer, cred_with_key.clone())
                        .map_err(|e| {
                            MLSError::Cryptography(format!("build C33 KeyPackage: {e:?}"))
                        })?;

                    let recovery_kp =
                        super::partridge_leaf_ext::apply_partridge_leaf_ext_to_kp_builder(
                            KeyPackage::builder().key_package_lifetime(Lifetime::init(
                                now_secs.saturating_sub(60),
                                recovery_not_after,
                            )),
                            own_partridge_ext.as_ref(),
                        )?
                        .build(CIPHERSUITE, &provider, &signer, cred_with_key)
                        .map_err(|e| {
                            MLSError::Cryptography(format!("build recovery KeyPackage: {e:?}"))
                        })?;

                    let direct_bytes = direct_kp
                        .key_package()
                        .tls_serialize_detached()
                        .map_err(|e| MLSError::Internal(format!("serialize C33 kp: {e:?}")))?;
                    let recovery_bytes = recovery_kp
                        .key_package()
                        .tls_serialize_detached()
                        .map_err(|e| MLSError::Internal(format!("serialize recovery kp: {e:?}")))?;

                    tx.put_account_meta("scoped_identity", &scoped_identity, now_ms)?;
                    tx.put_account_meta(
                        "enrolled_signer_json",
                        &String::from_utf8_lossy(&signer_bytes),
                        now_ms,
                    )?;
                    let own_auth = vec![AuthorizedPeerDeviceKey {
                        did: self.normalized_did.clone(),
                        device_id: self.config.device_id.clone(),
                        signature_public_key: signer.public().to_vec(),
                    }];
                    tx.put_account_meta(
                        &format!("authorized_device_keys:{}", self.normalized_did),
                        &serde_json::to_string(&own_auth)
                            .map_err(|e| MLSError::Internal(e.to_string()))?,
                        now_ms,
                    )?;

                    Ok((signer, signer_bytes, direct_bytes, recovery_bytes))
                })?;
            let pub_key = signer.public().to_vec();

            // Strictly outside `write_tx` (`I6`): publish PDS `blue.catbird.chat.device` +
            // `enrollDevice` + `publishDirectRequestKeys` + `replenishKeyPackages` when using a
            // canonical UUIDv4 device ID. Defer writing `mls-signer:<didHash>` to Keychain until
            // live enrollment succeeds so a `DeviceAlreadyExists` + auth mismatch never poisons
            // local SQLite or overwrites an existing Keychain signer.
            if let Some(canonical_dev_id) = self.canonical_uuid_v4_device_id() {
                if let Err(err) = self.enroll_device_live(&canonical_dev_id, &pub_key) {
                    if let Some(prior) = prior_keychain_signer {
                        let current = self
                            .keystore
                            .load_signature_keypair(keychain_key.clone())
                            .ok()
                            .flatten();
                        if current.as_ref() != Some(&prior) {
                            let _ = self.keystore.store_signature_keypair(keychain_key, prior);
                        }
                    }
                    return Err(err);
                }
                self.keystore
                    .store_signature_keypair(keychain_key, signer_bytes)?;
            } else {
                self.keystore
                    .store_signature_keypair(keychain_key, signer_bytes)?;
            }

            self.notify(PlatformChangeEvent::LabyrinthStatusChanged { epoch_seq: 1 });

            Ok(EnrollmentReceipt {
                account_did: self.normalized_did.clone(),
                account_did_hash: self.account_did_hash.clone(),
                device_id: self.config.device_id.clone(),
                signature_public_key: pub_key,
                direct_request_kp_bytes: direct_kp_bytes,
                recovery_kp_bytes,
                mailbox_space_uri,
                labyrinth_backup_enabled: true,
            })
        }

        /// Suspend admissions, run non-blocking `PRAGMA wal_checkpoint(PASSIVE)`, and close
        /// the SQLite connection completely (`Spec §5 I9` — prevents iOS `0xdead10cc`).
        pub fn prepare_for_background(&self) -> Result<BackgroundCheckpointReport, MLSError> {
            let _ = self.transport.disconnect_realtime_stream();
            let report = self.db.prepare_for_background()?;
            self.notify(PlatformChangeEvent::Backgrounded);
            Ok(report)
        }

        /// Reopen `<did_hash>.db` on foreground resume and trigger `I7` cache + `sync()` reconciliation.
        pub fn resume_from_background(&self) -> Result<(), MLSError> {
            self.db.resume_from_background()?;
            let _ = self.sync();
            self.notify(PlatformChangeEvent::Resumed);
            self.notify(PlatformChangeEvent::ConversationsUpdated);
            Ok(())
        }

        pub fn is_handle_closed(&self) -> bool {
            !self.db.is_open()
        }

        /// Handle `blue.catbird.mls.nseDidCommit` Darwin wakeup (`Spec §5 I11` + `I7`).
        pub fn handle_darwin_push_wakeup(&self) -> Result<(), MLSError> {
            if let Ok(mut guard) = self.cached_group_titles.lock() {
                guard.clear();
            }
            self.clear_cached_groups();
            let synced = self.sync();
            // The push extension may already have committed rows even when discovery is deferred.
            self.notify(PlatformChangeEvent::ConversationsUpdated);
            synced.map(|_| ())
        }

        /// Decrypts a push notification wake payload (`OpenMode::PushExtension` semantics)
        /// and immediately dispatches signed per-leaf `acknowledgeEntries` after local SQLite `COMMIT`.
        pub fn process_push_wake(
            &self,
            wake: crate::push::PushWakePayload,
        ) -> Result<crate::push::NotificationPreview, MLSError> {
            struct ClientPushKeystoreAdapter {
                keystore: Arc<dyn PlatformKeyStore>,
                has_live_session: bool,
            }
            impl crate::push::PushKeystore for ClientPushKeystoreAdapter {
                fn load_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
                    self.keystore.load_or_create_db_key(account_did_hash)
                }
                fn load_signature_keypair(
                    &self,
                    key_id: String,
                ) -> Result<Option<Vec<u8>>, MLSError> {
                    self.keystore.load_signature_keypair(key_id)
                }
                fn load_cached_chat_dpop_token(
                    &self,
                    account_did_hash: String,
                ) -> Result<Option<String>, MLSError> {
                    if let Some(tok) = self
                        .keystore
                        .load_cached_chat_dpop_token(account_did_hash)?
                    {
                        if !tok.trim().is_empty() {
                            return Ok(Some(tok));
                        }
                    }
                    if self.has_live_session {
                        Ok(Some("client-live-signed-session".to_string()))
                    } else {
                        Ok(None)
                    }
                }
            }

            struct PrefetchedPushTransport {
                bundle: crate::push::PushFetchBundle,
            }
            impl crate::push::PushFetchTransport for PrefetchedPushTransport {
                fn fetch_missing_entries(
                    &self,
                    _query: String,
                    _headers: Vec<crate::client::PlatformHttpHeader>,
                    _chat_dpop_token: String,
                ) -> Result<crate::push::PushFetchBundle, MLSError> {
                    Ok(self.bundle.clone())
                }
                fn get_authorized_device_keys(
                    &self,
                    _did: String,
                    _chat_dpop_token: Option<String>,
                ) -> Result<Vec<crate::push::AuthorizedPeerDeviceKey>, MLSError> {
                    // Directory refreshes are already in SQLite. A missing row here may be a
                    // newer foreground invalidation, so never replay a prefetched key.
                    Ok(Vec::new())
                }
            }

            let storage_root = PathBuf::from(&self.config.storage_root);
            let conv_id = wake.conversation_id.clone();

            let mut prefetched_transport: Option<Arc<dyn crate::push::PushFetchTransport>> = None;
            let hash_matches = wake.recipient_account_hash.is_empty()
                || wake
                    .recipient_account_hash
                    .eq_ignore_ascii_case(&self.account_did_hash);
            let inline_ok = wake
                .inline_ciphertext
                .as_ref()
                .is_none_or(|ct| crate::push::should_inline_push_ciphertext(ct));
            if hash_matches && inline_ok {
                if let (
                    Ok(Some((convo, pinned_seq_did))),
                    Some(canonical_dev_id),
                    Ok((signer, _)),
                ) = (
                    self.db.read_tx(|tx| {
                        let Some(convo) = tx.get_conversation(&conv_id)? else {
                            return Ok(None);
                        };
                        let seq_did = tx.effective_conversation_sequencer(
                            &conv_id,
                            convo.generation,
                            &convo.sequencer_did,
                        )?;
                        Ok(Some((convo, seq_did)))
                    }),
                    self.canonical_uuid_v4_device_id(),
                    self.load_enrolled_signer_and_auth_gen(),
                ) {
                    if super::did_resolution::fresh_cached_did_document(
                        &self.db,
                        &pinned_seq_did,
                        self.hooks.now_ms(),
                    )?
                    .is_none()
                    {
                        let _ = self.resolve_did_document(&pinned_seq_did);
                    }
                    let after_seq_str = convo.last_seq.to_string();
                    if let Ok(entries_val) = self.query_signed_chat_ds(
                        "blue.catbird.chat.getEntries",
                        &[
                            ("actorDeviceId", &canonical_dev_id),
                            ("afterSeq", &after_seq_str),
                            ("conversationId", &conv_id),
                            ("limit", "100"),
                        ],
                        &canonical_dev_id,
                        &signer,
                    ) {
                        let mut entries = Vec::new();
                        let mut sender_dids = std::collections::BTreeSet::new();
                        if let Some(arr) = entries_val.get("entries").and_then(|v| v.as_array()) {
                            const MAX_PUSH_PREFETCH_ENTRIES: usize = 100;
                            const MAX_PUSH_PREFETCH_ENTRY_BYTES: usize = 2 * 1024 * 1024;
                            const MAX_PUSH_PREFETCH_TOTAL_BYTES: usize = 4 * 1024 * 1024;
                            let mut total_bytes = 0usize;
                            let mut within_bounds = arr.len() <= MAX_PUSH_PREFETCH_ENTRIES;
                            for entry in arr {
                                if !within_bounds {
                                    break;
                                }
                                let signed_req = entry.get("signedRequest");
                                let body =
                                    signed_req.and_then(|sr| sr.get("body")).unwrap_or(entry);
                                let mls_bytes = body
                                    .pointer("/applicationMessage/bytes")
                                    .or_else(|| body.pointer("/commit/bytes"))
                                    .and_then(|b| super::chat_wire::json_bytes(b).ok())
                                    .unwrap_or_default();
                                let signed_request =
                                    signed_req.and_then(|sr| serde_json::to_vec(sr).ok());
                                let sequencer_receipt = entry
                                    .get("sequencerReceipt")
                                    .filter(|r| r.is_object())
                                    .and_then(|r| serde_json::to_vec(r).ok());
                                total_bytes = total_bytes
                                    .saturating_add(mls_bytes.len())
                                    .saturating_add(signed_request.as_ref().map_or(0, Vec::len))
                                    .saturating_add(sequencer_receipt.as_ref().map_or(0, Vec::len));
                                if mls_bytes.len() > MAX_PUSH_PREFETCH_ENTRY_BYTES
                                    || total_bytes > MAX_PUSH_PREFETCH_TOTAL_BYTES
                                {
                                    within_bounds = false;
                                    entries.clear();
                                    break;
                                }
                                let sender_did = body
                                    .get("actorDid")
                                    .or_else(|| entry.get("senderDid"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .to_string();
                                if !sender_did.is_empty() {
                                    sender_dids.insert(sender_did.clone());
                                }
                                entries.push(crate::push::FetchedPushEntry {
                                    entry_id: entry
                                        .get("entryId")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or_default()
                                        .to_string(),
                                    seq: entry
                                        .get("seq")
                                        .and_then(|v| v.as_i64())
                                        .unwrap_or_default(),
                                    epoch: body
                                        .pointer("/prior/epoch")
                                        .or_else(|| entry.get("epoch"))
                                        .and_then(|v| v.as_i64())
                                        .unwrap_or(convo.epoch),
                                    entry_kind: entry
                                        .get("$type")
                                        .or_else(|| entry.get("entryKind"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or_default()
                                        .to_string(),
                                    sender_did,
                                    mls_bytes,
                                    signed_request,
                                    sequencer_receipt,
                                });
                            }
                            if !within_bounds {
                                sender_dids.clear();
                                entries = (0..=MAX_PUSH_PREFETCH_ENTRIES)
                                    .map(|idx| crate::push::FetchedPushEntry {
                                        entry_id: String::new(),
                                        seq: convo.last_seq.saturating_add(idx as i64 + 1),
                                        epoch: convo.epoch,
                                        entry_kind: String::new(),
                                        sender_did: String::new(),
                                        mls_bytes: Vec::new(),
                                        signed_request: None,
                                        sequencer_receipt: None,
                                    })
                                    .collect();
                            }
                        }
                        for did in sender_dids {
                            let _ = self.fetch_and_cache_authorized_pds_device_keys(&did);
                        }
                        prefetched_transport = Some(Arc::new(PrefetchedPushTransport {
                            bundle: crate::push::PushFetchBundle {
                                entries,
                                metadata_snapshot: None,
                                authorized_device_keys: Vec::new(),
                            },
                        }));
                    }
                }
            }

            let push_ks: Arc<dyn crate::push::PushKeystore> = Arc::new(ClientPushKeystoreAdapter {
                keystore: self.keystore.clone(),
                has_live_session: prefetched_transport.is_some(),
            });
            let preview = crate::push::process_push_notification_with_hooks(
                &storage_root,
                &self.account_did_hash,
                push_ks,
                prefetched_transport,
                &wake,
                &self.hooks,
            )?;
            if let Ok(Some(group_id)) = self
                .db
                .read_tx(|tx| Ok(tx.get_conversation(&conv_id)?.map(|c| c.group_id)))
            {
                self.evict_cached_group(&group_id);
            } else {
                self.clear_cached_groups();
            }
            self.notify(PlatformChangeEvent::MessagesUpdated {
                conversation_id: conv_id,
            });
            Ok(preview)
        }

        /// Close `<did_hash>.db`, remove the account's SQLite files, and purge Keychain items.
        pub fn sign_out_and_wipe(&self) -> Result<(), MLSError> {
            if let Ok(mut guard) = self.cached_pds_device_keys.lock() {
                guard.clear();
            }
            #[cfg(feature = "labyrinth")]
            self.space_auth_cache.clear();
            self.verified_device_directories.clear();
            if let Ok(mut reported) = self.reported_unrecognized_own_devices.lock() {
                reported.clear();
            }
            if let Ok(mut handled) = self.handled_welcomes.lock() {
                handled.clear();
            }
            let _ = self.transport.disconnect_realtime_stream();
            let _ = self.db.prepare_for_background();
            for suffix in ["", "-wal", "-shm"] {
                let candidate = PathBuf::from(format!("{}{}", self.db_path.display(), suffix));
                if candidate.exists() {
                    let _ = std::fs::remove_file(&candidate);
                }
            }
            self.keystore
                .delete_account_keys(self.account_did_hash.clone())?;
            Ok(())
        }

        // ---------------------------------------------------------------------
        // Paged Read Queries (strictly ordered by `seq` per I2)
        // ---------------------------------------------------------------------

        pub fn list_conversations(
            &self,
            before_updated_ms: Option<i64>,
            limit: u32,
        ) -> Result<Vec<ConversationRow>, MLSError> {
            self.db
                .read_tx(|tx| tx.list_conversations(before_updated_ms, limit as usize))
        }

        pub fn list_messages(
            &self,
            conversation_id: &str,
            before_seq: Option<i64>,
            limit: u32,
        ) -> Result<Vec<MessageRow>, MLSError> {
            self.db
                .read_tx(|tx| tx.list_messages(conversation_id, before_seq, limit as usize))
        }

        pub fn list_requests(
            &self,
            consent_filter: Option<&str>,
        ) -> Result<Vec<RequestRow>, MLSError> {
            self.db.read_tx(|tx| tx.list_requests(consent_filter))
        }

        pub fn get_group_metadata(
            &self,
            conversation_id: &str,
        ) -> Result<Option<GroupMetadataRow>, MLSError> {
            self.db.read_tx(|tx| tx.get_group_metadata(conversation_id))
        }

        /// Effective policy after sequenced controls and any stricter authenticated frame.
        /// The cached metadata JSON remains the exact decrypted snapshot, so callers should use
        /// this accessor for a toggle's state rather than reading `metadata_json` directly.
        pub fn history_backup_enabled(&self, conversation_id: &str) -> Result<bool, MLSError> {
            self.db
                .read_tx(|tx| super::archive_policy::current_enabled(tx, conversation_id))
        }

        // ---------------------------------------------------------------------
        // Group, Message, Metadata (`1A`), and Request Mutations
        // ---------------------------------------------------------------------

        /// Rejects a non-UUIDv4 conversation or device ID with `InvalidInput` before any effect.
        /// Only the explicit test harness (`open_offline_archive_for_test`) creates a local group.
        pub fn create_group(
            &self,
            conversation_id: &str,
            sequencer_did: &str,
            member_dids: Vec<String>,
            title: Option<String>,
            description: Option<String>,
        ) -> Result<ConversationRow, MLSError> {
            #[cfg(any(test, feature = "test-utils", feature = "sim"))]
            if self.offline_archive_for_test {
                return self.create_group_local_offline(
                    conversation_id,
                    sequencer_did,
                    title,
                    description,
                );
            }
            self.create_group_live(
                conversation_id,
                sequencer_did,
                member_dids,
                title,
                description,
            )
        }

        /// Test-harness group: a local MLS group with no delivery-service registration.
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        fn create_group_local_offline(
            &self,
            conversation_id: &str,
            sequencer_did: &str,
            title: Option<String>,
            description: Option<String>,
        ) -> Result<ConversationRow, MLSError> {
            use crate::groups::metadata_v1::validate_metadata_snapshot_size;
            use crate::metadata::{
                derive_metadata_key_from_group, encrypt_metadata_snapshot_with_nonce,
                GroupMetadataV1,
            };
            let group_id_bytes = self.hooks.random_array::<32>().to_vec();
            let now_ms = self.hooks.now_ms();
            let now_secs = self.hooks.now_secs();
            let space_uri = Some(crate::client::live_sync::conversation_space_uri(
                sequencer_did,
                conversation_id,
                0,
            ));

            let convo = self.db.write_tx(|tx| {
                let signer_json = tx.get_account_meta("enrolled_signer_json")?;
                let signer = if let Some(raw) = signer_json {
                    serde_json::from_str::<SignatureKeyPair>(&raw)
                        .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?
                } else {
                    let s = self
                        .hooks
                        .signature_keypair(CIPHERSUITE.signature_algorithm())?;
                    let serialized = serde_json::to_string(&s)
                        .map_err(|e| MLSError::Internal(format!("serialize signer: {e}")))?;
                    tx.put_account_meta("enrolled_signer_json", &serialized, now_ms)?;
                    s
                };

                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                signer
                    .store(provider.storage())
                    .map_err(|e| MLSError::Internal(format!("store group signer: {e:?}")))?;

                let scoped_id = format!("{}#{}", self.normalized_did, self.config.device_id);
                let cred_with_key = CredentialWithKey {
                    credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                    signature_key: signer.public().into(),
                };
                let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
                let create_cfg =
                    super::partridge_leaf_ext::apply_partridge_leaf_ext_to_group_config_builder(
                        MlsGroupCreateConfig::builder()
                            .ciphersuite(CIPHERSUITE)
                            .lifetime(Lifetime::init(
                                now_secs.saturating_sub(60),
                                now_secs + 29 * 86_400,
                            ))
                            .use_ratchet_tree_extension(true)
                            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                            .padding_size(crate::messaging::receive::LIVE_MLS_PADDING_SIZE)
                            .max_past_epochs(5)
                            .sender_ratchet_configuration(
                                crate::types::GroupConfig::default().sender_ratchet_configuration(),
                            ),
                        own_partridge_ext.as_ref(),
                    )?
                    .build();

                self.evict_cached_group(&group_id_bytes);
                let mut group = MlsGroup::new_with_group_id(
                    &provider,
                    &signer,
                    &create_cfg,
                    GroupId::from_slice(&group_id_bytes),
                    cred_with_key,
                )
                .map_err(|e| MLSError::Cryptography(format!("create X-Wing group: {e:?}")))?;

                if title.is_some() || description.is_some() {
                    let meta_v1 = GroupMetadataV1 {
                        version: 1,
                        title: title.clone().unwrap_or_default(),
                        description: description.clone().unwrap_or_default(),
                        avatar_blob_locator: None,
                        avatar_content_type: None,
                        workspace_binding: None,
                        extra: Default::default(),
                        space_avatar: None,
                    };
                    let meta_key = derive_metadata_key_from_group(
                        &mut group,
                        provider.crypto(),
                        provider.storage(),
                        &group_id_bytes,
                        0,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("derive metadata key: {e}")))?;
                    let nonce = self.hooks.random_array::<12>();
                    let ct = encrypt_metadata_snapshot_with_nonce(
                        &meta_key,
                        &group_id_bytes,
                        0,
                        1,
                        &nonce,
                        &meta_v1,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("seal metadata: {e}")))?;
                    validate_metadata_snapshot_size(&ct)?;

                    tx.upsert_group_metadata(&GroupMetadataRow {
                        conversation_id: conversation_id.to_string(),
                        metadata_version: 1,
                        epoch: 0,
                        title: title.clone(),
                        description: description.clone(),
                        avatar_setter_did: None,
                        avatar_blob_cid: None,
                        avatar_sym_key: None,
                        avatar_sha256: None,
                        avatar_mime_type: None,
                        metadata_json: serde_json::to_string(&meta_v1)
                            .map_err(|e| MLSError::Internal(e.to_string()))?,
                        updated_at_ms: now_ms,
                    })?;
                }

                let row = ConversationRow {
                    conversation_id: conversation_id.to_string(),
                    group_id: group_id_bytes.clone(),
                    generation: 0,
                    epoch: 0,
                    last_seq: 1,
                    sequencer_did: sequencer_did.to_string(),
                    space_uri,
                    title: title.clone(),
                    unread_count: 0,
                    updated_at_ms: now_ms,
                };
                tx.upsert_conversation(&row)?;
                Ok(row)
            })?;

            self.cache_title_if_present(conversation_id, &convo.title);
            self.notify(PlatformChangeEvent::ConversationsUpdated);
            Ok(convo)
        }

        /// Rejects non-UUIDv4 conversation, message or device IDs with `InvalidInput` before any
        /// effect. Only the explicit test harness (`open_offline_archive_for_test`) sends offline.
        /// Compatibility entry point for hosts that already encode application messages.
        /// Only complete v1 text, reaction and edit envelopes retain their structured meaning.
        /// Use `send_payload(OutgoingMessagePayload::Text { .. })` for unambiguous literal text,
        /// including text that happens to be a valid application envelope.
        pub fn send_message(
            &self,
            conversation_id: &str,
            message_id: &str,
            text: &str,
        ) -> Result<MessageRow, MLSError> {
            if super::live_plane::is_legacy_application_frame(text) {
                return self.send_canonical_frame(conversation_id, message_id, text);
            }
            let (canonical_json, _) = super::live_plane::canonical_labyrinth_frame_for_text(text);
            self.send_canonical_frame(conversation_id, message_id, &canonical_json)
        }

        /// Validate and send a typed outgoing message payload (plain text, image, voice,
        /// reply, post or reaction) using one canonical envelope for local storage, MLS encryption,
        /// and Labyrinth archival.
        pub fn send_payload(
            &self,
            conversation_id: &str,
            message_id: &str,
            payload: OutgoingMessagePayload,
        ) -> Result<MessageRow, MLSError> {
            let mls_payload = payload.to_mls_payload()?;
            let canonical_json = serde_json::to_string(&mls_payload)
                .map_err(|e| MLSError::Internal(format!("serialize outgoing payload: {e}")))?;
            self.send_canonical_frame(conversation_id, message_id, &canonical_json)
        }

        /// Send a typed encrypted image message with optional caption and reply target.
        pub fn send_image_message(
            &self,
            conversation_id: &str,
            message_id: &str,
            caption: Option<String>,
            image: OutgoingImageAttachment,
            reply_to: Option<OutgoingReplyReference>,
        ) -> Result<MessageRow, MLSError> {
            self.send_payload(
                conversation_id,
                message_id,
                OutgoingMessagePayload::Image {
                    caption,
                    image,
                    reply_to,
                },
            )
        }

        /// Send a typed encrypted voice message with optional caption and reply target.
        pub fn send_voice_message(
            &self,
            conversation_id: &str,
            message_id: &str,
            caption: Option<String>,
            voice: OutgoingVoiceAttachment,
            reply_to: Option<OutgoingReplyReference>,
        ) -> Result<MessageRow, MLSError> {
            self.send_payload(
                conversation_id,
                message_id,
                OutgoingMessagePayload::Voice {
                    caption,
                    voice,
                    reply_to,
                },
            )
        }

        /// Send a typed text reply referencing an earlier message.
        pub fn send_reply_message(
            &self,
            conversation_id: &str,
            message_id: &str,
            text: String,
            reply_to: OutgoingReplyReference,
        ) -> Result<MessageRow, MLSError> {
            self.send_payload(
                conversation_id,
                message_id,
                OutgoingMessagePayload::Reply { text, reply_to },
            )
        }

        /// Send a typed emoji reaction (add or remove) targeting an earlier message.
        pub fn send_reaction(
            &self,
            conversation_id: &str,
            message_id: &str,
            target_message_id: String,
            emoji: String,
            action: OutgoingReactionAction,
        ) -> Result<MessageRow, MLSError> {
            self.send_payload(
                conversation_id,
                message_id,
                OutgoingMessagePayload::Reaction {
                    target_message_id,
                    emoji,
                    action,
                },
            )
        }

        /// Internal canonical frame send path used by user-facing typed sends and internal
        /// system control frames (e.g. history backup toggles).
        pub(crate) fn send_canonical_frame(
            &self,
            conversation_id: &str,
            message_id: &str,
            canonical_frame_json: &str,
        ) -> Result<MessageRow, MLSError> {
            #[cfg(any(test, feature = "test-utils", feature = "sim"))]
            if self.offline_archive_for_test {
                return self.send_canonical_frame_local_offline(
                    conversation_id,
                    message_id,
                    canonical_frame_json,
                );
            }
            self.send_canonical_frame_live(conversation_id, message_id, canonical_frame_json)
        }

        /// Publish an MLS-authenticated, sequenced policy change visible to every member.
        /// The control frame itself opts out of history backup; any active group member may
        /// tighten the setting, and re-enabling is a separate signed action.
        pub fn set_history_backup_enabled(
            &self,
            conversation_id: &str,
            enabled: bool,
        ) -> Result<MessageRow, MLSError> {
            let frame = serde_json::json!({
                "version": 1,
                "messageType": "system",
                "text": if enabled {
                    "History backup turned on"
                } else {
                    "History backup turned off"
                },
                "historyBackupChange": enabled,
                "backupPolicy": 1,
                "noBackup": true,
            });
            self.send_canonical_frame(
                conversation_id,
                &self.hooks.uuid_v4().to_string(),
                &frame.to_string(),
            )
        }

        /// Test-harness send: a local MLS message and a receiptless queue row that only
        /// `offline_flush_labyrinth_queue` can archive.
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        fn send_canonical_frame_local_offline(
            &self,
            conversation_id: &str,
            message_id: &str,
            canonical_frame_json: &str,
        ) -> Result<MessageRow, MLSError> {
            let frame_json = self.db.read_tx(|tx| {
                super::archive_policy::stamp_outgoing(tx, conversation_id, canonical_frame_json)
            })?;
            let frame_nonce = self.hooks.random_array::<32>();
            let now_ms = self.hooks.now_ms();
            let (inner_plaintext, aad_bytes) =
                crate::messaging::receive::PrivateMessagePlaintextEnvelope::seal_with_aad(
                    frame_nonce,
                    frame_json.as_bytes().to_vec(),
                )?;

            let msg_row = self.db.write_tx(|tx| {
                let mut convo = tx.get_conversation(conversation_id)?.ok_or_else(|| {
                    MLSError::GroupNotFound {
                        message: format!("conversation {conversation_id} not found"),
                    }
                })?;
                let signer_json =
                    tx.get_account_meta("enrolled_signer_json")?
                        .ok_or_else(|| {
                            MLSError::InvalidState("device signer not initialized".to_string())
                        })?;
                let signer: SignatureKeyPair = serde_json::from_str(&signer_json)
                    .map_err(|e| MLSError::Internal(format!("deserialize signer: {e}")))?;

                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = self.hooks.openmls_provider(storage);
                let mut group =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                        .ok_or_else(|| MLSError::GroupNotFound {
                            message: format!("MlsGroup missing for {conversation_id}"),
                        })?;

                group.set_aad(aad_bytes);
                let mls_out = group
                    .create_message(&provider, &signer, &inner_plaintext)
                    .map_err(|e| MLSError::Cryptography(format!("create_message: {e:?}")));
                group.set_aad(Vec::new());
                let mls_out = mls_out?;
                let ciphertext_bytes = mls_out
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize message: {e:?}")))?;

                let latest_message_seq: i64 = tx
                    .conn()
                    .query_row(
                        "SELECT COALESCE(MAX(seq), 0) FROM messages WHERE conversation_id = ?1",
                        [conversation_id],
                        |row| row.get(0),
                    )
                    .map_err(|e| MLSError::Internal(format!("read offline message seq: {e}")))?;
                let next_seq = convo.last_seq.max(latest_message_seq).saturating_add(1);
                convo.last_seq = next_seq;
                convo.epoch = group.epoch().as_u64() as i64;
                convo.updated_at_ms = now_ms;
                tx.upsert_conversation(&convo)?;

                let row = MessageRow {
                    message_id: message_id.to_string(),
                    conversation_id: conversation_id.to_string(),
                    group_id: convo.group_id.clone(),
                    epoch: convo.epoch,
                    seq: next_seq,
                    sender_did: self.normalized_did.clone(),
                    sender_device_id: self.config.device_id.clone(),
                    plaintext_json: frame_json.clone(),
                    created_at_ms: now_ms,
                    is_own: true,
                };
                tx.insert_message(&row)?;

                let group_id_hex = hex::encode(&convo.group_id);
                let queued_payload = QueuedLabyrinthArchivePayload {
                    version: 1,
                    message_id: message_id.to_string(),
                    conversation_id: conversation_id.to_string(),
                    group_id_hex: group_id_hex.clone(),
                    epoch: convo.epoch,
                    expected_member_dids: group
                        .members()
                        .map(|member| {
                            let scoped =
                                String::from_utf8(member.credential.serialized_content().to_vec())
                                    .map_err(|_| {
                                        MLSError::Cryptography("invalid member identity".into())
                                    })?;
                            Ok(scoped.split('#').next().unwrap_or(&scoped).to_owned())
                        })
                        .collect::<Result<std::collections::BTreeSet<_>, MLSError>>()?
                        .into_iter()
                        .collect(),
                    seq: next_seq,
                    sender_did: self.normalized_did.clone(),
                    sender_device_id: self.config.device_id.clone(),
                    sequencer_did: convo.sequencer_did.clone(),
                    space_uri: convo.space_uri.clone(),
                    plaintext_json: frame_json.clone(),
                    labyrinth_frame_json: frame_json.clone(),
                    mls_ciphertext_b64: BASE64_STANDARD.encode(&ciphertext_bytes),
                    frame_nonce_b64: Some(BASE64_STANDARD.encode(frame_nonce)),
                    sequencer_receipt_json: None,
                    original_sender_attestation_json: None,
                    created_at_ms: now_ms,
                };
                super::archive_policy::enqueue(tx, &queued_payload)?;

                Ok(row)
            })?;

            self.notify(PlatformChangeEvent::MessagesUpdated {
                conversation_id: conversation_id.to_string(),
            });
            Ok(msg_row)
        }

        /// Remove a member from a group conversation (`Spec §2 D3` / `M-F01`: strictly admin-only).
        /// Rejects a non-UUIDv4 conversation or device ID with `InvalidInput` before any effect.
        pub fn remove_group_member(
            &self,
            actor_role: MemberRole,
            conversation_id: &str,
            target_did: &str,
        ) -> Result<(), MLSError> {
            #[cfg(any(test, feature = "test-utils", feature = "sim"))]
            if self.offline_archive_for_test {
                return self.remove_group_member_local_offline(
                    actor_role,
                    conversation_id,
                    target_did,
                );
            }
            self.remove_group_member_live(actor_role, conversation_id, target_did)
        }

        /// Test-harness removal: records the removal locally; no Commit reaches a DS.
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        fn remove_group_member_local_offline(
            &self,
            actor_role: MemberRole,
            conversation_id: &str,
            target_did: &str,
        ) -> Result<(), MLSError> {
            if target_did.trim().is_empty() {
                return Err(MLSError::invalid_input("target_did must not be empty"));
            }
            let (kind_meta, target_role) = self.db.read_tx(|tx| {
                let kind = tx.get_account_meta(&format!("conversation_kind:{conversation_id}"))?;
                let roster = super::live_sync::stored_roster(tx, conversation_id)?;
                let target_role = super::chat_wire::active_roster_role(roster.as_ref(), target_did);
                Ok((kind, target_role))
            })?;
            crate::groups::lifecycle::enforce_channel_removal_policy(
                kind_meta.as_deref(),
                &self.normalized_did,
                actor_role,
                target_did,
                target_role,
            )?;
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                tx.get_conversation(conversation_id)?
                    .ok_or_else(|| MLSError::GroupNotFound {
                        message: format!("conversation {conversation_id} not found"),
                    })?;
                tx.put_account_meta(
                    &format!("last_removed_member:{conversation_id}"),
                    target_did,
                    now_ms,
                )
            })?;
            self.notify(PlatformChangeEvent::ConversationsUpdated);
            Ok(())
        }

        /// Update `1A` encrypted group metadata (`<= 16 KiB` snapshot + optional Space avatar pointer).
        pub fn update_group_metadata(
            &self,
            conversation_id: &str,
            title: String,
            description: String,
            space_avatar: Option<SpaceAvatarPointer>,
        ) -> Result<GroupMetadataRow, MLSError> {
            self.update_group_metadata_live_or_offline(
                conversation_id,
                title,
                description,
                space_avatar,
            )
        }

        pub fn create_direct_request(
            &self,
            conversation_id: &str,
            peer_did: &str,
            intro_text: &str,
        ) -> Result<ConversationRow, MLSError> {
            self.create_direct_request_live(conversation_id, peer_did, intro_text)
        }

        /// Create a workspace channel (`conversationKind = "channel"`) carrying an admin-only
        /// `workspaceBinding` sealed in genesis `GroupMetadataV1` (`Spec §5.2`, `§6.1`).
        pub fn create_channel_conversation(
            &self,
            conversation_id: &str,
            sequencer_did: &str,
            member_dids: Vec<String>,
            title: Option<String>,
            description: Option<String>,
            workspace_binding: crate::metadata::WorkspaceBinding,
        ) -> Result<ConversationRow, MLSError> {
            self.require_personal_session_for_mls_ops()?;
            crate::metadata::validate_workspace_binding(&workspace_binding)?;
            self.create_channel_conversation_live(
                conversation_id,
                sequencer_did,
                member_dids,
                title,
                description,
                workspace_binding,
            )
        }

        /// Update a channel's admin-only `workspaceBinding` (`Spec §5.2`, Review Focus #1).
        /// Enforces immutable `group_did` and `roleAtOrigin == "admin"` locally before any HTTP call.
        pub fn update_channel_workspace_binding(
            &self,
            conversation_id: &str,
            binding: crate::metadata::WorkspaceBinding,
        ) -> Result<GroupMetadataRow, MLSError> {
            self.require_personal_session_for_mls_ops()?;
            self.update_channel_workspace_binding_live_or_offline(conversation_id, binding)
        }

        /// Enable or disable global Wave 4 OD-1C delegation-token enforcement on this account.
        pub fn set_od1c_enforcement_enabled(&self, enabled: bool) -> Result<(), MLSError> {
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    crate::workspaces::OD1C_GLOBAL_ENABLED_META_KEY,
                    if enabled { "true" } else { "false" },
                    now_ms,
                )
            })
        }

        /// Whether global Wave 4 OD-1C delegation-token enforcement is enabled on this account.
        pub fn is_od1c_enforcement_enabled(&self) -> Result<bool, MLSError> {
            self.db.read_tx(|tx| {
                Ok(tx
                    .get_account_meta(crate::workspaces::OD1C_GLOBAL_ENABLED_META_KEY)?
                    .is_some_and(|v| v == "true"))
            })
        }

        /// Enable or disable Wave 4 OD-1C delegation-token enforcement for a specific channel.
        pub fn set_channel_od1c_enabled(
            &self,
            conversation_id: &str,
            enabled: bool,
        ) -> Result<(), MLSError> {
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &crate::workspaces::channel_od1c_enabled_meta_key(conversation_id),
                    if enabled { "true" } else { "false" },
                    now_ms,
                )
            })
        }

        /// Whether Wave 4 OD-1C delegation-token enforcement is enabled for `conversation_id`
        /// (either globally or per-channel).
        pub fn is_channel_od1c_enabled(&self, conversation_id: &str) -> Result<bool, MLSError> {
            self.db.read_tx(|tx| {
                if tx
                    .get_account_meta(crate::workspaces::OD1C_GLOBAL_ENABLED_META_KEY)?
                    .is_some_and(|v| v == "true")
                {
                    return Ok(true);
                }
                Ok(tx
                    .get_account_meta(&crate::workspaces::channel_od1c_enabled_meta_key(
                        conversation_id,
                    ))?
                    .is_some_and(|v| v == "true"))
            })
        }

        /// Submit admin-signed `setWorkspaceBinding` (`blue.catbird.chat.submitTransition`) to
        /// register or update `mls-ds`'s server-side `workspaceBinding` for an OD-1C channel.
        pub fn set_workspace_binding(
            &self,
            conversation_id: &str,
            binding: crate::metadata::WorkspaceBinding,
        ) -> Result<crate::workspaces::SetWorkspaceBindingResult, MLSError> {
            self.set_workspace_binding_live(conversation_id, binding)
        }

        /// Mint a fresh dedicated single-use `atproto-space-delegation+jwt` for `channel_space_uri`
        /// (`aud = "{groupDid}#atproto_pds"`). Never deduplicates or caches tokens across calls.
        pub fn mint_channel_delegation_token(
            &self,
            channel_space_uri: &str,
            group_did: &str,
        ) -> Result<String, MLSError> {
            self.require_personal_session_for_mls_ops()?;
            let parsed_group = crate::workspaces::channel_space_group_did(channel_space_uri)?;
            let bare_group = super::did_url::bare_did(group_did.trim());
            if parsed_group != bare_group {
                return Err(MLSError::invalid_input(format!(
                    "channelSpaceUri authority `{parsed_group}` does not match groupDid `{bare_group}`"
                )));
            }
            self.enforce_channel_auth_retry_after_window(channel_space_uri)?;
            let host_transport = crate::workspaces::WorkspaceHostTransport::new(
                Arc::clone(&self.transport),
                self.normalized_did.clone(),
                self.pds_base(),
            );
            let expected_aud = crate::workspaces::delegation_token_audience(bare_group)?;
            match host_transport.mint_delegation_token(channel_space_uri, &expected_aud) {
                Ok(tok) => Ok(tok),
                Err(MLSError::ChannelAuthRateLimited {
                    channel_space_uri: err_space,
                    retry_after_seconds,
                    reason,
                }) => {
                    let now_ms = self.hooks.now_ms();
                    let _ = self.db.write_tx(|tx| {
                        tx.record_channel_auth_rate_limited(
                            &self.normalized_did,
                            channel_space_uri,
                            bare_group,
                            now_ms,
                            retry_after_seconds,
                        )
                    });
                    Err(MLSError::ChannelAuthRateLimited {
                        channel_space_uri: err_space,
                        retry_after_seconds,
                        reason,
                    })
                }
                Err(err) => Err(err),
            }
        }

        /// Atomically coordinate cold-cache OAuth / delegation refresh across processes (e.g. iOS
        /// main app and Share Extension over shared App Group SQLCipher `BEGIN IMMEDIATE`).
        pub fn try_acquire_delegation_refresh_slot(
            &self,
            channel_space_uri: &str,
            group_did: &str,
            holder_id: &str,
            slot_ttl_ms: Option<i64>,
        ) -> Result<crate::workspaces::DelegationRefreshSlotAcquisition, MLSError> {
            let parsed_group = crate::workspaces::channel_space_group_did(channel_space_uri)?;
            let bare_group = super::did_url::bare_did(group_did.trim());
            if parsed_group != bare_group {
                return Err(MLSError::invalid_input(format!(
                    "channelSpaceUri authority `{parsed_group}` does not match groupDid `{bare_group}`"
                )));
            }
            if holder_id.trim().is_empty() {
                return Err(MLSError::invalid_input("holder_id must not be empty"));
            }
            let now_ms = self.hooks.now_ms();
            let ttl = slot_ttl_ms.unwrap_or(crate::workspaces::OD1C_REFRESH_SLOT_LEASE_MS);
            self.db.write_tx(|tx| {
                tx.try_acquire_delegation_refresh_slot(
                    &self.normalized_did,
                    channel_space_uri,
                    bare_group,
                    holder_id.trim(),
                    now_ms,
                    ttl,
                )
            })
        }

        /// Release an active multi-process delegation refresh slot held by `holder_id`.
        pub fn release_delegation_refresh_slot(
            &self,
            channel_space_uri: &str,
            holder_id: &str,
        ) -> Result<(), MLSError> {
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                tx.release_delegation_refresh_slot(
                    &self.normalized_did,
                    channel_space_uri,
                    holder_id.trim(),
                    now_ms,
                )
            })
        }

        /// Record a verified proactive ~4.5-minute positive delegation lease in shared SQLCipher
        /// (clearing any stale-allow outage or expired retry-after and releasing any refresh slot).
        pub fn record_delegation_lease(
            &self,
            channel_space_uri: &str,
            group_did: &str,
            lease_ttl_ms: Option<i64>,
        ) -> Result<crate::workspaces::ChannelDelegationLeaseRecord, MLSError> {
            let parsed_group = crate::workspaces::channel_space_group_did(channel_space_uri)?;
            let bare_group = super::did_url::bare_did(group_did.trim());
            if parsed_group != bare_group {
                return Err(MLSError::invalid_input(format!(
                    "channelSpaceUri authority `{parsed_group}` does not match groupDid `{bare_group}`"
                )));
            }
            let now_ms = self.hooks.now_ms();
            let ttl = lease_ttl_ms.unwrap_or(crate::workspaces::OD1C_PROACTIVE_LEASE_TTL_MS);
            self.db.write_tx(|tx| {
                tx.record_delegation_lease(
                    &self.normalized_did,
                    channel_space_uri,
                    bare_group,
                    now_ms,
                    Some(ttl),
                )
            })
        }

        /// Read the persisted shared SQLCipher lease record for `(self.normalized_did, channel_space_uri)`.
        pub fn get_channel_delegation_lease(
            &self,
            channel_space_uri: &str,
        ) -> Result<Option<crate::workspaces::ChannelDelegationLeaseRecord>, MLSError> {
            self.db.read_tx(|tx| {
                tx.get_channel_delegation_lease(&self.normalized_did, channel_space_uri)
            })
        }

        /// Read the UI-facing non-blocking workspace-host outage banner state for a channel Space URI.
        pub fn get_space_auth_outage_state(
            &self,
            channel_space_uri: &str,
        ) -> Result<crate::workspaces::ChannelAuthOutageState, MLSError> {
            let now_ms = self.hooks.now_ms();
            let lease = self.db.read_tx(|tx| {
                tx.get_channel_delegation_lease(&self.normalized_did, channel_space_uri)
            })?;
            Ok(crate::workspaces::compute_channel_auth_outage_state(
                lease.as_ref(),
                now_ms,
            ))
        }

        /// Read the UI-facing non-blocking workspace-host outage banner state for a channel
        /// conversation ID (resolving its `channelSpaceUri` from its local binding).
        pub fn get_channel_auth_outage_state(
            &self,
            conversation_id: &str,
        ) -> Result<crate::workspaces::ChannelAuthOutageState, MLSError> {
            let Some((binding, _)) = self.load_channel_od1c_binding_context(conversation_id)?
            else {
                return Ok(crate::workspaces::ChannelAuthOutageState::default());
            };
            self.get_space_auth_outage_state(&binding.channel_space_uri)
        }

        /// List all currently active non-blocking workspace-host stale-allow outage banners for
        /// this account across all channel Spaces.
        pub fn list_active_channel_auth_outages(
            &self,
        ) -> Result<Vec<crate::workspaces::ChannelAuthOutageState>, MLSError> {
            let now_ms = self.hooks.now_ms();
            let leases = self
                .db
                .read_tx(|tx| tx.list_channel_delegation_leases(&self.normalized_did))?;
            Ok(leases
                .iter()
                .map(|row| crate::workspaces::compute_channel_auth_outage_state(Some(row), now_ms))
                .filter(|state| state.active)
                .collect())
        }

        /// Replace the signed-in user's locally cached Bluesky block list used for channel message
        /// collapsing (`Spec §6.1` — zero server-side pairwise `getRelationships` calls).
        pub fn set_local_blocked_dids(&self, blocked_dids: Vec<String>) -> Result<(), MLSError> {
            let mut normalized = std::collections::BTreeSet::new();
            for raw in blocked_dids {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                normalized.insert(normalize_account_did(trimmed)?);
            }
            let payload = serde_json::to_string(&normalized.into_iter().collect::<Vec<_>>())?;
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    crate::workspaces::LOCAL_BLOCKED_DIDS_META_KEY,
                    &payload,
                    now_ms,
                )
            })
        }

        /// Read the locally cached Bluesky block list for channel message collapsing.
        pub fn list_local_blocked_dids(&self) -> Result<Vec<String>, MLSError> {
            self.db.read_tx(|tx| {
                let Some(raw) =
                    tx.get_account_meta(crate::workspaces::LOCAL_BLOCKED_DIDS_META_KEY)?
                else {
                    return Ok(Vec::new());
                };
                serde_json::from_str::<Vec<String>>(&raw)
                    .map_err(|e| MLSError::Internal(format!("decode local blocked DIDs: {e}")))
            })
        }

        /// Return `true` iff `conversation_id` is a `channel` and `sender_did` is in the local
        /// Bluesky block cache (`Spec §6.1`).
        pub fn is_sender_locally_blocked_in_channel(
            &self,
            conversation_id: &str,
            sender_did: &str,
        ) -> Result<bool, MLSError> {
            let norm_sender = normalize_account_did(sender_did)?;
            self.db.read_tx(|tx| {
                let is_channel = tx
                    .get_account_meta(&format!("conversation_kind:{conversation_id}"))?
                    .is_some_and(|k| k == "channel");
                if !is_channel {
                    return Ok(false);
                }
                let Some(raw) =
                    tx.get_account_meta(crate::workspaces::LOCAL_BLOCKED_DIDS_META_KEY)?
                else {
                    return Ok(false);
                };
                let blocked: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                Ok(blocked.iter().any(|d| d == &norm_sender))
            })
        }

        /// List messages for `conversation_id` annotated with `collapsed_by_local_block` for
        /// channels (`Spec §6.1`). Non-channel conversations always report `false`.
        pub fn list_channel_messages_with_block_flags(
            &self,
            conversation_id: &str,
            before_seq: Option<i64>,
            limit: u32,
        ) -> Result<Vec<crate::workspaces::ChannelMessageRow>, MLSError> {
            self.db.read_tx(|tx| {
                let is_channel = tx
                    .get_account_meta(&format!("conversation_kind:{conversation_id}"))?
                    .is_some_and(|k| k == "channel");
                let blocked_set: std::collections::BTreeSet<String> = if is_channel {
                    tx.get_account_meta(crate::workspaces::LOCAL_BLOCKED_DIDS_META_KEY)?
                        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
                        .unwrap_or_default()
                        .into_iter()
                        .collect()
                } else {
                    std::collections::BTreeSet::new()
                };
                let messages = tx.list_messages(conversation_id, before_seq, limit as usize)?;
                Ok(messages
                    .into_iter()
                    .map(|message| {
                        let collapsed = is_channel && blocked_set.contains(&message.sender_did);
                        crate::workspaces::ChannelMessageRow {
                            message,
                            collapsed_by_local_block: collapsed,
                        }
                    })
                    .collect())
            })
        }

        /// List deterministic `postPolicy` rejections recorded for `conversation_id` (`Spec §5.4`).
        pub fn list_post_policy_rejections(
            &self,
            conversation_id: &str,
        ) -> Result<Vec<crate::workspaces::PostPolicyRejectionRecord>, MLSError> {
            self.db.read_tx(|tx| {
                let key = crate::workspaces::channel_post_policy_rejections_key(conversation_id);
                let Some(raw) = tx.get_account_meta(&key)? else {
                    return Ok(Vec::new());
                };
                serde_json::from_str(&raw).map_err(|e| {
                    MLSError::Internal(format!("decode channel postPolicy rejections: {e}"))
                })
            })
        }

        /// Cache the resolved `(host_origin, host_did)` for `group_did` so background `joinAdd`
        /// fulfillment can perform §5.5 Check (a) without extra DID document fetches.
        /// Cached hints expire after 15 minutes (`WORKSPACE_HOST_HINT_TTL_MS`).
        pub fn cache_workspace_host_hint(
            &self,
            group_did: &str,
            host_origin: &str,
            host_did: &str,
        ) -> Result<(), MLSError> {
            let normalized_origin = crate::workspaces::validate_group_host_origin(host_origin)?;
            let now_ms = self.hooks.now_ms();
            let payload = serde_json::to_string(&serde_json::json!({
                "hostOrigin": normalized_origin,
                "hostDid": host_did.trim(),
                "cachedAtMs": now_ms,
            }))?;
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &format!("workspace_host_hint:{group_did}"),
                    &payload,
                    now_ms,
                )
            })
        }

        pub(crate) fn load_workspace_host_hint(
            &self,
            group_did: &str,
        ) -> Result<Option<(String, String)>, MLSError> {
            const WORKSPACE_HOST_HINT_TTL_MS: i64 = 15 * 60 * 1_000;
            const MAX_FUTURE_SKEW_MS: i64 = 60 * 1_000;
            let now_ms = self.hooks.now_ms();
            self.db.read_tx(|tx| {
                let Some(raw) = tx.get_account_meta(&format!("workspace_host_hint:{group_did}"))?
                else {
                    return Ok(None);
                };
                let val: serde_json::Value = serde_json::from_str(&raw)?;
                let Some(cached_at) = val.get("cachedAtMs").and_then(serde_json::Value::as_i64)
                else {
                    return Ok(None);
                };
                if now_ms.saturating_sub(cached_at) >= WORKSPACE_HOST_HINT_TTL_MS
                    || cached_at.saturating_sub(now_ms) > MAX_FUTURE_SKEW_MS
                {
                    return Ok(None);
                }
                match (
                    val.get("hostOrigin").and_then(serde_json::Value::as_str),
                    val.get("hostDid").and_then(serde_json::Value::as_str),
                ) {
                    (Some(origin), Some(did)) if !origin.is_empty() && !did.is_empty() => {
                        match crate::workspaces::validate_group_host_origin(origin) {
                            Ok(normalized) => Ok(Some((normalized, did.to_owned()))),
                            Err(_) => Ok(None),
                        }
                    }
                    _ => Ok(None),
                }
            })
        }

        pub(crate) fn mark_invite_link_rotation_pending(
            &self,
            conversation_id: &str,
        ) -> Result<(), MLSError> {
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &format!("pending_invite_link_rotation:{conversation_id}"),
                    "1",
                    now_ms,
                )
            })
        }

        pub(crate) fn is_invite_link_rotation_pending(
            &self,
            conversation_id: &str,
        ) -> Result<bool, MLSError> {
            self.db.read_tx(|tx| {
                Ok(tx
                    .get_account_meta(&format!("pending_invite_link_rotation:{conversation_id}"))?
                    .is_some())
            })
        }

        pub(crate) fn clear_invite_link_rotation_pending(
            &self,
            conversation_id: &str,
        ) -> Result<(), MLSError> {
            self.db.write_tx(|tx| {
                tx.delete_account_meta(&format!("pending_invite_link_rotation:{conversation_id}"))
            })
        }

        pub(crate) fn record_expected_channel_binding(
            &self,
            conversation_id: &str,
            group_did: &str,
            channel_space_uri: &str,
            channel_rkey: &str,
            sequencer_did: &str,
        ) -> Result<(), MLSError> {
            let now_ms = self.hooks.now_ms();
            let payload = serde_json::to_string(&serde_json::json!({
                "groupDid": group_did,
                "channelSpaceUri": channel_space_uri,
                "channelRkey": channel_rkey,
                "sequencerDid": super::chat_wire::bare_sequencer_did(sequencer_did),
            }))?;
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &format!("expected_channel_binding:{conversation_id}"),
                    &payload,
                    now_ms,
                )
            })
        }

        pub(crate) fn collect_local_channel_bindings(
            &self,
        ) -> std::collections::BTreeMap<String, crate::workspaces::LocalChannelBindingInfo>
        {
            let Ok(convos) = self.db.read_tx(|tx| tx.list_conversations(None, 2_000)) else {
                return std::collections::BTreeMap::new();
            };
            let mut out = std::collections::BTreeMap::new();
            for convo in convos {
                if let Ok((binding, role_at_origin, sequencer_did)) =
                    self.load_channel_binding_and_sequencer(&convo.conversation_id)
                {
                    out.insert(
                        convo.conversation_id,
                        crate::workspaces::LocalChannelBindingInfo {
                            workspace_binding: binding,
                            role_at_origin,
                            sequencer_did,
                        },
                    );
                }
            }
            out
        }

        /// Workspace binding to verify before adding anyone to `conversation_id`'s MLS group:
        /// `None` only for a conversation that is not a workspace channel. A channel with no
        /// binding, or one whose binding cannot be read, is an error, so callers refuse the add.
        #[allow(clippy::type_complexity)]
        pub(crate) fn channel_admission_binding(
            &self,
            conversation_id: &str,
        ) -> Result<Option<(crate::metadata::WorkspaceBinding, Option<String>, String)>, MLSError>
        {
            let is_channel = self
                .db
                .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{conversation_id}")))?
                .is_some_and(|kind| kind == "channel");
            match self.load_channel_binding_and_sequencer(conversation_id)? {
                (Some(binding), role_at_origin, sequencer_did) => {
                    Ok(Some((binding, role_at_origin, sequencer_did)))
                }
                (None, _, _) if is_channel => Err(MLSError::NotAuthorized {
                    reason: format!("channel `{conversation_id}` has no workspaceBinding"),
                }),
                (None, _, _) => Ok(None),
            }
        }

        pub(crate) fn load_channel_binding_and_sequencer(
            &self,
            conversation_id: &str,
        ) -> Result<
            (
                Option<crate::metadata::WorkspaceBinding>,
                Option<String>,
                String,
            ),
            MLSError,
        > {
            self.db.read_tx(|tx| {
                let convo = tx
                    .get_conversation(conversation_id)?
                    .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
                let (binding, role_at_origin) = if let Some(verified_binding) = tx
                    .get_account_meta(&crate::workspaces::channel_workspace_binding_meta_key(
                        conversation_id,
                    ))?
                    .and_then(|raw| {
                        serde_json::from_str::<crate::metadata::WorkspaceBinding>(&raw).ok()
                    }) {
                    // `channel_workspace_binding:{cid}` is written ONLY after admin-verified
                    // `createConversation` or `setWorkspaceBinding` control-log acceptance.
                    (Some(verified_binding), Some("admin".to_owned()))
                } else {
                    let binding = tx
                        .get_group_metadata(conversation_id)?
                        .as_ref()
                        .map(super::chat_wire::group_metadata_v1_from_row)
                        .and_then(|meta| meta.workspace_binding);
                    let role_at_origin = tx
                        .get_account_meta(&format!("metadata_snapshot_json:{conversation_id}"))?
                        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                        .and_then(|snap| {
                            super::chat_wire::metadata_snapshot_role_at_origin(&snap)
                                .map(str::to_owned)
                        });
                    (binding, role_at_origin)
                };
                let sequencer_did = if convo.sequencer_did.is_empty() {
                    self.config.home_ds_did.clone()
                } else {
                    convo.sequencer_did
                };
                Ok((binding, role_at_origin, sequencer_did))
            })
        }

        pub(crate) fn active_mls_role_map(
            &self,
            conversation_id: &str,
        ) -> Result<std::collections::BTreeMap<String, MemberRole>, MLSError> {
            let members = self.list_members_with_roles(conversation_id)?;
            let mut map = std::collections::BTreeMap::new();
            for m in members {
                if m.status == "active" {
                    map.insert(m.did, m.role);
                }
            }
            Ok(map)
        }

        pub fn accept_direct_request(&self, request_id: &str) -> Result<(), MLSError> {
            self.accept_direct_request_live_or_offline(request_id)
        }

        pub fn decline_direct_request(&self, request_id: &str) -> Result<(), MLSError> {
            self.decline_direct_request_live_or_offline(request_id)
        }

        fn load_device_ed25519_signer(
            &self,
        ) -> Result<
            (
                [u8; 32],
                Arc<dyn Fn(&[u8]) -> Result<[u8; 64], MLSError> + Send + Sync>,
            ),
            MLSError,
        > {
            let keychain_key = format!("mls-signer:{}", self.account_did_hash);
            if let Some(raw_bytes) = self.keystore.load_signature_keypair(keychain_key)? {
                if raw_bytes.len() == 32 {
                    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
                        <[u8; 32]>::try_from(raw_bytes.as_slice())
                            .map_err(|_| MLSError::Internal("invalid 32-byte seed".to_string()))?,
                    );
                    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
                    let pub_key = signing_key.verifying_key().to_bytes();
                    return Ok((
                        pub_key,
                        Arc::new(move |msg: &[u8]| {
                            use ed25519_dalek::Signer as _;
                            Ok(signing_key.sign(msg).to_bytes())
                        }),
                    ));
                }
                let signer: SignatureKeyPair = serde_json::from_slice(&raw_bytes).map_err(|e| {
                    MLSError::Internal(format!("deserialize mls-signer SignatureKeyPair: {e}"))
                })?;
                let pub_key: [u8; 32] = signer.public().try_into().map_err(|_| {
                    MLSError::Cryptography("enrolled signer public key is not 32 bytes".to_string())
                })?;
                return Ok((
                    pub_key,
                    Arc::new(move |msg: &[u8]| {
                        let sig = signer.sign(msg).map_err(|e| {
                            MLSError::Cryptography(format!("sign with SignatureKeyPair: {e:?}"))
                        })?;
                        sig.as_slice().try_into().map_err(|_| {
                            MLSError::Cryptography("Ed25519 signature is not 64 bytes".to_string())
                        })
                    }),
                ));
            }

            if let Some(signer_json) = self
                .db
                .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))?
            {
                let signer = self.parse_or_cache_enrolled_signer(&signer_json)?;
                let pub_key: [u8; 32] = signer.public().try_into().map_err(|_| {
                    MLSError::Cryptography("enrolled signer public key is not 32 bytes".to_string())
                })?;
                return Ok((
                    pub_key,
                    Arc::new(move |msg: &[u8]| {
                        let sig = signer.sign(msg).map_err(|e| {
                            MLSError::Cryptography(format!("sign with SignatureKeyPair: {e:?}"))
                        })?;
                        sig.as_slice().try_into().map_err(|_| {
                            MLSError::Cryptography("Ed25519 signature is not 64 bytes".to_string())
                        })
                    }),
                ));
            }

            Err(MLSError::InvalidState(
                "MLS device Ed25519 signer is not enrolled yet".to_string(),
            ))
        }

        /// Build a canonical Ed25519-signed `blue.catbird.chat.registerPushGateway` payload (`D2`, `M-F06`).
        pub fn build_signed_push_gateway_registration(
            &self,
            gateway_url: &str,
            app_id: &str,
            push_key: &str,
            enabled: bool,
        ) -> Result<SignedPushGatewayRegistration, MLSError> {
            let device_uuid =
                uuid::Uuid::parse_str(self.config.device_id.trim()).map_err(|_| {
                    MLSError::invalid_input(
                        "CatbirdMlsClientConfig.device_id must be a canonical UUIDv4",
                    )
                })?;
            if device_uuid.get_version_num() != 4 {
                return Err(MLSError::invalid_input(
                    "CatbirdMlsClientConfig.device_id must be UUID version 4",
                ));
            }
            let canonical_device_id = device_uuid.hyphenated().to_string();
            let (pub_key, sign_fn) = self.load_device_ed25519_signer()?;
            let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(pub_key));
            let auth_generation = self
                .db
                .read_tx(|tx| tx.get_account_meta("auth_generation"))?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let signed_at = self.hooks.now_rfc3339_millis();

            let transcript_payload = PushGatewayTranscriptPayload {
                app_id,
                auth_generation,
                device_id: canonical_device_id.clone(),
                enabled,
                gateway_url,
                key_id: &key_id,
                push_key,
                signed_at: &signed_at,
            };
            let cbor = serde_ipld_dagcbor::to_vec(&transcript_payload).map_err(|e| {
                MLSError::Internal(format!("encode push gateway transcript DAG-CBOR: {e}"))
            })?;
            let mut transcript =
                Vec::with_capacity(PUSH_GATEWAY_SIGNATURE_DOMAIN.len() + cbor.len());
            transcript.extend_from_slice(PUSH_GATEWAY_SIGNATURE_DOMAIN);
            transcript.extend_from_slice(&cbor);

            let sig_64 = sign_fn(&transcript)?;
            let sig_b64 = BASE64_STANDARD.encode(sig_64);
            let request_json = serde_json::to_string(&serde_json::json!({
                "deviceId": canonical_device_id,
                "keyId": key_id,
                "authGeneration": auth_generation,
                "gatewayUrl": gateway_url,
                "appId": app_id,
                "pushKey": push_key,
                "enabled": enabled,
                "signedAt": signed_at,
                "signature": { "$bytes": sig_b64 },
            }))
            .map_err(|e| MLSError::Internal(format!("serialize registerPushGateway JSON: {e}")))?;

            Ok(SignedPushGatewayRegistration {
                device_id: canonical_device_id,
                key_id,
                auth_generation,
                gateway_url: gateway_url.to_string(),
                app_id: app_id.to_string(),
                push_key: push_key.to_string(),
                enabled,
                signed_at,
                signature_bytes: sig_64.to_vec(),
                request_json,
            })
        }

        /// Normalize a conversation ID to hyphenated UUID form when it parses as a UUID,
        /// preserving non-UUID identifiers as-is.
        pub(crate) fn normalize_conversation_id(conversation_id: &str) -> String {
            let trimmed = conversation_id.trim();
            uuid::Uuid::parse_str(trimmed)
                .map(|uuid| uuid.hyphenated().to_string())
                .unwrap_or_else(|_| trimmed.to_string())
        }

        /// Reconcile local `conversations.unread_count` for `conversation_id` against
        /// `read_through_seq` within an existing SQLite write transaction.
        ///
        /// Monotonically lowers `unread_count` to at most the number of stored peer messages with
        /// `seq > read_through_seq`. Returns `Ok(None)` if no conversation row exists, or
        /// `Ok(Some((remaining_unread, changed)))` where `changed` is `true` iff `unread_count`
        /// strictly decreased.
        pub(crate) fn reconcile_local_read_state_tx(
            tx: &crate::storage::SqlTx<'_>,
            conversation_id: &str,
            read_through_seq: i64,
        ) -> Result<Option<(i64, bool)>, MLSError> {
            let conv_id_db = Self::normalize_conversation_id(conversation_id);
            if conv_id_db.is_empty() {
                return Ok(None);
            }
            let read_through_seq = read_through_seq.max(0);
            let current_unread: Option<i64> = tx
                .conn()
                .prepare_cached(
                    "SELECT unread_count FROM conversations WHERE conversation_id = ?1;",
                )
                .and_then(|mut s| {
                    s.query_row(rusqlite::params![&conv_id_db], |row| row.get(0))
                        .optional()
                })
                .map_err(|e| MLSError::Internal(format!("read unread_count: {e}")))?;
            let Some(unread) = current_unread else {
                return Ok(None);
            };
            if unread <= 0 {
                return Ok(Some((0, false)));
            }
            // Existing databases and older writers have no classification. Only inspect
            // those rows above the read point, never the entire archive on extension open.
            let legacy_visible = tx
                .conn()
                .prepare_cached(
                    "SELECT plaintext_json FROM messages WHERE conversation_id = ?1 \
                     AND is_own = 0 AND seq > ?2 AND is_displayable IS NULL;",
                )
                .and_then(|mut stmt| {
                    let mut rows = stmt.query(rusqlite::params![&conv_id_db, read_through_seq])?;
                    let mut visible = 0i64;
                    while let Some(row) = rows.next()? {
                        let body: String = row.get(0)?;
                        if crate::messaging::receive::classify_canonical_message_body(
                            body.as_bytes(),
                        )
                        .is_ok_and(|parsed| parsed.is_displayable)
                        {
                            visible += 1;
                        }
                    }
                    Ok(visible)
                })
                .map_err(|e| MLSError::Internal(format!("classify legacy unread rows: {e}")))?;
            tx.conn()
                .prepare_cached(
                    "UPDATE conversations SET unread_count = MIN(unread_count, ?3 + ( \
                        SELECT COUNT(*) FROM messages \
                        WHERE messages.conversation_id = ?1 AND messages.is_own = 0 \
                          AND messages.is_displayable = 1 AND messages.seq > ?2 \
                     )) WHERE conversation_id = ?1;",
                )
                .and_then(|mut s| {
                    s.execute(rusqlite::params![
                        &conv_id_db,
                        read_through_seq,
                        legacy_visible
                    ])
                })
                .map_err(|e| MLSError::Internal(format!("mark conversation read: {e}")))?;
            let remaining: Option<i64> = tx
                .conn()
                .prepare_cached(
                    "SELECT unread_count FROM conversations WHERE conversation_id = ?1;",
                )
                .and_then(|mut s| {
                    s.query_row(rusqlite::params![&conv_id_db], |row| row.get(0))
                        .optional()
                })
                .map_err(|e| MLSError::Internal(format!("read unread_count: {e}")))?;
            let remaining = remaining.unwrap_or(0);
            Ok(Some((remaining, remaining < unread)))
        }

        /// Reconcile local `conversations.unread_count` for `conversation_id` against
        /// `read_through_seq` in a single SQLite write transaction.
        ///
        /// Returns `(remaining_unread, changed)` where `changed` is `true` iff `unread_count`
        /// strictly decreased.
        #[allow(dead_code)]
        pub(crate) fn reconcile_local_read_state(
            &self,
            conversation_id: &str,
            read_through_seq: i64,
        ) -> Result<(i64, bool), MLSError> {
            self.db.write_tx(|tx| {
                Ok(
                    Self::reconcile_local_read_state_tx(tx, conversation_id, read_through_seq)?
                        .unwrap_or((0, false)),
                )
            })
        }

        /// Record that the user has read `conversation_id` through `read_through_seq` and
        /// return the conversation's remaining unread count.
        ///
        /// `unread_count` is incremented as peer messages (and undecryptable-gap rows) land, so
        /// it is recomputed here from the stored peer rows above the read point rather than
        /// zeroed: a message that arrived after the reader's newest visible row stays unread.
        /// Reading only ever lowers the count, so a delayed call that names an older read point
        /// cannot bring already-read messages back.
        /// This is purely local state; it needs no network, signer or archive session, so a
        /// failed server acknowledgement or a disabled archive never leaves a read
        /// conversation marked unread. When Labyrinth backup is enabled, advancing past the
        /// stored `native.read_watermark:` queues a coalesced `pending_ops` entry drained on
        /// `flush_labyrinth_queue_report`. The recount runs in one write transaction, so it never
        /// races the read-modify-write increments, which also hold a write transaction.
        pub fn mark_conversation_read(
            &self,
            conversation_id: &str,
            read_through_seq: i64,
        ) -> Result<i64, MLSError> {
            let trimmed = conversation_id.trim();
            if trimmed.is_empty() {
                return Err(MLSError::invalid_input(
                    "mark_conversation_read requires a conversation_id",
                ));
            }
            let conv_id_db = Self::normalize_conversation_id(trimmed);
            let read_through_seq = read_through_seq.max(0);
            let (remaining, changed) = self.db.write_tx(|tx| {
                let Some((remaining, changed)) =
                    Self::reconcile_local_read_state_tx(tx, &conv_id_db, read_through_seq)?
                else {
                    return Ok((0, false));
                };
                let local_key = format!(
                    "{}{conv_id_db}",
                    super::message_erase::LOCAL_READ_WATERMARK_PREFIX
                );
                let prev = tx
                    .get_account_meta(&local_key)?
                    .and_then(|raw| raw.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                if read_through_seq > prev {
                    tx.put_account_meta(
                        &local_key,
                        &read_through_seq.to_string(),
                        self.hooks.now_ms(),
                    )?;
                }
                #[cfg(feature = "labyrinth")]
                self.maybe_enqueue_pending_read_state_tx(tx, &conv_id_db, read_through_seq as u64)?;
                Ok((remaining, changed))
            })?;
            if changed {
                self.notify(PlatformChangeEvent::ConversationsUpdated);
            }
            Ok(remaining)
        }

        /// Lowest `seq >= 1` of this conversation's `native_archive_receipt` pending ops (NSE/push
        /// entries still awaiting foreground `I13` receipt verification), or `None`.
        ///
        /// Filters in SQL through the native `message_conversation` generated column, which is
        /// `json_extract(payload_json, '$.conversation_id')` for valid JSON payloads of this kind,
        /// served by `idx_pending_ops_kind_conversation`. The `CASE` keeps every JSON function
        /// behind `json_valid`, so a malformed payload is skipped as the former per-row
        /// `serde_json` scan skipped it; `json_type` matches `as_str()` / `as_i64()` exactly.
        pub(crate) fn min_pending_archive_receipt_seq(
            conn: &rusqlite::Connection,
            conv_id_db: &str,
        ) -> Result<Option<i64>, MLSError> {
            conn.prepare_cached(
                "SELECT MIN(json_extract(payload_json, '$.seq')) FROM pending_ops \
                 WHERE op_kind = 'native_archive_receipt' AND message_conversation = ?1 \
                   AND CASE WHEN json_valid(payload_json) THEN \
                       json_type(payload_json, '$.conversation_id') = 'text' \
                       AND json_type(payload_json, '$.seq') = 'integer' \
                       AND json_extract(payload_json, '$.seq') >= 1 \
                   ELSE 0 END;",
            )
            .and_then(|mut s| s.query_row(rusqlite::params![conv_id_db], |row| row.get(0)))
            .map_err(|e| MLSError::Internal(format!("query pending_ops ack clamp: {e}")))
        }

        /// Compute the clamped `(safe_seq, generation)` watermark eligible for `acknowledgeEntries`
        /// or WP-3 piggybacked `sendMessage.acknowledge` inside an active SQLite transaction.
        /// Returns `Ok(None)` when no advancement past `current_acked_seq` is safe.
        pub(crate) fn compute_clamped_ack_watermark_conn(
            conn: &rusqlite::Connection,
            normalized_did: &str,
            conv_id_db: &str,
            up_to_seq_cap: Option<i64>,
        ) -> Result<Option<(i64, i64)>, MLSError> {
            let row_opt: Option<(i64, i64, i64)> = conn
                .prepare_cached(
                    "SELECT last_seq, acked_seq, generation FROM conversations WHERE conversation_id = ?1;",
                )
                .and_then(|mut s| {
                    s.query_row(rusqlite::params![conv_id_db], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })
                    .optional()
                })
                .map_err(|e| MLSError::Internal(format!("query conversation ack bounds: {e}")))?;
            let Some((last_seq, current_acked_seq, generation)) = row_opt else {
                return Ok(None);
            };
            let mut safe_seq = match up_to_seq_cap {
                Some(cap) => cap.min(last_seq),
                None => last_seq,
            };
            if safe_seq < 1 || safe_seq <= current_acked_seq {
                return Ok(None);
            }

            // Clamp strictly below any NSE/push entry still awaiting canonical foreground I13 receipt verification.
            if let Some(p_seq) = Self::min_pending_archive_receipt_seq(conn, conv_id_db)? {
                safe_seq = safe_seq.min(p_seq - 1);
            }

            // Clamp strictly below any un-archived undecryptable entry gap so transient DS retention is preserved.
            {
                let prefix = format!("native.undecryptable:{conv_id_db}:");
                let upper = format!("native.undecryptable:{conv_id_db};");
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT state_key, value_bytes FROM labyrinth_state \
                         WHERE state_key >= ?1 AND state_key < ?2;",
                    )
                    .map_err(|e| {
                        MLSError::Internal(format!("prepare undecryptable gap ack clamp: {e}"))
                    })?;
                let rows = stmt
                    .query_map(rusqlite::params![prefix, upper], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })
                    .map_err(|e| {
                        MLSError::Internal(format!("query undecryptable gap ack clamp: {e}"))
                    })?;
                for row in rows {
                    let (_, bytes) = row.map_err(|e| {
                        MLSError::Internal(format!("read undecryptable gap ack clamp: {e}"))
                    })?;
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if let Some(gap_seq) = val["seq"].as_i64().filter(|s| *s >= 1) {
                            safe_seq = safe_seq.min(gap_seq - 1);
                        }
                    }
                }
            }

            // When an active Labyrinth Space mailbox session is established on this account,
            // clamp to durable archived watermark (strictly below the lowest unflushed
            // `labyrinth_queue` item for this conversation).
            let status_raw: Option<Vec<u8>> = conn
                .prepare_cached(
                    "SELECT value_bytes FROM labyrinth_state WHERE state_key = 'status_json';",
                )
                .and_then(|mut s| s.query_row([], |r| r.get(0)).optional())
                .map_err(|e| MLSError::Internal(format!("query labyrinth status_json: {e}")))?;
            let backup_enabled = status_raw
                .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
                .is_some_and(|st| st.backup_enabled);
            if backup_enabled {
                let session_key = format!("native.session:{normalized_did}");
                let has_session: bool = conn
                    .prepare_cached("SELECT 1 FROM labyrinth_state WHERE state_key = ?1;")
                    .and_then(|mut s| {
                        s.query_row(rusqlite::params![&session_key], |_| Ok(true))
                            .optional()
                    })
                    .map_err(|e| {
                        MLSError::Internal(format!("query labyrinth native.session: {e}"))
                    })?
                    .unwrap_or(false);
                if has_session {
                    let min_unflushed: Option<i64> = conn
                        .prepare_cached(
                            "SELECT MIN(seq) FROM labyrinth_queue WHERE conversation_id = ?1 AND seq >= 1;",
                        )
                        .and_then(|mut s| s.query_row(rusqlite::params![conv_id_db], |row| row.get(0)))
                        .map_err(|e| {
                            MLSError::Internal(format!("query labyrinth_queue ack clamp: {e}"))
                        })?;
                    if let Some(q_seq) = min_unflushed {
                        safe_seq = safe_seq.min(q_seq - 1);
                    }
                }
            }

            if safe_seq < 1 || safe_seq <= current_acked_seq {
                return Ok(None);
            }
            Ok(Some((safe_seq, generation.max(0))))
        }

        /// Commit `acked_seq` locally BEFORE dispatching signed `blue.catbird.chat.acknowledgeEntries` (`I2`, `I6`, `I14`).
        pub fn acknowledge_entries_up_to(
            &self,
            conversation_id: &str,
            up_to_seq: i64,
        ) -> Result<(), MLSError> {
            if up_to_seq < 1 {
                return Err(MLSError::invalid_input(
                    "acknowledge_entries_up_to requires up_to_seq >= 1",
                ));
            }
            let endpoint = format!(
                "{}/xrpc/blue.catbird.chat.acknowledgeEntries",
                self.config.home_ds_endpoint.trim_end_matches('/')
            );
            let device_uuid =
                uuid::Uuid::parse_str(self.config.device_id.trim()).map_err(|_| {
                    MLSError::invalid_input(
                        "CatbirdMlsClientConfig.device_id must be a canonical UUIDv4",
                    )
                })?;
            if device_uuid.get_version_num() != 4 {
                return Err(MLSError::invalid_input(
                    "CatbirdMlsClientConfig.device_id must be UUID version 4",
                ));
            }
            let conv_uuid = uuid::Uuid::parse_str(conversation_id.trim()).map_err(|_| {
                MLSError::invalid_input("conversation_id must be a canonical UUIDv4")
            })?;
            if conv_uuid.get_version_num() != 4 {
                return Err(MLSError::invalid_input(
                    "conversation_id must be UUID version 4",
                ));
            }
            let canonical_device_id = device_uuid.hyphenated().to_string();
            let canonical_conv_id = conv_uuid.hyphenated().to_string();
            let (pub_key, sign_fn) = self.load_device_ed25519_signer()?;

            // Fast read-only short-circuit when `up_to_seq` cannot advance `acked_seq`,
            // avoiding both `BEGIN IMMEDIATE` and any HTTP / CBOR work.
            let needs_ack = self.db.read_tx(|tx| {
                let row_opt: Option<(i64, i64)> = tx
                    .conn()
                    .prepare_cached(
                        "SELECT last_seq, acked_seq FROM conversations WHERE conversation_id = ?1;",
                    )
                    .and_then(|mut s| {
                        s.query_row(rusqlite::params![&canonical_conv_id], |row| {
                            Ok((row.get(0)?, row.get(1)?))
                        })
                        .optional()
                    })
                    .map_err(|e| {
                        MLSError::Internal(format!("query conversation ack bounds: {e}"))
                    })?;
                let Some((last_seq, current_acked_seq)) = row_opt else {
                    return Ok(false);
                };
                let safe_seq = up_to_seq.min(last_seq);
                Ok(safe_seq >= 1 && safe_seq > current_acked_seq)
            })?;
            if !needs_ack {
                return Ok(());
            }

            let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(pub_key));
            let conv_id_db = canonical_conv_id.clone();
            let normalized_did = self.normalized_did.clone();
            let ack_meta = Arc::new(Mutex::new((0_i64, 1_i64)));
            let ack_meta_tx = Arc::clone(&ack_meta);
            let transport = Arc::clone(&self.transport);
            let hooks = self.hooks.clone();

            persist_entries_then_acknowledge_sync(
                &self.db,
                move |tx| {
                    let row_opt: Option<(i64, i64, i64)> = tx
                        .conn()
                        .prepare_cached(
                            "SELECT last_seq, acked_seq, generation FROM conversations WHERE conversation_id = ?1;",
                        )
                        .and_then(|mut s| {
                            s.query_row(rusqlite::params![&conv_id_db], |row| {
                                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                            })
                            .optional()
                        })
                        .map_err(|e| {
                            MLSError::Internal(format!("query conversation ack bounds: {e}"))
                        })?;
                    let Some((last_seq, current_acked_seq, generation)) = row_opt else {
                        return Ok(Vec::new());
                    };

                    let mut safe_seq = up_to_seq.min(last_seq);

                    // Clamp strictly below any NSE/push entry still awaiting canonical foreground I13 receipt verification.
                    if let Some(p_seq) =
                        Self::min_pending_archive_receipt_seq(tx.conn(), conv_id_db.as_str())?
                    {
                        safe_seq = safe_seq.min(p_seq - 1);
                    }

                    // Clamp strictly below any un-archived undecryptable entry gap so transient DS retention is preserved.
                    {
                        let prefix = format!("native.undecryptable:{conv_id_db}:");
                        let mut stmt = tx
                            .conn()
                            .prepare_cached(
                                "SELECT state_key, value_bytes FROM labyrinth_state \
                                 WHERE state_key >= ?1 AND state_key < ?2;",
                            )
                            .map_err(|e| {
                                MLSError::Internal(format!(
                                    "prepare undecryptable gap ack clamp: {e}"
                                ))
                            })?;
                        let upper = format!("native.undecryptable:{conv_id_db};");
                        let rows = stmt
                            .query_map(rusqlite::params![prefix, upper], |row| {
                                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                            })
                            .map_err(|e| {
                                MLSError::Internal(format!(
                                    "query undecryptable gap ack clamp: {e}"
                                ))
                            })?;
                        for row in rows {
                            let (_, bytes) = row.map_err(|e| {
                                MLSError::Internal(format!(
                                    "read undecryptable gap ack clamp: {e}"
                                ))
                            })?;
                            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                                if let Some(gap_seq) = val["seq"].as_i64().filter(|s| *s >= 1) {
                                    safe_seq = safe_seq.min(gap_seq - 1);
                                }
                            }
                        }
                    }

                    // When an active Labyrinth Space mailbox session is established on this account,
                    // clamp to durable archived watermark (strictly below the lowest unflushed
                    // `labyrinth_queue` item for this conversation).
                    let backup_active = tx
                        .get_labyrinth_state("status_json")?
                        .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
                        .is_some_and(|st| st.backup_enabled)
                        && tx
                            .get_labyrinth_state(&format!("native.session:{normalized_did}"))?
                            .is_some();
                    if backup_active {
                        let min_unflushed: Option<i64> = tx
                            .conn()
                            .prepare_cached(
                                "SELECT MIN(seq) FROM labyrinth_queue WHERE conversation_id = ?1 AND seq >= 1;",
                            )
                            .and_then(|mut s| s.query_row(rusqlite::params![&conv_id_db], |row| row.get(0)))
                            .map_err(|e| {
                                MLSError::Internal(format!(
                                    "query labyrinth_queue ack clamp: {e}"
                                ))
                            })?;
                        if let Some(q_seq) = min_unflushed {
                            safe_seq = safe_seq.min(q_seq - 1);
                        }
                    }

                    if safe_seq < 1 || safe_seq <= current_acked_seq {
                        return Ok(Vec::new());
                    }

                    tx.conn()
                        .prepare_cached(
                            "UPDATE conversations SET acked_seq = MAX(acked_seq, ?1) WHERE conversation_id = ?2;",
                        )
                        .and_then(|mut s| s.execute(rusqlite::params![safe_seq, &conv_id_db]))
                        .map_err(|e| MLSError::Internal(format!("update acked_seq: {e}")))?;
                    let auth_gen = tx
                        .get_account_meta("auth_generation")?
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(1)
                        .max(1);
                    if let Ok(mut guard) = ack_meta_tx.lock() {
                        *guard = (generation.max(0), auth_gen);
                    }
                    Ok(vec![safe_seq])
                },
                move |seqs| {
                    let effective_seq = seqs.into_iter().max().unwrap_or(up_to_seq);
                    let (generation, auth_generation) =
                        ack_meta.lock().map(|g| *g).unwrap_or((1, 1));
                    let signed_at = hooks.now_rfc3339_millis();
                    let transcript_payload = AckTranscriptPayload {
                        key_id: &key_id,
                        up_to_seq: effective_seq,
                        signed_at: &signed_at,
                        generation,
                        actor_device_id: canonical_device_id.clone(),
                        auth_generation,
                        conversation_id: canonical_conv_id.clone(),
                    };
                    let cbor = serde_ipld_dagcbor::to_vec(&transcript_payload).map_err(|e| {
                        MLSError::Internal(format!("encode ack transcript DAG-CBOR: {e}"))
                    })?;
                    let mut transcript =
                        Vec::with_capacity(ACK_ENTRIES_SIGNATURE_DOMAIN.len() + cbor.len());
                    transcript.extend_from_slice(ACK_ENTRIES_SIGNATURE_DOMAIN);
                    transcript.extend_from_slice(&cbor);
                    let sig_64 = sign_fn(&transcript)?;

                    let body = serde_json::to_vec(&serde_json::json!({
                        "conversationId": canonical_conv_id,
                        "generation": generation,
                        "actorDeviceId": canonical_device_id,
                        "keyId": key_id,
                        "authGeneration": auth_generation,
                        "upToSeq": effective_seq,
                        "signedAt": signed_at,
                        "signature": { "$bytes": BASE64_STANDARD.encode(sig_64) },
                    }))
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                    let resp = transport.execute_http(PlatformHttpRequest {
                        method: "POST".to_string(),
                        url: endpoint,
                        headers: vec![PlatformHttpHeader {
                            name: "content-type".to_string(),
                            value: "application/json".to_string(),
                        }],
                        body: Some(body),
                    })?;
                    if resp.status >= 400 {
                        // Declared codes (`ConversationNotFound` after a close race) reach `sync`.
                        return Err(super::live_plane::chat_response_error(
                            "POST acknowledgeEntries",
                            &resp,
                        ));
                    }
                    Ok(())
                },
            )
            .map(|_| ())
        }

        // ---------------------------------------------------------------------
        // Labyrinth 1.1 Backup, 40-char Recovery Code, Passkey PRF, PQ OTC, & Revocation
        // ---------------------------------------------------------------------

        pub fn labyrinth_status(&self) -> Result<LabyrinthBackupStatus, MLSError> {
            // Local-only: a held directory publication or device-activation refresh is retried
            // by `flush_labyrinth_queue` (with failure backoff), never by a status read.
            self.db.read_tx(|tx| {
                let bytes = tx.get_labyrinth_state("status_json")?.ok_or_else(|| {
                    MLSError::InvalidState("Labyrinth status not initialized".to_string())
                })?;
                serde_json::from_slice(&bytes)
                    .map_err(|e| MLSError::Internal(format!("parse LabyrinthBackupStatus: {e}")))
            })
        }

        /// Bind a WebAuthn passkey PRF 32-byte output to the Partridge virtual device (`Spec §6.7`).
        pub fn register_passkey_prf(
            &self,
            credential_id: Vec<u8>,
            prf_output_32: Vec<u8>,
        ) -> Result<LabyrinthBackupStatus, MLSError> {
            self.register_passkey_prf_with_rp_id(credential_id, prf_output_32, None)
        }

        /// Bind a WebAuthn passkey PRF 32-byte output to a Partridge virtual device tagged
        /// with WebAuthn `rpId` (e.g. `Some("passkey.catbird.blue")`, `U3`).
        pub fn register_passkey_prf_with_rp_id(
            &self,
            credential_id: Vec<u8>,
            prf_output_32: Vec<u8>,
            rp_id: Option<String>,
        ) -> Result<LabyrinthBackupStatus, MLSError> {
            if credential_id.is_empty() || prf_output_32.len() != 32 {
                return Err(MLSError::invalid_input(
                    "passkey PRF requires non-empty credential_id and 32-byte PRF output",
                ));
            }
            #[cfg(not(feature = "labyrinth"))]
            {
                let _ = (prf_output_32, rp_id);
                Err(MLSError::InvalidState(
                    "Labyrinth feature is disabled".into(),
                ))
            }
            #[cfg(feature = "labyrinth")]
            {
                let prf_output_32 = Zeroizing::new(prf_output_32);
                self.persist_native_passkey_recovery(
                    &credential_id,
                    &prf_output_32,
                    rp_id.as_deref(),
                )?;
                let now_ms = self.hooks.now_ms();
                let status = self.db.write_tx(|tx| {
                    let raw = tx.get_labyrinth_state("status_json")?.ok_or_else(|| {
                        MLSError::InvalidState("Labyrinth status not initialized".to_string())
                    })?;
                    let mut st: LabyrinthBackupStatus = serde_json::from_slice(&raw)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                    st.has_passkey_prf = true;
                    st.recovery_method_stale = false;
                    st.rotation_exclusions.retain(|exclusion| {
                        exclusion.recovery_method.as_deref() != Some("passkey")
                    });
                    tx.put_labyrinth_state("passkey_credential_id", &credential_id, now_ms)?;
                    if let Some(ref rp) = rp_id {
                        tx.put_labyrinth_state("passkey_rp_id", rp.as_bytes(), now_ms)?;
                    }
                    tx.put_labyrinth_state(
                        "status_json",
                        &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                        now_ms,
                    )?;
                    Ok(st)
                })?;
                self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
                    epoch_seq: status.epoch_seq,
                });
                Ok(status)
            }
        }

        /// List verified passkey virtual-device bundles filtered by WebAuthn `rpId` (`U3`).
        pub fn list_passkey_bundles_for_rp_id(
            &self,
            rp_id: String,
        ) -> Result<Vec<PasskeyBundleView>, MLSError> {
            #[cfg(feature = "labyrinth")]
            {
                self.list_native_passkey_bundles_for_rp_id(&rp_id)
            }
            #[cfg(not(feature = "labyrinth"))]
            {
                let _ = rp_id;
                Err(MLSError::InvalidState(
                    "Labyrinth feature is disabled".into(),
                ))
            }
        }

        /// Generate a 6-digit One-Time Code (`OTC`) on an enrolled device (`I16` hybrid `CPace + ML-KEM-768`).
        pub fn initiate_otc_pairing(&self) -> Result<OtcPairingOffer, MLSError> {
            if self.is_handle_closed() {
                return Err(MLSError::ContextClosed);
            }
            #[cfg(not(feature = "labyrinth"))]
            {
                Err(MLSError::InvalidState(
                    "Labyrinth feature is disabled".into(),
                ))
            }
            #[cfg(feature = "labyrinth")]
            {
                self.ensure_native_archive_ready_for_otc_offer()?;
                let code = self
                    .hooks
                    .with_labyrinth_rng(labyrinth::otc::OneTimeCode::generate)
                    .map_err(|e| MLSError::Cryptography(format!("generate OneTimeCode: {e}")))?;
                let raw_digits = code.as_str().to_string();
                let formatted_code = code.format_grouped();
                let now_ms = self.hooks.now_ms();
                let expires_at_ms = now_ms.saturating_add(5 * 60 * 1000);
                let mut salt = [0u8; 16];
                self.hooks.fill_bytes(&mut salt);
                let mut hasher = Sha256::new();
                hasher.update(b"catbird.otc.offer.v1\0");
                hasher.update(salt);
                hasher.update(raw_digits.as_bytes());
                let code_digest_hex = hex::encode(hasher.finalize());
                let offer_state = serde_json::json!({
                    "salt_hex": hex::encode(salt),
                    "code_digest_hex": code_digest_hex,
                    "expires_at_ms": expires_at_ms,
                    "attempts": 0_u8,
                });
                self.db.write_tx(|tx| {
                    let _ = tx.conn().execute(
                        "DELETE FROM labyrinth_state WHERE state_key = 'pending_otc_digits'",
                        [],
                    );
                    tx.put_labyrinth_state(
                        "pending_otc_offer",
                        &serde_json::to_vec(&offer_state)
                            .map_err(|e| MLSError::Internal(e.to_string()))?,
                        now_ms,
                    )
                })?;
                *self
                    .pending_otc_offer_digits
                    .lock()
                    .map_err(|_| MLSError::lock_poisoned("pending_otc_offer_digits"))? =
                    Some(zeroize::Zeroizing::new(raw_digits.clone()));
                Ok(OtcPairingOffer {
                    six_digit_code: raw_digits,
                    formatted_code,
                })
            }
        }

        /// Start a live 2-device CPace+ML-KEM-768 OTC session as the new device,
        /// publishing the initiator `otcSession` record into `OwnerMailbox`.
        pub fn start_otc_pairing(
            &self,
            six_digit_code: &str,
        ) -> Result<OtcInitiatedSession, MLSError> {
            if self.is_handle_closed() {
                return Err(MLSError::ContextClosed);
            }
            #[cfg(feature = "labyrinth")]
            {
                self.start_live_otc_pairing(six_digit_code)
            }
            #[cfg(not(feature = "labyrinth"))]
            {
                let _ = six_digit_code;
                Err(MLSError::InvalidState(
                    "Labyrinth feature is disabled".into(),
                ))
            }
        }

        /// Respond to a live 2-device `otcSession` in `OwnerMailbox` as an enrolled device.
        /// Enforces the 5-minute TTL and 3-attempt bound on any locally initiated offer.
        pub fn respond_otc_pairing(
            &self,
            session_id_hex: &str,
            six_digit_code: Option<&str>,
        ) -> Result<(), MLSError> {
            if self.is_handle_closed() {
                return Err(MLSError::ContextClosed);
            }
            #[cfg(feature = "labyrinth")]
            {
                self.respond_live_otc_pairing(session_id_hex, six_digit_code)
            }
            #[cfg(not(feature = "labyrinth"))]
            {
                let _ = (session_id_hex, six_digit_code);
                Err(MLSError::InvalidState(
                    "Labyrinth feature is disabled".into(),
                ))
            }
        }

        /// Complete a hybrid PQ `CPace + ephemeral ML-KEM-768` OTC handshake (`I16`)
        /// over `OwnerMailbox` (`otcSession`) and advance epoch `E -> E+1`.
        pub fn complete_otc_pairing(
            &self,
            six_digit_code: &str,
        ) -> Result<OtcPairingCompletion, MLSError> {
            if self.is_handle_closed() {
                return Err(MLSError::ContextClosed);
            }
            #[cfg(not(feature = "labyrinth"))]
            {
                let _ = six_digit_code;
                Err(MLSError::InvalidState(
                    "Labyrinth feature is disabled".into(),
                ))
            }
            #[cfg(feature = "labyrinth")]
            let parsed = labyrinth::otc::OneTimeCode::parse(six_digit_code)
                .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;

            #[cfg(feature = "labyrinth")]
            {
                self.load_pending_otc_initiator_if_needed()?;
                let has_pending_live = self
                    .pending_otc_initiator
                    .lock()
                    .map(|g| g.is_some())
                    .unwrap_or(false);
                if has_pending_live {
                    return self.complete_live_otc_pairing(parsed.as_str());
                }
                #[cfg(not(any(test, feature = "test-utils", feature = "sim")))]
                {
                    Err(MLSError::InvalidState(
                        "No pending live OTC initiator session; call start_otc_pairing on this device and respond_otc_pairing on an enrolled device first".into(),
                    ))
                }
                #[cfg(any(test, feature = "test-utils", feature = "sim"))]
                if !self.offline_archive_for_test {
                    return Err(MLSError::InvalidState(
                        "No pending live OTC initiator session; call start_otc_pairing on this device and respond_otc_pairing on an enrolled device first".into(),
                    ));
                }
            }

            #[cfg(all(
                feature = "labyrinth",
                any(test, feature = "test-utils", feature = "sim")
            ))]
            {
                let stored = self
                    .pending_otc_offer_digits
                    .lock()
                    .map_err(|_| MLSError::lock_poisoned("pending_otc_offer_digits"))?
                    .take()
                    .ok_or_else(|| {
                        MLSError::InvalidState("No active offline test OTC offer".into())
                    })?;
                let responder_code = labyrinth::otc::OneTimeCode::parse(stored.as_str())
                    .map_err(|e| MLSError::Internal(format!("stored OTC invalid: {e}")))?;
                let (initiator, init_msg) = self
                    .hooks
                    .with_labyrinth_rng(|| {
                        labyrinth::otc::Initiator::start(&parsed, &self.normalized_did)
                    })
                    .map_err(|e| MLSError::Cryptography(format!("OTC Initiator::start: {e}")))?;
                let ek_len = init_msg.ek_otc.len() as u32;
                let sid = init_msg.sid.to_vec();
                let mut responder =
                    labyrinth::otc::Responder::new(responder_code, &self.normalized_did);
                let (resp_msg, resp_key) = self
                    .hooks
                    .with_labyrinth_rng(|| responder.respond(&init_msg))
                    .map_err(|e| MLSError::Cryptography(format!("OTC Responder::respond: {e}")))?;
                let ct_len = resp_msg.kem_ct.len() as u32;
                let init_key = initiator
                    .finish(&resp_msg)
                    .map_err(|e| MLSError::Cryptography(format!("OTC Initiator::finish: {e}")))?;
                if init_key.as_bytes() != resp_key.as_bytes() {
                    return Err(MLSError::insufficient_permissions(
                        "hybrid PQ CPace + ML-KEM-768 OTC code mismatch",
                    ));
                }
                let now_ms = self.hooks.now_ms();
                #[cfg(feature = "labyrinth")]
                let rotated_remote = self.rotate_native_archive(None)?;
                let new_epoch_seq = self.db.write_tx(|tx| {
                    let raw = tx.get_labyrinth_state("status_json")?.ok_or_else(|| {
                        MLSError::InvalidState("Labyrinth status not initialized".to_string())
                    })?;
                    let mut st: LabyrinthBackupStatus = serde_json::from_slice(&raw)
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                    #[cfg(feature = "labyrinth")]
                    {
                        st.archive_established = true;
                        st.epoch_seq = rotated_remote.new_epoch;
                        st.rotation_exclusions = rotated_remote.exclusions.clone();
                    }
                    #[cfg(not(feature = "labyrinth"))]
                    {
                        st.epoch_seq = st.epoch_seq.saturating_add(1);
                    }
                    if !st.active_device_ids.contains(&self.config.device_id) {
                        st.active_device_ids.push(self.config.device_id.clone());
                    }
                    tx.upsert_mutation_journal(&MutationJournalRow {
                        journal_id: format!("otc-epoch-{}", st.epoch_seq),
                        op_type: "epoch_rotation".to_string(),
                        epoch_seq: st.epoch_seq,
                        state_json: serde_json::json!({ "trigger": "otc_pq_pairing" }).to_string(),
                        status: "completed".to_string(),
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                    })?;
                    tx.put_labyrinth_state(
                        "status_json",
                        &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                        now_ms,
                    )?;
                    Ok(st.epoch_seq)
                })?;
                self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
                    epoch_seq: new_epoch_seq,
                });
                Ok(OtcPairingCompletion {
                    session_id: sid,
                    initiator_mlkem768_ek_len: ek_len,
                    responder_mlkem768_ct_len: ct_len,
                    new_epoch_seq,
                })
            }
        }

        /// Revoke a peer Labyrinth device and rotate mailbox epoch `E -> E+1`.
        pub fn revoke_labyrinth_device(
            &self,
            target_device_id: &str,
        ) -> Result<LabyrinthRevocationOutcome, MLSError> {
            if target_device_id.trim().is_empty() {
                return Err(MLSError::invalid_input(
                    "target_device_id must not be empty",
                ));
            }
            if self.is_handle_closed() {
                return Err(MLSError::ContextClosed);
            }
            let now_ms = self.hooks.now_ms();
            #[cfg(feature = "labyrinth")]
            let (_receipt_guard, prior_needs_attention) = {
                let valid_key = hex::decode(target_device_id.trim())
                    .ok()
                    .is_some_and(|key| key.len() == 32);
                if !valid_key {
                    return Err(MLSError::invalid_input(
                        "target_device_id must be a 32-byte Labyrinth device key",
                    ));
                }
                self.ensure_recovery_share_home_service_pin()?;
                // A committed rotation can mint the only copy of a new code.
                // Persist the reminder before the mutation starts.
                let guard = self.lock_recovery_receipts()?;
                let prior_needs_attention = self.begin_recovery_generation()?.0;
                (guard, prior_needs_attention)
            };
            #[cfg_attr(not(feature = "labyrinth"), allow(unused_mut))]
            let mut fallback_status = self.labyrinth_status()?;
            #[cfg(feature = "labyrinth")]
            let rotated_remote = self.rotate_native_archive(Some(target_device_id))?;
            let status = self.db.write_tx(|tx| {
                let raw = tx.get_labyrinth_state("status_json")?.ok_or_else(|| {
                    MLSError::InvalidState("Labyrinth status not initialized".to_string())
                })?;
                let mut st: LabyrinthBackupStatus =
                    serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
                st.active_device_ids.retain(|d| d != target_device_id);
                #[cfg(feature = "labyrinth")]
                {
                    st.archive_established = true;
                    st.epoch_seq = rotated_remote.new_epoch;
                    st.rotation_exclusions = rotated_remote.exclusions.clone();
                    st.recovery_needs_attention =
                        prior_needs_attention || rotated_remote.rekeyed_recovery_code.is_some();
                    if st.recovery_needs_attention {
                        st.has_recovery_code = true;
                    }
                    if !rotated_remote.rekeyed_passkeys.is_empty() {
                        st.has_passkey_prf = false;
                    }
                }
                #[cfg(not(feature = "labyrinth"))]
                {
                    st.epoch_seq = st.epoch_seq.saturating_add(1);
                }
                tx.upsert_mutation_journal(&MutationJournalRow {
                    journal_id: format!("revoke-{target_device_id}-{}", st.epoch_seq),
                    op_type: "device_revocation".to_string(),
                    epoch_seq: st.epoch_seq,
                    state_json: serde_json::json!({ "revokedDeviceId": target_device_id })
                        .to_string(),
                    status: "completed".to_string(),
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                })?;
                tx.put_labyrinth_state(
                    "status_json",
                    &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                    now_ms,
                )?;
                Ok(st)
            });
            let status = match status {
                Ok(status) => status,
                Err(error) => {
                    // Keep the code in the return value even if this UI status
                    // refresh fails. The reminder was already committed.
                    tracing::warn!(%error, "archive revocation committed but status refresh failed");
                    #[cfg(feature = "labyrinth")]
                    {
                        fallback_status.epoch_seq = rotated_remote.new_epoch;
                        fallback_status.rotation_exclusions = rotated_remote.exclusions.clone();
                        fallback_status.recovery_needs_attention =
                            prior_needs_attention || rotated_remote.rekeyed_recovery_code.is_some();
                        fallback_status.has_recovery_code |=
                            rotated_remote.rekeyed_recovery_code.is_some();
                        if !rotated_remote.rekeyed_passkeys.is_empty() {
                            fallback_status.has_passkey_prf = false;
                        }
                    }
                    fallback_status
                }
            };
            self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
                epoch_seq: status.epoch_seq,
            });
            Ok(LabyrinthRevocationOutcome {
                status,
                #[cfg(feature = "labyrinth")]
                rekeyed_recovery_code: rotated_remote.rekeyed_recovery_code,
                #[cfg(not(feature = "labyrinth"))]
                rekeyed_recovery_code: None,
                #[cfg(feature = "labyrinth")]
                rekeyed_passkey_ids: rotated_remote.rekeyed_passkeys,
                #[cfg(not(feature = "labyrinth"))]
                rekeyed_passkey_ids: Vec::new(),
            })
        }

        /// Import Space history messages into local `<did_hash>.db` (`I13`).
        /// History does not advance the live entry cursor: missing messages and MLS commits
        /// before the imported sequence must still be reconciled by `sync`.
        pub fn import_conversation_history(
            &self,
            conversation_id: &str,
            messages: Vec<MessageRow>,
        ) -> Result<u32, MLSError> {
            let count = self.db.write_tx(|tx| {
                let mut imported = 0u32;
                for msg in &messages {
                    if msg.conversation_id != conversation_id {
                        return Err(MLSError::invalid_input(
                            "history message conversation_id mismatch",
                        ));
                    }
                    if msg.message_id.trim().is_empty() || msg.seq < 0 {
                        return Err(MLSError::invalid_input(
                            "history message requires non-empty message_id and non-negative seq",
                        ));
                    }
                    normalize_account_did(&msg.sender_did)?;
                    if let Some(raw_del) = tx.get_labyrinth_state(
                        &super::chat_wire::account_deletion_key(conversation_id, &msg.sender_did),
                    )? {
                        let marker =
                            super::deletion_authority::AppliedAccountDeletion::decode(&raw_del)
                                .unwrap_or(
                                    super::deletion_authority::StoredAccountDeletion::SeqOnly(
                                        i64::MAX,
                                    ),
                                );
                        if marker.covers(msg.seq, Some(msg.created_at_ms))
                            || marker.self_deleted_device_post_entry(msg.seq, &msg.sender_device_id)
                        {
                            continue;
                        }
                    }
                    // An unsent or deleted-for-me message, or an edit of one, is never
                    // written back: the erase removed the row and the evidence the guards
                    // below rely on, so the marker is the only thing left to stop it.
                    if super::message_erase::is_frame_erased(
                        tx,
                        conversation_id,
                        &msg.message_id,
                        &msg.sender_did,
                        &msg.plaintext_json,
                    )? {
                        continue;
                    }
                    let mut gap_key = super::chat_wire::undecryptable_evidence_key(
                        conversation_id,
                        &msg.message_id,
                    );
                    if tx.get_labyrinth_state(&gap_key)?.is_none() {
                        gap_key =
                            super::chat_wire::unavailable_message_key(conversation_id, &msg.message_id);
                    }
                    let local = tx.get_conversation_message(conversation_id, &msg.message_id)?;
                    let gap = local.is_some() && tx.get_labyrinth_state(&gap_key)?.is_some();
                    if let Some(retained) = tx.get_labyrinth_state(&format!(
                        "native.message:{conversation_id}:{}",
                        msg.message_id
                    ))? {
                        let ev: serde_json::Value = serde_json::from_slice(&retained)
                            .map_err(|e| MLSError::Cryptography(format!("retained archive evidence: {e}")))?;
                        if ev["sender_did"].as_str().is_some_and(|s| s != msg.sender_did.as_str())
                            || ev["plaintext_json"]
                                .as_str()
                                .is_some_and(|p| p != msg.plaintext_json.as_str())
                        {
                            return Err(MLSError::Cryptography(
                                "history message contradicts retained authenticated archive evidence"
                                    .into(),
                            ));
                        }
                        // A restored archive copy keeps only its canonical frame and receipt in
                        // `native.message`; it has no `sender_did` or `plaintext_json` fields.
                        // A caller-supplied import therefore cannot replace an existing gap or
                        // invent a missing row under that evidence. Verified reindex must do it.
                        if gap || local.is_none() {
                            return Err(MLSError::Cryptography(
                                "history import cannot replace retained authenticated archive evidence"
                                    .into(),
                            ));
                        }
                    }
                    if local.is_some() && !gap {
                        continue;
                    }
                    tx.insert_message(msg)?;
                    if gap {
                        tx.conn()
                            .execute(
                                "DELETE FROM labyrinth_state WHERE state_key = ?1",
                                [&gap_key],
                            )
                            .map_err(|error| {
                                MLSError::Internal(format!("clear undecryptable evidence: {error}"))
                            })?;
                    }
                    imported = imported.saturating_add(1);
                }
                Ok(imported)
            })?;
            self.notify(PlatformChangeEvent::MessagesUpdated {
                conversation_id: conversation_id.to_string(),
            });
            Ok(count)
        }

        /// Inspect durable outbox rows persisted in `labyrinth_queue` (`[CB-30]`, `I6`).
        pub fn list_pending_labyrinth_queue(
            &self,
            conversation_id: Option<&str>,
            limit: u32,
        ) -> Result<Vec<QueuedLabyrinthArchivePayload>, MLSError> {
            let rows = self
                .db
                .read_tx(|tx| tx.list_labyrinth_queue(conversation_id, limit as usize))?;
            rows.into_iter()
                .map(|r| self.decode_queue_row(&r))
                .collect()
        }

        fn decode_queue_row(
            &self,
            row: &LabyrinthQueueRow,
        ) -> Result<QueuedLabyrinthArchivePayload, MLSError> {
            serde_json::from_slice::<QueuedLabyrinthArchivePayload>(&row.payload_bytes)
                .map_err(|e| MLSError::Cryptography(format!("invalid archive queue payload: {e}")))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn labyrinth_recovery_presence(&self) -> Result<LabyrinthRecoveryPresence, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn list_recovery_methods(&self) -> Result<Vec<LabyrinthRecoveryMethodInfo>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn remove_recovery_method(
            &self,
            _vdevice_id: Vec<u8>,
        ) -> Result<LabyrinthRevocationOutcome, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn acknowledge_recovery_attention(&self) -> Result<LabyrinthBackupStatus, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn setup_recovery_code_with_receipt(&self) -> Result<GeneratedRecoveryCode, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn acknowledge_recovery_generation(
            &self,
            _expected_generation: u64,
        ) -> Result<LabyrinthBackupStatus, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn setup_recovery_code(&self) -> Result<String, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn restore_with_recovery_code(
            &self,
            _recovery_code_input: &str,
        ) -> Result<LabyrinthBackupStatus, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn restore_with_passkey_prf(
            &self,
            _credential_id: Vec<u8>,
            _prf_output_32: Vec<u8>,
        ) -> Result<LabyrinthBackupStatus, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn flush_labyrinth_queue(&self) -> Result<u32, MLSError> {
            Ok(0)
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn flush_labyrinth_queue_report(&self) -> Result<LabyrinthFlushReport, MLSError> {
            Ok(LabyrinthFlushReport {
                state: LabyrinthFlushState::Disabled,
                flushed_count: 0,
            })
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn prepare_labyrinth_archive(&self) -> Result<Option<LabyrinthBackupStatus>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn labyrinth_backup_unavailable_reason(&self) -> Result<Option<String>, MLSError> {
            Ok(Some(
                "LabyrinthDisabled: Encrypted chat backups are disabled in this build.".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn start_fresh_labyrinth_backup(&self) -> Result<LabyrinthBackupStatus, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn list_archived_threads(&self) -> Result<ArchivedThreadList, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn list_pending_otc_sessions(&self) -> Result<Vec<PendingOtcSessionInfo>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn start_otc_pairing_with_generated_code(
            &self,
        ) -> Result<OtcInitiatedPairing, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn poll_otc_pairing(
            &self,
            _six_digit_code: &str,
        ) -> Result<OtcPairingPollOutcome, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn cancel_otc_pairing(&self) -> Result<(), MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn unsend_message(
            &self,
            _conversation_id: &str,
            _message_id: &str,
        ) -> Result<u32, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn delete_message_for_me(
            &self,
            _conversation_id: &str,
            _message_id: &str,
        ) -> Result<(), MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn rescue_conversation_on_kick(&self, _conversation_id: &str) -> Result<u32, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn restore_conversation_from_owner_mailbox(
            &self,
            _conversation_id: &str,
        ) -> Result<u32, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn verify_and_reindex_history(&self, _conversation_id: &str) -> Result<u32, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn propose_peer_repin(
            &self,
            _peer_did: &str,
        ) -> Result<PeerRepinProposalInfo, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn repin_peer(
            &self,
            _peer_did: &str,
            _confirmed_head: Vec<u8>,
        ) -> Result<(), MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn upload_conversation_attachment(
            &self,
            _conversation_id: &str,
            _plaintext: Vec<u8>,
            _mime_type: String,
        ) -> Result<UploadedConversationAttachment, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn download_conversation_attachment(
            &self,
            _conversation_id: &str,
            _author_did: &str,
            _rkey: &str,
            _symmetric_key: &[u8],
            _iv: &[u8],
            _ciphertext_sha256: &[u8],
        ) -> Result<DownloadedConversationAttachment, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(all(feature = "voice", not(feature = "labyrinth")))]
        pub fn upload_voice_message(
            &self,
            _conversation_id: &str,
            _pcm_path: &str,
            _sample_rate: u32,
        ) -> Result<UploadedVoiceAttachment, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(all(feature = "voice", not(feature = "labyrinth")))]
        pub fn download_and_decode_voice_message(
            &self,
            _conversation_id: &str,
            _author_did: &str,
            _rkey: &str,
            _symmetric_key: &[u8],
            _iv: &[u8],
            _ciphertext_sha256: &[u8],
        ) -> Result<Vec<u8>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn get_read_state(
            &self,
            _conversation_id: &str,
        ) -> Result<Option<MailboxReadStateRecord>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn advance_read_state(
            &self,
            _conversation_id: &str,
            _candidate_seq: u64,
        ) -> Result<MailboxReadStateRecord, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn list_read_states(&self) -> Result<Vec<MailboxReadStateRecord>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub(crate) fn upload_pending_owner_mailbox_invite_link_secret(
            &self,
            _invite_link_id: &str,
        ) -> Result<(), MLSError> {
            Ok(())
        }

        #[cfg(not(feature = "labyrinth"))]
        pub(crate) fn list_owner_mailbox_invite_link_secrets(
            &self,
        ) -> Result<Vec<super::invite_link::AdminInviteLinkSecretRecord>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub(crate) fn delete_owner_mailbox_invite_link_secret(
            &self,
            _invite_link_id: &str,
        ) -> Result<(), MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn delete_account_data_for_hosted_account(&self) -> Result<(), MLSError> {
            Err(MLSError::InvalidState("PeerErasureUnverified".into()))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn delete_account_data(&self) -> Result<(), MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn retire_current_device(&self) -> Result<(), MLSError> {
            Err(MLSError::InvalidState(
                "Device retirement requires the Labyrinth feature".into(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn list_devices(&self) -> Result<Vec<RegisteredDeviceInfo>, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        #[cfg(not(feature = "labyrinth"))]
        pub fn revoke_device(
            &self,
            _target_device_id: &str,
        ) -> Result<DeviceRevocationReport, MLSError> {
            Err(MLSError::InvalidState(
                "Labyrinth feature is disabled".to_string(),
            ))
        }

        pub(crate) fn fetch_pds_record_car(
            &self,
            pds_endpoint: &str,
            did: &str,
            collection: &str,
            rkey: &str,
        ) -> Result<Vec<u8>, MLSError> {
            let base = pds_endpoint.trim_end_matches('/');
            let url = format!(
                "{base}/xrpc/com.atproto.sync.getRecord?did={}&collection={}&rkey={}",
                super::chat_wire::urlencode_form_component(did),
                super::chat_wire::urlencode_form_component(collection),
                super::chat_wire::urlencode_form_component(rkey),
            );
            let resp = self
                .transport
                .get_public(&url, super::deletion_authority::MAX_REVOCATION_PROOF_BYTES)?;
            if resp.status >= 400 {
                return Err(MLSError::Cryptography(format!(
                    "CARv1 sync.getRecord(at://{did}/{collection}/{rkey}) failed with HTTP {}",
                    resp.status
                )));
            }
            if resp.body.is_empty()
                || resp.body.len() > super::deletion_authority::MAX_REVOCATION_PROOF_BYTES
            {
                return Err(MLSError::Cryptography(format!(
                    "CARv1 sync.getRecord(at://{did}/{collection}/{rkey}) size {} out of bounds",
                    resp.body.len()
                )));
            }
            Ok(resp.body)
        }

        #[cfg(not(feature = "labyrinth"))]
        pub(super) fn enqueue_control_marker_in_tx(
            &self,
            _tx: &crate::storage::SqlTx<'_>,
            _conversation_id: &str,
            _verified: Option<&super::chat_wire::VerifiedControlSeqReceipt>,
            _now_ms: i64,
        ) {
        }

        #[cfg(not(feature = "labyrinth"))]
        pub(super) fn enqueue_control_marker_standalone(
            &self,
            _conversation_id: &str,
            _verified: Option<&super::chat_wire::VerifiedControlSeqReceipt>,
        ) {
        }
    }

    #[cfg(feature = "labyrinth")]
    include!("native_archive.rs");
    #[cfg(feature = "labyrinth")]
    include!("native_archive_space.rs");
    #[cfg(any(test, feature = "test-utils", feature = "sim"))]
    include!("offline_archive.rs");
    #[cfg(test)]
    mod cache_eviction_and_floor_tests {
        include!("cache_eviction_and_floor_tests.rs");
    }
}

#[cfg(all(not(target_arch = "wasm32"), test))]
pub(crate) use live_sync::verify_control_entry_receipt_with_key;
#[cfg(not(target_arch = "wasm32"))]
pub use native_client::CatbirdMlsClient;

#[cfg(all(not(target_arch = "wasm32"), feature = "labyrinth", feature = "sim"))]
pub use native_client::convert_platform_space_response_for_sim;
