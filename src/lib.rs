#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::module_inception
)]
/// Active Clean-Slate Catbird Chat MLS cipher suite (`0x0010`, draft-ietf-mls-pq-ciphersuites-08).
pub const CLEAN_CHAT_CIPHERSUITE: openmls::prelude::Ciphersuite =
    openmls::prelude::Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

/// Canonical wire string for [`CLEAN_CHAT_CIPHERSUITE`].
pub const CLEAN_CHAT_CIPHERSUITE_NAME: &str = "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519";

pub use storage::{CHAT_DATA_GENERATION, CHAT_DATA_GENERATION_KEY};

pub mod blob_crypto;
/// Clean chat protocol (`blue.catbird.chat.*`). Isolated from `orchestrator`;
/// the two protocols never interoperate.
pub mod chat_v2;
#[cfg(feature = "labyrinth")]
pub mod circles;
pub mod client;
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
pub mod engine;
#[cfg(not(target_arch = "wasm32"))]
mod epoch_storage;
mod error;
#[cfg(not(target_arch = "wasm32"))]
pub mod ffi;
pub mod field_encryption;
pub mod groups;
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod kani_proofs;
#[cfg(not(target_arch = "wasm32"))]
mod keychain;
#[cfg(feature = "labyrinth")]
pub mod labyrinth;
#[cfg(feature = "labyrinth")]
pub use labyrinth::repo_proof;
pub mod logging;
mod message_limits;
pub mod messaging;
pub mod metadata;
#[cfg(not(target_arch = "wasm32"))]
mod mls_context;
#[cfg(not(target_arch = "wasm32"))]
mod mls_engine_context;
#[cfg(feature = "legacy-orchestrator")]
pub mod orchestrator;
#[cfg(not(feature = "legacy-orchestrator"))]
#[allow(dead_code)]
pub(crate) mod orchestrator;
pub mod planted;
#[cfg(not(target_arch = "wasm32"))]
pub mod platform_lifecycle;
pub mod push;
#[cfg(not(feature = "labyrinth"))]
#[path = "labyrinth/repo_proof.rs"]
pub mod repo_proof;
pub mod requests;
pub mod sim_hooks;
pub mod storage;
pub mod sync;
#[doc(hidden)]
pub mod sync_primitives;
pub mod types;
// Voice depends on audiopus which has no wasm32 sysroot and is gated behind `voice`.
#[cfg(all(feature = "voice", not(target_arch = "wasm32")))]
pub mod voice;
pub mod workspaces;

// ATProto serde helpers (standalone, no external dependency)
pub mod atproto_bytes;

pub mod atproto;
pub use client::{
    build_get_channel_archive_page_query, channel_archive_writer_key_id,
    channel_archive_writer_signing_bytes, clean_chat_capabilities, compute_canonical_roster_hash,
    compute_committer_jitter_delay_ms, compute_join_self_update_delay_ms,
    count_commit_update_path_ciphertexts, derive_partridge_epoch_pk_hash,
    derive_partridge_genesis_id, detect_scrollback_seq_gaps, evaluate_tree_healing_lottery,
    extract_leaf_partridge_epoch_floor, extract_peer_mls_tree_epoch_floor,
    extract_peer_mls_tree_epoch_floor_across_groups, extract_ratchet_tree_occupancy,
    leaf_node_parameters_for_partridge, merge_peer_partridge_epoch_floors,
    occupancy_leaf_has_blank_ancestor, parse_welcome_wire_components,
    partridge_epoch_floor_extension, partridge_epoch_floor_extension_type,
    partridge_leaf_extensions, plan_membership_fulfillment_batches,
    ratchet_tree_leaf_has_blank_ancestor, rebuild_single_recipient_welcome,
    resolve_sequencer_precedence, select_dormant_leaves_for_batch_cleanup,
    should_clear_shard_records_on_voluntary_leave, should_run_channel_pcs_self_update,
    validate_batch_composition, verify_rebuilt_batch_welcome_components, AdminRemovalCandidate,
    ArchivedThreadList, ArchivedThreadSummary, BatchRecoveryKind, CachedChannelArchiveToken,
    CatbirdMlsClientConfig, ChannelArchiveFlushReport, ChannelArchiveIndexerConfig,
    ChannelD1QuarantineRecord, ChannelEraShardFaultConfig, ChannelEraStateDto,
    ChannelHistoryVisibilityDto, ChannelNotificationMode, ChannelRosterLeaf,
    ChannelRosterParticipant, ChannelScrollbackPage, ChannelScrollbackSource,
    ChannelVerificationProgress, DeviceRevocationReport, IndexedEraLinkWire, LabyrinthFlushReport,
    LabyrinthFlushState, LeaveConversationOutcome, MailboxReadStateRecord, OtcInitiatedPairing,
    OtcInitiatedSession, OtcPairingPollOutcome, OutgoingImageAttachment, OutgoingMessagePayload,
    OutgoingPostAttachment, OutgoingPostImage, OutgoingReactionAction, OutgoingReplyReference,
    OutgoingVoiceAttachment, PaginatedRosterPage, ParsedIndexedEraLink, PartridgeEpochFloorExt,
    PartridgeFloorRollbackError, PartridgeLocalAnchor, PartridgeV2GoldenVectorReport,
    PeerRepinProposalInfo, PendingLeaveCandidate, PendingOtcSessionInfo, PendingRecoveryCandidate,
    PlannedBatchKind, PlannedMembershipBatch, PlatformChangeEvent, PlatformChangeObserver,
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore,
    PlatformTransport, RegisteredDeviceInfo, ResetSequencerMigration, SequencerCandidate,
    SequencerEquivocationAlert, SequencerPrecedenceDecision, UploadedConversationAttachment,
    VerifiedChannelArchiveMessage, PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
};
#[cfg(feature = "labyrinth")]
pub use client::{
    build_put_channel_archive_batch_json, compute_channel_archive_batch_sha256,
    enforce_partridge_mailbox_key_floor, enforce_partridge_mailbox_key_floor_with_genesis,
    extract_commit_era_factors, parse_get_channel_archive_page_response,
    sealed_message_from_atproto_json, sealed_message_to_atproto_json,
    verify_and_open_channel_archive_item, verify_loaded_message_mls_binding,
    verify_partridge_v2_golden_vectors_json, ParsedChannelArchivePageWire,
    ParsedIndexedArchiveEntry, PartridgeHardShredReport,
};
#[cfg(not(target_arch = "wasm32"))]
pub use client::{CatbirdMlsClient, GeneratedRecoveryCode};
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
pub use engine::*;
pub use error::*;
#[cfg(all(feature = "voice", not(target_arch = "wasm32")))]
pub use ffi::{ffi_decode_opus_to_pcm, ffi_prepare_voice_message};
#[cfg(not(target_arch = "wasm32"))]
pub use keychain::*;
pub use metadata::{
    ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding, WorkspaceBindingStatus,
    WorkspaceSpaceRecordObservation,
};
#[cfg(not(target_arch = "wasm32"))]
pub use mls_context::canonical_signer_keychain_key;
#[cfg(not(target_arch = "wasm32"))]
pub use mls_context::validate_serialized_signer_keypair_coherence;
#[cfg(not(target_arch = "wasm32"))]
pub use mls_engine_context::*;
pub use orchestrator::direct_request_types::{
    DirectRequestInput, DirectRequestOutcome, DirectRequestView, GroupInvitationReference,
    RequestCapabilities, RequestConsent, RequestCrypto, RequestIntroductionMetadata,
    RequestPreview,
};
pub use orchestrator::types::{
    MLSAudioEmbed, MLSEmbedData, MLSImageEmbed, MLSMessagePayload, MLSMessageType, MLSReplyPayload,
    ReactionAction,
};
#[cfg(not(all(feature = "legacy-orchestrator", not(target_arch = "wasm32"))))]
pub use orchestrator::MessageProcessingResult;
pub use orchestrator::{
    canonical_transport, constants, direct_request_bootstrap, direct_request_keys,
    direct_request_shared_crypto, direct_request_types, types as payload_types,
};
#[cfg(all(feature = "sim", not(target_arch = "wasm32")))]
pub use planted::SimGroupState;
pub use planted::{is_planted_bug_active, set_planted_bug, with_planted_bug, PlantedBug};
#[cfg(not(target_arch = "wasm32"))]
pub use platform_lifecycle::*;
#[cfg(not(target_arch = "wasm32"))]
pub use push::{process_push_notification, process_push_notification_with_hooks};
#[cfg(not(target_arch = "wasm32"))]
pub use storage::SqlDriver;
pub use types::*;
#[cfg(all(feature = "voice", not(target_arch = "wasm32")))]
pub use voice::{decode_opus_to_pcm, prepare_voice_message, VoicePrepareResult};
#[cfg(not(target_arch = "wasm32"))]
pub use workspaces::ChannelMessageRow;
pub use workspaces::{
    build_channel_join_access_for_od1c, build_linkless_channel_redemption_body,
    build_set_workspace_binding_body, channel_od1c_enabled_meta_key, channel_space_group_did,
    channel_workspace_binding_meta_key, classify_od1c_wire_error,
    compute_channel_auth_outage_state, compute_stale_grace_expires_at, delegation_token_audience,
    evaluate_delegation_refresh_slot, inject_delegation_token_into_request_json,
    is_legacy_pds_spaces_unsupported, od1c_error_to_mls_error, parse_stale_allow_signal,
    strip_static_invite_secret_from_channel_record, validate_delegation_jwt_claims,
    workspace_binding_to_wire_json, CategoryRecord, CategoryRecordDto, ChannelAuthOutageState,
    ChannelDelegationErrorKind, ChannelDelegationLeaseRecord, ChannelEjectionAction,
    ChannelHistoryVisibilityRecord, ChannelJoinAccessRecord, ChannelReconciliationOutcome,
    ChannelRecord, ChannelRecordDto, ChannelRoleTimeline, ControlLogRoleEvent,
    CreateAtmosphereGroupParams, CreateChannelInput, CreateWorkspaceInput, CreatedAtmosphereGroup,
    DelegationRefreshSlotAcquisition, EnableChannelsInput, GroupAuthGrant, GroupRosterReconciler,
    InitializeWorkspaceSpacesInput, InitializedWorkspaceSpaces, JoinAddAdmissionDecision,
    JoinChannelInput, JoinChannelOd1cInput, JoinedGroupWithoutChannels, MlsSessionRouting,
    PostPolicyChangeEvent, PostPolicyCheckOutcome, PostPolicyRejectionRecord,
    ReconcilerFaultConfig, ResolvedGroupHost, SessionIdentityContext, SetWorkspaceBindingResult,
    UpdateChannelCategoryInput, WorkspaceChannelSpaceDto, WorkspaceChannelSpaceSnapshot,
    WorkspaceClient, WorkspaceConfigDto, WorkspaceConfigRecord, WorkspaceDiscoveryResult,
    WorkspaceDriftReport, WorkspaceEjectionPlan, WorkspaceHostTransport, WorkspaceMemberEntryDto,
    WorkspaceMembersSnapshot, WorkspaceRoleUpdate, WorkspaceSnapshotDto, WorkspaceSummary,
    CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE, OD1C_GLOBAL_ENABLED_META_KEY, OD1C_NO_DEDUP_HEADER,
    OD1C_PROACTIVE_LEASE_TTL_MS, OD1C_REFRESH_SLOT_LEASE_MS, OD1C_STALE_ALLOW_GRACE_MS,
    SET_WORKSPACE_BINDING_BODY_TYPE, SET_WORKSPACE_BINDING_SIGNATURE_DOMAIN,
    SIGNED_SET_WORKSPACE_BINDING_TYPE, SPACES_UNSUPPORTED_BY_PDS_MESSAGE,
    WORKSPACE_HOST_STALE_ALLOW_FIELD, WORKSPACE_HOST_STALE_ALLOW_HEADER,
};

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use mls_context::set_simulate_extension_process_for_test;
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use mls_engine_context::set_post_build_key_package_hook;

/// Returns the build identifier for this FFI version.
///
/// Format: "mls-ffi-{version}-{build_timestamp}"
#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
pub fn get_ffi_build_id() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let timestamp = option_env!("BUILD_TIMESTAMP").unwrap_or("dev");
    format!("mls-ffi-{}-{}", version, timestamp)
}

/// Returns detailed build information for diagnostics.
#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
pub fn get_ffi_build_info() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let timestamp = option_env!("BUILD_TIMESTAMP").unwrap_or("dev");
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };

    format!(
        "mls-ffi v{} ({}) profile={} | SQLCipher: 96-hex raw+salt, plaintext_header=32, page_size=4096",
        version, timestamp, profile
    )
}

// Synchronous FFI/CLI -> async bridging without a background worker pool (`Spec §6.5` / `G1`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod async_runtime {
    /// Execute an async operation from synchronous code without a persistent
    /// global Tokio pool (`Spec §4` / `G1`; NSE push decryption never calls this
    /// module). Uses `block_in_place` when already on a multi-thread runtime, or
    /// an ephemeral 2-worker runtime torn down on return so nested synchronous
    /// `block_on` calls inside spawned tasks never starve the outer future.
    pub fn block_on<F>(f: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        let run_ephemeral = |fut: F| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(4)
                .enable_all()
                .build()
                .expect("Failed to create ephemeral async runtime");
            let out = rt.block_on(fut);
            rt.shutdown_background();
            out
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            match handle.runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| handle.block_on(f))
                }
                _ => std::thread::scope(|s| {
                    s.spawn(|| run_ephemeral(f))
                        .join()
                        .expect("async_runtime::block_on worker panicked")
                }),
            }
        } else {
            run_ephemeral(f)
        }
    }
}

// UniFFI setup
#[cfg(not(target_arch = "wasm32"))]
uniffi::setup_scaffolding!();
#[cfg(test)]
extern crate self as catbird_mls;

#[cfg(all(test, feature = "legacy-orchestrator"))]
#[path = "../tests/e2e_harness.rs"]
mod recovery_e2e_harness;

#[cfg(test)]
mod runtime_tests {
    #[tokio::test]
    async fn f10_async_runtime_block_on_succeeds_inside_current_thread_tokio_runtime() {
        let out = crate::async_runtime::block_on(async { 42usize });
        assert_eq!(out, 42);
    }
}
