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
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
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
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
mod mls_context;
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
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

// ATProto `$bytes` serde helpers shared via `labyrinth-protocol`.
pub use labyrinth_protocol::atproto_bytes;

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
    ChannelVerificationProgress, DeviceRevocationReport, DownloadedConversationAttachment,
    HistoryGapKind, HistoryGapRecord, HistoryGapStatus, IndexedEraLinkWire, LabyrinthFlushReport,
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
    UploadedVoiceAttachment, VerifiedChannelArchiveMessage, PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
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
#[cfg(not(target_arch = "wasm32"))]
pub use ffi::ffi_decrypt_blob;
#[cfg(all(feature = "voice", not(target_arch = "wasm32")))]
pub use ffi::{
    ffi_decode_opus_to_pcm, ffi_decrypt_and_decode_voice_blob, ffi_prepare_voice_message,
};
#[cfg(not(target_arch = "wasm32"))]
pub use keychain::*;
pub use metadata::{
    ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding, WorkspaceBindingStatus,
    WorkspaceSpaceRecordObservation,
};
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
pub use mls_context::canonical_signer_keychain_key;
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
pub use mls_context::validate_serialized_signer_keypair_coherence;
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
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
#[cfg(all(feature = "legacy-orchestrator", target_arch = "wasm32"))]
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

#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub use mls_context::set_simulate_extension_process_for_test;
#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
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

// Lazily initialized persistent Tokio runtime for synchronous FFI/CLI -> async bridging.
// Never initialized until `block_on` is actually called, preserving the zero-Tokio budget
// for the iOS Notification Service Extension (`Spec §6.2` / `G1`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod async_runtime {
    use std::sync::OnceLock;
    use tokio::runtime::Runtime;

    static RUNTIME: OnceLock<Runtime> = OnceLock::new();

    fn shared_runtime() -> &'static Runtime {
        RUNTIME.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(4)
                .thread_name("catbird-mls-io")
                .enable_all()
                .build()
                .expect("Failed to create persistent async runtime")
        })
    }

    #[cfg(test)]
    pub(crate) fn is_initialized() -> bool {
        RUNTIME.get().is_some()
    }

    /// Execute an async operation from synchronous code using a lazily initialized
    /// persistent 2-worker Tokio runtime so `HARDENED_CLIENT` TLS and HTTP/2
    /// connections stay pooled across calls (`Spec §6.2` / `G1`; NSE push decryption
    /// never calls this module, so `RUNTIME` stays uninitialized in the NSE).
    ///
    /// Uses `block_in_place` when already on a multi-thread runtime, or dispatches
    /// onto the shared runtime from a scoped OS thread when called inside a
    /// `CurrentThread` runtime so nested `block_on` calls never panic or starve.
    pub fn block_on<F>(f: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            match handle.runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| handle.block_on(f))
                }
                _ => std::thread::scope(|s| {
                    s.spawn(|| shared_runtime().block_on(f))
                        .join()
                        .expect("async_runtime::block_on worker panicked")
                }),
            }
        } else {
            shared_runtime().block_on(f)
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod runtime_tests {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[tokio::test]
    async fn f10_async_runtime_block_on_succeeds_inside_current_thread_tokio_runtime() {
        let out = crate::async_runtime::block_on(async { 42usize });
        assert_eq!(out, 42);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_runtime_block_on_uses_block_in_place_inside_multi_thread_runtime() {
        let outer_id = tokio::runtime::Handle::current().id();
        let inner_id = crate::async_runtime::block_on(async {
            tokio::task::yield_now().await;
            tokio::runtime::Handle::current().id()
        });
        assert_eq!(inner_id, outer_id);
    }

    #[test]
    fn sequential_block_on_reuses_persistent_runtime_and_named_workers() {
        let (first_id, first_name) = crate::async_runtime::block_on(async {
            let rt_id = tokio::runtime::Handle::current().id();
            let worker_name = tokio::spawn(async {
                std::thread::current()
                    .name()
                    .unwrap_or_default()
                    .to_string()
            })
            .await
            .expect("spawned worker task");
            (rt_id, worker_name)
        });
        let (second_id, second_name) = crate::async_runtime::block_on(async {
            let rt_id = tokio::runtime::Handle::current().id();
            let worker_name = tokio::spawn(async {
                std::thread::current()
                    .name()
                    .unwrap_or_default()
                    .to_string()
            })
            .await
            .expect("spawned worker task");
            (rt_id, worker_name)
        });

        assert_eq!(
            first_id, second_id,
            "sequential block_on calls must reuse the same persistent Tokio runtime"
        );
        assert_eq!(first_name, "catbird-mls-io");
        assert_eq!(second_name, "catbird-mls-io");
    }

    #[test]
    fn sequential_https_requests_via_block_on_reuse_single_tcp_connection() {
        let temp_dir = tempfile::tempdir().expect("create temp dir for TLS test cert");
        let ca_key_path = temp_dir.path().join("ca-key.pem");
        let ca_cert_path = temp_dir.path().join("ca-cert.pem");
        let leaf_key_path = temp_dir.path().join("leaf-key.pem");
        let leaf_csr_path = temp_dir.path().join("leaf.csr");
        let leaf_cert_path = temp_dir.path().join("leaf-cert.pem");
        let leaf_ext_path = temp_dir.path().join("leaf.ext");

        std::fs::write(
            &leaf_ext_path,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        )
        .expect("write leaf cert extfile");

        let ca_status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-sha256",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                ca_key_path.to_str().expect("ca key path utf-8"),
                "-out",
                ca_cert_path.to_str().expect("ca cert path utf-8"),
                "-days",
                "1",
                "-subj",
                "/CN=catbird-mls-test-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .expect("invoke openssl to generate ephemeral test CA");
        assert!(
            ca_status.success(),
            "openssl CA generation failed: {ca_status}"
        );

        let csr_status = Command::new("openssl")
            .args([
                "req",
                "-sha256",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                leaf_key_path.to_str().expect("leaf key path utf-8"),
                "-out",
                leaf_csr_path.to_str().expect("leaf csr path utf-8"),
                "-subj",
                "/CN=127.0.0.1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .expect("invoke openssl to generate leaf CSR");
        assert!(
            csr_status.success(),
            "openssl CSR generation failed: {csr_status}"
        );

        let sign_status = Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-sha256",
                "-in",
                leaf_csr_path.to_str().expect("leaf csr path utf-8"),
                "-CA",
                ca_cert_path.to_str().expect("ca cert path utf-8"),
                "-CAkey",
                ca_key_path.to_str().expect("ca key path utf-8"),
                "-CAcreateserial",
                "-out",
                leaf_cert_path.to_str().expect("leaf cert path utf-8"),
                "-days",
                "1",
                "-extfile",
                leaf_ext_path.to_str().expect("leaf ext path utf-8"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .expect("invoke openssl to sign leaf cert");
        assert!(
            sign_status.success(),
            "openssl leaf signing failed: {sign_status}"
        );

        let server_script = r#"
import socket, ssl, sys

cert_file, key_file = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(4)
print(srv.getsockname()[1], flush=True)

accept_count = 0
req_count = 0
while req_count < 2:
    raw_conn, _ = srv.accept()
    accept_count += 1
    try:
        conn = ctx.wrap_socket(raw_conn, server_side=True)
    except Exception:
        raw_conn.close()
        continue
    with conn:
        buf = b""
        while req_count < 2:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\r\n\r\n" in buf:
                _, buf = buf.split(b"\r\n\r\n", 1)
                req_count += 1
                body = f"{accept_count}:{req_count}".encode("ascii")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: keep-alive\r\n\r\n"
                    + body
                )
                conn.sendall(resp)
"#;

        let mut child = Command::new("python3")
            .args([
                "-c",
                server_script,
                leaf_cert_path.to_str().expect("leaf cert path utf-8"),
                leaf_key_path.to_str().expect("leaf key path utf-8"),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn local HTTPS keep-alive test server");

        let stdout = child.stdout.take().expect("capture server stdout");
        let mut stderr = child.stderr.take().expect("capture server stderr");
        let mut guard = ChildGuard(child);
        let mut reader = BufReader::new(stdout);
        let mut port_line = String::new();
        reader
            .read_line(&mut port_line)
            .expect("read bound port from HTTPS test server");
        let trimmed_port = port_line.trim();
        let port: u16 = trimmed_port.parse().unwrap_or_else(|err| {
            if !trimmed_port.is_empty() {
                let _ = guard.0.kill();
            }
            let _ = guard.0.wait();
            let mut stderr_output = String::new();
            let _ = stderr.read_to_string(&mut stderr_output);
            panic!(
                "parse bound port from HTTPS test server (stdout={trimmed_port:?}): {err}; stderr:\n{stderr_output}"
            );
        });

        let ca_cert_pem = std::fs::read(&ca_cert_path).expect("read generated CA cert PEM");
        let root_cert = reqwest::Certificate::from_pem(&ca_cert_pem).expect("parse CA cert PEM");

        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(crate::client::hardened_http::DEFAULT_CONNECT_TIMEOUT)
            .pool_idle_timeout(crate::client::hardened_http::DEFAULT_POOL_IDLE_TIMEOUT)
            .pool_max_idle_per_host(crate::client::hardened_http::DEFAULT_POOL_MAX_IDLE_PER_HOST)
            .add_root_certificate(root_cert)
            .build()
            .expect("build test HTTPS client");

        let url = format!("https://127.0.0.1:{port}/health");
        let first_body = crate::async_runtime::block_on(async {
            let resp = client.get(&url).send().await.expect("first HTTPS request");
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            resp.text().await.expect("first HTTPS response body")
        });
        let second_body = crate::async_runtime::block_on(async {
            let resp = client.get(&url).send().await.expect("second HTTPS request");
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            resp.text().await.expect("second HTTPS response body")
        });

        assert_eq!(first_body, "1:1");
        assert_eq!(
            second_body, "1:2",
            "second sequential HTTPS request via block_on must reuse the first TCP connection"
        );
    }

    #[test]
    fn process_push_notification_does_not_initialize_tokio_runtime() {
        const SUBPROCESS_ENV: &str = "CATBIRD_MLS_NSE_ZERO_TOKIO_SUBPROCESS";
        if std::env::var_os(SUBPROCESS_ENV).is_none() {
            let exe = std::env::current_exe().expect("resolve current test binary");
            let status = Command::new(exe)
                .env(SUBPROCESS_ENV, "1")
                .args([
                    "--exact",
                    "runtime_tests::process_push_notification_does_not_initialize_tokio_runtime",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .status()
                .expect("spawn isolated NSE zero-Tokio subprocess");
            assert!(
                status.success(),
                "isolated NSE zero-Tokio guard subprocess failed with {status}"
            );
            return;
        }

        struct EmptyPushKeystore;
        impl crate::push::PushKeystore for EmptyPushKeystore {
            fn load_db_key(&self, _account_did_hash: String) -> Result<Vec<u8>, crate::MLSError> {
                Ok(vec![0x42; 32])
            }
            fn load_signature_keypair(
                &self,
                _key_id: String,
            ) -> Result<Option<Vec<u8>>, crate::MLSError> {
                Ok(None)
            }
            fn load_cached_chat_dpop_token(
                &self,
                _account_did_hash: String,
            ) -> Result<Option<String>, crate::MLSError> {
                Ok(None)
            }
        }

        assert!(
            !crate::async_runtime::is_initialized(),
            "OnceLock Tokio runtime must start uninitialized in a fresh NSE process"
        );

        crate::logging::log_message("info", "nse zero-tokio guard probe");
        assert!(
            !crate::async_runtime::is_initialized(),
            "logging::log_message must never initialize the OnceLock Tokio runtime"
        );

        let temp_dir = tempfile::tempdir().expect("create temp dir for NSE guard");
        let account_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let wake = crate::push::PushWakePayload {
            kind: "deviceAdded".to_string(),
            conversation_id: "device-123".to_string(),
            generation: 0,
            entry_seq: 1,
            message_id: "msg-1".to_string(),
            recipient_account_hash: account_hash.to_string(),
            fetch_required: false,
            sender_did: None,
            inline_ciphertext: None,
        };

        let preview = crate::push::process_push_notification(
            temp_dir.path(),
            account_hash,
            Arc::new(EmptyPushKeystore),
            None,
            &wake,
        )
        .expect("process_push_notification deviceAdded wake");
        assert!(preview.is_displayable);
        assert!(
            !crate::async_runtime::is_initialized(),
            "G1: process_push_notification must complete without initializing OnceLock Tokio runtime"
        );
    }
}
