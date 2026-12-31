use base64::Engine as _;
use openmls::component::ComponentData;
use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer;
use openmls_traits::storage::StorageProvider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::MLSError;
#[cfg(test)]
use crate::message_limits::MAX_INBOUND_MLS_MESSAGE_BYTES;
use crate::message_limits::{
    validate_inbound_mls_message_len, validate_outbound_key_package_data_batch,
    validate_outbound_key_package_lengths,
};
use crate::mls_context::MLSContext as MLSContextInner;
use crate::orchestrator::mls_provider::OwnEchoProof;
use crate::orchestrator::mls_provider::{
    IncomingCommitMergeOutcome, MlsCryptoContext, MlsDecryptOutcome, ReservedApplicationSend,
};
use crate::types::*;

use crate::keychain::KeychainAccess;
use crate::storage::{BackgroundCheckpointReport, MlsAccountDb};

const DEFAULT_EPOCH_SECRET_RETENTION: u64 = 5;
/// `pending_ops` kind of an orchestrator send's pre-HTTP journal ([`ReservedApplicationSend`]).
const ORCHESTRATOR_APPLICATION_SEND_OP: &str = "orchestrator_application_send";
/// Standalone proposals remain in this short-lived authorization staging area
/// only until the envelope DID has been bound to the authenticated MLS
/// credential. Bound the queue so an authenticated-but-malicious member cannot
/// grow process memory without limit by withholding outer-layer acceptance.
const MAX_STAGED_INCOMING_PROPOSALS_PER_GROUP: usize = 128;

fn validate_outbound_raw_key_package_batch(key_packages: &[Vec<u8>]) -> Result<(), MLSError> {
    validate_outbound_key_package_lengths(key_packages.len(), key_packages.iter().map(Vec::len))
}

#[derive(Debug, Clone, Copy)]
struct PendingCommitEpochFence {
    source_epoch: u64,
    target_epoch: u64,
    allow_target_retry: bool,
}

fn validate_projected_epoch(actual_epoch: u64, projected_epoch: u64) -> Result<(), MLSError> {
    if actual_epoch != projected_epoch {
        return Err(MLSError::EpochMismatch {
            local: actual_epoch,
            remote: projected_epoch,
        });
    }
    Ok(())
}

// Helper function to safely truncate strings for display
fn truncate_str(s: &str, max_len: usize) -> &str {
    s.get(..max_len).unwrap_or(s)
}

/// Strip padding from ciphertext received from the server.
/// Format: [4-byte BE length][actual MLS ciphertext][zero padding...]
/// If the data doesn't appear padded, returns it unchanged (MLS handles trailing zeros).
fn strip_padding(data: &[u8]) -> Vec<u8> {
    if data.len() < 5 {
        crate::debug_log!(
            "[PADDING] strip_padding: data too small ({} bytes), returning as-is",
            data.len()
        );
        return data.to_vec();
    }
    let claimed_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    // Length must be positive, fit within buffer, and the first byte after the
    // prefix must be a valid MLS wire format byte (0..=4).
    if claimed_len > 0 && claimed_len <= data.len() - 4 && matches!(data[4], 0x00..=0x04) {
        crate::debug_log!(
            "[PADDING] strip_padding: stripped padding, claimed_len={}, total={}, output={}",
            claimed_len,
            data.len(),
            claimed_len
        );
        data[4..4 + claimed_len].to_vec()
    } else {
        crate::debug_log!(
            "[PADDING] strip_padding: no padding detected (claimed_len={}, total={}), returning as-is",
            claimed_len,
            data.len()
        );
        data.to_vec()
    }
}

pub(crate) fn deserialize_exact_mls_message(bytes: &[u8]) -> Result<MlsMessageIn, MLSError> {
    use openmls::prelude::tls_codec::DeserializeBytes;
    let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MlsMessageIn::tls_deserialize_bytes(bytes)
    }))
    .map_err(|_| MLSError::SerializationError)?;
    let (mls_msg, remaining) = parsed.map_err(|_| MLSError::SerializationError)?;
    if !remaining.is_empty() {
        return Err(MLSError::SerializationError);
    }
    Ok(mls_msg)
}

pub(crate) fn deserialize_exact_key_package_in(bytes: &[u8]) -> Result<KeyPackageIn, MLSError> {
    use openmls::prelude::tls_codec::DeserializeBytes;
    let wrapped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        MlsMessageIn::tls_deserialize_bytes(bytes)
    }));
    match wrapped {
        Ok(Ok((mls_msg, remaining))) => {
            if !remaining.is_empty() {
                return Err(MLSError::SerializationError);
            }
            match mls_msg.extract() {
                MlsMessageBodyIn::KeyPackage(kp_in) => Ok(kp_in),
                _ => Err(MLSError::SerializationError),
            }
        }
        Ok(Err(_)) | Err(_) => {
            let raw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                KeyPackageIn::tls_deserialize_bytes(bytes)
            }))
            .map_err(|_| MLSError::SerializationError)?;
            let (kp_in, remaining) = raw.map_err(|_| MLSError::SerializationError)?;
            if !remaining.is_empty() {
                return Err(MLSError::SerializationError);
            }
            Ok(kp_in)
        }
    }
}

fn build_update_proposal_info(
    group: &MlsGroup,
    sender: &Sender,
    update_proposal: &UpdateProposal,
) -> Result<UpdateProposalInfo, MLSError> {
    let Sender::Member(sender_leaf_idx) = sender else {
        return Err(MLSError::invalid_input(
            "Update proposal sender must be an active group member",
        ));
    };
    let sender_member = group
        .members()
        .find(|m| m.index == *sender_leaf_idx)
        .ok_or_else(|| {
            MLSError::invalid_input("Update proposal sender leaf not found in active group")
        })?;
    let old_credential = CredentialData {
        credential_type: format!("{:?}", sender_member.credential.credential_type()),
        identity: sender_member.credential.serialized_content().to_vec(),
    };
    let new_cred = update_proposal.leaf_node().credential();
    let new_credential = CredentialData {
        credential_type: format!("{:?}", new_cred.credential_type()),
        identity: new_cred.serialized_content().to_vec(),
    };
    if old_credential.credential_type != new_credential.credential_type
        || old_credential.identity != new_credential.identity
    {
        return Err(MLSError::invalid_input(
            "Update proposal cannot change member credential identity",
        ));
    }
    Ok(UpdateProposalInfo {
        leaf_index: sender_leaf_idx.u32(),
        old_credential,
        new_credential,
    })
}

/// Re-flatten N38 typed decrypt error classes for the FFI surface.
///
/// `decrypt_message_classified` surfaces typed OpenMLS process-failure
/// classes so the in-process orchestrator can run the Layer-3 peer-bad
/// classifier and the WrongEpoch silent-skip on REAL crypto errors. Platform
/// clients, however, contract on the legacy flattened shape:
/// - iOS variant-matches `.DecryptionFailed` for ratchet-desync detection
///   (`MLSClient.swift:1731/2669`) and string-matches `"DecryptionFailed"`
///   (`Messaging.swift:1238/1326/1445`)
/// - catmos-cli matches `DecryptionFailed` as well
///
/// So the FFI-exported `decrypt_message` maps every process-stage error class
/// back to [`MLSError::DecryptionFailed`], byte-identical to the pre-N38
/// behavior. Errors that never came from `process_protocol_message`
/// (lock/context/serialization/group-lookup failures) pass through untouched.
fn flatten_decrypt_error_for_ffi(e: MLSError) -> MLSError {
    match e {
        MLSError::InvalidCommit
        | MLSError::WireFormatPolicyViolation { .. }
        | MLSError::TlsCodec(_) => MLSError::DecryptionFailed,
        // Process-stage stringified errors (incl. WrongEpoch) — produced only
        // by `map_process_message_error` / `compute_app_data_updates` inside
        // `process_protocol_message`.
        MLSError::OpenMLS(msg)
            if msg.starts_with("unprotect_message failed")
                || msg.starts_with("process_message failed")
                || msg.contains("AppData proposal reference missing") =>
        {
            MLSError::DecryptionFailed
        }
        other => other,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FfiKeyPackageBindingStatus {
    Verified,
    IdentityMismatch,
    SigningKeyMismatch,
    SigningKeyUnavailable,
    Unverifiable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfiKeyPackageBindingClassification {
    pub status: FfiKeyPackageBindingStatus,
    pub identity_matches: bool,
    pub signing_key_matches: Option<bool>,
    pub expected_root_did: String,
    pub claimed_identity: Option<String>,
    pub claimed_root_did: Option<String>,
    pub signature_public_key: Option<Vec<u8>>,
    pub signature_algorithm: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FfiMlsErrorKind {
    InvalidCommit,
    WireFormatPolicyViolation,
    InvalidProposalRef,
    TlsCodec,
    CommitProcessingFailed,
    OpenMls,
    DecryptionFailed,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfiPeerBadErrorClassification {
    pub peer_bad: bool,
    pub quarantine_trigger_eligible: bool,
    pub wrong_epoch: bool,
    pub reason: String,
}

fn ffi_error_kind_is_peer_bad(kind: &FfiMlsErrorKind, message: &str) -> bool {
    match kind {
        FfiMlsErrorKind::InvalidCommit
        | FfiMlsErrorKind::WireFormatPolicyViolation
        | FfiMlsErrorKind::InvalidProposalRef
        | FfiMlsErrorKind::TlsCodec => true,
        FfiMlsErrorKind::CommitProcessingFailed | FfiMlsErrorKind::OpenMls => {
            let m = message.to_lowercase();
            m.contains("leafnodevalidation")
                || m.contains("invalidgroupinfo")
                || m.contains("authenticationfailed")
                || m.contains("invalidcredential")
                || m.contains("proposalvalidationerror")
        }
        FfiMlsErrorKind::DecryptionFailed | FfiMlsErrorKind::Other => false,
    }
}

/// Bucket sizes for traffic-analysis-resistant padding.
const BUCKET_SIZES: [usize; 5] = [512, 1024, 2048, 4096, 8192];

/// Pad ciphertext for sending to the server.
/// Format: [4-byte BE length][actual MLS ciphertext][zero padding to bucket]
/// Returns (padded_ciphertext, padded_size).
fn pad_ciphertext(ciphertext: &[u8]) -> (Vec<u8>, u32) {
    let actual_len = ciphertext.len();
    let total_needed = 4 + actual_len; // length prefix + ciphertext
    let bucket = BUCKET_SIZES
        .iter()
        .copied()
        .find(|&b| b >= total_needed)
        .unwrap_or_else(|| total_needed.div_ceil(8192) * 8192);

    let mut padded = Vec::with_capacity(bucket);
    padded.extend_from_slice(&(actual_len as u32).to_be_bytes());
    padded.extend_from_slice(ciphertext);
    padded.resize(bucket, 0);
    (padded, bucket as u32)
}

fn current_metadata_reference_json(group: &MlsGroup) -> Option<Vec<u8>> {
    crate::metadata::current_metadata_reference_json(group)
}

/// Map an OpenMLS [`ProcessMessageError`] to a typed [`MLSError`] class (N38).
///
/// The Layer-3 peer-bad quarantine classifier
/// (`MLSOrchestrator::classify_peer_bad`, `orchestrator/recovery.rs`) keys on
/// the typed variants `InvalidCommit`, `WireFormatPolicyViolation`, and
/// `TlsCodec`. Before this mapping every process failure was stringified into
/// `MLSError::OpenMLS(debug)`, whose substring list lacked those classes, so
/// the classifier was only reachable with mock crypto.
///
/// Class mapping:
/// - wire-format policy breaches (`IncompatibleWireFormat`,
///   `WrongWireFormat`, `UnencryptedApplicationMessage`) →
///   [`MLSError::WireFormatPolicyViolation`] (peer-bad)
/// - authenticated-but-malformed framing (`MalformedContent` after AEAD
///   succeeded) → [`MLSError::TlsCodec`] (peer-bad)
/// - commit semantic-validation failures (`StageCommitError`) →
///   [`MLSError::InvalidCommit`] (peer-bad), EXCEPT
///   `StageCommitError::EpochMismatch`, which is epoch skew (stale/replayed
///   commit), not a peer-bad signal — it stays in the debug-string form.
/// - everything else keeps the legacy `MLSError::OpenMLS(debug)` shape.
///   Notably `ValidationError::WrongEpoch` MUST stay here:
///   [`MLSError::is_wrong_epoch`] substring-matches `"WrongEpoch"` and the
///   orchestrator's silent-skip arm (`messaging.rs`) depends on it.
fn map_process_message_error<StorageError: std::fmt::Debug>(
    e: ProcessMessageError<StorageError>,
    stage: &str,
    context: &str,
) -> MLSError {
    crate::error_log!("[{}] {} failed: {:?}", context, stage, e);
    use openmls::framing::errors::MessageDecryptionError;
    match e {
        ProcessMessageError::IncompatibleWireFormat => MLSError::WireFormatPolicyViolation {
            message: format!("{stage}: incompatible wire format"),
        },
        ProcessMessageError::ValidationError(ValidationError::WrongWireFormat)
        | ProcessMessageError::ValidationError(ValidationError::UnencryptedApplicationMessage)
        | ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
            MessageDecryptionError::WrongWireFormat,
        )) => MLSError::WireFormatPolicyViolation {
            message: format!("{stage}: wrong wire format"),
        },
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
            MessageDecryptionError::MalformedContent,
        )) => MLSError::TlsCodec(format!("{stage}: malformed message content")),
        ProcessMessageError::InvalidCommit(StageCommitError::EpochMismatch) => {
            MLSError::OpenMLS(format!("{stage} failed: InvalidCommit(EpochMismatch)"))
        }
        ProcessMessageError::InvalidCommit(_) => MLSError::InvalidCommit,
        other => MLSError::OpenMLS(format!("{stage} failed: {:?}", other)),
    }
}

fn process_protocol_message<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    protocol_msg: ProtocolMessage,
    context: &str,
) -> Result<ProcessedMessage, MLSError> {
    let processed = group
        .process_message(provider, protocol_msg)
        .map_err(|e| map_process_message_error(e, "process_message", context))?;

    let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) = processed.content() else {
        return Ok(processed);
    };

    use openmls::messages::proposals::AppDataUpdateOperation;
    let mut updater = group.app_data_dictionary_updater();
    for proposal in unresolved.app_data_update_proposals() {
        match proposal.operation() {
            AppDataUpdateOperation::Update(data) => updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            )),
            AppDataUpdateOperation::Remove => updater.remove(&proposal.component_id()),
        }
    }

    group
        .resolve_app_data_commit(provider, processed, updater.changes())
        .map_err(|_| MLSError::InvalidCommit)
}

/// MLS context wrapper for FFI
///
/// Uses Mutex instead of RwLock because:
/// - SQLite Connection uses RefCell (requires Send but not Sync)
/// - Swift actor provides higher-level synchronization
/// - Per-DID contexts are isolated (no shared state across accounts)
pub struct MLSContext {
    /// Inner context wrapped in Option to allow taking/dropping for database close.
    /// When close_database() is called, this is set to None to drop the inner
    /// and release all SQLite file handles (critical for 0xdead10cc prevention).
    inner: Arc<Mutex<Option<MLSContextInner>>>,
    credential_validator: Arc<Mutex<Option<Arc<dyn CredentialValidator>>>>,
    external_join_authorizer: Arc<Mutex<Option<Arc<dyn ExternalJoinAuthorizer>>>>,
    /// Registry for Rust-owned OpenMLS/SQLCipher connections and their lifecycle.
    /// This keeps interrupt handles, busy-state tracking, and the last storage
    /// operation label in one additive status surface for host diagnostics.
    storage_registry: Arc<StorageConnectionRegistry>,
    /// Suspension flag stored OUTSIDE the Mutex for cheap atomic checks.
    /// When true, long-running operations (key package creation, write_manifest)
    /// should bail out early to release the Mutex and file locks before iOS suspends.
    is_suspended: Arc<AtomicBool>,
    /// Pending incoming `StagedCommit`s awaiting platform confirmation (task #33).
    ///
    /// When `process_message`/`decrypt_message`/`process_message_async`/`process_commit`
    /// receive a `StagedCommitMessage` from another member, the commit is **staged** here
    /// (keyed by `(group_id, target_epoch)`) instead of being auto-merged. The receiving
    /// platform is responsible for:
    ///   - calling [`merge_incoming_commit`] once it has validated the commit and is
    ///     ready to advance the local epoch, OR
    ///   - calling [`discard_incoming_commit`] to drop the staged commit without merging.
    ///
    /// This preserves RFC 9420 §14 intent: receiver state must not advance until the
    /// caller confirms. The legacy auto-merge path is still available via
    /// [`process_message_legacy_automerge`] during the cross-platform migration.
    ///
    /// **Duplicate delivery policy:** the first staged commit for a
    /// `(group_id, target_epoch)` is retained. An exact wire retransmission is
    /// idempotent; a different valid commit for the same epoch is rejected.
    pending_incoming_merges: Arc<Mutex<PendingIncomingCommitMap>>,
    /// Authenticated standalone proposals awaiting application-level sender
    /// authorization. These are deliberately kept out of OpenMLS's proposal
    /// store until `accept_incoming_proposal` is called, closing the race where
    /// another sync task could commit a proposal before DID binding completed.
    /// The second key component is the exact TLS-serialized OpenMLS
    /// `ProposalRef`, not a locally recomputed proposal-body hash.
    pending_incoming_proposals: Arc<Mutex<PendingIncomingProposalMap>>,
    /// Staged-but-not-yet-confirmed **outgoing** commits produced by
    /// [`MLSContext::stage_commit`] (task #62). Keyed by hex group id — MLS
    /// allows at most one pending commit per group, so a second stage call
    /// on the same group is rejected until the caller confirms or discards
    /// the existing handle.
    ///
    /// This mirrors `MLSOrchestrator::pending_staged_commits` so that
    /// platforms calling MLSContext directly (iOS MLSClient, catmos-cli)
    /// can use the same three-phase semantics without adopting the
    /// orchestrator. The two registries are **independent**: confirming a
    /// commit through one path does not affect the other's bookkeeping.
    /// This is safe because a single group is only ever driven by one of
    /// the two paths in a given client (iOS/catmos-cli use MLSContext
    /// directly; Android/Tauri/web use OrchestratorBridge).
    pending_outgoing_commits: Arc<Mutex<HashMap<String, PendingOutgoingCommitMeta>>>,
    /// Monotonic nonce for outgoing staged-commit handles.
    staged_commit_nonce: Arc<AtomicU64>,
}

/// Internal bookkeeping for an MLSContext-level staged outgoing commit.
///
/// Mirrors `crate::orchestrator::orchestrator::PendingCommitMeta` but is
/// scoped to MLSContext; we duplicate the type rather than share across the
/// FFI/orchestrator boundary so that std / tokio mutex choices and async
/// contexts don't bleed across layers (task #62).
#[derive(Debug, Clone)]
struct PendingOutgoingCommitMeta {
    /// Nonce that must match the handle passed to `confirm_commit` or
    /// `discard_pending`.
    nonce: u64,
    /// Epoch captured before the commit was constructed.
    source_epoch: u64,
    /// Epoch the group will advance to on confirm (`source_epoch + 1`).
    target_epoch: u64,
    /// Set when this exact handle advanced crypto but the durability barrier
    /// failed. It authorizes an idempotent barrier-only retry at target_epoch.
    merge_started: bool,
}

struct PendingIncomingCommit {
    staged: Option<Box<StagedCommit>>,
    /// Authenticated `(credential_identity, signature_public_key)` of the
    /// current member leaf that signed this commit (when `Sender::Member`).
    sender_leaf_binding: Option<(Vec<u8>, Vec<u8>)>,
    /// SHA-256 of the normalized MLS wire message that produced `staged`.
    /// The epoch alone is not an authorization handle: two different valid
    /// commits can target the same next epoch. Preserve the first object and
    /// accept only an exact retransmission while it is pending.
    wire_fingerprint: [u8; 32],
    /// True only after this exact staged object advanced crypto state. This
    /// distinguishes a durability-barrier retry from a different commit that
    /// happened to reach the same epoch.
    merge_started: bool,
    /// Verified from this exact staged Commit, retained across barrier retries.
    self_removed: bool,
}

/// Persisted before applying a verified self-removal. An interrupted merge is
/// proven only by its exact successor public context; inactivity by itself is
/// never evidence that this wire message was accepted.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct IncomingRemovalReceipt {
    version: u8,
    group_id: Vec<u8>,
    wire_fingerprint: [u8; 32],
    source_epoch: u64,
    target_epoch: u64,
    target_credential_identity: Vec<u8>,
    expected_context_hash: [u8; 32],
    confirmed_context_hash: Option<[u8; 32]>,
}

fn incoming_removal_receipt_key(group_id: &[u8]) -> String {
    format!("incoming-removal-v1:{}", hex::encode(group_id))
}

impl IncomingRemovalReceipt {
    fn proves_removal(
        &self,
        group_id: &[u8],
        wire_fingerprint: [u8; 32],
        epoch: u64,
        is_active: bool,
        context_hash: [u8; 32],
    ) -> bool {
        if self.version != 1
            || self.group_id != group_id
            || self.wire_fingerprint != wire_fingerprint
            || self.source_epoch.checked_add(1) != Some(self.target_epoch)
            || self.target_credential_identity.is_empty()
            || is_active
        {
            return false;
        }
        match self.confirmed_context_hash {
            Some(confirmed) => {
                confirmed == context_hash
                    && (epoch == self.source_epoch || epoch == self.target_epoch)
            }
            // A process may die after OpenMLS's inactive public state writes
            // but before confirmation. Only its authenticated successor hash
            // closes this gap; an inactive source snapshot is insufficient.
            None => epoch == self.target_epoch && context_hash == self.expected_context_hash,
        }
    }
}

fn incoming_removal_snapshot(
    inner: &MLSContextInner,
    group_id: &[u8],
) -> Result<(u64, bool, [u8; 32]), MLSError> {
    inner.with_group_ref(&GroupId::from_slice(group_id), |group, _| {
        let bytes = group
            .public_group()
            .group_context()
            .tls_serialize_detached()
            .map_err(|_| MLSError::SerializationError)?;
        Ok((
            group.epoch().as_u64(),
            group.is_active(),
            Sha256::digest(bytes).into(),
        ))
    })
}

fn confirm_incoming_removal_receipt(
    inner: &MLSContextInner,
    group_id: &[u8],
    target_epoch: u64,
    wire_fingerprint: [u8; 32],
) -> Result<(), MLSError> {
    let key = incoming_removal_receipt_key(group_id);
    let mut receipt = inner
        .manifest_storage
        .read_manifest::<IncomingRemovalReceipt>(&key)?
        .ok_or(MLSError::MergeFailed)?;
    let (epoch, active, context_hash) = incoming_removal_snapshot(inner, group_id)?;
    if receipt.group_id != group_id
        || receipt.wire_fingerprint != wire_fingerprint
        || receipt.target_epoch != target_epoch
        || active
        || (epoch != receipt.source_epoch && epoch != target_epoch)
        || (epoch == target_epoch && context_hash != receipt.expected_context_hash)
    {
        return Err(MLSError::MergeFailed);
    }
    receipt.confirmed_context_hash = Some(context_hash);
    inner.manifest_storage.write_manifest(&key, &receipt)
}

type PendingIncomingCommitMap = HashMap<(Vec<u8>, u64), PendingIncomingCommit>;
type PendingIncomingProposalMap = HashMap<(Vec<u8>, Vec<u8>), QueuedProposal>;
type IncomingDecryptStage = (
    Vec<u8>,
    u64,
    CredentialData,
    DecryptContentType,
    Option<QueuedProposal>,
    Option<Box<StagedCommit>>,
);
type IncomingProcessCommitStage = (
    Vec<UpdateProposalInfo>,
    Vec<AddProposalInfo>,
    Vec<RemoveProposalInfo>,
    Option<CommitMetadataInfo>,
    u64,
    Option<Box<StagedCommit>>,
);

fn incoming_commit_wire_fingerprint(message: &[u8]) -> [u8; 32] {
    Sha256::digest(strip_padding(message)).into()
}

fn stage_pending_incoming_commit(
    pending_incoming_merges: &Mutex<PendingIncomingCommitMap>,
    group_id: &[u8],
    target_epoch: u64,
    wire_fingerprint: [u8; 32],
    staged: Box<StagedCommit>,
    sender_leaf_binding: Option<(Vec<u8>, Vec<u8>)>,
    context: &str,
) -> Result<(), MLSError> {
    use std::collections::hash_map::Entry;

    let mut pending = pending_incoming_merges.lock().map_err(|_| {
        crate::error_log!("[{}] pending_incoming_merges mutex poisoned", context);
        MLSError::ContextNotInitialized
    })?;
    let key = (group_id.to_vec(), target_epoch);

    match pending.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(PendingIncomingCommit {
                self_removed: staged.self_removed(),
                staged: Some(staged),
                sender_leaf_binding,
                wire_fingerprint,
                merge_started: false,
            });
            Ok(())
        }
        Entry::Occupied(mut entry) if entry.get().wire_fingerprint == wire_fingerprint => {
            if entry.get().staged.is_none() && !entry.get().merge_started {
                entry.get_mut().staged = Some(staged);
                if entry.get().sender_leaf_binding.is_none() {
                    entry.get_mut().sender_leaf_binding = sender_leaf_binding;
                }
                crate::debug_log!(
                    "[{}] Exact retransmission reinstalled staged commit payload for group {} epoch {}",
                    context,
                    hex::encode(group_id),
                    target_epoch
                );
            } else {
                crate::debug_log!(
                    "[{}] Exact retransmission retained existing staged commit for group {} epoch {}",
                    context,
                    hex::encode(group_id),
                    target_epoch
                );
            }
            Ok(())
        }
        Entry::Occupied(_) => {
            crate::warn_log!(
                "[{}] Rejected distinct staged commit for group {} already pending at epoch {}",
                context,
                hex::encode(group_id),
                target_epoch
            );
            Err(MLSError::InvalidCommit)
        }
    }
}

fn serialize_proposal_reference(proposal: &QueuedProposal) -> Result<Vec<u8>, MLSError> {
    proposal
        .proposal_reference_ref()
        .tls_serialize_detached()
        .map_err(|error| {
            crate::error_log!(
                "[MLS-FFI] Failed to serialize authenticated proposal reference: {:?}",
                error
            );
            MLSError::SerializationError
        })
}

fn stage_pending_incoming_proposal(
    pending_incoming_proposals: &Mutex<PendingIncomingProposalMap>,
    group_id: &[u8],
    proposal: QueuedProposal,
    context: &str,
) -> Result<Vec<u8>, MLSError> {
    let proposal_ref = serialize_proposal_reference(&proposal)?;
    let key = (group_id.to_vec(), proposal_ref.clone());
    let mut pending = pending_incoming_proposals.lock().map_err(|_| {
        crate::error_log!("[{}] pending_incoming_proposals mutex poisoned", context);
        MLSError::ContextNotInitialized
    })?;

    if !pending.contains_key(&key)
        && pending
            .keys()
            .filter(|(pending_group_id, _)| pending_group_id.as_slice() == group_id)
            .count()
            >= MAX_STAGED_INCOMING_PROPOSALS_PER_GROUP
    {
        return Err(MLSError::InvalidState(format!(
            "incoming proposal authorization queue is full for group {}",
            hex::encode(group_id)
        )));
    }

    if pending.insert(key, proposal).is_some() {
        crate::debug_log!(
            "[{}] Replaced duplicate staged proposal for group {} ref {}",
            context,
            hex::encode(group_id),
            hex::encode(&proposal_ref)
        );
    }
    Ok(proposal_ref)
}

struct StorageConnectionRegistry {
    interrupt_handles: Vec<rusqlite::InterruptHandle>,
    busy_contexts: AtomicU32,
    is_closed: AtomicBool,
    last_operation_label: Mutex<Option<String>>,
}

impl StorageConnectionRegistry {
    fn new(interrupt_handles: Vec<rusqlite::InterruptHandle>) -> Self {
        Self {
            interrupt_handles,
            busy_contexts: AtomicU32::new(0),
            is_closed: AtomicBool::new(false),
            last_operation_label: Mutex::new(Some("initialized".to_string())),
        }
    }

    fn begin_operation(self: &Arc<Self>, label: &str) -> StorageOperationGuard {
        self.busy_contexts.fetch_add(1, Ordering::AcqRel);
        self.set_last_operation(label);
        StorageOperationGuard {
            registry: Arc::clone(self),
        }
    }

    fn interrupt_all(&self) -> usize {
        self.set_last_operation("interrupt");
        for handle in &self.interrupt_handles {
            handle.interrupt();
        }
        self.interrupt_handles.len()
    }

    fn connection_count(&self) -> u32 {
        self.interrupt_handles.len() as u32
    }

    fn busy_contexts(&self) -> u32 {
        self.busy_contexts.load(Ordering::Acquire)
    }

    fn last_operation_label(&self) -> Option<String> {
        self.last_operation_label
            .lock()
            .ok()
            .and_then(|label| label.clone())
    }

    fn set_last_operation(&self, label: &str) {
        if let Ok(mut last_operation_label) = self.last_operation_label.lock() {
            *last_operation_label = Some(label.to_string());
        }
    }

    fn mark_closed(&self, label: &str) {
        self.is_closed.store(true, Ordering::Release);
        self.set_last_operation(label);
    }

    fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Acquire)
    }
}

struct StorageOperationGuard {
    registry: Arc<StorageConnectionRegistry>,
}

impl Drop for StorageOperationGuard {
    fn drop(&mut self) {
        self.registry.busy_contexts.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for MLSContext {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(ref inner) = *guard {
                let _ = inner.flush_database();
            }
            // Take the inner to drop it and close database connections
            *guard = None;
        }
        self.storage_registry.mark_closed("drop");
    }
}

/// Current group metadata content supplied to `add_members_with_metadata` so the
/// blob can be re-sealed at the post-add epoch. Internal (not a UniFFI type).
struct MetadataReseal {
    title: Option<String>,
    description: Option<String>,
    avatar_blob_locator: Option<String>,
    avatar_content_type: Option<String>,
}

thread_local! {
    static POST_BUILD_KEY_PACKAGE_HOOK: std::cell::RefCell<Option<Arc<dyn Fn() + Send + Sync>>> = const { std::cell::RefCell::new(None) };
}

#[doc(hidden)]
pub fn set_post_build_key_package_hook<F: Fn() + Send + Sync + 'static>(hook: Option<F>) {
    POST_BUILD_KEY_PACKAGE_HOOK.with(|h| {
        *h.borrow_mut() = hook.map(|f| Arc::new(f) as Arc<dyn Fn() + Send + Sync>);
    });
}
impl MLSContext {
    /// Create a new context with per-DID SQLite storage
    ///
    /// Path should be unique per account, e.g., "{appSupport}/mls-state/{did_hash}.db"
    /// This stores MLS cryptographic state only - use SQLCipher separately for user content.
    ///
    /// The SQLite connection is single-threaded (uses RefCell internally).
    /// Synchronization is provided by Swift's actor system at a higher level.
    pub fn new(
        storage_path: String,
        encryption_key: String,
        keychain: Box<dyn KeychainAccess>,
    ) -> Result<Arc<Self>, MLSError> {
        let (mut context, interrupt_handles) =
            MLSContextInner::new(storage_path, encryption_key, keychain)?;
        let storage_registry = Arc::new(StorageConnectionRegistry::new(interrupt_handles));

        match context.reconcile_key_package_bundles()? {
            0 => {
                crate::debug_log!("[MLS-FFI] KP reconcile on init: no drift");
            }
            removed => {
                crate::info_log!(
                    "[MLS-FFI] KP reconcile on init: removed {} stale manifest entries",
                    removed
                );
            }
        }

        Ok(Arc::new(Self {
            inner: Arc::new(Mutex::new(Some(context))),
            credential_validator: Arc::new(Mutex::new(None)),
            external_join_authorizer: Arc::new(Mutex::new(None)),
            storage_registry,
            is_suspended: Arc::new(AtomicBool::new(false)),
            pending_incoming_merges: Arc::new(Mutex::new(HashMap::new())),
            pending_incoming_proposals: Arc::new(Mutex::new(HashMap::new())),
            pending_outgoing_commits: Arc::new(Mutex::new(HashMap::new())),
            staged_commit_nonce: Arc::new(AtomicU64::new(0)),
        }))
    }

    /// Construct [`MLSContext`] sharing an already-opened [`MlsAccountDb`] (`Spec §6.1`).
    pub fn from_account_db(
        db: Arc<MlsAccountDb>,
        keychain: Arc<dyn KeychainAccess>,
    ) -> Result<Arc<Self>, MLSError> {
        let (mut context, interrupt_handles) = MLSContextInner::from_account_db(db, keychain)?;
        let storage_registry = Arc::new(StorageConnectionRegistry::new(interrupt_handles));
        let _ = context.reconcile_key_package_bundles()?;

        Ok(Arc::new(Self {
            inner: Arc::new(Mutex::new(Some(context))),
            credential_validator: Arc::new(Mutex::new(None)),
            external_join_authorizer: Arc::new(Mutex::new(None)),
            storage_registry,
            is_suspended: Arc::new(AtomicBool::new(false)),
            pending_incoming_merges: Arc::new(Mutex::new(HashMap::new())),
            pending_incoming_proposals: Arc::new(Mutex::new(HashMap::new())),
            pending_outgoing_commits: Arc::new(Mutex::new(HashMap::new())),
            staged_commit_nonce: Arc::new(AtomicU64::new(0)),
        }))
    }

    /// Return the underlying [`MlsAccountDb`] handle.
    pub fn account_db(&self) -> Result<Arc<MlsAccountDb>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        Ok(Arc::clone(inner.account_db()))
    }

    /// Non-blocking suspend path (`I9` — `< 50 ms`, `PASSIVE` checkpoint, closes SQLite FDs).
    pub fn prepare_for_background(&self) -> Result<BackgroundCheckpointReport, MLSError> {
        self.is_suspended.store(true, Ordering::Release);
        self.interrupt();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        inner.prepare_for_background()
    }

    /// Reopen `<did_hash>.db` on foreground resume after [`Self::prepare_for_background`].
    pub fn resume_from_background(&self) -> Result<(), MLSError> {
        self.is_suspended.store(false, Ordering::Release);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        inner.resume_from_background()
    }

    /// Set the epoch secret storage backend
    ///
    /// This MUST be called during initialization before any MLS operations.
    /// The storage implementation should persist epoch secrets in encrypted storage (SQLCipher).
    pub fn set_epoch_secret_storage(
        &self,
        storage: Box<dyn EpochSecretStorage>,
    ) -> Result<(), MLSError> {
        crate::info_log!(
            "[MLS-FFI] set_epoch_secret_storage: Setting epoch secret storage backend"
        );

        let _storage_operation = self.begin_storage_operation("set_epoch_secret_storage");
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        inner
            .epoch_secret_manager()
            .set_storage(Arc::from(storage))?;
        crate::info_log!("[MLS-FFI] set_epoch_secret_storage: Complete");

        Ok(())
    }

    /// Interrupt all in-flight SQLCipher operations on this context.
    ///
    /// Safe to call from any thread — does NOT require the inner Mutex.
    /// Causes any running sqlite3_step/sqlite3_exec to return SQLITE_INTERRUPT.
    /// The interrupted operation will release the Mutex, allowing flush_and_prepare_close
    /// to acquire it promptly.
    ///
    /// Call this BEFORE flush_and_prepare_close to avoid blocking on the Mutex
    /// while an in-flight FFI operation holds it (which causes 0xdead10cc).
    pub fn interrupt(&self) {
        crate::info_log!(
            "[MLS-FFI] interrupt: Sending sqlite3_interrupt to {} connection(s)",
            self.storage_registry.connection_count()
        );
        self.storage_registry.interrupt_all();
    }

    /// Set the suspension flag. When true, long-running operations bail out early
    /// to release the Mutex and file locks before iOS suspends the process.
    /// Safe to call from any thread — uses atomic store.
    pub fn set_suspended(&self, value: bool) {
        self.is_suspended.store(value, Ordering::Release);
    }

    /// Check if suspension has been requested. Returns MLSError::ContextClosed if so.
    fn check_suspended(&self) -> Result<(), MLSError> {
        if self.is_suspended.load(Ordering::Acquire) {
            Err(MLSError::ContextClosed)
        } else {
            Ok(())
        }
    }

    /// Flush all pending database writes and CLOSE the database connections.
    ///
    /// CRITICAL FOR 0xdead10cc PREVENTION: This method MUST be called when iOS
    /// is transitioning to background/inactive state. It:
    /// 1. Interrupts any in-flight SQLCipher operations (unblocks the Mutex)
    /// 2. Flushes all pending SQLite writes to disk
    /// 3. Performs WAL checkpoint to consolidate data
    /// 4. CLOSES all database connections by dropping the inner context
    /// 5. Releases all file handles so iOS doesn't kill the app
    ///
    /// After calling this, the context is CLOSED and cannot be used for any operations.
    /// The Swift side must create a new context if MLS operations are needed again.
    pub fn flush_and_prepare_close(&self) -> Result<(), MLSError> {
        let pid = std::process::id();
        let is_extension = std::env::current_exe()
            .map(|p| p.to_string_lossy().contains(".appex/"))
            .unwrap_or(false);
        let process_tag = if is_extension { "NSE" } else { "APP" };

        crate::info_log!(
            "[MLS-FFI/{}/pid={}] flush_and_prepare_close: Starting graceful shutdown",
            process_tag,
            pid
        );

        // Set suspension flag so in-flight operations bail out early at their next check point.
        self.is_suspended.store(true, Ordering::Release);

        // CRITICAL FIX: Interrupt first to abort any in-flight SQLCipher operations.
        // Without this, if another thread holds self.inner.lock() during a long SQLCipher
        // pread/pwrite, we'd block here until it completes — but iOS may kill us first
        // with 0xdead10cc because the file locks are still held.
        self.interrupt();

        // Try to acquire the lock. After interrupt, the in-flight op should return
        // SQLITE_INTERRUPT quickly, releasing the Mutex.
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;

        // Get the inner context (if it exists)
        if let Some(ref mut inner) = *guard {
            // Non-blocking PASSIVE checkpoint + immediate SQLite FD release (I9)
            let _ = inner.prepare_for_background();
            crate::info_log!(
                "[MLS-FFI/{}/pid={}] flush_and_prepare_close: Database flushed (PASSIVE) and FDs closed",
                process_tag,
                pid
            );
        }

        // CRITICAL: Take and drop the inner context to CLOSE all database connections
        // This releases the SQLite file handles that cause 0xdead10cc
        let dropped = guard.take();
        if dropped.is_some() {
            crate::info_log!(
                "[MLS-FFI/{}/pid={}] flush_and_prepare_close: ✅ Inner context DROPPED - database connections CLOSED",
                process_tag,
                pid
            );
        } else {
            crate::info_log!(
                "[MLS-FFI/{}/pid={}] flush_and_prepare_close: Inner context was already closed",
                process_tag,
                pid
            );
        }

        self.storage_registry.mark_closed("flush_and_prepare_close");

        Ok(())
    }

    /// Perform a launch-time TRUNCATE checkpoint to clear leftover WAL.
    /// Call once at app startup. Safe to call even if context was just created.
    /// Tolerates SQLITE_BUSY gracefully.
    pub fn launch_checkpoint(&self) -> Result<(), MLSError> {
        crate::info_log!("[MLS-FFI] launch_checkpoint: Starting launch TRUNCATE checkpoint");

        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        inner.launch_checkpoint()
    }

    /// Check if this context has been closed.
    /// Returns true if close_database() or flush_and_prepare_close() has been called.
    pub fn is_closed(&self) -> bool {
        if let Ok(guard) = self.inner.lock() {
            guard.is_none()
        } else {
            true // Treat poisoned mutex as closed
        }
    }

    pub fn storage_lifecycle_status(&self) -> StorageLifecycleStatus {
        let state = if self.storage_registry.is_closed() || self.is_closed() {
            StorageLifecycleState::Closed
        } else if self.is_suspended.load(Ordering::Acquire) {
            StorageLifecycleState::Suspended
        } else {
            StorageLifecycleState::Open
        };
        let mutex_busy = matches!(
            self.inner.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        );
        let busy_contexts = self
            .storage_registry
            .busy_contexts()
            .max(u32::from(mutex_busy));

        StorageLifecycleStatus {
            state,
            interruptible_contexts: self.storage_registry.connection_count(),
            is_busy: busy_contexts > 0,
            busy_contexts,
            last_operation_label: self.storage_registry.last_operation_label(),
        }
    }

    /// Set the credential validator callback for client-side validation
    ///
    /// This enables the Swift layer to validate credentials before accepting
    /// group state changes. The validator is called before merging commits.
    pub fn set_credential_validator(
        &self,
        validator: Box<dyn CredentialValidator>,
    ) -> Result<(), MLSError> {
        crate::info_log!("[MLS-FFI] set_credential_validator: Setting credential validator");

        let mut validator_lock = self
            .credential_validator
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;

        *validator_lock = Some(Arc::from(validator));
        crate::info_log!("[MLS-FFI] set_credential_validator: Complete");

        Ok(())
    }

    pub fn set_external_join_authorizer(
        &self,
        authorizer: Box<dyn ExternalJoinAuthorizer>,
    ) -> Result<(), MLSError> {
        let mut auth_lock = self
            .external_join_authorizer
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        *auth_lock = Some(Arc::from(authorizer));
        Ok(())
    }

    pub fn export_group_info(
        &self,
        group_id: Vec<u8>,
        signer_identity_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let _storage_operation = self.begin_storage_operation("export_group_info");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let identity = String::from_utf8(signer_identity_bytes)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;

        inner.export_group_info(&group_id, &identity)
    }

    pub fn create_external_commit(
        &self,
        group_info_bytes: Vec<u8>,
        identity_bytes: Vec<u8>,
    ) -> Result<ExternalCommitResult, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(group_info_bytes.len(), "group_info")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let identity = String::from_utf8(identity_bytes)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;

        let (commit_data, group_id, group_info) =
            inner.create_external_commit(&group_info_bytes, &identity)?;

        Ok(ExternalCommitResult {
            commit_data,
            group_id,
            group_info,
        })
    }

    pub fn create_external_commit_with_psk(
        &self,
        group_info_bytes: Vec<u8>,
        identity_bytes: Vec<u8>,
        psk_bytes: Vec<u8>,
    ) -> Result<ExternalCommitResult, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(group_info_bytes.len(), "group_info")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let identity = String::from_utf8(identity_bytes)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;

        let (commit_data, group_id) =
            inner.create_external_commit_with_psk(&group_info_bytes, &identity, &psk_bytes)?;

        Ok(ExternalCommitResult {
            commit_data,
            group_id,
            group_info: None, // PSK path doesn't export GroupInfo yet
        })
    }

    /// Discard a pending external join after server rejection
    ///
    /// CRITICAL: Call this when the delivery service rejects an external commit.
    /// Failure to call this leaves orphaned cryptographic material.
    ///
    /// # Arguments
    /// * `group_id` - Group identifier from create_external_commit result
    ///
    /// # Returns
    /// Ok(()) on success, error if group not found
    pub fn discard_pending_external_join(&self, group_id: Vec<u8>) -> Result<(), MLSError> {
        self.check_suspended()?;
        crate::info_log!("[MLS-FFI] discard_pending_external_join: Starting cleanup");

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        inner.discard_pending_external_join(&group_id)?;

        crate::info_log!("[MLS-FFI] discard_pending_external_join: Complete");
        Ok(())
    }

    pub fn create_group(
        &self,
        identity_bytes: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<GroupCreationResult, MLSError> {
        self.create_group_dispatch(identity_bytes, None, config)
    }

    /// FFI/native entry point for creating a group at a predetermined `group_id`
    /// (spec §8.5 first-responder bootstrap). `group_id` is the raw bytes of
    /// the target MLS group identifier (NOT hex-encoded). All bootstrap
    /// candidates targeting the same `groupResetEvent.newGroupId` MUST land on
    /// the same MLS GroupId so the race winner's Welcome can deserialize for
    /// every recipient.
    pub fn create_group_with_id(
        &self,
        identity_bytes: Vec<u8>,
        group_id: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<GroupCreationResult, MLSError> {
        self.create_group_dispatch(identity_bytes, Some(group_id), config)
    }

    fn create_group_dispatch(
        &self,
        identity_bytes: Vec<u8>,
        predetermined_group_id: Option<Vec<u8>>,
        config: Option<GroupConfig>,
    ) -> Result<GroupCreationResult, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] create_group: Starting{}",
            if predetermined_group_id.is_some() {
                " (predetermined group_id)"
            } else {
                ""
            }
        );
        crate::debug_log!("[MLS-FFI] Identity bytes: {} bytes", identity_bytes.len());

        let _storage_operation = self.begin_storage_operation("create_group");
        let mut guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire write lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let identity = String::from_utf8(identity_bytes).map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Invalid UTF-8 in identity: {:?}", e);
            MLSError::invalid_input("Invalid UTF-8")
        })?;
        crate::debug_log!("[MLS-FFI] Identity: {}", identity);

        let group_config = config.unwrap_or_default();
        crate::debug_log!("[MLS-FFI] Group config - max_past_epochs: {}, out_of_order_tolerance: {}, maximum_forward_distance: {}",
            group_config.max_past_epochs, group_config.out_of_order_tolerance, group_config.maximum_forward_distance);

        let result = match predetermined_group_id {
            Some(id) => inner.create_group_with_id(&identity, id, group_config)?,
            None => inner.create_group(&identity, group_config)?,
        };
        crate::info_log!(
            "[MLS-FFI] Group created successfully, ID: {}",
            hex::encode(&result.group_id)
        );

        // 🔒 CRITICAL: Force database flush after group creation
        self.check_suspended()?;
        inner.flush_database().map_err(|e| {
            crate::error_log!(
                "[MLS-FFI] ⚠️ WARNING: Failed to flush database after group creation: {:?}",
                e
            );
            e
        })?;

        // Signal-style budget checkpoint: keep WAL perpetually small
        inner.maybe_truncate_checkpoint();
        crate::debug_log!("[MLS-FFI] ✅ Database flushed after group creation");

        Ok(GroupCreationResult {
            group_id: result.group_id,
            encrypted_metadata_blob: result.encrypted_metadata_blob,
            metadata_reference_json: result.metadata_reference_json,
            metadata_blob_locator: result.metadata_blob_locator,
        })
    }

    /// Async variant of create_group - offloads crypto work to avoid blocking
    pub async fn create_group_async(
        &self,
        identity_bytes: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<GroupCreationResult, MLSError> {
        self.check_suspended()?;
        let inner = self.inner.clone();
        let suspended = self.is_suspended.clone();
        let storage_registry = Arc::clone(&self.storage_registry);

        tokio::task::spawn_blocking(move || {
            crate::info_log!("[MLS-FFI-ASYNC] create_group_async: Starting");

            let _storage_operation = storage_registry.begin_operation("create_group_async");
            let mut guard = inner.lock().map_err(|e| {
                crate::error_log!(
                    "[MLS-FFI-ASYNC] ERROR: Failed to acquire write lock: {:?}",
                    e
                );
                MLSError::ContextNotInitialized
            })?;
            let inner_ctx = guard.as_mut().ok_or(MLSError::ContextClosed)?;

            let identity = String::from_utf8(identity_bytes)
                .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;

            let group_config = config.unwrap_or_default();
            let result = inner_ctx.create_group(&identity, group_config)?;

            if suspended.load(Ordering::Acquire) {
                return Err(MLSError::ContextClosed);
            }
            inner_ctx.flush_database().map_err(|e| {
                crate::error_log!("[MLS-FFI-ASYNC] ⚠️ Failed to flush database: {:?}", e);
                e
            })?;

            // Signal-style budget checkpoint: keep WAL perpetually small
            inner_ctx.maybe_truncate_checkpoint();

            crate::info_log!(
                "[MLS-FFI-ASYNC] Group created successfully: {}",
                hex::encode(&result.group_id)
            );

            Ok(GroupCreationResult {
                group_id: result.group_id,
                encrypted_metadata_blob: result.encrypted_metadata_blob,
                metadata_reference_json: result.metadata_reference_json,
                metadata_blob_locator: result.metadata_blob_locator,
            })
        })
        .await
        .map_err(|e| {
            crate::error_log!("[MLS-FFI-ASYNC] ERROR: spawn_blocking join error: {:?}", e);
            MLSError::OpenMLSError
        })?
    }

    /// Add members to a group.
    ///
    /// Backwards-compatible variant: does NOT re-seal group metadata at the new
    /// epoch (the three `metadata_*` fields of [`AddMembersResult`] are `None`).
    /// Prefer [`Self::add_members_with_metadata`] so newly-added members can
    /// decrypt group metadata at their join epoch.
    pub fn add_members(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
    ) -> Result<AddMembersResult, MLSError> {
        self.add_members_impl(group_id, key_packages, None, None)
    }

    pub fn add_members_with_aad(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
        aad: Option<Vec<u8>>,
    ) -> Result<AddMembersResult, MLSError> {
        self.add_members_impl(group_id, key_packages, None, aad)
    }

    /// Add members to a group AND re-seal the group metadata at the post-add
    /// epoch so the newly-added member can decrypt it.
    ///
    /// The add commit embeds a fresh `MetadataReference` (new blob locator) and
    /// advances the epoch. Without a re-sealed blob at that locator, a Welcome'd
    /// member joins at the new epoch but the only metadata blob on the server is
    /// sealed at the creation epoch — which forward secrecy prevents them from
    /// decrypting. This variant seals the supplied metadata at `epoch + 1` under
    /// the same locator/version embedded in the commit. The caller MUST upload
    /// the returned `metadata_blob_ciphertext` via
    /// `putGroupMetadataBlob(metadata_blob_locator, metadata_version)`.
    ///
    /// Pass the group's CURRENT metadata content (title/description/avatar) —
    /// this method does not bump the metadata version for a content change, it
    /// re-seals the existing content at the new epoch.
    pub fn add_members_with_metadata(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
        title: Option<String>,
        description: Option<String>,
        avatar_blob_locator: Option<String>,
        avatar_content_type: Option<String>,
    ) -> Result<AddMembersResult, MLSError> {
        self.add_members_impl(
            group_id,
            key_packages,
            Some(MetadataReseal {
                title,
                description,
                avatar_blob_locator,
                avatar_content_type,
            }),
            None,
        )
    }
}

// `add_members_impl` takes a non-UniFFI `MetadataReseal` parameter, so it must
// live OUTSIDE the `#[uniffi::export]` impl block (UniFFI type-checks every
// method in an exported impl, including private ones).
impl MLSContext {
    fn add_members_impl(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
        metadata_reseal: Option<MetadataReseal>,
        aad: Option<Vec<u8>>,
    ) -> Result<AddMembersResult, MLSError> {
        self.check_suspended()?;
        validate_outbound_key_package_data_batch(&key_packages)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        crate::debug_log!(
            "[MLS] add_members: Processing {} key packages",
            key_packages.len()
        );
        for (i, kp) in key_packages.iter().enumerate() {
            crate::debug_log!("[MLS] KeyPackage {}: {} bytes", i, kp.data.len());
        }

        // Deserialize key packages from TLS format
        // Try both MlsMessage-wrapped format and raw KeyPackage format
        let kps: Vec<KeyPackage> = key_packages
            .iter()
            .enumerate()
            .map(|(idx, kp_data)| {
                crate::debug_log!(
                    "[MLS] Deserializing key package {}: {} bytes",
                    idx,
                    kp_data.data.len()
                );

                let kp_in = deserialize_exact_key_package_in(&kp_data.data).map_err(|e| {
                    crate::error_log!("[MLS] Key package {} deserialization failed: {:?}", idx, e);
                    e
                })?;

                // Validate the key package
                kp_in
                    .validate(inner.provider_crypto(), ProtocolVersion::default())
                    .map_err(|e| {
                        crate::error_log!("[MLS] Key package {} validation failed: {:?}", idx, e);
                        MLSError::InvalidKeyPackage
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        if kps.is_empty() {
            return Err(MLSError::InvalidKeyPackage);
        }

        // Deduplicate key packages by signature key.
        // Multiple uploads from the same device produce different hashes but identical
        // signature keys. OpenMLS requires unique signature keys in add_members proposals.
        let original_count = kps.len();
        let kps: Vec<KeyPackage> = {
            let mut seen_sig_keys = std::collections::HashSet::new();
            let mut deduped = Vec::new();
            for kp in kps {
                let sig_key_hex = hex::encode(kp.leaf_node().signature_key().as_slice());
                if seen_sig_keys.insert(sig_key_hex.clone()) {
                    crate::debug_log!("[MLS-FFI] KeyPackage kept");
                    deduped.push(kp);
                } else {
                    crate::warn_log!(
                        "[MLS-FFI] Dedup: dropping key package with duplicate signature key"
                    );
                }
            }
            deduped
        };
        if kps.len() < original_count {
            crate::info_log!("[MLS-FFI] Deduplicated key packages by signature key: {} → {} (removed {} same-device duplicates)",
                original_count, kps.len(), original_count - kps.len());
        }

        if kps.is_empty() {
            crate::error_log!("[MLS-FFI] All key packages had duplicate signature keys - no valid packages remain");
            return Err(MLSError::InvalidKeyPackage);
        }

        let gid = GroupId::from_slice(&group_id);

        // 🔍 DEBUG: Inspect key package details for Welcome secrets debugging
        crate::debug_log!("[MLS-FFI] 🔍 Key package details:");
        for (idx, kp) in kps.iter().enumerate() {
            crate::debug_log!("[MLS-FFI]   KeyPackage[{}]:", idx);
            crate::debug_log!("[MLS-FFI]     - Cipher suite: {:?}", kp.ciphersuite());
            crate::debug_log!(
                "[MLS-FFI]     - Credential identity: {} bytes",
                kp.leaf_node().credential().serialized_content().len()
            );

            // Check key package capabilities - specifically extensions
            let kp_capabilities = kp.leaf_node().capabilities();
            let kp_extensions: Vec<String> = kp_capabilities
                .extensions()
                .iter()
                .map(|e| format!("{:?}", e))
                .collect();
            crate::debug_log!(
                "[MLS-FFI]     - Supported extensions: [{}]",
                kp_extensions.join(", ")
            );
        }

        let (commit_data, welcome_data, metadata_reseal_out, next_confirmation_tag, next_group_context_hash) =
            inner.with_group(&gid, |group, provider, signer| {
            if metadata_reseal.is_some()
                && crate::metadata::current_metadata_reference(group).is_some()
            {
                return Err(MLSError::InvalidState(
                    "FullMetadataSnapshotRequired: legacy member-add reseal only accepts display fields"
                        .into(),
                ));
            }
            // Log only structural metadata. Credentials can contain user
            // identifiers and must not be copied into diagnostics.
            crate::debug_log!("[MLS-FFI] Current group member metadata:");
            for (idx, member) in group.members().enumerate() {
                let credential = member.credential.serialized_content();
                crate::debug_log!(
                    "[MLS-FFI]   Member[{}] credential length: {} bytes",
                    idx,
                    credential.len()
                );
            }

            crate::debug_log!("[MLS-FFI] Incoming key package metadata:");
            for (idx, kp) in kps.iter().enumerate() {
                let credential = kp.leaf_node().credential().serialized_content();
                crate::debug_log!(
                    "[MLS-FFI]   KeyPackage[{}] credential length: {} bytes",
                    idx,
                    credential.len()
                );
            }

            // 🔍 DEBUG: Check for duplicate credentials (self-add or duplicate member)
            if let Some(own_leaf) = group.own_leaf_node() {
                let own_credential = own_leaf.credential().serialized_content();

                for (idx, kp) in kps.iter().enumerate() {
                    let kp_credential = kp.leaf_node().credential().serialized_content();

                    if own_credential == kp_credential {
                        crate::error_log!("[MLS-FFI] ❌ DUPLICATE DETECTED: KeyPackage[{}] matches group creator!", idx);
                        crate::error_log!("[MLS-FFI]    This will cause OpenMLS to create empty Welcome with 0 secrets");
                        return Err(MLSError::invalid_input("Cannot add duplicate identity to group"));
                    }

                    // Check against all existing members
                    for (member_idx, member) in group.members().enumerate() {
                        let member_credential = member.credential.serialized_content();
                        if kp_credential == member_credential {
                            crate::error_log!("[MLS-FFI] ❌ DUPLICATE DETECTED: KeyPackage[{}] matches existing Member[{}]!", idx, member_idx);
                            return Err(MLSError::invalid_input("Member already in group"));
                        }
                    }
                }
            }

            // 🔍 DEBUG: Check group's required capabilities vs key packages
            crate::debug_log!("[MLS-FFI] 🔍 Group configuration:");
            crate::debug_log!("[MLS-FFI]   - Cipher suite: {:?}", group.ciphersuite());

            // Get the group's own leaf node capabilities
            if let Some(own_leaf) = group.own_leaf_node() {
                let own_capabilities = own_leaf.capabilities();
                let group_extensions: Vec<String> = own_capabilities.extensions()
                    .iter()
                    .map(|e| format!("{:?}", e))
                    .collect();
                crate::debug_log!("[MLS-FFI]   - Own leaf extensions: [{}]", group_extensions.join(", "));

                // Check for capability mismatch
                for (idx, kp) in kps.iter().enumerate() {
                    let kp_exts = kp.leaf_node().capabilities().extensions();
                    let own_exts = own_capabilities.extensions();

                    // Check if key package supports all extensions the group's leaf supports
                    for ext in own_exts.iter() {
                        if !kp_exts.contains(ext) {
                            crate::error_log!("[MLS-FFI]   ❌ CAPABILITY MISMATCH KeyPackage[{}]: Missing extension {:?}", idx, ext);
                            crate::error_log!("[MLS-FFI]      This may cause Welcome to have no secrets!");
                        }
                    }
                }
            }
            // 🔍 DEBUG: Get member count BEFORE adding
            let member_count_before = group.members().count();
            crate::debug_log!("[MLS-FFI] 🔍 DEBUG: Member count BEFORE add_members: {}", member_count_before);
            crate::debug_log!("[MLS-FFI] 🔍 DEBUG: Adding {} key packages", kps.len());

            let planned_reference_json = crate::metadata::planned_metadata_reference_json(
                crate::metadata::current_metadata_reference(group).as_ref(),
                false /* post-Phase-A: legacy 0xff00 path retired */,
                // An explicit metadata reseal request means we ARE (re)writing
                // metadata in this commit. Without this, a freshly-created group
                // (no committed MetadataReference yet) plans no reference and the
                // reseal branch below is skipped — added members get no blob and
                // see "Secure Chat". Forcing metadata_changed=true makes
                // `next_metadata_version(None, false, true) -> Some(1)`, so the
                // blob is sealed at the post-add epoch under the planned locator.
                // The reference is NOT committed into the GroupContext: this
                // legacy display-only path sends no AppDataUpdate proposal, and
                // production leaves do not advertise AppDataDictionary. The
                // reference goes back to the caller for its local cache only, so
                // a titled add does not trip the FullMetadataSnapshotRequired
                // guard on later legacy writes. Plain add_members (reseal=None)
                // is unaffected.
                metadata_reseal.is_some(),
            )
            .map_err(|e| MLSError::Internal(format!("plan metadata reference: {:?}", e)))?;

            // Keep the planned reference (locator + version) so we can re-seal
            // the metadata blob at the post-add epoch under the SAME locator
            // that gets embedded in the commit below.
            let planned_reference_json_for_reseal = planned_reference_json.clone();
            if let Some(aad_bytes) = &aad {
                group.set_aad(aad_bytes.clone());
            }
            let commit_bundle_res = (|| -> Result<_, MLSError> {
                let commit_builder = group
                    .commit_builder()
                    .propose_adds(kps.iter().cloned())
                    .force_self_update(true);
                let commit_stage = commit_builder
                    .load_psks(provider.storage())
                    .map_err(|e| {
                        let msg = format!("add_members load_psks failed: {:?}", e);
                        crate::error_log!("[MLS-FFI] ❌ {}", msg);
                        MLSError::AddMembersFailed { message: msg }
                    })?;
                let commit_bundle = commit_stage
                    .build(provider.rand(), provider.crypto(), signer, |_| true)
                    .map_err(|e| {
                        let msg = format!("add_members build failed: {:?}", e);
                        crate::error_log!("[MLS-FFI] ❌ {}", msg);
                        MLSError::AddMembersFailed { message: msg }
                    })?
                    .stage_commit(provider)
                    .map_err(|e| {
                        let msg = format!("add_members stage failed: {:?}", e);
                        crate::error_log!("[MLS-FFI] ❌ {}", msg);
                        MLSError::AddMembersFailed { message: msg }
                    })?;
                Ok(commit_bundle)
            })();
            if aad.is_some() {
                group.set_aad(vec![]);
            }
            let commit_bundle = commit_bundle_res?;
            let (commit, welcome, group_info) = commit_bundle.into_contents();
            let next_gch = group_info.as_ref().and_then(|gi| {
                gi.group_context().tls_serialize_detached().ok().map(|gc_bytes| {
                    sha2::Sha256::digest(&gc_bytes).to_vec()
                })
            });
            let welcome = welcome.ok_or_else(|| {
                crate::error_log!("[MLS-FFI] ❌ add_members staged commit produced no Welcome");
                MLSError::AddMembersFailed {
                    message: "add_members staged commit produced no Welcome".to_string(),
                }
            })?;

            // 🔍 DEBUG: Verify member count unchanged (expected behavior - commit is staged)
            let member_count_after = group.members().count();
            crate::debug_log!("[MLS-FFI] 🔍 DEBUG: Member count AFTER add_members (staged): {}", member_count_after);
            if member_count_after == member_count_before {
                crate::debug_log!("[MLS-FFI] ✅ Commit staged correctly (members not added until merge)");
            } else {
                crate::error_log!("[MLS-FFI] ❌ UNEXPECTED: Member count changed before merge! Before: {}, After: {}",
                    member_count_before, member_count_after);
            }

            // ✅ RATCHET DESYNC FIX: DO NOT merge commit here - use send-then-merge pattern
            // The commit MUST be sent to the server and acknowledged BEFORE merging locally.
            // Merging before server acknowledgment causes epoch mismatch and SecretReuseError:
            //   1. Client merges immediately → advances to epoch 1
            //   2. Server still at epoch 0
            //   3. Messages encrypted at epoch 1 can't be decrypted by recipients at epoch 0
            // The Welcome message contains all necessary secrets even without merging.
            // Swift layer will call mergePendingCommit() AFTER server confirmation.
            crate::debug_log!("[MLS-FFI] 🔄 Commit staged (NOT merged) - Swift layer will merge after server ACK");
            crate::debug_log!("[MLS-FFI] 📊 Current epoch: {} (will advance to {} after merge)", group.epoch().as_u64(), group.epoch().as_u64() + 1);

            // Serialize the commit (MlsMessageOut)
            let commit_bytes = commit
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;

            use openmls::prelude::tls_codec::DeserializeBytes as _;
            let next_tag = MlsMessageIn::tls_deserialize_exact_bytes(&commit_bytes)
                .ok()
                .and_then(|msg_in| match msg_in.extract() {
                    MlsMessageBodyIn::PublicMessage(pm) => pm.confirmation_tag().cloned(),
                    _ => None,
                })
                .and_then(|t| t.tls_serialize_detached().ok())
                .map(|tag_bytes| if tag_bytes.len() > 32 { tag_bytes[tag_bytes.len() - 32..].to_vec() } else { tag_bytes });
            // ✅ CRITICAL FIX: Serialize Welcome WITH MlsMessage wrapper
            // The receiver expects MlsMessageIn format, not bare Welcome
            // Both commit and welcome should be serialized as MlsMessageOut
            crate::debug_log!("[MLS-FFI] 🔄 Serializing Welcome with MlsMessage wrapper");

            let welcome_message =
                MlsMessageOut::from_welcome(welcome.clone(), ProtocolVersion::default());
            let welcome_bytes = welcome_message
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;

            crate::debug_log!("[MLS-FFI] ✅ Welcome serialized with wrapper");

            // 🔍 DEBUG: Log key package hash_refs that the Welcome references
            // These are the hashes the RECEIVER must have in their local storage
            crate::info_log!("[MLS-WELCOME-DEBUG] 🔍 Welcome created for {} recipient(s):", kps.len());
            for (idx, kp) in kps.iter().enumerate() {
                if let Ok(href) = kp.hash_ref(provider.crypto()) {
                    crate::info_log!("[MLS-WELCOME-DEBUG]   Recipient[{}] key_package hash_ref (computed) = {}",
                        idx, hex::encode(href.as_slice()));
                }
                crate::info_log!(
                    "[MLS-WELCOME-DEBUG]   Recipient[{}] credential length = {} bytes",
                    idx,
                    kp.leaf_node().credential().serialized_content().len()
                );
                crate::info_log!("[MLS-WELCOME-DEBUG]   Recipient[{}] cipher_suite = {:?}", idx, kp.ciphersuite());
            }

            // 🔍 DEBUG: Log the actual hash_refs stored INSIDE the Welcome message
            // (these might differ from the computed ones above if something is wrong)
            let welcome_inner = welcome_message.body();
            if let MlsMessageBodyOut::Welcome(ref w) = welcome_inner {
                crate::info_log!("[MLS-WELCOME-DEBUG] 🔍 Welcome message contains {} encrypted group secrets:", w.secrets().len());
                for (idx, egs) in w.secrets().iter().enumerate() {
                    let embedded_ref = egs.new_member();
                    crate::info_log!("[MLS-WELCOME-DEBUG]   Welcome-Secret[{}] embedded hash_ref = {}",
                        idx, hex::encode(embedded_ref.as_slice()));
                }
            }

            // 🔍 DEBUG: Inspect Welcome message structure
            crate::debug_log!("[MLS-FFI] 🔍 Welcome message diagnosis:");
            crate::debug_log!("[MLS-FFI]   - Total size: {} bytes", welcome_bytes.len());
            crate::debug_log!("[MLS-FFI]   ✅ Welcome serialized for {} new member(s)", kps.len());

            // Re-seal group metadata at the post-add epoch (only when the caller
            // supplied current metadata content AND the group actually carries a
            // metadata reference). The add commit already embedded a NEW blob
            // locator (planned_reference_json) and advances the epoch; without a
            // blob at that locator sealed at the NEW epoch, a Welcome'd member
            // joins at the new epoch and cannot decrypt the creation-epoch blob
            // (forward secrecy + AAD epoch mismatch). Seal under the SAME
            // locator/version embedded in the commit, at next_epoch.
            let metadata_reseal_out: Option<(String, Vec<u8>, u64)> = match (
                metadata_reseal.as_ref(),
                planned_reference_json_for_reseal,
            ) {
                (Some(reseal), Some(ref_json)) => {
                    let reference: crate::metadata::MetadataReference =
                        serde_json::from_slice(&ref_json).map_err(|e| {
                            MLSError::Internal(format!(
                                "parse planned metadata reference: {:?}",
                                e
                            ))
                        })?;
                    let next_epoch = group.epoch().as_u64() + 1;
                    let pending = group.pending_commit().ok_or_else(|| {
                        MLSError::Internal(
                            "no pending commit after stage_commit — internal invariant violated"
                                .into(),
                        )
                    })?;
                    let metadata_key = crate::metadata::derive_metadata_key(
                        pending,
                        provider.crypto(),
                        &group_id,
                        next_epoch,
                    )
                    .map_err(|e| {
                        MLSError::Internal(format!("derive metadata key: {:?}", e))
                    })?;
                    let payload = crate::metadata::GroupMetadataV1 {
                        version: 1,
                        title: reseal.title.clone().unwrap_or_default(),
                        description: reseal.description.clone().unwrap_or_default(),
                        avatar_blob_locator: reseal.avatar_blob_locator.clone(),
                        avatar_content_type: reseal.avatar_content_type.clone(),
                        workspace_binding: None,
                        extra: Default::default(),
                        space_avatar: None,
                    };
                    let ciphertext = crate::metadata::encrypt_metadata_blob(
                        &metadata_key,
                        &group_id,
                        next_epoch,
                        reference.metadata_version,
                        &payload,
                    )
                    .map_err(|e| {
                        MLSError::Internal(format!("encrypt metadata: {:?}", e))
                    })?;
                    crate::info_log!(
                        "[MLS-FFI] ✅ add_members metadata re-sealed (epoch→{}, version={}, locator={})",
                        next_epoch,
                        reference.metadata_version,
                        reference.blob_locator
                    );
                    Some((reference.blob_locator, ciphertext, reference.metadata_version))
                }
                _ => None,
            };

            Ok((commit_bytes, welcome_bytes, metadata_reseal_out, next_tag, next_gch))
        })?;

        let (metadata_blob_locator, metadata_blob_ciphertext, metadata_version) =
            match metadata_reseal_out {
                Some((locator, ciphertext, version)) => {
                    (Some(locator), Some(ciphertext), Some(version))
                }
                None => (None, None, None),
            };

        Ok(AddMembersResult {
            commit_data,
            welcome_data,
            metadata_blob_locator,
            metadata_blob_ciphertext,
            metadata_version,
            next_confirmation_tag,
            next_group_context_hash,
        })
    }
}
impl MLSContext {
    /// Remove members from the group (cryptographically secure)
    ///
    /// Creates a commit with Remove proposals. Follows send-then-merge pattern:
    /// caller must send commit to server and call merge_pending_commit() after ACK.
    ///
    /// # Security Note
    /// This is the ONLY secure way to remove members. Server-side removal
    /// does not revoke cryptographic access until the epoch advances.
    ///
    /// # Arguments
    /// * `group_id` - Group identifier
    /// * `member_identities` - Array of member credentials (DID bytes) to remove
    ///
    /// # Returns
    /// Commit data to send to server (no welcome for removals)
    ///
    /// # Errors
    /// * `InvalidInput` - No valid members found to remove
    /// * `GroupNotFound` - Group does not exist
    /// * `OpenMLSError` - OpenMLS operation failed
    pub fn remove_members(
        &self,
        group_id: Vec<u8>,
        member_identities: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, MLSError> {
        self.remove_members_with_aad(group_id, member_identities, None)
            .map(|r| r.commit_data)
    }

    pub fn remove_members_with_aad(
        &self,
        group_id: Vec<u8>,
        member_identities: Vec<Vec<u8>>,
        aad: Option<Vec<u8>>,
    ) -> Result<RemoveMembersResult, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] remove_members: Removing {} members from group {}",
            member_identities.len(),
            hex::encode(&group_id)
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        // Log member identities being removed
        for (i, identity) in member_identities.iter().enumerate() {
            crate::debug_log!(
                "[MLS-FFI] Member[{}]: {}",
                i,
                String::from_utf8_lossy(identity)
            );
        }

        let res = inner.remove_members_internal(&group_id, &member_identities, aad)?;

        crate::info_log!(
            "[MLS-FFI] remove_members: Complete, commit size: {} bytes",
            res.commit_data.len()
        );

        Ok(res)
    }

    /// Atomically swap members: remove old + add new in a single commit.
    pub fn swap_members(
        &self,
        group_id: Vec<u8>,
        remove_identities: Vec<Vec<u8>>,
        add_key_packages: Vec<KeyPackageData>,
    ) -> Result<AddMembersResult, MLSError> {
        self.swap_members_with_aad(group_id, remove_identities, add_key_packages, None)
    }
}

// Rust orchestrator primitive; the existing UniFFI surface remains unchanged.
impl MLSContext {
    /// Stage one atomic Remove+Add Commit, preserving authenticated transition
    /// bytes and exposing its successor coordinate before the server accepts it.
    pub fn swap_members_with_aad(
        &self,
        group_id: Vec<u8>,
        remove_identities: Vec<Vec<u8>>,
        add_key_packages: Vec<KeyPackageData>,
        aad: Option<Vec<u8>>,
    ) -> Result<AddMembersResult, MLSError> {
        self.check_suspended()?;
        validate_outbound_key_package_data_batch(&add_key_packages)?;
        crate::info_log!(
            "[MLS-FFI] swap_members: {} removals + {} adds in group {}",
            remove_identities.len(),
            add_key_packages.len(),
            hex::encode(&group_id)
        );
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let kps: Vec<KeyPackage> = add_key_packages
            .iter()
            .enumerate()
            .map(|(idx, kp_data)| {
                let kp_in = deserialize_exact_key_package_in(&kp_data.data).map_err(|e| {
                    crate::error_log!("[MLS-FFI] swap kp {} deser: {:?}", idx, e);
                    e
                })?;
                kp_in
                    .validate(inner.provider_crypto(), ProtocolVersion::default())
                    .map_err(|e| {
                        crate::error_log!("[MLS-FFI] swap kp {} validate: {:?}", idx, e);
                        MLSError::InvalidKeyPackage
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if kps.is_empty() {
            return Err(MLSError::InvalidKeyPackage);
        }

        let kps: Vec<KeyPackage> = {
            let mut seen = std::collections::HashSet::new();
            kps.into_iter()
                .filter(|kp| seen.insert(hex::encode(kp.leaf_node().signature_key().as_slice())))
                .collect()
        };
        if kps.is_empty() {
            return Err(MLSError::InvalidKeyPackage);
        }

        let gid = GroupId::from_slice(&group_id);
        let (commit_data, welcome_data, next_tag, next_gch) =
            inner.with_group(&gid, |group, provider, signer| {
                let mut indices = Vec::new();
                for identity in &remove_identities {
                    for index in MLSContextInner::find_member_indices(group, identity) {
                        if !indices.contains(&index) {
                            indices.push(index);
                        }
                    }
                }
                if !remove_identities.is_empty() && indices.is_empty() {
                    return Err(MLSError::invalid_input("No members found to remove"));
                }

                let planned_ref = crate::metadata::planned_metadata_reference_json(
                    crate::metadata::current_metadata_reference(group).as_ref(),
                    false, /* post-Phase-A: legacy 0xff00 path retired */
                    false,
                )
                .map_err(|e| MLSError::Internal(format!("plan metadata ref: {:?}", e)))?;

                let has_app_data_dict = group.extensions().app_data_dictionary().is_some();
                if let Some(aad_bytes) = &aad {
                    group.set_aad(aad_bytes.clone());
                }
                let bundle_result = (|| -> Result<_, MLSError> {
                    let cb = group
                        .commit_builder()
                        .propose_removals(indices)
                        .propose_adds(kps.iter().cloned());
                    let mut cs = cb.load_psks(provider.storage()).map_err(|e| {
                        MLSError::AddMembersFailed {
                            message: format!("swap load_psks: {:?}", e),
                        }
                    })?;
                    // The signed recovery manifest authorizes only Remove+Add. The
                    // separate v2 metadata snapshot does not authorize AppDataUpdate.
                    if aad.is_none() && has_app_data_dict {
                        if let Some(ref_json) = planned_ref {
                            let mut u = cs.app_data_dictionary_updater();
                            u.set(ComponentData::from_parts(
                                crate::metadata::METADATA_REFERENCE_COMPONENT_ID,
                                ref_json.into(),
                            ));
                            cs.with_app_data_dictionary_updates(u.changes());
                        }
                    }
                    cs.build(provider.rand(), provider.crypto(), signer, |_| true)
                        .map_err(|e| MLSError::AddMembersFailed {
                            message: format!("swap build: {:?}", e),
                        })?
                        .stage_commit(provider)
                        .map_err(|e| MLSError::AddMembersFailed {
                            message: format!("swap stage: {:?}", e),
                        })
                })();
                if aad.is_some() {
                    group.set_aad(Vec::new());
                }
                let bundle = bundle_result?;
                let (commit, welcome, _) = bundle.into_contents();
                let welcome = welcome.ok_or_else(|| MLSError::AddMembersFailed {
                    message: "swap: no Welcome".into(),
                })?;
                let cb = commit
                    .tls_serialize_detached()
                    .map_err(|_| MLSError::SerializationError)?;
                let next_tag = MlsMessageIn::tls_deserialize_exact_bytes(&cb)
                    .ok()
                    .and_then(|message| match message.extract() {
                        MlsMessageBodyIn::PublicMessage(message) => {
                            message.confirmation_tag().cloned()
                        }
                        _ => None,
                    })
                    .and_then(|tag| tag.tls_serialize_detached().ok())
                    .map(|bytes| bytes[bytes.len().saturating_sub(32)..].to_vec());
                let next_gch = group
                    .pending_commit()
                    .and_then(|pending| pending.group_context().tls_serialize_detached().ok())
                    .map(|bytes| Sha256::digest(bytes).to_vec());
                let wm = MlsMessageOut::from_welcome(welcome, ProtocolVersion::default());
                let wb = wm
                    .tls_serialize_detached()
                    .map_err(|_| MLSError::SerializationError)?;
                Ok((cb, wb, next_tag, next_gch))
            })?;
        Ok(AddMembersResult {
            commit_data,
            welcome_data,
            metadata_blob_locator: None,
            metadata_blob_ciphertext: None,
            metadata_version: None,
            next_confirmation_tag: next_tag,
            next_group_context_hash: next_gch,
        })
    }
}
impl MLSContext {
    /// Propose adding a member (does not commit)
    ///
    /// Creates a proposal that can be committed later with commit_pending_proposals.
    /// This enables multi-admin workflows where proposals accumulate before commit.
    ///
    /// # Arguments
    /// * `group_id` - Group identifier
    /// * `key_package_data` - Serialized key package of member to add
    ///
    /// # Returns
    /// ProposeResult containing proposal message to send and reference for tracking
    pub fn propose_add_member(
        &self,
        group_id: Vec<u8>,
        key_package_data: Vec<u8>,
    ) -> Result<ProposeResult, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] propose_add_member: Creating add proposal for group {}",
            hex::encode(&group_id)
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let (msg, ref_bytes) = inner.propose_add_internal(&group_id, &key_package_data)?;

        crate::info_log!(
            "[MLS-FFI] propose_add_member: Complete, message: {} bytes, ref: {} bytes",
            msg.len(),
            ref_bytes.len()
        );

        Ok(ProposeResult {
            proposal_message: msg,
            proposal_ref: ref_bytes,
        })
    }

    /// Propose removing a member (does not commit)
    ///
    /// Creates a proposal that can be committed later with commit_pending_proposals.
    ///
    /// # Arguments
    /// * `group_id` - Group identifier
    /// * `member_identity` - DID bytes of member to remove
    ///
    /// # Returns
    /// ProposeResult containing proposal message to send and reference for tracking
    ///
    /// # Errors
    /// * `MemberNotFound` - Member not in group
    pub fn propose_remove_member(
        &self,
        group_id: Vec<u8>,
        member_identity: Vec<u8>,
    ) -> Result<ProposeResult, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] propose_remove_member: Creating remove proposal for {}",
            String::from_utf8_lossy(&member_identity)
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let (msg, ref_bytes) = inner.propose_remove_internal(&group_id, &member_identity)?;

        crate::info_log!(
            "[MLS-FFI] propose_remove_member: Complete, message: {} bytes, ref: {} bytes",
            msg.len(),
            ref_bytes.len()
        );

        Ok(ProposeResult {
            proposal_message: msg,
            proposal_ref: ref_bytes,
        })
    }

    /// Propose self-update (does not commit)
    ///
    /// Creates a proposal to update your own leaf node. Can be committed later
    /// with commit_pending_proposals, or by another group member.
    ///
    /// # Arguments
    /// * `group_id` - Group identifier
    ///
    /// # Returns
    /// ProposeResult containing proposal message to send and reference for tracking
    pub fn propose_self_update(&self, group_id: Vec<u8>) -> Result<ProposeResult, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] propose_self_update: Creating update proposal for group {}",
            hex::encode(&group_id)
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let (msg, ref_bytes) = inner.propose_self_update_internal(&group_id)?;

        crate::info_log!(
            "[MLS-FFI] propose_self_update: Complete, message: {} bytes, ref: {} bytes",
            msg.len(),
            ref_bytes.len()
        );

        Ok(ProposeResult {
            proposal_message: msg,
            proposal_ref: ref_bytes,
        })
    }

    /// Async variant of add_members - offloads crypto work to avoid blocking
    pub async fn add_members_async(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
    ) -> Result<AddMembersResult, MLSError> {
        self.check_suspended()?;
        let inner = self.inner.clone();
        let storage_registry = Arc::clone(&self.storage_registry);

        tokio::task::spawn_blocking(move || {
            crate::debug_log!(
                "[MLS-ASYNC] add_members_async: Processing {} key packages",
                key_packages.len()
            );

            let _storage_operation = storage_registry.begin_operation("add_members_async");
            let mut guard = inner.lock().map_err(|_| MLSError::ContextNotInitialized)?;
            let inner_ctx = guard.as_mut().ok_or(MLSError::ContextClosed)?;

            // Deserialize and validate key packages
            let kps: Vec<KeyPackage> = key_packages
                .iter()
                .map(|kp_data| {
                    let kp_in = deserialize_exact_key_package_in(&kp_data.data)?;
                    kp_in
                        .validate(inner_ctx.provider_crypto(), ProtocolVersion::default())
                        .map_err(|_| MLSError::InvalidKeyPackage)
                })
                .collect::<Result<Vec<_>, _>>()?;

            if kps.is_empty() {
                return Err(MLSError::InvalidKeyPackage);
            }

            let gid = GroupId::from_slice(&group_id);

            let (commit_data, welcome_data) =
                inner_ctx.with_group(&gid, |group, provider, signer| {
                    let planned_reference_json = crate::metadata::planned_metadata_reference_json(
                        crate::metadata::current_metadata_reference(group).as_ref(),
                        false, /* post-Phase-A: legacy 0xff00 path retired */
                        false,
                    )
                    .map_err(|e| MLSError::Internal(format!("plan metadata reference: {:?}", e)))?;

                    let has_app_data_dict = group.extensions().app_data_dictionary().is_some();
                    let commit_builder = group.commit_builder().propose_adds(kps.iter().cloned());

                    let mut commit_stage =
                        commit_builder.load_psks(provider.storage()).map_err(|e| {
                            crate::error_log!(
                                "[MLS-ASYNC] ERROR: add_members load_psks failed: {:?}",
                                e
                            );
                            MLSError::OpenMLSError
                        })?;

                    if has_app_data_dict {
                        if let Some(ref_json) = planned_reference_json {
                            let mut updater = commit_stage.app_data_dictionary_updater();
                            updater.set(ComponentData::from_parts(
                                crate::metadata::METADATA_REFERENCE_COMPONENT_ID,
                                ref_json.into(),
                            ));
                            commit_stage.with_app_data_dictionary_updates(updater.changes());
                        }
                    }
                    let commit_bundle = commit_stage
                        .build(provider.rand(), provider.crypto(), signer, |_| true)
                        .map_err(|e| {
                            crate::error_log!(
                                "[MLS-ASYNC] ERROR: add_members build failed: {:?}",
                                e
                            );
                            MLSError::OpenMLSError
                        })?
                        .stage_commit(provider)
                        .map_err(|e| {
                            crate::error_log!(
                                "[MLS-ASYNC] ERROR: add_members stage failed: {:?}",
                                e
                            );
                            MLSError::OpenMLSError
                        })?;

                    let (commit, welcome, _) = commit_bundle.into_contents();
                    let welcome = welcome.ok_or(MLSError::OpenMLSError)?;

                    let commit_bytes = commit
                        .tls_serialize_detached()
                        .map_err(|_| MLSError::SerializationError)?;

                    let welcome_message =
                        MlsMessageOut::from_welcome(welcome, ProtocolVersion::default());
                    let welcome_bytes = welcome_message
                        .tls_serialize_detached()
                        .map_err(|_| MLSError::SerializationError)?;

                    Ok((commit_bytes, welcome_bytes))
                })?;

            crate::debug_log!("[MLS-ASYNC] add_members_async completed successfully");

            Ok(AddMembersResult {
                commit_data,
                welcome_data,
                metadata_blob_locator: None,
                metadata_blob_ciphertext: None,
                metadata_version: None,
                next_confirmation_tag: None,
                next_group_context_hash: None,
            })
        })
        .await
        .map_err(|e| {
            crate::error_log!("[MLS-ASYNC] ERROR: spawn_blocking join error: {:?}", e);
            MLSError::OpenMLSError
        })?
    }

    /// Export the identity key pair for backup/recovery
    /// This allows the application to store the identity key in a separate secure location (e.g. Keychain)
    /// to survive app deletion/reinstall.
    pub fn export_identity_key(&self, identity: String) -> Result<Vec<u8>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let signer = inner
            .get_signer_for_identity(&identity)
            .ok_or_else(|| MLSError::invalid_input("Identity not found"))?;

        // Serialize the SignatureKeyPair
        serde_json::to_vec(&signer).map_err(|_| MLSError::SerializationError)
    }

    pub fn identity_public_key(&self, identity: String) -> Result<Vec<u8>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner
            .get_signer_for_identity(&identity)
            .map(|signer| signer.public().to_vec())
            .ok_or_else(|| MLSError::invalid_input("Identity not found"))
    }

    /// Import an identity key pair from backup/recovery
    /// This restores the identity key into the current storage provider
    pub fn import_identity_key(&self, identity: String, key_data: Vec<u8>) -> Result<(), MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let signer: SignatureKeyPair =
            serde_json::from_slice(&key_data).map_err(|_| MLSError::SerializationError)?;

        // Use OpenMLS's canonical storage key encoding. Writing manually with
        // a `StorageId` serializes a different lookup key than
        // `SignatureKeyPair::read` uses for the raw Ed25519 public key, causing
        // imports to report success while leaving the signer unreadable.
        signer
            .store(inner.provider.storage())
            .map_err(|_| MLSError::StorageFailed)?;

        let public_key = signer.public().to_vec();
        if SignatureKeyPair::read(
            inner.provider.storage(),
            &public_key,
            SignatureScheme::ED25519,
        )
        .is_none()
        {
            return Err(MLSError::StorageFailed);
        }

        // Register the signer mapping
        inner.register_signer(&identity, public_key)?;

        Ok(())
    }

    /// Create a self-update commit to refresh own leaf node
    /// This forces epoch advancement and is useful for preventing ratchet desync
    /// when changing senders (prevents SecretReuseError from concurrent sends in same epoch)
    ///
    /// # Arguments
    /// * `group_id` - Group identifier to update
    ///
    /// # Returns
    /// Commit data to be sent to server (no welcome needed for self-updates)
    ///
    /// # Note
    /// This uses the send-then-merge pattern - caller must merge after server ACK
    pub fn self_update(&self, group_id: Vec<u8>) -> Result<AddMembersResult, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] self_update: Starting for group {}",
            hex::encode(&group_id)
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        let commit_data = inner.with_group(&gid, |group, provider, signer| {
            crate::debug_log!("[MLS-FFI] Creating self-update commit at epoch {}", group.epoch().as_u64());

            let planned_reference_json = crate::metadata::planned_metadata_reference_json(
                crate::metadata::current_metadata_reference(group).as_ref(),
                false /* post-Phase-A: legacy 0xff00 path retired */,
                false,
            )
            .map_err(|e| MLSError::Internal(format!("plan metadata reference: {:?}", e)))?;

            let has_app_data_dict = group.extensions().app_data_dictionary().is_some();
            let commit_builder = group
                .commit_builder()
                .force_self_update(true);

            let mut commit_stage = commit_builder
                .load_psks(provider.storage())
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ❌ self_update load_psks failed: {:?}", e);
                    MLSError::OpenMLSError
                })?;

            if has_app_data_dict {
                if let Some(ref_json) = planned_reference_json {
                    let mut updater = commit_stage.app_data_dictionary_updater();
                    updater.set(ComponentData::from_parts(
                        crate::metadata::METADATA_REFERENCE_COMPONENT_ID,
                        ref_json.into(),
                    ));
                    commit_stage.with_app_data_dictionary_updates(updater.changes());
                }
            }
            let commit_bundle = commit_stage
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ❌ self_update build failed: {:?}", e);
                    MLSError::OpenMLSError
                })?
                .stage_commit(provider)
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ❌ self_update stage failed: {:?}", e);
                    MLSError::OpenMLSError
                })?;
            let (commit, welcome_option, _group_info) = commit_bundle.into_contents();

            // ✅ RATCHET DESYNC FIX: DO NOT merge commit here - use send-then-merge pattern
            crate::debug_log!("[MLS-FFI] ✅ Self-update commit created (NOT merged) - Swift layer will merge after server ACK");
            crate::debug_log!("[MLS-FFI] 📊 Current epoch: {} (will advance to {} after merge)", group.epoch().as_u64(), group.epoch().as_u64() + 1);

            // Serialize commit
            let commit_bytes = commit
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;

            crate::debug_log!("[MLS-FFI] ✅ Self-update commit serialized: {} bytes", commit_bytes.len());

            // Self-updates typically don't produce a welcome (no new members)
            if welcome_option.is_some() {
                crate::warn_log!("[MLS-FFI] ⚠️ Unexpected: self_update produced a Welcome message");
            }

            Ok(commit_bytes)
        })?;

        crate::info_log!(
            "[MLS-FFI] self_update: Complete, commit size: {} bytes",
            commit_data.len()
        );

        Ok(AddMembersResult {
            commit_data,
            welcome_data: Vec::new(), // Self-updates don't produce welcomes
            metadata_blob_locator: None,
            metadata_blob_ciphertext: None,
            metadata_version: None,
            next_confirmation_tag: None,
            next_group_context_hash: None,
        })
    }

    /// Delete an MLS group from storage
    /// This should be called when a conversation is deleted or the user leaves
    pub fn delete_group(&self, group_id: Vec<u8>) -> Result<(), MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);
        let group_id_hex = hex::encode(&group_id);

        crate::info_log!("[MLS-FFI] delete_group: Deleting group {}", group_id_hex);

        // Remove from groups HashMap only after durable cleanup succeeds.
        if !inner.delete_group(gid.as_slice())? {
            crate::warn_log!("[MLS-FFI] ⚠️ Group not found in context: {}", group_id_hex);
            return Err(MLSError::group_not_found(group_id_hex));
        }
        drop(guard);

        // A deleted group must not leave authorization or commit handles that
        // could be applied if the same group id is imported again later.
        self.pending_incoming_proposals
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?
            .retain(|(pending_group_id, _), _| pending_group_id != &group_id);
        self.pending_incoming_merges
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?
            .retain(|(pending_group_id, _), _| pending_group_id != &group_id);
        self.pending_outgoing_commits
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?
            .remove(&group_id_hex);

        crate::info_log!("[MLS-FFI] ✅ Removed group from context: {}", group_id_hex);
        Ok(())
    }

    /// Propose self-removal from a group.
    ///
    /// Groups use PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, so SelfRemove proposals
    /// (always PublicMessage) are rejected. Uses leave_group() instead which
    /// creates a Remove proposal as PrivateMessage.
    pub fn propose_self_remove(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        self.check_suspended()?;
        let group_id_hex = hex::encode(&group_id);
        crate::info_log!(
            "[MLS-FFI] propose_self_remove: Starting for group {}",
            group_id_hex
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        let proposal_bytes = inner.with_group(&gid, |group, provider, signer| {
            let proposal_msg = group.leave_group(provider, signer).map_err(|e| {
                crate::error_log!("[MLS-FFI] propose_self_remove: leave_group failed: {:?}", e);
                MLSError::OpenMLS(format!("leave_group failed: {:?}", e))
            })?;

            let bytes = proposal_msg
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;

            crate::info_log!(
                "[MLS-FFI] propose_self_remove: Created proposal ({} bytes) at epoch {}",
                bytes.len(),
                group.epoch().as_u64()
            );

            Ok(bytes)
        })?;

        Ok(proposal_bytes)
    }

    pub fn encrypt_message(
        &self,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<EncryptResult, MLSError> {
        self.check_suspended()?;
        crate::debug_log!("[MLS-FFI] encrypt_message: Starting");
        crate::debug_log!(
            "[MLS-FFI] Group ID: {} ({} bytes)",
            hex::encode(&group_id),
            group_id.len()
        );
        crate::debug_log!("[MLS-FFI] Plaintext size: {} bytes", plaintext.len());

        let _storage_operation = self.begin_storage_operation("encrypt_message");
        let mut guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire write lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);
        crate::debug_log!("[MLS-FFI] GroupId created");

        let ciphertext = inner.with_group(&gid, |group, provider, signer| {
            // Secret tree state logging BEFORE encryption
            let epoch_before = group.epoch().as_u64();
            crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - encrypt_message");
            crate::debug_log!("[MLS-FFI]   Group: {}", hex::encode(&group_id));
            crate::debug_log!("[MLS-FFI]   Epoch before: {}", epoch_before);
            crate::debug_log!("[MLS-FFI]   Operation type: APPLICATION_MESSAGE");
            crate::debug_log!("[MLS-FFI]   Member count: {}", group.members().count());

            // 🔥 SIGNATURE KEY FORENSICS: Log the signature key being used to sign this message
            let signer_public_key = signer.public().to_vec();
            crate::info_log!("🔑 [SIGNATURE KEY FORENSICS - Message Signing]");
            crate::info_log!("   Public Signature Key (32 bytes): {}", hex::encode(&signer_public_key));
            crate::info_log!("   ⚠️  This is the ACTUAL key being used to SIGN the outgoing message");
            crate::info_log!("   ⚠️  Receiver will verify signature using this public key");

            if !group.aad().is_empty() {
                group.set_aad(vec![]);
            }
            crate::debug_log!("[MLS-FFI] Creating encrypted message...");
            let msg = group
                .create_message(provider, signer, &plaintext)
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ERROR: Failed to create message: {:?}", e);
                    crate::error_log!("[MLS-FFI] 🔐 SECRET TREE ERROR - encryption failed at epoch {}", epoch_before);
                    MLSError::EncryptionFailed
                })?;

            // Secret tree state logging AFTER encryption
            let epoch_after = group.epoch().as_u64();
            crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - after encryption");
            crate::debug_log!("[MLS-FFI]   Epoch after: {}", epoch_after);
            if epoch_after != epoch_before {
                crate::warn_log!("[MLS-FFI] ⚠️ UNEXPECTED: Epoch changed during encryption! Before: {}, After: {}", epoch_before, epoch_after);
            }
            crate::debug_log!("[MLS-FFI] Message created successfully");

            crate::debug_log!("[MLS-FFI] Serializing message...");
            msg.tls_serialize_detached()
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ERROR: Failed to serialize message: {:?}", e);
                    MLSError::SerializationError
                })
        })?;

        crate::debug_log!(
            "[MLS-FFI] encrypt_message: Completed successfully, ciphertext size: {} bytes",
            ciphertext.len()
        );
        let (padded, padded_size) = pad_ciphertext(&ciphertext);
        Ok(EncryptResult {
            ciphertext: padded,
            padded_size,
        })
    }

    /// Async variant of encrypt_message - offloads crypto work to avoid blocking
    pub async fn encrypt_message_async(
        &self,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<EncryptResult, MLSError> {
        self.check_suspended()?;
        let inner = self.inner.clone();
        let storage_registry = Arc::clone(&self.storage_registry);

        tokio::task::spawn_blocking(move || {
            crate::debug_log!("[MLS-FFI] encrypt_message_async: Starting on worker thread");
            crate::debug_log!("[MLS-FFI] Group ID: {} ({} bytes)", hex::encode(&group_id), group_id.len());
            crate::debug_log!("[MLS-FFI] Plaintext size: {} bytes", plaintext.len());

            let _storage_operation = storage_registry.begin_operation("encrypt_message_async");
            let mut guard = inner.lock()
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ERROR: Failed to acquire write lock: {:?}", e);
                    MLSError::ContextNotInitialized
                })?;
            let inner_ctx = guard.as_mut().ok_or(MLSError::ContextClosed)?;

            let gid = GroupId::from_slice(&group_id);

            let ciphertext = inner_ctx.with_group(&gid, |group, provider, signer| {
                let epoch_before = group.epoch().as_u64();
                crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - encrypt_message_async");
                crate::debug_log!("[MLS-FFI]   Group: {}", hex::encode(&group_id));
                crate::debug_log!("[MLS-FFI]   Epoch before: {}", epoch_before);
                crate::debug_log!("[MLS-FFI]   Operation type: APPLICATION_MESSAGE");
                crate::debug_log!("[MLS-FFI]   Member count: {}", group.members().count());

                let signer_public_key = signer.public().to_vec();
                crate::info_log!("🔑 [SIGNATURE KEY FORENSICS - Message Signing (async)]");
                crate::info_log!("   Public Signature Key (32 bytes): {}", hex::encode(&signer_public_key));
                if !group.aad().is_empty() {
                    group.set_aad(vec![]);
                }
                let msg = group
                    .create_message(provider, signer, &plaintext)
                    .map_err(|e| {
                        crate::error_log!("[MLS-FFI] ERROR: Failed to create message: {:?}", e);
                        MLSError::EncryptionFailed
                    })?;
                let epoch_after = group.epoch().as_u64();
                if epoch_after != epoch_before {
                    crate::warn_log!("[MLS-FFI] ⚠️ UNEXPECTED: Epoch changed during encryption! Before: {}, After: {}", epoch_before, epoch_after);
                }

                msg.tls_serialize_detached()
                    .map_err(|e| {
                        crate::error_log!("[MLS-FFI] ERROR: Failed to serialize message: {:?}", e);
                        MLSError::SerializationError
                    })
            })?;

            crate::debug_log!("[MLS-FFI] encrypt_message_async: Completed successfully, ciphertext size: {} bytes", ciphertext.len());
            let (padded, padded_size) = pad_ciphertext(&ciphertext);
            Ok(EncryptResult { ciphertext: padded, padded_size })
        })
        .await
        .map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: spawn_blocking join error: {:?}", e);
            MLSError::OpenMLSError
        })?
    }

    /// Decrypt an incoming MLS message (FFI surface).
    ///
    /// N38: this is a thin wrapper over [`MLSContext::decrypt_message_classified`]
    /// that RE-FLATTENS process-stage error classes to
    /// [`MLSError::DecryptionFailed`]. iOS variant-matches `.DecryptionFailed`
    /// for ratchet-desync detection (MLSClient.swift) and string-matches
    /// `"DecryptionFailed"` (Messaging.swift); catmos-cli matches it too. The
    /// typed classes (`InvalidCommit`, `WireFormatPolicyViolation`,
    /// `TlsCodec`, wrong-epoch `OpenMLS` strings) are only surfaced to the
    /// in-process orchestrator via the `MlsCryptoContext` trait impl, which
    /// calls the classified fn directly.
    pub fn decrypt_message(
        &self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<DecryptResult, MLSError> {
        match self.decrypt_message_classified(group_id, ciphertext) {
            Ok(MlsDecryptOutcome::Message(result)) => Ok(result),
            Ok(MlsDecryptOutcome::OwnPrivateMessage { .. })
            | Ok(MlsDecryptOutcome::OwnPendingCommit) => Err(MLSError::DecryptionFailed),
            Err(err) => Err(flatten_decrypt_error_for_ffi(err)),
        }
    }

    /// Async variant of decrypt_message - offloads crypto work to avoid blocking
    pub async fn decrypt_message_async(
        &self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<DecryptResult, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(ciphertext.len(), "ciphertext")?;
        let wire_fingerprint = incoming_commit_wire_fingerprint(&ciphertext);
        let inner = self.inner.clone();
        // Task #33: also carry the pending-merges map so we can stash incoming StagedCommits
        // from the worker thread.
        let pending_incoming_merges = self.pending_incoming_merges.clone();
        let pending_incoming_proposals = self.pending_incoming_proposals.clone();
        let storage_registry = Arc::clone(&self.storage_registry);

        tokio::task::spawn_blocking(move || {
            let thread_id = std::thread::current().id();
            let timestamp = std::time::SystemTime::now();

            crate::debug_log!(
                "[DECRYPT-ASYNC] 🧵 Thread {:?} starting decrypt_message_async",
                thread_id
            );
            crate::debug_log!(
                "[DECRYPT-ASYNC] Group ID: {} ({} bytes)",
                hex::encode(&group_id),
                group_id.len()
            );
            crate::debug_log!(
                "[DECRYPT-ASYNC] Ciphertext size: {} bytes",
                ciphertext.len()
            );

            let _storage_operation = storage_registry.begin_operation("decrypt_message_async");
            let mut guard = inner.lock().map_err(|e| {
                crate::error_log!(
                    "[DECRYPT-ASYNC] ❌ Thread {:?} failed to acquire lock: {:?}",
                    thread_id,
                    e
                );
                MLSError::ContextNotInitialized
            })?;
            let inner_ctx = guard.as_mut().ok_or(MLSError::ContextClosed)?;

            let gid = GroupId::from_slice(&group_id);
            let epoch_manager = inner_ctx.epoch_secret_manager().clone();

            let (
                plaintext,
                epoch,
                sender_credential,
                content_type,
                queued_proposal_opt,
                staged_commit_opt,
            ): IncomingDecryptStage = inner_ctx.with_group(&gid, |group, provider, _signer| {
                    let current_epoch = group.epoch().as_u64();
                    crate::info_log!("[DECRYPT-ASYNC] 📊 PRE-PROCESSING STATE:");
                    crate::info_log!("[DECRYPT-ASYNC]   Group: {}", hex::encode(&group_id));
                    crate::info_log!("[DECRYPT-ASYNC]   Current epoch: {}", current_epoch);

                    let ciphertext = strip_padding(&ciphertext);

                    let mls_msg =
                        deserialize_exact_mls_message(&ciphertext).map_err(|e| {
                            crate::error_log!("[DECRYPT-ASYNC] ❌ Failed to deserialize: {:?}", e);
                            e
                        })?;

                    let protocol_msg: ProtocolMessage = mls_msg.try_into().map_err(|e| {
                        crate::error_log!("[DECRYPT-ASYNC] ❌ Failed to convert: {:?}", e);
                        MLSError::DecryptionFailed
                    })?;

                    let message_epoch = protocol_msg.epoch().as_u64();

                    if message_epoch != current_epoch {
                        crate::warn_log!(
                            "[DECRYPT-ASYNC] ⚠️ EPOCH MISMATCH: {} vs {}",
                            message_epoch,
                            current_epoch
                        );
                    }

                    let processed =
                        process_protocol_message(group, provider, protocol_msg, "DECRYPT-ASYNC")
                            .map_err(|e| {
                                crate::error_log!(
                                    "[DECRYPT-ASYNC] ❌ OpenMLS process_message FAILED: {:?}",
                                    e
                                );
                                MLSError::DecryptionFailed
                            })?;

                    crate::debug_log!("[DECRYPT-ASYNC] ✅ Message processed successfully");

                    match processed.content() {
                        ProcessedMessageContent::OwnPrivateMessage
                        | ProcessedMessageContent::OwnPendingCommit => {
                            return Err(MLSError::DecryptionFailed);
                        }
                        _ => {}
                    }

                    // Extract sender credential BEFORE consuming the processed message
                    let sender_cred = processed.credential().clone();
                    let sender_credential = CredentialData {
                        credential_type: format!("{:?}", sender_cred.credential_type()),
                        identity: sender_cred.serialized_content().to_vec(),
                    };

                    match processed.into_content() {
                        ProcessedMessageContent::ApplicationMessage(app_msg) => {
                            Ok((
                                app_msg.into_bytes(),
                                message_epoch,
                                sender_credential,
                                DecryptContentType::Application,
                                None,
                                None,
                            ))
                        }
                        ProcessedMessageContent::ProposalMessage(proposal) => {
                            // Do not publish this proposal to OpenMLS yet. The
                            // orchestrator must first bind the authenticated MLS
                            // credential to the envelope DID, then explicitly
                            // accept this short-lived authorization handle.
                            Ok((
                                vec![],
                                message_epoch,
                                sender_credential,
                                DecryptContentType::Proposal,
                                Some(*proposal),
                                None,
                            ))
                        }
                        ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                            // An external sender is not a current group member.
                            // Until the configured ExternalJoinAuthorizer is
                            // actually invoked with its signing identity, queueing
                            // this proposal would let an outsider reach the
                            // auto-commit path.
                            Err(MLSError::external_join_proposal_authorization_required())
                        }
                        ProcessedMessageContent::StagedCommitMessage(staged) => {
                            // Task #33: stage incoming commits for caller-driven merge.
                            // Prior behavior silently dropped the StagedCommit; now we return it
                            // and the caller stashes it in `pending_incoming_merges`.
                            let target_epoch = staged.group_context().epoch().as_u64();
                            crate::info_log!(
                                "[DECRYPT-ASYNC] StagedCommitMessage received - STAGING for explicit merge (target epoch {})",
                                target_epoch
                            );
                            crate::async_runtime::block_on(
                                epoch_manager.export_current_epoch_secret(group, provider),
                            )
                            .map_err(|error| {
                                crate::error_log!(
                                    "[DECRYPT-ASYNC] Failed to durably export epoch secret before staging: {:?}",
                                    error
                                );
                                error
                            })?;
                            Ok((
                                vec![],
                                target_epoch,
                                sender_credential,
                                DecryptContentType::Commit,
                                None,
                                Some(staged),
                            ))
                        }
                        ProcessedMessageContent::OwnPrivateMessage
                        | ProcessedMessageContent::OwnPendingCommit => {
                            Err(MLSError::DecryptionFailed)
                        }
                        ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                            Err(MLSError::Internal(
                                "unresolved AppData commit escaped process_protocol_message".to_string(),
                            ))
                        }
                    }
                })?;

            // Increment and get sequence number for this group (using per-context storage).
            // Do this while we still hold `inner_ctx`.
            let sequence_number = {
                let counter = inner_ctx
                    .sequence_counters
                    .entry(group_id.clone())
                    .or_insert(0);
                *counter += 1;
                *counter
            };

            // Release the inner lock before touching `pending_incoming_merges` — avoid
            // holding two locks at once.
            drop(guard);

            let proposal_ref = if let Some(proposal) = queued_proposal_opt {
                Some(stage_pending_incoming_proposal(
                    &pending_incoming_proposals,
                    &group_id,
                    proposal,
                    "DECRYPT-ASYNC",
                )?)
            } else {
                None
            };

            // Task #33: stash incoming StagedCommit for explicit platform confirmation.
            if let Some(staged) = staged_commit_opt {
                stage_pending_incoming_commit(
                    &pending_incoming_merges,
                    &group_id,
                    epoch,
                    wire_fingerprint,
                    staged,
                    None,
                    "DECRYPT-ASYNC",
                )?;
            }

            let total_duration = timestamp.elapsed().unwrap_or_default();
            crate::debug_log!("[DECRYPT-ASYNC] Completed in {:?}", total_duration);

            Ok(DecryptResult {
                plaintext,
                epoch,
                sequence_number,
                sender_credential,
                content_type,
                proposal_ref,
            })
        })
        .await
        .map_err(|e| {
            crate::error_log!("[DECRYPT-ASYNC] ERROR: spawn_blocking join error: {:?}", e);
            MLSError::OpenMLSError
        })?
    }

    pub fn process_message(
        &self,
        group_id: Vec<u8>,
        message_data: Vec<u8>,
    ) -> Result<ProcessedContent, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(message_data.len(), "message_data")?;
        let wire_fingerprint = incoming_commit_wire_fingerprint(&message_data);
        crate::debug_log!("[MLS-FFI] process_message: Starting");
        crate::debug_log!(
            "[MLS-FFI] Group ID: {} ({} bytes)",
            hex::encode(&group_id),
            group_id.len()
        );
        crate::debug_log!("[MLS-FFI] Message data size: {} bytes", message_data.len());

        let mut guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire write lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);
        crate::debug_log!("[MLS-FFI] GroupId created: {}", hex::encode(gid.as_slice()));

        // Capture epoch manager for use inside the closure (for staged commit auto-merge)
        let epoch_manager = inner.epoch_secret_manager().clone();

        // Capture authorizer
        let _external_join_authorizer = self
            .external_join_authorizer
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?
            .clone();

        let result: Result<(ProcessedContent, Option<Box<StagedCommit>>), MLSError> = inner.with_group(&gid, |group, provider, _signer| {
            crate::debug_log!("[MLS-FFI] Inside with_group closure for process_message");

            // Strip padding envelope before MLS deserialization
            let message_data = strip_padding(&message_data);

            // Secret tree state logging BEFORE processing
            let epoch_before = group.epoch().as_u64();
            crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - process_message");
            crate::debug_log!("[MLS-FFI]   Group: {}", hex::encode(&group_id));
            crate::debug_log!("[MLS-FFI]   Epoch before: {}", epoch_before);
            crate::debug_log!("[MLS-FFI]   Group ciphersuite: {:?}", group.ciphersuite());
            crate::debug_log!("[MLS-FFI]   Group members count: {}", group.members().count());

            crate::debug_log!("[MLS-FFI] Deserializing MlsMessage...");
            let mls_msg = deserialize_exact_mls_message(&message_data)
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ERROR: Failed to deserialize MlsMessage: {:?}", e);
                    e
                })?;
            crate::debug_log!("[MLS-FFI] MlsMessage deserialized (0 bytes remaining)");

            crate::debug_log!("[MLS-FFI] Converting to ProtocolMessage...");
            let protocol_msg: ProtocolMessage = mls_msg.try_into()
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI] ERROR: Failed to convert to ProtocolMessage: {:?}", e);
                    MLSError::DecryptionFailed
                })?;
            crate::debug_log!("[MLS-FFI] ProtocolMessage created");
            let message_epoch = protocol_msg.epoch();
            let current_epoch = group.epoch();
            crate::debug_log!("[MLS-FFI]   Message epoch: {}", message_epoch.as_u64());
            crate::debug_log!("[MLS-FFI]   Current epoch: {}", current_epoch.as_u64());
            crate::debug_log!("[MLS-FFI]   Protocol message content type: {:?}", std::any::type_name_of_val(&protocol_msg));

            // Check for epoch mismatch BEFORE attempting to decrypt
            if message_epoch != current_epoch {
                // 🔍 FIX #1: Enhanced epoch transition detection
                // Distinguish between "future epoch" (might be a commit we need) vs "past epoch" (unrecoverable)
                let msg_epoch = message_epoch.as_u64();
                let cur_epoch = current_epoch.as_u64();

                if msg_epoch == cur_epoch + 1 {
                    // This could be an epoch-advancing Commit message we need to process
                    crate::warn_log!("[MLS-FFI] 📥 POTENTIAL EPOCH TRANSITION MESSAGE DETECTED!");
                    crate::warn_log!("[MLS-FFI]   Message epoch: {} (current: {})", msg_epoch, cur_epoch);
                    crate::warn_log!("[MLS-FFI]   ⚠️  This message MAY transition epoch {} → {}", cur_epoch, msg_epoch);
                    crate::warn_log!("[MLS-FFI]   ⚠️  If this is a Commit from another member, it MUST be processed to stay in sync");
                    crate::warn_log!("[MLS-FFI]   ⚠️  Attempting to process anyway - OpenMLS will handle if it's a valid Commit");
                    // Let it through - OpenMLS can process Commits that advance the epoch
                } else if msg_epoch > cur_epoch + 1 {
                    // Message is from too far in the future - we missed commits
                    crate::error_log!("[MLS-FFI] 🚨 EPOCH GAP DETECTED - MISSED COMMITS!");
                    crate::error_log!("[MLS-FFI]   Message epoch: {} (current: {})", msg_epoch, cur_epoch);
                    crate::error_log!("[MLS-FFI]   Missing {} epochs worth of commits", msg_epoch - cur_epoch);
                    crate::error_log!("[MLS-FFI]   Client needs to sync commits from server before processing");
                    return Err(MLSError::invalid_input(format!(
                        "Cannot decrypt message from epoch {} - group is at epoch {} (missing {} commits - sync required)",
                        msg_epoch, cur_epoch, msg_epoch - cur_epoch
                    )));
                } else {
                    // Message is from the past - forward secrecy prevents decryption
                    crate::warn_log!("[MLS-FFI] ⚠️ OLD EPOCH MESSAGE - Forward secrecy prevents decryption");
                    crate::debug_log!("[MLS-FFI]   Message epoch: {} (current: {})", msg_epoch, cur_epoch);
                    crate::debug_log!("[MLS-FFI]   Epoch keys were deleted after advancing past epoch {}", msg_epoch);
                    crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - epoch mismatch rejection");
                    return Err(MLSError::invalid_input(format!(
                        "Cannot decrypt message from epoch {} - group is at epoch {} (forward secrecy prevents decrypting old epochs)",
                        msg_epoch, cur_epoch
                    )));
                }
            }

            crate::debug_log!("[MLS-FFI] Calling OpenMLS process_message...");
            let processed = process_protocol_message(group, provider, protocol_msg, "MLS-FFI")
                .map_err(|e| {
                    let error_details = format!("{:?}", e);
                    crate::error_log!("[MLS-FFI] ERROR: OpenMLS process_message failed!");
                    crate::error_log!("[MLS-FFI] ERROR: Error details: {}", error_details);
                    crate::error_log!("[MLS-FFI] ERROR: Current epoch: {:?}", group.epoch());
                    crate::error_log!("[MLS-FFI] 🔐 SECRET TREE ERROR - decryption failed");
                    MLSError::OpenMLS(format!("process_message failed: {}", error_details))
                })?;

            // Secret tree state logging AFTER processing
            let epoch_after = group.epoch().as_u64();
            crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - after process_message");
            crate::debug_log!("[MLS-FFI]   Epoch after: {}", epoch_after);
            if epoch_after != epoch_before {
                crate::debug_log!("[MLS-FFI]   Epoch changed from {} to {} during process", epoch_before, epoch_after);
            }
            crate::debug_log!("[MLS-FFI] OpenMLS process_message succeeded!");

            crate::debug_log!("[MLS-FFI] Processing message content type...");

            match processed.content() {
                ProcessedMessageContent::OwnPrivateMessage
                | ProcessedMessageContent::OwnPendingCommit => {
                    return Err(MLSError::DecryptionFailed);
                }
                _ => {}
            }

            // Extract sender credential BEFORE consuming the processed message
            let sender_credential = processed.credential();
            let sender = CredentialData {
                credential_type: format!("{:?}", sender_credential.credential_type()),
                identity: sender_credential.serialized_content().to_vec(),
            };
            crate::debug_log!("[MLS-FFI] Sender extracted: {} bytes identity", sender.identity.len());
            match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(app_msg) => {
                    let plaintext = app_msg.into_bytes();
                    crate::debug_log!("[MLS-FFI] ApplicationMessage processed: {} bytes", plaintext.len());

                    Ok((ProcessedContent::ApplicationMessage {
                        plaintext,
                        sender,
                    }, None))
                },
                ProcessedMessageContent::ProposalMessage(proposal_msg) => {
                    crate::debug_log!("[MLS-FFI] ProposalMessage received, processing...");
                    let proposal = proposal_msg.proposal();

                    // OpenMLS derives ProposalRef from the full authenticated
                    // content, not merely the proposal body. Return that exact
                    // TLS-serialized reference so later accept/remove calls
                    // address the same proposal OpenMLS will store.
                    let proposal_ref_bytes = serialize_proposal_reference(&proposal_msg)?;

                    crate::debug_log!("[MLS-FFI] Proposal ref computed: {}", hex::encode(&proposal_ref_bytes));

                    let proposal_info = match proposal {
                        Proposal::Add(add_proposal) => {
                            crate::debug_log!("[MLS-FFI] Add proposal detected");
                            let key_package = add_proposal.key_package();
                            let credential = key_package.leaf_node().credential();

                            let credential_info = CredentialData {
                                credential_type: format!("{:?}", credential.credential_type()),
                                identity: credential.serialized_content().to_vec(),
                            };

                            ProposalInfo::Add {
                                info: AddProposalInfo {
                                    credential: credential_info,
                                    key_package_ref: key_package.hash_ref(provider.crypto())
                                        .map_err(|_| MLSError::OpenMLSError)?
                                        .as_slice()
                                        .to_vec(),
                                }
                            }
                        },
                        Proposal::Remove(remove_proposal) => {
                            crate::debug_log!("[MLS-FFI] Remove proposal detected, index: {}", remove_proposal.removed().u32());
                            ProposalInfo::Remove {
                                info: RemoveProposalInfo {
                                    removed_index: remove_proposal.removed().u32(),
                                }
                            }
                        },
                        Proposal::Update(update_proposal) => {
                            crate::debug_log!("[MLS-FFI] Update proposal detected");
                            let info = build_update_proposal_info(
                                group,
                                proposal_msg.sender(),
                                update_proposal,
                            )?;
                            crate::debug_log!("[MLS-FFI] Update proposal leaf index: {}", info.leaf_index);
                            ProposalInfo::Update { info }
                        },
                        _ => {
                            crate::error_log!("[MLS-FFI] ERROR: Unsupported proposal type");
                            return Err(MLSError::invalid_input("Unsupported proposal type"));
                        }
                    };

                    crate::debug_log!("[MLS-FFI] Proposal processed successfully");
                    let staged_ref = stage_pending_incoming_proposal(
                        &self.pending_incoming_proposals,
                        &group_id,
                        *proposal_msg,
                        "MLS-FFI",
                    )?;
                    debug_assert_eq!(staged_ref, proposal_ref_bytes);
                    Ok((ProcessedContent::Proposal {
                        proposal: proposal_info,
                        proposal_ref: ProposalRef {
                            data: proposal_ref_bytes,
                        },
                    }, None))
                },
                ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                    crate::debug_log!("[MLS-FFI] ExternalJoinProposalMessage received");
                    crate::warn_log!("[MLS-FFI] ⚠️ External join proposals not supported yet");
                    Err(MLSError::invalid_input("External join proposals not supported"))
                },
                ProcessedMessageContent::StagedCommitMessage(staged) => {
                    // Task #33: stage the incoming commit instead of auto-merging.
                    // Platform must explicitly call `merge_incoming_commit(group_id, target_epoch)`
                    // to advance the epoch (or `discard_incoming_commit` to abandon).
                    //
                    // NOTE on wire-format semantics change: `ProcessedContent::StagedCommit::new_epoch`
                    // used to mean "group is now at this epoch" (post-merge). After this refactor it
                    // means "group will be at this epoch once the platform calls merge_incoming_commit".
                    // Downstream (iOS/Android/catmos) must be updated.
                    let target_epoch = staged.group_context().epoch().as_u64();
                    crate::info_log!("[MLS-FFI] 📦 Staged commit received for epoch transition to {} — STAGING for explicit merge", target_epoch);

                    // Metadata: derive the new epoch's metadata key from the staged
                    // commit's exporter BEFORE the staged commit is moved into the tuple.
                    // The platform needs this in the event payload so it can unwrap the new
                    // epoch's metadata blob without having to redo the exporter derivation.
                    let metadata_key_bytes = match crate::metadata::derive_metadata_key(
                        &staged,
                        provider.crypto(),
                        &group_id,
                        target_epoch,
                    ) {
                        Ok(key) => {
                            crate::info_log!("[MLS-FFI] 🔑 metadata key derived for epoch {}", target_epoch);
                            Some(key.to_vec())
                        }
                        Err(e) => {
                            crate::warn_log!("[MLS-FFI] ⚠️ metadata key derivation failed: {:?}", e);
                            None
                        }
                    };

                    // Export current (pre-merge) epoch secret now — the forward-secrecy
                    // window covers the pre-merge epoch, and once we stage + release the
                    // lock, the next caller could in principle mutate the group before
                    // merge happens. Export here, while we still hold the group mutably.
                    crate::async_runtime::block_on(
                        epoch_manager.export_current_epoch_secret(group, provider)
                    )
                    .map_err(|error| {
                        crate::error_log!("[MLS-FFI] Failed to durably export epoch secret before staging: {:?}", error);
                        error
                    })?;

                    // NB: metadata_reference_json reflects the *pre-merge* group context.
                    // We persist it here so the platform can reconcile after merge. It will be
                    // recomputed post-merge inside `merge_incoming_commit` if needed.
                    let metadata_reference_json = current_metadata_reference_json(group);
                    let metadata_info = metadata_key_bytes.map(|metadata_key| CommitMetadataInfo {
                        metadata_key,
                        epoch: target_epoch,
                        metadata_reference_json,
                    });

                    Ok((ProcessedContent::StagedCommit {
                        new_epoch: target_epoch,
                        commit_metadata: metadata_info,
                    }, Some(staged)))
                },
                ProcessedMessageContent::OwnPrivateMessage
                | ProcessedMessageContent::OwnPendingCommit => {
                    Err(MLSError::DecryptionFailed)
                }
                ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                    Err(MLSError::Internal(
                        "unresolved AppData commit escaped process_protocol_message".to_string(),
                    ))
                }
            }
        });

        // Task #33: if an incoming StagedCommit was produced, stash it for explicit confirmation.
        // The first distinct wire message targeting an epoch wins; only its exact
        // retransmission is idempotent while the handle is pending.
        let processed = match result {
            Ok((content, staged_opt)) => {
                if let Some(staged) = staged_opt {
                    // target_epoch is available as `new_epoch` on the StagedCommit variant.
                    let target_epoch = match &content {
                        ProcessedContent::StagedCommit { new_epoch, .. } => *new_epoch,
                        _ => {
                            crate::error_log!("[MLS-FFI] ❌ invariant violation: non-StagedCommit content paired with Some(staged)");
                            return Err(MLSError::ContextNotInitialized);
                        }
                    };
                    stage_pending_incoming_commit(
                        &self.pending_incoming_merges,
                        &group_id,
                        target_epoch,
                        wire_fingerprint,
                        staged,
                        None,
                        "MLS-FFI",
                    )?;
                }
                content
            }
            Err(e) => return Err(e),
        };

        Ok(processed)
    }

    /// Async variant of process_message - offloads crypto work to avoid blocking
    pub async fn process_message_async(
        &self,
        group_id: Vec<u8>,
        message_data: Vec<u8>,
    ) -> Result<ProcessedContent, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(message_data.len(), "message_data")?;
        let wire_fingerprint = incoming_commit_wire_fingerprint(&message_data);
        let inner = self.inner.clone();
        // Task #33: carry the pending-merges map into the worker thread.
        let pending_incoming_merges = self.pending_incoming_merges.clone();
        let pending_incoming_proposals = self.pending_incoming_proposals.clone();
        let storage_registry = Arc::clone(&self.storage_registry);

        tokio::task::spawn_blocking(move || {
            crate::debug_log!("[MLS-FFI-ASYNC] process_message_async: Starting");
            crate::debug_log!("[MLS-FFI-ASYNC] Group ID: {} ({} bytes)", hex::encode(&group_id), group_id.len());

            let _storage_operation = storage_registry.begin_operation("process_message_async");
            let mut guard = inner.lock()
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI-ASYNC] ERROR: Failed to acquire write lock: {:?}", e);
                    MLSError::ContextNotInitialized
                })?;
            let inner_ctx = guard.as_mut().ok_or(MLSError::ContextClosed)?;

            let gid = GroupId::from_slice(&group_id);

            // Capture epoch manager for use inside the closure
            let epoch_manager = inner_ctx.epoch_secret_manager().clone();

            let result: Result<(ProcessedContent, Option<Box<StagedCommit>>), MLSError> = inner_ctx.with_group(&gid, |group, provider, _signer| {
                let epoch_before = group.epoch().as_u64();
                crate::debug_log!("[MLS-FFI-ASYNC] 🔐 Current epoch: {}", epoch_before);

                // Strip padding envelope before MLS deserialization
                let message_data = strip_padding(&message_data);

                let mls_msg = deserialize_exact_mls_message(&message_data)
                    .map_err(|e| {
                        crate::error_log!("[MLS-FFI-ASYNC] ERROR: Failed to deserialize: {:?}", e);
                        e
                    })?;

                let protocol_msg: ProtocolMessage = mls_msg.try_into()
                    .map_err(|e| {
                        crate::error_log!("[MLS-FFI-ASYNC] ERROR: Failed to convert: {:?}", e);
                        MLSError::DecryptionFailed
                    })?;

                let message_epoch = protocol_msg.epoch();

                if message_epoch != group.epoch() {
                    return Err(MLSError::invalid_input(format!(
                        "Epoch mismatch: {} vs {}",
                        message_epoch.as_u64(),
                        group.epoch().as_u64()
                    )));
                }

                let processed = process_protocol_message(
                    group,
                    provider,
                    protocol_msg,
                    "MLS-FFI-ASYNC",
                )
                .map_err(|e| {
                    crate::error_log!("[MLS-FFI-ASYNC] ERROR: process_message failed: {:?}", e);
                    MLSError::DecryptionFailed
                })?;
                match processed.content() {
                    ProcessedMessageContent::OwnPrivateMessage
                    | ProcessedMessageContent::OwnPendingCommit => {
                        return Err(MLSError::DecryptionFailed);
                    }
                    _ => {}
                }

                let sender_credential = processed.credential();
                let sender = CredentialData {
                    credential_type: format!("{:?}", sender_credential.credential_type()),
                    identity: sender_credential.serialized_content().to_vec(),
                };

                match processed.into_content() {
                    ProcessedMessageContent::ApplicationMessage(app_msg) => {
                        let plaintext = app_msg.into_bytes();
                        Ok((ProcessedContent::ApplicationMessage { plaintext, sender }, None))
                    },
                    ProcessedMessageContent::ProposalMessage(proposal_msg) => {
                        let proposal = proposal_msg.proposal();
                        let proposal_ref_bytes = serialize_proposal_reference(&proposal_msg)?;

                        // Simplified proposal handling for async variant
                        let proposal_info = match proposal {
                            Proposal::Add(add_proposal) => {
                                let key_package = add_proposal.key_package();
                                let credential = key_package.leaf_node().credential();
                                ProposalInfo::Add {
                                    info: AddProposalInfo {
                                        credential: CredentialData {
                                            credential_type: format!("{:?}", credential.credential_type()),
                                            identity: credential.serialized_content().to_vec(),
                                        },
                                        key_package_ref: key_package.hash_ref(provider.crypto())
                                            .map_err(|_| MLSError::OpenMLSError)?
                                            .as_slice()
                                            .to_vec(),
                                    }
                                }
                            },
                            Proposal::Remove(remove_proposal) => {
                                ProposalInfo::Remove {
                                    info: RemoveProposalInfo {
                                        removed_index: remove_proposal.removed().u32(),
                                    }
                                }
                            },
                            Proposal::Update(update_proposal) => {
                                let info = build_update_proposal_info(
                                    group,
                                    proposal_msg.sender(),
                                    update_proposal,
                                )?;
                                ProposalInfo::Update { info }
                            },
                            _ => {
                                return Err(MLSError::invalid_input("Unsupported proposal type"));
                            }
                        };

                        let staged_ref = stage_pending_incoming_proposal(
                            &pending_incoming_proposals,
                            &group_id,
                            *proposal_msg,
                            "MLS-FFI-ASYNC",
                        )?;
                        debug_assert_eq!(staged_ref, proposal_ref_bytes);
                        Ok((ProcessedContent::Proposal {
                            proposal: proposal_info,
                            proposal_ref: ProposalRef {
                                data: proposal_ref_bytes,
                            },
                        }, None))
                    },
                    ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                        Err(MLSError::invalid_input("External join proposals not supported"))
                    },
                    ProcessedMessageContent::StagedCommitMessage(staged) => {
                        // Task #33: stage the incoming commit for caller-driven merge.
                        // Semantics change: `new_epoch` here = "group will be at this epoch
                        // AFTER the platform calls merge_incoming_commit", not "group is now
                        // at this epoch."
                        let target_epoch = staged.group_context().epoch().as_u64();
                        crate::info_log!(
                            "[MLS-FFI-ASYNC] 📦 Staged commit received — STAGING for explicit merge (target epoch {})",
                            target_epoch
                        );

                        // Metadata: derive the new epoch's metadata key BEFORE staged is moved.
                        let metadata_key_bytes = match crate::metadata::derive_metadata_key(
                            &staged,
                            provider.crypto(),
                            &group_id,
                            target_epoch,
                        ) {
                            Ok(key) => {
                                crate::info_log!("[MLS-FFI-ASYNC] 🔑 metadata key derived for epoch {}", target_epoch);
                                Some(key.to_vec())
                            }
                            Err(e) => {
                                crate::warn_log!("[MLS-FFI-ASYNC] ⚠️ metadata key derivation failed: {:?}", e);
                                None
                            }
                        };

                        // Export the pre-merge epoch secret now (forward-secrecy window).
                        // Post-merge cleanup is intentionally separate: the
                        // orchestrator first persists its new GroupState, then
                        // invokes the explicit cleanup hook.
                        crate::async_runtime::block_on(
                            epoch_manager.export_current_epoch_secret(group, provider)
                        )
                        .map_err(|error| {
                            crate::error_log!("[MLS-FFI-ASYNC] Failed to durably export epoch secret before staging: {:?}", error);
                            error
                        })?;

                        let metadata_reference_json = current_metadata_reference_json(group);
                        let metadata_info = metadata_key_bytes.map(|metadata_key| CommitMetadataInfo {
                            metadata_key,
                            epoch: target_epoch,
                            metadata_reference_json,
                        });

                        Ok((ProcessedContent::StagedCommit {
                            new_epoch: target_epoch,
                            commit_metadata: metadata_info,
                        }, Some(staged)))
                    },
                    ProcessedMessageContent::OwnPrivateMessage
                    | ProcessedMessageContent::OwnPendingCommit => {
                        Err(MLSError::DecryptionFailed)
                    }
                    ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                        Err(MLSError::Internal(
                            "unresolved AppData commit escaped process_protocol_message".to_string(),
                        ))
                    }
                }
            });

            // Release the inner lock before touching `pending_incoming_merges`.
            drop(guard);

            // Task #33: stash incoming StagedCommit for explicit platform confirmation.
            match result {
                Ok((content, staged_opt)) => {
                    if let Some(staged) = staged_opt {
                        let target_epoch = match &content {
                            ProcessedContent::StagedCommit { new_epoch, .. } => *new_epoch,
                            _ => {
                                crate::error_log!("[MLS-FFI-ASYNC] ❌ invariant violation: non-StagedCommit content paired with Some(staged)");
                                return Err(MLSError::ContextNotInitialized);
                            }
                        };
                        stage_pending_incoming_commit(
                            &pending_incoming_merges,
                            &group_id,
                            target_epoch,
                            wire_fingerprint,
                            staged,
                            None,
                            "MLS-FFI-ASYNC",
                        )?;
                    }
                    Ok(content)
                }
                Err(e) => Err(e),
            }
        })
        .await
        .map_err(|e| {
            crate::error_log!("[MLS-FFI-ASYNC] ERROR: spawn_blocking join error: {:?}", e);
            MLSError::OpenMLSError
        })?
    }

    pub fn create_key_package(
        &self,
        identity_bytes: Vec<u8>,
    ) -> Result<KeyPackageResult, MLSError> {
        let mut results = self.create_key_packages(identity_bytes, 1)?;
        results.pop().ok_or(MLSError::ContextClosed)
    }

    pub fn create_last_resort_key_package(
        &self,
        identity_bytes: Vec<u8>,
    ) -> Result<KeyPackageResult, MLSError> {
        self.check_suspended()?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let identity = String::from_utf8(identity_bytes)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;
        let signature_keys = Self::resolve_or_create_signer(inner, &identity)?;
        let (result, row) =
            Self::build_key_package_locked(inner, &identity, &signature_keys, true)?;

        inner.manifest_storage.insert_bundles(&[row])?;
        if let Err(e) = inner.flush_database() {
            crate::error_log!(
                "[MLS-FFI] ⚠️ WARNING: Failed to flush database after last-resort bundle creation: {:?}",
                e
            );
        }

        Ok(result)
    }

    /// Create `count` key packages with a SINGLE persistence pass: one bundle-row
    /// transaction and one WAL checkpoint at the end of the batch, instead of a
    /// full manifest rewrite + checkpoint per package.
    ///
    /// 0xdead10cc prevention: the suspension flag is checked between packages.
    /// On suspension the batch stops early and returns the packages created so
    /// far (their bundles are persisted before returning); ContextClosed is
    /// returned only if suspension was signaled before any package was built.
    pub fn create_key_packages(
        &self,
        identity_bytes: Vec<u8>,
        count: u32,
    ) -> Result<Vec<KeyPackageResult>, MLSError> {
        // Early bail-out if suspension is in progress (0xdead10cc prevention).
        self.check_suspended()?;
        crate::message_limits::validate_key_package_batch_count(count)?;
        if count == 0 {
            return Ok(Vec::new());
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let mut inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let identity = String::from_utf8(identity_bytes)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;

        // Resolve the persistent identity signer ONCE for the whole batch.
        let signature_keys = Self::resolve_or_create_signer(inner, &identity)?;

        // 🔥 SIGNATURE KEY FORENSICS: Log the public key embedded in this batch
        let signer_public_key = signature_keys.public().to_vec();
        crate::info_log!("🔑 [SIGNATURE KEY FORENSICS - KeyPackage Creation]");
        crate::info_log!("   Identity: {}", identity);
        crate::info_log!(
            "   Public Signature Key (32 bytes): {}",
            hex::encode(&signer_public_key)
        );
        crate::info_log!("   ⚠️  This is the PERSISTENT identity key for this user");
        crate::info_log!("   ⚠️  All KeyPackages and messages will use THIS SAME KEY");

        let mut results: Vec<KeyPackageResult> = Vec::with_capacity(count as usize);
        let mut bundle_rows: Vec<(String, String)> = Vec::with_capacity(count as usize);

        for built in 0..count {
            if self.is_suspended.load(Ordering::Acquire) {
                crate::warn_log!(
                    "[MLS-FFI] ⚠️ Suspension signaled mid-batch: created {} of {} key packages",
                    built,
                    count
                );
                break;
            }
            let (result, row) =
                Self::build_key_package_locked(inner, &identity, &signature_keys, false)?;
            results.push(result);
            bundle_rows.push(row);
        }

        if results.is_empty() {
            return Err(MLSError::ContextClosed);
        }
        let hook = POST_BUILD_KEY_PACKAGE_HOOK.with(|h| h.borrow().clone());
        if let Some(hook) = hook {
            drop(guard);
            hook();
            guard = self
                .inner
                .lock()
                .map_err(|_| MLSError::ContextNotInitialized)?;
            inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        }

        // Single persistence pass for the whole batch (one small transaction —
        // per-row inserts, NOT a rewrite of every stored bundle).
        inner.manifest_storage.insert_bundles(&bundle_rows)?;
        crate::debug_log!(
            "[MLS-FFI] 📋 Persisted {} bundle row(s), {} total in storage",
            bundle_rows.len(),
            inner.manifest_storage.count_bundles()
        );

        // Single WAL checkpoint after the batch. Skipped when suspension was
        // signaled mid-batch: the rows are already durably committed to the
        // WAL, and a checkpoint's fsync is exactly the operation that gets the
        // process killed with 0xdead10cc if iOS suspends during it. Checkpoint
        // failure is non-fatal for the same reason.
        if self.is_suspended.load(Ordering::Acquire) {
            crate::warn_log!(
                "[MLS-FFI] ⚠️ Skipping post-batch checkpoint (suspension in progress)"
            );
        } else if let Err(e) = inner.flush_database() {
            crate::error_log!(
                "[MLS-FFI] ⚠️ WARNING: Failed to flush database after bundle creation: {:?}",
                e
            );
        } else {
            crate::debug_log!("[MLS-FFI] ✅ Database flushed after batch creation");
        }

        crate::info_log!(
            "[MLS-FFI] ✅ {} key package bundle(s) persisted successfully",
            results.len()
        );

        Ok(results)
    }

    pub fn process_welcome(
        &self,
        welcome_bytes: Vec<u8>,
        identity_bytes: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<WelcomeResult, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(welcome_bytes.len(), "welcome")?;
        crate::info_log!(
            "[MLS-FFI] process_welcome: Starting with {} byte Welcome message",
            welcome_bytes.len()
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let identity = String::from_utf8(identity_bytes)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;
        crate::info_log!("[MLS-FFI] process_welcome: Identity = {}", identity);

        // Verify the manifest mapping and Tier-0 signing key before OpenMLS
        // consumes the Welcome KeyPackage. A warning-only or post-consumption
        // signer failure can otherwise leave a half-adopted group.
        if inner.get_signer_for_identity(&identity).is_none() {
            crate::error_log!(
                "[MLS-FFI] process_welcome: signer mapping/keypair unavailable for identity"
            );
            return Err(MLSError::StorageFailed);
        }

        let mls_msg = deserialize_exact_mls_message(&welcome_bytes).map_err(|e| {
            crate::error_log!(
                "[MLS-FFI] ERROR: Failed to deserialize Welcome message: {:?}",
                e
            );
            e
        })?;
        crate::debug_log!("[MLS-FFI] process_welcome: Welcome message deserialized successfully");

        let welcome = match mls_msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => {
                crate::error_log!("[MLS-FFI] ERROR: MlsMessage is not a Welcome message");
                return Err(MLSError::invalid_input("Not a Welcome message"));
            }
        };

        // 📦 NOTE: OpenMLS automatically loads KeyPackages from storage via the provider
        // The in-memory key_package_bundles HashMap is only used for optimization/caching
        // StagedWelcome::new_from_welcome will look up the key package from SQLite storage
        crate::info_log!("[MLS-FFI] process_welcome: OpenMLS will load KeyPackage from storage");

        // 🔍 DEBUG: Query OpenMLS's ACTUAL key package storage (not just our manifest)
        let openmls_kp_count = inner.manifest_storage.debug_count_openmls_key_packages();
        crate::info_log!(
            "[MLS-WELCOME-DEBUG] 🔍 OpenMLS internal key_packages table: {} entries",
            openmls_kp_count
        );
        let openmls_kp_refs = inner
            .manifest_storage
            .debug_list_openmls_key_package_refs(5);
        for (i, href) in openmls_kp_refs.iter().enumerate() {
            crate::info_log!(
                "[MLS-WELCOME-DEBUG]   OpenMLS-KP[{}] hash_ref = {}",
                i,
                &href[..href.len().min(32)]
            );
        }

        // 🔍 DEBUG: Log what the Welcome expects and what we have
        crate::info_log!(
            "[MLS-WELCOME-DEBUG] 🔍 Welcome secrets count: {}",
            welcome.secrets().len()
        );
        for (idx, egs) in welcome.secrets().iter().enumerate() {
            let hash_ref = egs.new_member();
            crate::info_log!(
                "[MLS-WELCOME-DEBUG]   Secret[{}] key_package hash_ref = {}",
                idx,
                hex::encode(hash_ref.as_slice())
            );
        }

        // List what's in our local key package bundle storage
        let manifest = &inner.manifest_storage;
        let bundle_count = manifest.count_bundles();
        if bundle_count > 0 {
            crate::info_log!(
                "[MLS-WELCOME-DEBUG] 🔍 Local storage has {} key package bundles:",
                bundle_count
            );
            for (i, hash_hex) in manifest.list_bundle_refs(5).iter().enumerate() {
                crate::info_log!("[MLS-WELCOME-DEBUG]   Local[{}] hash = {}", i, hash_hex);
            }
            if bundle_count > 5 {
                crate::info_log!("[MLS-WELCOME-DEBUG]   ... and {} more", bundle_count - 5);
            }

            // Check if any Welcome hash matches local storage
            for (idx, egs) in welcome.secrets().iter().enumerate() {
                let hash_ref_hex = hex::encode(egs.new_member().as_slice());
                let found = manifest.contains_bundle(&hash_ref_hex);
                crate::info_log!(
                    "[MLS-WELCOME-DEBUG]   Secret[{}] hash {} MATCH in local storage: {}",
                    idx,
                    &hash_ref_hex[..hash_ref_hex.len().min(16)],
                    found
                );
            }
        } else {
            crate::warn_log!("[MLS-WELCOME-DEBUG] ⚠️ No key package bundles in local storage");
        }

        let group_config = config.unwrap_or_default();
        crate::debug_log!("[MLS-FFI] process_welcome: Group config - max_past_epochs: {}, out_of_order_tolerance: {}, maximum_forward_distance: {}",
            group_config.max_past_epochs, group_config.out_of_order_tolerance, group_config.maximum_forward_distance);

        // Build join config with forward secrecy settings
        let join_config = MlsGroupJoinConfig::builder()
            .max_past_epochs(group_config.max_past_epochs as usize)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                group_config.out_of_order_tolerance,
                group_config.maximum_forward_distance,
            ))
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(crate::messaging::receive::LIVE_MLS_PADDING_SIZE)
            .use_ratchet_tree_extension(true) // CRITICAL: Must match group creation config
            .build();
        crate::debug_log!(
            "[MLS-FFI] process_welcome: Join config created with ratchet tree extension"
        );

        // Capture the welcome's recipient hashes BEFORE consuming `welcome`
        // — needed so we can purge provably-stale entries from the manifest
        // cache if processing fails with NoMatchingKeyPackage. Without this
        // cleanup, the same dead hash would be re-advertised by the next
        // cold-start sync and the server would keep handing it out.
        let welcome_secret_hashes: Vec<Vec<u8>> = welcome
            .secrets()
            .iter()
            .map(|egs| egs.new_member().as_slice().to_vec())
            .collect();

        crate::info_log!(
            "[MLS-FFI] process_welcome: Staging Welcome in copy-on-write overlay (C-Q1)..."
        );
        // Workstream C `C-Q1` (`openmls#2316`): run `StagedWelcome::new_from_welcome` and
        // `into_group` strictly against a temporary `KvWriteOverlay` so a damaged Welcome can
        // NEVER consume the one-time KeyPackageBundle from SQLite. Only commit the overlay
        // atomically once group staging and adoption succeed.
        let staging_provider = inner.provider.staging_provider()?;
        let staged_result =
            StagedWelcome::new_from_welcome(&staging_provider, &join_config, welcome, None)
                .and_then(|staged| staged.into_group(&staging_provider));

        let mut group = match staged_result {
            Ok(g) => {
                let batch = staging_provider.into_batch();
                inner.provider.apply_staging_batch(&batch)?;
                g
            }
            Err(e) => {
                // Dropping `staging_provider` discards all staged deletes/writes so the one-time
                // KeyPackage remains intact in SQLite (`openmls#2316`).
                drop(staging_provider);
                crate::error_log!("[MLS-FFI] ❌ ERROR: StagedWelcome processing failed!");
                crate::error_log!("[MLS-FFI] ERROR: OpenMLS error details: {:?}", e);
                crate::error_log!(
                    "[MLS-FFI] ERROR: Error type: {}",
                    std::any::type_name_of_val(&e)
                );

                // On NoMatchingKeyPackage, the welcome's target hash is by
                // definition not in OpenMLS storage. If we have a manifest
                // entry for that hash, it's stale (e.g., consumed by a
                // prior Welcome whose cleanup didn't run). Drop those
                // entries immediately so the next sync round doesn't
                // re-publish them.
                if matches!(e, WelcomeError::NoMatchingKeyPackage) {
                    let cache = inner.key_package_bundles();
                    let crypto = inner.provider.crypto();
                    let pairs: Vec<(String, Vec<u8>)> = welcome_secret_hashes
                        .iter()
                        .filter_map(|h| {
                            let encoded_ref =
                                crate::mls_context::encoded_key_package_ref(cache, crypto, h)?;
                            Some((hex::encode(h), encoded_ref))
                        })
                        .collect();
                    if !pairs.is_empty() {
                        crate::info_log!(
                            "[MLS-FFI] [KP-RECONCILE] NoMatchingKeyPackage: purging {} stale manifest entries the Welcome referenced",
                            pairs.len()
                        );
                        match inner.manifest_storage.delete_bundle_entries(&pairs) {
                            Ok(_) => {
                                let bundles = inner.key_package_bundles_mut();
                                for (hex_ref, _) in &pairs {
                                    if let Ok(hash_ref) = hex::decode(hex_ref) {
                                        bundles.remove(&hash_ref);
                                    }
                                }
                            }
                            Err(write_err) => {
                                crate::warn_log!(
                                    "[MLS-FFI] [KP-RECONCILE] failed to persist purge: {:?}",
                                    write_err
                                );
                            }
                        }
                    }
                }

                return Err(match e {
                    WelcomeError::NoMatchingKeyPackage => {
                        crate::error_log!("[MLS-FFI] ❌ NoMatchingKeyPackage: Welcome references a key package not in local storage");
                        MLSError::no_matching_key_package(
                            "Welcome references a key package not found in local storage",
                        )
                    }
                    WelcomeError::NoMatchingEncryptionKey => {
                        crate::error_log!(
                            "[MLS-FFI] ❌ NoMatchingEncryptionKey: Encryption key not in storage"
                        );
                        MLSError::no_matching_key_package(
                            "No matching encryption key found in storage",
                        )
                    }
                    other => {
                        crate::error_log!("[MLS-FFI] DIAGNOSTIC: Unhandled WelcomeError variant");
                        MLSError::OpenMLS(format!("StagedWelcome failed: {:?}", other))
                    }
                });
            }
        };

        crate::info_log!("[MLS-FFI] process_welcome: Successfully joined group via Welcome");

        let group_id = group.group_id().as_slice().to_vec();

        // 🔍 DEBUG: Log initial member count after processing Welcome
        let initial_member_count = group.members().count();
        crate::debug_log!(
            "[MLS-FFI] 🔍 DEBUG: Group created from Welcome with {} members at epoch {}",
            initial_member_count,
            group.epoch().as_u64()
        );

        // CRITICAL: Export epoch secret immediately after joining
        // The group may already be at epoch > 0 when we join via Welcome
        let epoch_manager = inner.epoch_secret_manager().clone();
        crate::debug_log!(
            "[MLS-FFI] process_welcome: Group joined at epoch {}",
            group.epoch().as_u64()
        );
        if let Err(export_error) = crate::async_runtime::block_on(
            epoch_manager.export_current_epoch_secret(&mut group, &inner.provider),
        ) {
            crate::error_log!(
                "[MLS-FFI] Failed to durably export the joined epoch secret; rolling back Welcome adoption: {:?}",
                export_error
            );

            let rollback_error = inner
                .rollback_unpublished_group(&mut group, &group_id, "Welcome secret export")
                .err();
            let reconcile_error = inner.reconcile_key_package_bundles().err();
            if rollback_error.is_some() || reconcile_error.is_some() {
                return Err(MLSError::Internal(format!(
                    "Welcome secret export failed ({export_error}); rollback incomplete (group={rollback_error:?}, key_package={reconcile_error:?})"
                )));
            }
            return Err(export_error);
        }
        crate::info_log!(
            "[MLS-FFI] ✅ Exported epoch {} secret after processing Welcome",
            group.epoch().as_u64()
        );

        let gid = GroupId::from_slice(&group_id);
        let expected_epoch = group.epoch().as_u64();
        let expected_members: Vec<Member> = group.members().collect();
        let preparation = (|| -> Result<usize, MLSError> {
            let loaded_group = MlsGroup::load(inner.provider.storage(), &gid)
                .map_err(|error| {
                    crate::error_log!(
                        "[MLS-FFI] process_welcome: storage reload failed: {:?}",
                        error
                    );
                    MLSError::StorageFailed
                })?
                .ok_or_else(|| {
                    crate::error_log!(
                        "[MLS-FFI] process_welcome: group absent from storage before publication"
                    );
                    MLSError::StorageFailed
                })?;

            let loaded_epoch = loaded_group.epoch().as_u64();
            if loaded_epoch != expected_epoch {
                return Err(MLSError::EpochMismatch {
                    local: loaded_epoch,
                    remote: expected_epoch,
                });
            }
            let loaded_members: Vec<Member> = loaded_group.members().collect();
            if loaded_members != expected_members {
                crate::error_log!(
                    "[MLS-FFI] process_welcome: exact member-set storage verification failed"
                );
                return Err(MLSError::StorageFailed);
            }

            let removed = inner.reconcile_key_package_bundles()?;
            self.check_suspended()?;
            Ok(removed)
        })();

        let reconciled = match preparation {
            Ok(removed) => removed,
            Err(primary_error) => {
                let rollback_error = inner
                    .rollback_unpublished_group(&mut group, &group_id, "Welcome verification")
                    .err();
                let reconcile_error = inner.reconcile_key_package_bundles().err();
                let secret_cleanup_error = crate::async_runtime::block_on(
                    epoch_manager.delete_exact_epoch_secret(&group_id, expected_epoch),
                )
                .err();
                if rollback_error.is_some()
                    || reconcile_error.is_some()
                    || secret_cleanup_error.is_some()
                {
                    return Err(MLSError::Internal(format!(
                        "Welcome verification failed ({primary_error}); rollback incomplete (group={rollback_error:?}, key_package={reconcile_error:?}, epoch_secret={secret_cleanup_error:?})"
                    )));
                }
                return Err(primary_error);
            }
        };
        if reconciled > 0 {
            crate::info_log!(
                "[MLS-FFI] [KP-RECONCILE] post-Welcome cleanup removed {} stale entries",
                reconciled
            );
        }

        // add_group persists the manifest and passes the checked durability
        // barrier before publishing into the live map. Nothing fallible follows.
        if let Err(primary_error) = inner.add_group(group, &identity) {
            let secret_cleanup_error = crate::async_runtime::block_on(
                epoch_manager.delete_exact_epoch_secret(&group_id, expected_epoch),
            )
            .err();
            if let Some(cleanup_error) = secret_cleanup_error {
                return Err(MLSError::Internal(format!(
                    "Welcome publication failed ({primary_error}); epoch-secret rollback failed ({cleanup_error})"
                )));
            }
            return Err(primary_error);
        }
        crate::info_log!(
            "[MLS-FFI] process_welcome: durable group publication complete at epoch {}",
            expected_epoch
        );

        Ok(WelcomeResult { group_id })
    }

    pub fn export_secret(
        &self,
        group_id: Vec<u8>,
        label: String,
        context: Vec<u8>,
        key_length: u64,
    ) -> Result<crate::types::ExportedSecret, MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        let secret = inner.with_group(&gid, |group, provider, _signer| {
            group
                .export_secret(provider.crypto(), &label, &context, key_length as usize)
                .map_err(|_| MLSError::SecretExportFailed)
        })?;

        Ok(crate::types::ExportedSecret {
            secret: secret.as_slice().to_vec(),
        })
    }

    /// Export a secret using the Puncturable PRF tree (forward-secure within epoch).
    ///
    /// Falls back to `export_secret` with a deterministic label when the group
    /// does not have an `application_export_tree` (legacy groups created before
    /// extensions-draft-08).
    pub fn safe_export_secret(
        &self,
        group_id: Vec<u8>,
        component_id: u16,
    ) -> Result<Vec<u8>, MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group(&gid, |group, provider, _signer| {
            match group.safe_export_secret(provider.crypto(), provider.storage(), component_id) {
                Ok(secret) => Ok(secret.as_slice().to_vec()),
                Err(_) => {
                    // Fallback: derive a deterministic label from the component ID
                    let label = format!("catbird/safe-export/component/{}", component_id);
                    let context = group_id.clone();
                    group
                        .export_secret(provider.crypto(), &label, &context, 32)
                        .map(|secret| secret.as_slice().to_vec())
                        .map_err(|_| MLSError::SecretExportFailed)
                }
            }
        })
    }

    /// Export the canonical metadata encryption key (MEK) for a specific epoch.
    pub fn export_metadata_key(&self, group_id: Vec<u8>, epoch: u64) -> Result<Vec<u8>, MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        inner.with_group(&gid, |group, provider, _signer| {
            let key = crate::metadata::derive_metadata_key_from_group(
                group,
                provider.crypto(),
                provider.storage(),
                &group_id,
                epoch,
            )
            .map_err(|e| MLSError::Internal(format!("derive metadata key: {e:?}")))?;
            Ok(key.to_vec())
        })
    }
    /// Export the canonical metadata encryption key (MEK) from a pending staged commit.
    pub fn export_metadata_key_from_pending(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<Vec<u8>, MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        inner.with_group(&gid, |group, provider, _signer| {
            let staged_commit = group
                .pending_commit()
                .ok_or_else(|| MLSError::Internal("no pending commit".into()))?;
            let key = crate::metadata::derive_metadata_key(
                staged_commit,
                provider.crypto(),
                &group_id,
                target_epoch,
            )
            .map_err(|e| MLSError::Internal(format!("derive metadata key from pending: {e:?}")))?;
            Ok(key.to_vec())
        })
    }
    /// Export a secret from the pending commit's Puncturable PRF tree.
    ///
    /// Falls back to `export_secret` from the pending commit when the group
    /// does not support safe export.
    pub fn safe_export_secret_from_pending(
        &self,
        group_id: Vec<u8>,
        component_id: u16,
    ) -> Result<Vec<u8>, MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group(&gid, |group, provider, _signer| {
            match group.safe_export_secret_from_pending(
                provider.crypto(),
                provider.storage(),
                component_id,
            ) {
                Ok(secret) => Ok(secret.as_slice().to_vec()),
                Err(_) => {
                    // Fallback: derive a deterministic label from the component ID
                    let label = format!("catbird/safe-export/component/{}", component_id);
                    let context = group_id.clone();
                    group
                        .export_secret(provider.crypto(), &label, &context, 32)
                        .map(|secret| secret.as_slice().to_vec())
                        .map_err(|_| MLSError::SecretExportFailed)
                }
            }
        })
    }

    pub fn get_epoch(&self, group_id: Vec<u8>) -> Result<u64, MLSError> {
        tracing::trace!(
            "[MLS-FFI] get_epoch: Starting, Group ID: {}",
            hex::encode(&group_id)
        );

        let _storage_operation = self.begin_storage_operation("get_epoch");
        let guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire read lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group_ref(&gid, |group, _provider| {
            let epoch = group.epoch().as_u64();
            tracing::trace!("[MLS-FFI] Current epoch: {}", epoch);
            Ok(epoch)
        })
    }

    /// Get the MLS confirmation tag for a group.
    /// Returns the exact 32-byte confirmation tag bytes from storage.
    pub fn get_confirmation_tag(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        crate::debug_log!("[MLS-FFI] get_confirmation_tag: {}", hex::encode(&group_id));

        let _storage_operation = self.begin_storage_operation("get_confirmation_tag");
        let guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);

        inner.with_group_ref(&gid, |_group, provider| {
            let tag: Option<ConfirmationTag> = provider
                .storage()
                .confirmation_tag(&gid)
                .map_err(|_| MLSError::StorageError)?;
            match tag {
                Some(t) => {
                    use openmls::prelude::tls_codec::Serialize;
                    let bytes = t
                        .tls_serialize_detached()
                        .map_err(|e| MLSError::Internal(format!("TLS serialize: {}", e)))?;
                    if bytes.len() == 33 && bytes[0] == 32 {
                        Ok(bytes[1..].to_vec())
                    } else {
                        Ok(bytes)
                    }
                }
                None => Err(MLSError::Internal("No confirmation tag found".to_string())),
            }
        })
    }

    /// Get the SHA-256 MLS GroupContext hash for a group.
    pub fn get_group_context_hash(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        let _storage_operation = self.begin_storage_operation("get_group_context_hash");
        let guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group_ref(&gid, |_group, provider| {
            let context: Option<GroupContext> = provider
                .storage()
                .group_context(&gid)
                .map_err(|_| MLSError::StorageError)?;
            match context {
                Some(gc) => {
                    let bytes = gc.tls_serialize_detached().map_err(|e| {
                        MLSError::Internal(format!("TLS serialize group context: {}", e))
                    })?;
                    Ok(sha2::Sha256::digest(&bytes).to_vec())
                }
                None => Err(MLSError::Internal("No group context found".to_string())),
            }
        })
    }

    /// Return the RFC 9420 §8.7 `epoch_authenticator` for the group's current
    /// epoch. Used to bind quorum-reset reports (spec §8.6 / ADR-002) so that a
    /// stale client can't forge a vote for an epoch it never observed.
    pub fn epoch_authenticator(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        crate::debug_log!("[MLS-FFI] epoch_authenticator: {}", hex::encode(&group_id));

        let _storage_operation = self.begin_storage_operation("epoch_authenticator");
        let guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group_ref(&gid, |group, _provider| {
            let auth = group.epoch_authenticator();
            let bytes = auth.as_slice().to_vec();
            crate::debug_log!("[MLS-FFI] epoch_authenticator: {} bytes", bytes.len());
            Ok(bytes)
        })
    }

    /// Update group metadata. Returns commit bytes to send to server.
    ///
    /// Used by the orchestrator's `CommitKind::UpdateMetadata` stage_commit
    /// dispatch (iOS three-phase rename path). The `metadata_json` is the
    /// legacy `GroupMetadataPayload` shape; its contents are NOT written
    /// into the MLS group context (Phase A retired 0xff00). The caller
    /// re-encrypts the metadata blob post-merge using the new epoch's
    /// metadata key (iOS `reWrapMetadataAfterMerge`). Direct callers
    /// wanting an atomic encrypted update should use
    /// `update_group_metadata_encrypted` (Phase A.2).
    pub fn update_group_metadata(
        &self,
        group_id: Vec<u8>,
        metadata_json: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] update_group_metadata (legacy stage_commit dispatch): {}",
            hex::encode(&group_id)
        );

        let _storage_operation = self.begin_storage_operation("update_group_metadata");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let commit_bytes = inner.update_group_metadata(&group_id, metadata_json)?;

        self.check_suspended()?;
        inner.flush_database().map_err(|e| {
            crate::error_log!("[MLS-FFI] Failed to flush after metadata update: {:?}", e);
            e
        })?;
        inner.maybe_truncate_checkpoint();

        Ok(commit_bytes)
    }

    /// Atomic encrypted metadata update (Phase A.2).
    ///
    /// Stages the GroupContextExtensions commit + derives the post-commit
    /// metadata key from the staged commit's exporter + encrypts a fresh
    /// `GroupMetadataV1` payload, all in one call. Returns everything the
    /// caller needs to upload + send + merge:
    /// - `commit_bytes` → send to DS via `commitGroupChange`/`updateConvo`
    /// - `metadata_blob_ciphertext` → upload via `putGroupMetadataBlob` with
    ///   `metadata_blob_locator` and `metadata_version`
    /// - `metadata_reference_json` → cache locally (final reference, real hash)
    ///
    /// After server ACK, caller invokes `merge_pending_commit(group_id)` to
    /// apply the commit locally; joiners on the new epoch read the
    /// MetadataReference from AppDataDictionary 0x8001 and bootstrap the
    /// blob via `getGroupMetadataBlob`.
    pub fn update_group_metadata_encrypted(
        &self,
        group_id: Vec<u8>,
        title: Option<String>,
        description: Option<String>,
        avatar_blob_locator: Option<String>,
        avatar_content_type: Option<String>,
    ) -> Result<UpdateGroupMetadataResultFfi, MLSError> {
        self.update_group_metadata_encrypted_with_aad(
            group_id,
            title,
            description,
            avatar_blob_locator,
            avatar_content_type,
            None,
        )
    }

    pub fn update_group_metadata_encrypted_with_aad(
        &self,
        group_id: Vec<u8>,
        title: Option<String>,
        description: Option<String>,
        avatar_blob_locator: Option<String>,
        avatar_content_type: Option<String>,
        aad: Option<Vec<u8>>,
    ) -> Result<UpdateGroupMetadataResultFfi, MLSError> {
        self.check_suspended()?;
        crate::info_log!(
            "[MLS-FFI] update_group_metadata_encrypted: {}",
            hex::encode(&group_id)
        );

        let _storage_operation = self.begin_storage_operation("update_group_metadata_encrypted");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let result = inner.update_group_metadata_encrypted(
            &group_id,
            title,
            description,
            avatar_blob_locator,
            avatar_content_type,
            aad,
        )?;
        self.check_suspended()?;
        inner.flush_database().map_err(|e| {
            crate::error_log!(
                "[MLS-FFI] Failed to flush after encrypted metadata update: {:?}",
                e
            );
            e
        })?;
        inner.maybe_truncate_checkpoint();

        Ok(UpdateGroupMetadataResultFfi {
            commit_bytes: result.commit_bytes,
            metadata_blob_ciphertext: result.metadata_blob_ciphertext,
            metadata_reference_json: result.metadata_reference_json,
            metadata_version: result.metadata_version,
            metadata_blob_locator: result.metadata_blob_locator,
            next_confirmation_tag: result.next_confirmation_tag,
            next_group_context_hash: result.next_group_context_hash,
        })
    }

    /// Get the tree hash for a group at its current epoch
    /// Used for tree hash pinning to detect state divergence
    pub fn get_tree_hash(&self, group_id: Vec<u8>) -> Result<TreeHashData, MLSError> {
        crate::debug_log!("[MLS-FFI] get_tree_hash: Starting");
        crate::debug_log!("[MLS-FFI] Group ID: {}", hex::encode(&group_id));

        let _storage_operation = self.begin_storage_operation("get_tree_hash");
        let guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire read lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group_ref(&gid, |group, _provider| {
            let epoch = group.epoch().as_u64();
            // tree_hash() returns &[u8] directly - no crypto provider needed
            let tree_hash = group.public_group().group_context().tree_hash().to_vec();

            crate::debug_log!(
                "[MLS-FFI] Tree hash at epoch {}: {} bytes",
                epoch,
                tree_hash.len()
            );

            Ok(TreeHashData { epoch, tree_hash })
        })
    }

    /// Get the SHA-256 hash of the TLS-serialized GroupContext.
    /// Manually export epoch secret for a group
    /// Call this after creating the conversation record in SQLCipher to ensure
    /// the foreign key constraint is satisfied when storing the epoch secret
    pub fn export_epoch_secret(&self, group_id: Vec<u8>) -> Result<(), MLSError> {
        self.check_suspended()?;
        crate::info_log!("[MLS-FFI] export_epoch_secret: Manually exporting epoch secret");
        crate::debug_log!("[MLS-FFI] Group ID: {}", hex::encode(&group_id));

        let _storage_operation = self.begin_storage_operation("export_epoch_secret");
        let mut guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire read lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);
        let epoch_manager = inner.epoch_secret_manager().clone();

        inner.with_group(&gid, |group, provider, _signer| {
            let epoch = group.epoch().as_u64();
            crate::debug_log!("[MLS-FFI] Exporting secret for epoch {}", epoch);

            crate::async_runtime::block_on(
                epoch_manager.export_current_epoch_secret(group, provider),
            )
            .map_err(|e| {
                crate::error_log!("[MLS-FFI] ❌ Failed to export epoch secret: {:?}", e);
                MLSError::StorageFailed
            })?;

            crate::info_log!("[MLS-FFI] ✅ Successfully exported epoch {} secret", epoch);
            Ok(())
        })
    }

    /// Derive the current metadata key for an already-joined group.
    ///
    /// Call this immediately after joining a group via Welcome or External Commit
    /// to bootstrap metadata decryption without waiting for a subsequent commit.
    /// Returns `None` if the group is not found or key derivation fails.
    pub fn get_current_metadata(
        &self,
        group_id: Vec<u8>,
    ) -> Result<Option<CurrentMetadataInfo>, MLSError> {
        let group_id_hex = hex::encode(&group_id);
        crate::info_log!(
            "[MLS-FFI] get_current_metadata: Deriving metadata key for group {}",
            &group_id_hex[..std::cmp::min(16, group_id_hex.len())]
        );

        let _storage_operation = self.begin_storage_operation("get_current_metadata");
        let mut guard = self.inner.lock().map_err(|e| {
            crate::error_log!("[MLS-FFI] ERROR: Failed to acquire lock: {:?}", e);
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        match inner.with_group(&gid, |group, provider, _signer| {
            let epoch = group.epoch().as_u64();
            let metadata_reference_json = current_metadata_reference_json(group);
            if metadata_reference_json.is_none() {
                crate::info_log!(
                    "[MLS-FFI] No metadata reference found in AppDataDictionary for epoch {} — returning key without reference",
                    epoch
                );
            }

            let key = crate::metadata::derive_metadata_key_from_group(
                group,
                provider.crypto(),
                provider.storage(),
                &group_id,
                epoch,
            )
            .map_err(|e| {
                crate::error_log!(
                    "[MLS-FFI] ❌ Failed to derive metadata key at epoch {}: {:?}",
                    epoch,
                    e
                );
                MLSError::StorageFailed
            })?;

            crate::info_log!(
                "[MLS-FFI] ✅ Derived metadata key for epoch {}",
                epoch
            );

            Ok(Some(CurrentMetadataInfo {
                metadata_key: key.to_vec(),
                epoch,
                metadata_reference_json,
            }))
        }) {
            Ok(Some(info)) => Ok(Some(info)),
            Ok(None) => Ok(None),
            Err(MLSError::GroupNotFound { .. }) => {
                crate::info_log!("[MLS-FFI] Group not found — returning None");
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub fn process_commit(
        &self,
        group_id: Vec<u8>,
        commit_data: Vec<u8>,
    ) -> Result<ProcessCommitResult, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(commit_data.len(), "commit")?;
        let wire_fingerprint = incoming_commit_wire_fingerprint(&commit_data);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        // Export epoch secret before processing (may advance epoch)
        let epoch_manager = inner.epoch_secret_manager().clone();

        // Task #33: stage-instead-of-merge. The closure now returns the proposals + metadata
        // derived from the StagedCommit, plus the StagedCommit itself as `Some(staged)` for
        // the caller to stash in `pending_incoming_merges`. Platform must explicitly call
        // `merge_incoming_commit(group_id, target_epoch)` to advance the epoch.
        let (
            update_proposals,
            add_proposals,
            remove_proposals,
            metadata_info,
            target_epoch,
            staged_commit_opt,
        ): IncomingProcessCommitStage = inner.with_group(&gid, |group, provider, _signer| {
                let mls_msg =
                    deserialize_exact_mls_message(&commit_data).map_err(|e| {
                        crate::error_log!(
                            "[MLS-FFI] ❌ process_commit: TLS deserialization failed: {:?}",
                            e
                        );
                        e
                    })?;

                let protocol_msg: ProtocolMessage = mls_msg.try_into().map_err(|e| {
                    crate::error_log!(
                        "[MLS-FFI] ❌ process_commit: ProtocolMessage conversion failed: {:?}",
                        e
                    );
                    MLSError::commit_processing_failed(format!(
                        "ProtocolMessage conversion failed: {e:?}"
                    ))
                })?;

                let processed = process_protocol_message(
                    group,
                    provider,
                    protocol_msg,
                    "PROCESS-COMMIT",
                )
                .map_err(|e| {
                    crate::error_log!(
                        "[MLS-FFI] ❌ process_commit: OpenMLS process_message error: {:?}",
                        e
                    );
                    MLSError::commit_processing_failed(format!("OpenMLS: {e:?}"))
                })?;

                match processed.into_content() {
                    ProcessedMessageContent::StagedCommitMessage(staged) => {
                        // Extract Update proposals
                        let updates: Vec<UpdateProposalInfo> = staged
                            .update_proposals()
                            .filter_map(|queued_proposal| {
                                let update_proposal = queued_proposal.update_proposal();
                                let leaf_node = update_proposal.leaf_node();
                                let new_credential = leaf_node.credential();

                                // Extract leaf index from sender
                                let leaf_index = match queued_proposal.sender() {
                                    Sender::Member(leaf_index) => leaf_index.u32(),
                                    _ => return None,
                                };

                                // Get old credential from current group state
                                if let Some(old_member) =
                                    group.members().find(|m| m.index.u32() == leaf_index)
                                {
                                    let old_cred_type =
                                        format!("{:?}", old_member.credential.credential_type());
                                    let old_identity =
                                        old_member.credential.serialized_content().to_vec();

                                    let new_cred_type =
                                        format!("{:?}", new_credential.credential_type());
                                    let new_identity = new_credential.serialized_content().to_vec();

                                    Some(UpdateProposalInfo {
                                        leaf_index,
                                        old_credential: CredentialData {
                                            credential_type: old_cred_type,
                                            identity: old_identity,
                                        },
                                        new_credential: CredentialData {
                                            credential_type: new_cred_type,
                                            identity: new_identity,
                                        },
                                    })
                                } else {
                                    None
                                }
                            })
                            .collect();

                        // Extract Add proposals
                        let adds: Vec<AddProposalInfo> = staged
                            .add_proposals()
                            .filter_map(|queued_proposal| {
                                let add_proposal = queued_proposal.add_proposal();
                                let key_package = add_proposal.key_package();
                                let credential = key_package.leaf_node().credential();

                                let cred_type = format!("{:?}", credential.credential_type());
                                let identity = credential.serialized_content().to_vec();

                                // Extract key package reference (hash of key package)
                                let key_package_bytes =
                                    key_package.tls_serialize_detached().ok()?;
                                let key_package_ref = provider
                                    .crypto()
                                    .hash(group.ciphersuite().hash_algorithm(), &key_package_bytes)
                                    .ok()?;

                                Some(AddProposalInfo {
                                    credential: CredentialData {
                                        credential_type: cred_type,
                                        identity,
                                    },
                                    key_package_ref,
                                })
                            })
                            .collect();

                        // Extract Remove proposals
                        let removes: Vec<RemoveProposalInfo> = staged
                            .remove_proposals()
                            .map(|queued_proposal| {
                                let remove_proposal = queued_proposal.remove_proposal();
                                let removed_index = remove_proposal.removed().u32();

                                RemoveProposalInfo { removed_index }
                            })
                            .collect();

                        // Metadata: derive the new epoch's metadata key from the staged
                        // commit's exporter BEFORE `staged` is moved into the tuple.
                        let target_epoch = staged.group_context().epoch().as_u64();
                        let metadata_key_bytes = match crate::metadata::derive_metadata_key(
                            &staged,
                            provider.crypto(),
                            &group_id,
                            target_epoch,
                        ) {
                            Ok(key) => {
                                crate::info_log!(
                                    "[MLS-FFI] 🔑 process_commit: metadata key derived for epoch {}",
                                    target_epoch
                                );
                                Some(key.to_vec())
                            }
                            Err(e) => {
                                crate::warn_log!(
                                    "[MLS-FFI] ⚠️ process_commit: metadata key derivation failed: {:?}",
                                    e
                                );
                                None
                            }
                        };

                        // Task #33: export the pre-merge epoch secret now (forward-secrecy
                        // window). Merge itself is deferred to `merge_incoming_commit`;
                        // pruning remains a separate post-projection step after the
                        // orchestrator durably records the new GroupState.
                        crate::async_runtime::block_on(
                            epoch_manager.export_current_epoch_secret(group, provider),
                        )
                        .map_err(|error| {
                            crate::error_log!(
                                "[MLS-FFI] process_commit: Failed to durably export epoch secret before staging: {:?}",
                                error
                            );
                            error
                        })?;

                        let metadata_reference_json = current_metadata_reference_json(group);
                        let metadata_derived =
                            metadata_key_bytes.map(|metadata_key| CommitMetadataInfo {
                                metadata_key,
                                epoch: target_epoch,
                                metadata_reference_json,
                            });

                        crate::info_log!(
                            "[MLS-FFI] 📦 process_commit: STAGING commit for explicit merge (target epoch {})",
                            target_epoch
                        );

                        Ok((updates, adds, removes, metadata_derived, target_epoch, Some(staged)))
                    }
                    ProcessedMessageContent::ApplicationMessage(_)
                    | ProcessedMessageContent::ProposalMessage(_)
                    | ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                        Err(MLSError::InvalidCommit)
                    }
                    ProcessedMessageContent::OwnPrivateMessage
                    | ProcessedMessageContent::OwnPendingCommit => {
                        Err(MLSError::DecryptionFailed)
                    }
                    ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                        Err(MLSError::Internal(
                            "unresolved AppData commit escaped process_protocol_message".to_string(),
                        ))
                    }
                }
            })?;

        // NB: `new_epoch` in the returned `ProcessCommitResult` now reflects the
        // **target epoch** of the staged commit (the epoch the group will be at
        // AFTER the platform calls `merge_incoming_commit`), not the current group
        // epoch. This is a wire-semantics change vs. the prior auto-merge path.
        let new_epoch = target_epoch;

        // Flush database (no epoch advance yet, but persists staging-related writes
        // from process_protocol_message — proposal stores, etc.)
        self.check_suspended()?;
        inner.flush_database().map_err(|e| {
            crate::error_log!(
                "[MLS-FFI] ⚠️ process_commit: Failed to flush database: {:?}",
                e
            );
            e
        })?;
        inner.maybe_truncate_checkpoint();

        // Task #33: stash staged commit for explicit platform confirmation.
        // We release the `guard` (inner lock) first — `pending_incoming_merges` is a
        // separate mutex and we don't want to hold both.
        drop(guard);

        if let Some(staged) = staged_commit_opt {
            stage_pending_incoming_commit(
                &self.pending_incoming_merges,
                &group_id,
                target_epoch,
                wire_fingerprint,
                staged,
                None,
                "MLS-FFI process_commit",
            )?;
        }

        Ok(ProcessCommitResult {
            new_epoch,
            update_proposals,
            add_proposals,
            remove_proposals,
            commit_metadata: metadata_info,
        })
    }

    /// Clear pending commit for a group
    /// This should be called when a commit is rejected by the delivery service
    /// to clean up pending state in OpenMLS
    pub fn clear_pending_commit(&self, group_id: Vec<u8>) -> Result<(), MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group(&gid, |group, provider, _signer| {
            group
                .clear_pending_commit(provider.storage())
                .map_err(|_| MLSError::OpenMLSError)?;
            Ok(())
        })
    }

    /// Store a proposal in the proposal queue after validation
    /// The application should inspect the proposal before storing it
    pub fn store_proposal(
        &self,
        group_id: Vec<u8>,
        proposal_ref: ProposalRef,
    ) -> Result<(), MLSError> {
        self.accept_incoming_proposal(group_id, proposal_ref.data)
    }

    /// List all pending proposals for a group
    pub fn list_pending_proposals(&self, group_id: Vec<u8>) -> Result<Vec<ProposalRef>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group_ref(&gid, |group, _provider| {
            let proposal_refs: Vec<ProposalRef> = group
                .pending_proposals()
                .filter_map(|queued_proposal| {
                    Some(ProposalRef {
                        data: serialize_proposal_reference(queued_proposal).ok()?,
                    })
                })
                .collect();

            Ok(proposal_refs)
        })
    }

    /// List all pending proposals for a group with details
    pub fn get_pending_proposal_details(
        &self,
        group_id: Vec<u8>,
    ) -> Result<Vec<PendingProposalDetail>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        inner.get_pending_proposal_details(&group_id)
    }

    /// Remove a proposal from the proposal queue
    pub fn remove_proposal(
        &self,
        group_id: Vec<u8>,
        proposal_ref: ProposalRef,
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group(&gid, |group, provider, _signer| {
            // Remove proposal from the store
            let proposal_reference =
                openmls::prelude::hash_ref::ProposalRef::tls_deserialize_exact_bytes(
                    &proposal_ref.data,
                )
                .map_err(|_| MLSError::OpenMLSError)?;
            group
                .remove_pending_proposal(provider.storage(), &proposal_reference)
                .map_err(|_| MLSError::OpenMLSError)?;
            Ok(())
        })
    }

    /// Commit all pending proposals that have been validated and stored.
    /// Like every staging primitive, also returns the staged successor's
    /// confirmation tag and GroupContext hash for the signed `next` coordinate.
    pub fn commit_pending_proposals(
        &self,
        group_id: Vec<u8>,
    ) -> Result<RemoveMembersResult, MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group(&gid, |group, provider, signer| {
            // Android H4 drift regression guard: this function is
            // `commit_pending_proposals`. If the proposal store is empty there
            // is nothing to commit — returning early prevents building an
            // empty/metadata-only commit that advances the local epoch while
            // the server rejects the no-op, causing a ~1-epoch-per-sync-tick
            // drift that breaks sendMessage with TreeStateDiverged 409s.
            // Both callers (orchestrator/sync.rs, groups.rs::commit_self_remove_proposals)
            // already handle `InvalidInput` as "nothing to commit".
            if group.pending_proposals().next().is_none() {
                return Err(MLSError::invalid_input("No pending proposals to commit"));
            }

            let planned_reference_json = crate::metadata::planned_metadata_reference_json(
                crate::metadata::current_metadata_reference(group).as_ref(),
                false, /* post-Phase-A: legacy 0xff00 path retired */
                false,
            )
            .map_err(|e| MLSError::Internal(format!("plan metadata reference: {:?}", e)))?;

            let has_app_data_dict = group.extensions().app_data_dictionary().is_some();
            let commit_builder = group.commit_builder().consume_proposal_store(true);

            let mut commit_stage = commit_builder
                .load_psks(provider.storage())
                .map_err(|_| MLSError::OpenMLSError)?;

            if has_app_data_dict {
                if let Some(ref_json) = planned_reference_json {
                    let mut updater = commit_stage.app_data_dictionary_updater();
                    updater.set(ComponentData::from_parts(
                        crate::metadata::METADATA_REFERENCE_COMPONENT_ID,
                        ref_json.into(),
                    ));
                    commit_stage.with_app_data_dictionary_updates(updater.changes());
                }
            }
            let commit_bundle = commit_stage
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|_| MLSError::OpenMLSError)?
                .stage_commit(provider)
                .map_err(|_| MLSError::OpenMLSError)?;

            let (commit, _, _) = commit_bundle.into_contents();
            let commit_data = commit
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;
            let next_confirmation_tag = MlsMessageIn::tls_deserialize_exact_bytes(&commit_data)
                .ok()
                .and_then(|message| match message.extract() {
                    MlsMessageBodyIn::PublicMessage(message) => message.confirmation_tag().cloned(),
                    _ => None,
                })
                .and_then(|tag| tag.tls_serialize_detached().ok())
                .map(|bytes| bytes[bytes.len().saturating_sub(32)..].to_vec());
            let next_group_context_hash = group
                .pending_commit()
                .and_then(|pending| pending.group_context().tls_serialize_detached().ok())
                .map(|bytes| Sha256::digest(bytes).to_vec());

            // Leave the OpenMLS commit staged. The caller must send it to the
            // delivery service and invoke merge_pending_commit only after an
            // authenticated acceptance.
            Ok(RemoveMembersResult {
                commit_data,
                next_confirmation_tag,
                next_group_context_hash,
            })
        })
    }
}

// Internal merge primitive. The optional fence is used by the direct staged
// commit API, where a server acceptance must advance exactly source -> target.
// Generic merge callers retain the OpenMLS no-op behavior needed after an
// External Commit has already been finalized locally.
impl MLSContext {
    fn merge_pending_commit_with_epoch_fence(
        &self,
        group_id: Vec<u8>,
        epoch_fence: Option<PendingCommitEpochFence>,
    ) -> Result<MergePendingCommitResult, MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        // CRITICAL: Export epoch secret BEFORE merging commit
        // This allows decrypting messages from the current epoch after the group advances
        let epoch_manager = inner.epoch_secret_manager().clone();

        let merged_epoch = inner.with_group(&gid, |group, provider, _signer| {
            // Secret tree state logging BEFORE merge
            let epoch_before = group.epoch().as_u64();
            let member_count_before_merge = group.members().count();

            // A prior attempt may have merged successfully and then failed its
            // durability checkpoint. In that case the retry handle is still
            // present and the only safe action is to retry the barrier below.
            if let Some(fence) = epoch_fence {
                if epoch_before == fence.target_epoch {
                    if !fence.allow_target_retry {
                        return Err(MLSError::EpochMismatch {
                            local: epoch_before,
                            remote: fence.source_epoch,
                        });
                    }
                    crate::info_log!(
                        "[MLS-FFI] merge_pending_commit: retrying durability barrier at target epoch {}",
                        fence.target_epoch
                    );
                    return Ok(epoch_before);
                }
                if epoch_before != fence.source_epoch {
                    return Err(MLSError::EpochMismatch {
                        local: epoch_before,
                        remote: fence.source_epoch,
                    });
                }
            }

            crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - merge_pending_commit");
            crate::debug_log!("[MLS-FFI]   Group: {}", hex::encode(&group_id));
            crate::debug_log!("[MLS-FFI]   Epoch before: {}", epoch_before);
            crate::debug_log!("[MLS-FFI]   Member count before: {}", member_count_before_merge);
            crate::debug_log!("[MLS-FFI]   Operation type: MERGE_COMMIT");

            crate::debug_log!("[MLS-FFI] merge_pending_commit: Exporting current epoch secret before advancing");

            // Export current epoch secret before the commit advances the epoch
            crate::async_runtime::block_on(
                epoch_manager.export_current_epoch_secret(group, provider)
            )
            .map_err(|error| {
                crate::error_log!(
                    "[MLS-FFI] Failed to durably export epoch secret before merging pending commit: {:?}",
                    error
                );
                error
            })?;

            group.merge_pending_commit(provider).map_err(|e| {
                    crate::error_log!("[MLS-FFI] 🔐 SECRET TREE ERROR - merge failed: {:?}", e);
                    MLSError::MergeFailed
                })?;

            // Secret tree state logging AFTER merge
            let epoch_after = group.epoch().as_u64();
            let member_count_after_merge = group.members().count();

            crate::debug_log!("[MLS-FFI] 🔐 SECRET TREE STATE - after merge");
            crate::debug_log!("[MLS-FFI]   Epoch after: {}", epoch_after);
            crate::debug_log!("[MLS-FFI]   Epoch change: {} -> {}", epoch_before, epoch_after);
            crate::debug_log!("[MLS-FFI]   Member count after: {}", member_count_after_merge);

            if let Some(fence) = epoch_fence {
                if epoch_after != fence.target_epoch {
                    crate::error_log!(
                        "[MLS-FFI] pending commit reached unexpected epoch: expected {}, got {}",
                        fence.target_epoch,
                        epoch_after
                    );
                    return Err(MLSError::EpochMismatch {
                        local: epoch_after,
                        remote: fence.target_epoch,
                    });
                }
            } else if epoch_after <= epoch_before {
                // BENIGN no-op, not a data-plane bug: this is the own-commit merge
                // path. After an External Commit rejoin, OpenMLS `finalize()`
                // has already merged the commit, so the follow-up `merge_pending_commit`
                // lands at the same epoch. Logging this as CRITICAL has repeatedly
                // misdirected epoch-stall debugging. The authoritative "epoch must
                // advance" invariant for heal-verification (I4) is enforced on the
                // INCOMING-commit path (`merge_incoming_commit`), which stays ERROR.
                crate::warn_log!("[MLS-FFI] ⚠️ Epoch did not advance on own-commit merge (benign post-external-commit no-op expected; bug only if a fresh local commit was staged). Before: {}, After: {}", epoch_before, epoch_after);
            }

            if member_count_before_merge != member_count_after_merge {
                crate::debug_log!("[MLS-FFI]   Member count changed: {} -> {}", member_count_before_merge, member_count_after_merge);
            }

            crate::debug_log!("[MLS-FFI] merge_pending_commit: Advanced to epoch {}", epoch_after);
            Ok(epoch_after)
        })?;

        let (new_epoch, commit_metadata) = inner.with_group(&gid, |group, provider, _signer| {
            let epoch = group.epoch().as_u64();

            // Metadata (sender-side): derive the metadata key for the new epoch
            // from the group's exporter after merge. Uses safe_export_secret (PPRF)
            // when available for intra-epoch forward secrecy, falling back to
            // export_secret for legacy groups.
            let metadata_info = match crate::metadata::derive_metadata_key_from_group(
                group,
                provider.crypto(),
                provider.storage(),
                &group_id,
                epoch,
            ) {
                Ok(key) => {
                    crate::info_log!(
                        "[MLS-FFI] 🔑 merge_pending_commit: metadata key derived for epoch {}",
                        epoch
                    );
                    Some(CommitMetadataInfo {
                        metadata_key: key.to_vec(),
                        epoch,
                        metadata_reference_json: current_metadata_reference_json(group),
                    })
                }
                Err(e) => {
                    crate::warn_log!(
                        "[MLS-FFI] ⚠️ merge_pending_commit: metadata key derivation failed: {:?}",
                        e
                    );
                    None
                }
            };

            Ok((epoch, metadata_info))
        })?;
        debug_assert_eq!(merged_epoch, new_epoch);

        // 🔒 CRITICAL: Force database flush after commit merge
        // Epoch advancement creates new secret tree state that must be persisted
        self.check_suspended()?;
        inner.flush_database().map_err(|e| {
            crate::error_log!(
                "[MLS-FFI] ⚠️ WARNING: Failed to flush database after commit merge: {:?}",
                e
            );
            e
        })?;

        // Signal-style budget checkpoint: keep WAL perpetually small
        inner.maybe_truncate_checkpoint();
        inner.mark_external_join_accepted(&group_id)?;
        crate::debug_log!("[MLS-FFI] ✅ Database flushed after commit merge");
        drop(guard);

        // Never prune here. The caller cannot persist its stable GroupState
        // projection until this method returns the resulting epoch. Cleanup is
        // an explicit, epoch-fenced post-projection step.
        crate::debug_log!(
            "[MLS-FFI] merge_pending_commit: deferring epoch-secret cleanup until projection is durable at epoch {}",
            new_epoch
        );

        Ok(MergePendingCommitResult {
            new_epoch,
            commit_metadata,
        })
    }
}
impl MLSContext {
    /// Merge a pending commit after validation.
    ///
    /// The merged OpenMLS state is durably flushed before return. Epoch-secret
    /// pruning is deliberately deferred until the host has persisted its
    /// stable GroupState projection and calls finalize_epoch_transition.
    pub fn merge_pending_commit(
        &self,
        group_id: Vec<u8>,
    ) -> Result<MergePendingCommitResult, MLSError> {
        self.merge_pending_commit_with_epoch_fence(group_id, None)
    }

    /// Finalize an epoch transition after the host's stable projection is
    /// durable. The caller-provided epoch must exactly match current crypto
    /// state; stale or speculative projections cannot trigger secret pruning.
    pub fn finalize_epoch_transition(
        &self,
        group_id: Vec<u8>,
        projected_epoch: u64,
    ) -> Result<u32, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        let current_epoch =
            inner.with_group_ref(&gid, |group, _provider| Ok(group.epoch().as_u64()))?;
        validate_projected_epoch(current_epoch, projected_epoch)?;
        let epoch_manager = inner.epoch_secret_manager().clone();
        drop(guard);

        if projected_epoch <= DEFAULT_EPOCH_SECRET_RETENTION {
            return Ok(0);
        }
        crate::async_runtime::block_on(epoch_manager.cleanup_old_epochs(
            &group_id,
            projected_epoch,
            DEFAULT_EPOCH_SECRET_RETENTION,
        ))
    }

    /// Merge a staged commit after validation
    /// This should be called after validating incoming commits from other members
    pub fn merge_staged_commit(&self, group_id: Vec<u8>) -> Result<u64, MLSError> {
        // OpenMLS uses the same internal method for both pending and staged commits
        self.merge_pending_commit(group_id).map(|r| r.new_epoch)
    }

    /// Task #33: merge an incoming `StagedCommit` that was previously staged by
    /// `process_message` / `process_message_async` / `decrypt_message` /
    /// `decrypt_message_async` / `process_commit`.
    ///
    /// This is the caller-driven confirmation step that replaces the previous
    /// auto-merge behavior. The platform must call this once it has:
    ///   - Validated the incoming commit against its recovery/sync policy
    ///   - Persisted any pre-merge state it needs (ordering, ack state, etc.)
    ///
    /// Returns the accepted Commit's target epoch. A removed device is now
    /// inactive and has no successor secrets even if its public epoch advances.
    /// Rust orchestrators use `merge_incoming_commit_with_outcome` to distinguish
    /// this terminal membership transition from an active epoch advance.
    ///
    /// This method durably flushes the OpenMLS merge before returning, but it
    /// deliberately does not prune retained epoch secrets. The caller must
    /// first persist its own GroupState/projection for `target_epoch`, then use
    /// `finalize_epoch_transition` (or the in-process cleanup hook). Pruning
    /// inside this method could destroy recovery material before the outer
    /// transaction is durable.
    ///
    /// Errors:
    ///   - `MLSError::invalid_input` if no staged commit exists for
    ///     `(group_id, target_epoch)` — the entry was never staged, or
    ///     `discard_incoming_commit` already cleared it.
    ///   - `MLSError::MergeFailed`, epoch mismatch, or storage failure while
    ///     applying the transition. The staged handle is preserved. If OpenMLS
    ///     advanced before a barrier failure, retrying completes the barrier
    ///     idempotently and only then consumes the handle.
    pub fn merge_incoming_commit(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<u64, MLSError> {
        self.merge_incoming_commit_with_outcome(group_id, target_epoch)
            .map(IncomingCommitMergeOutcome::epoch)
    }
}

// Exact-device terminal membership is an in-process orchestrator contract.
// Keep this outcome separate from the existing UniFFI u64 merge API.
impl MLSContext {
    pub fn merge_incoming_commit_with_outcome(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<IncomingCommitMergeOutcome, MLSError> {
        self.check_suspended()?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        // Preserve the original StagedCommit as a retry/recovery token until
        // exact epoch advancement and the durability barrier both succeed.
        // Message-processing paths release the inner lock before registering a
        // staged commit, so this inner -> pending lock order is acyclic.
        let mut pending = self.pending_incoming_merges.lock().map_err(|_| {
            crate::error_log!(
                "[MLS-FFI] ❌ merge_incoming_commit: pending_incoming_merges mutex poisoned"
            );
            MLSError::ContextNotInitialized
        })?;
        let pending_key = (group_id.clone(), target_epoch);
        let pending_entry = pending.get(&pending_key).ok_or_else(|| {
            crate::warn_log!(
                "[MLS-FFI] ⚠️ merge_incoming_commit: no pending staged commit for group {} epoch {}",
                hex::encode(&group_id),
                target_epoch
            );
            MLSError::invalid_input(format!(
                "no pending staged commit for epoch {} (not staged, or already discarded)",
                target_epoch
            ))
        })?;
        let merge_started = pending_entry.merge_started;
        let self_removed = pending_entry.self_removed;
        let wire_fingerprint = pending_entry.wire_fingerprint;
        let gid = GroupId::from_slice(&group_id);
        let expected_source = target_epoch.checked_sub(1).ok_or_else(|| {
            MLSError::invalid_input("incoming commit target epoch must be greater than zero")
        })?;

        let (epoch_before, active_before) = inner.with_group_ref(&gid, |group, _provider| {
            Ok((group.epoch().as_u64(), group.is_active()))
        })?;
        let terminal_retry = merge_started
            && self_removed
            && !active_before
            && (epoch_before == expected_source || epoch_before == target_epoch);
        if epoch_before == target_epoch || terminal_retry {
            if !merge_started {
                // Reaching the same epoch is insufficient proof that this exact
                // staged commit was applied; another fork commit may have won.
                return Err(MLSError::EpochMismatch {
                    local: epoch_before,
                    remote: expected_source,
                });
            }
            let outcome = if self_removed && !active_before {
                IncomingCommitMergeOutcome::Removed {
                    epoch: target_epoch,
                }
            } else if !self_removed && active_before {
                IncomingCommitMergeOutcome::Active {
                    epoch: target_epoch,
                }
            } else {
                return Err(MLSError::MergeFailed);
            };
            if self_removed {
                confirm_incoming_removal_receipt(inner, &group_id, target_epoch, wire_fingerprint)?;
            }
            // A prior attempt can mutate OpenMLS and then fail the checkpoint.
            // Retry the barrier and consume the handle only after it succeeds.
            inner.flush_database()?;
            inner.maybe_truncate_checkpoint();
            pending.remove(&pending_key).ok_or_else(|| {
                MLSError::Internal(format!(
                    "incoming staged commit disappeared after durable retry for group {} epoch {}",
                    hex::encode(&group_id),
                    target_epoch
                ))
            })?;
            return Ok(outcome);
        }
        if epoch_before != expected_source {
            return Err(MLSError::EpochMismatch {
                local: epoch_before,
                remote: expected_source,
            });
        }
        if !active_before {
            return Err(MLSError::MergeFailed);
        }
        if self_removed {
            let staged = pending
                .get(&pending_key)
                .and_then(|entry| entry.staged.as_ref())
                .ok_or(MLSError::MergeFailed)?;
            let expected_context = staged
                .group_context()
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;
            let target_credential_identity = inner.with_group_ref(&gid, |group, _| {
                group
                    .own_leaf_node()
                    .map(|leaf| leaf.credential().serialized_content().to_vec())
                    .ok_or(MLSError::MergeFailed)
            })?;
            let receipt = IncomingRemovalReceipt {
                version: 1,
                group_id: group_id.clone(),
                wire_fingerprint,
                source_epoch: expected_source,
                target_epoch,
                target_credential_identity,
                expected_context_hash: Sha256::digest(expected_context).into(),
                confirmed_context_hash: None,
            };
            inner
                .manifest_storage
                .write_manifest(&incoming_removal_receipt_key(&group_id), &receipt)?;
            // Install the exact verified intent durably before OpenMLS can
            // erase the local leaf. A crash cannot leave an unexplained
            // inactive group that would require guessing which Commit won.
            inner.flush_database()?;
        }
        let staged = pending
            .get_mut(&pending_key)
            .and_then(|e| e.staged.take())
            .ok_or_else(|| {
                MLSError::Internal(format!(
                    "incoming staged commit payload missing for group {} epoch {}",
                    hex::encode(&group_id),
                    target_epoch
                ))
            })?;

        let merge_res = inner.with_group(&gid, |group, provider, _signer| {
            group.merge_staged_commit(provider, *staged).map_err(|e| {
                crate::error_log!(
                    "[MLS-FFI] ❌ merge_incoming_commit: merge_staged_commit failed: {:?}",
                    e
                );
                MLSError::MergeFailed
            })?;
            let epoch_after = group.epoch().as_u64();

            crate::info_log!(
                "[MLS-FFI] ✅ merge_incoming_commit: merged staged commit for group {}, epoch {} -> {}",
                hex::encode(&group_id),
                epoch_before,
                epoch_after
            );

            if self_removed && !group.is_active() {
                // OpenMLS versions may retain the source public epoch or
                // install the successor public tree when removing us. Neither
                // grants successor secrets or continuing device membership.
                if epoch_after == expected_source || epoch_after == target_epoch {
                    return Ok(IncomingCommitMergeOutcome::Removed { epoch: target_epoch });
                }
            }
            if self_removed || !group.is_active() {
                return Err(MLSError::MergeFailed);
            }
            if epoch_after != target_epoch {
                crate::error_log!(
                    "[MLS-FFI] ❌ CRITICAL: merge_incoming_commit target mismatch: expected {}, got {}",
                    target_epoch,
                    epoch_after
                );
                return Err(MLSError::EpochMismatch {
                    local: epoch_after,
                    remote: target_epoch,
                });
            }

            Ok(IncomingCommitMergeOutcome::Active { epoch: epoch_after })
        });

        let new_epoch = match merge_res {
            Ok(epoch) => epoch,
            Err(e) => {
                // `pending` is already locked for the exact staged handle.
                // Re-locking this non-reentrant mutex deadlocks error recovery.
                if let Some(entry) = pending.get(&pending_key) {
                    if !entry.merge_started {
                        pending.remove(&pending_key);
                    }
                }
                return Err(e);
            }
        };
        pending
            .get_mut(&pending_key)
            .ok_or_else(|| {
                MLSError::Internal(format!(
                    "incoming staged commit disappeared after merge for group {} epoch {}",
                    hex::encode(&group_id),
                    target_epoch
                ))
            })?
            .merge_started = true;

        if self_removed {
            confirm_incoming_removal_receipt(inner, &group_id, target_epoch, wire_fingerprint)?;
        }

        // Persist merge result.
        inner.flush_database().map_err(|e| {
            crate::error_log!(
                "[MLS-FFI] ⚠️ merge_incoming_commit: Failed to flush database: {:?}",
                e
            );
            e
        })?;
        inner.maybe_truncate_checkpoint();

        pending.remove(&pending_key).ok_or_else(|| {
            MLSError::Internal(format!(
                "incoming staged commit disappeared after durable merge for group {} epoch {}",
                hex::encode(&group_id),
                target_epoch
            ))
        })?;
        Ok(new_epoch)
    }

    pub fn group_is_active(&self, group_id: Vec<u8>) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        inner.with_group_ref(&GroupId::from_slice(&group_id), |group, _| {
            Ok(group.is_active())
        })
    }

    pub fn verified_incoming_removal(
        &self,
        group_id: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<Option<u64>, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(message.len(), "ciphertext")?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let key = incoming_removal_receipt_key(&group_id);
        let Some(mut receipt) = inner
            .manifest_storage
            .read_manifest::<IncomingRemovalReceipt>(&key)?
        else {
            return Ok(None);
        };
        let fingerprint = incoming_commit_wire_fingerprint(&message);
        // Check the exact wire binding before consulting any terminal group
        // state. A different envelope gains no receipt merely by arriving
        // after our removal.
        if receipt.group_id != group_id || receipt.wire_fingerprint != fingerprint {
            return Ok(None);
        }
        let (epoch, active, context_hash) = incoming_removal_snapshot(inner, &group_id)?;
        if !receipt.proves_removal(&group_id, fingerprint, epoch, active, context_hash) {
            return Ok(None);
        }
        if receipt.confirmed_context_hash.is_none() {
            receipt.confirmed_context_hash = Some(context_hash);
            inner.manifest_storage.write_manifest(&key, &receipt)?;
        }
        inner.flush_database()?;
        Ok(Some(receipt.target_epoch))
    }
}
impl MLSContext {
    /// Task #33: discard an incoming `StagedCommit` that was previously staged,
    /// without advancing the local epoch.
    ///
    /// Use this when the platform decides (e.g. via recovery policy) that the
    /// staged commit should not be applied — for instance if a fork/reset has
    /// been observed and the platform is about to initiate a rejoin.
    ///
    /// OpenMLS's own storage is **not** modified by this call. Only the
    /// in-memory staging handle is dropped. Any OpenMLS-side bookkeeping for
    /// the staged commit (proposal queue, etc.) is unaffected; the staged
    /// commit will be garbage collected via the normal epoch-advance path.
    ///
    /// Idempotent: no-op if no entry exists for `(group_id, target_epoch)`.
    pub fn discard_incoming_commit(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        let mut pending = self.pending_incoming_merges.lock().map_err(|_| {
            crate::error_log!(
                "[MLS-FFI] ❌ discard_incoming_commit: pending_incoming_merges mutex poisoned"
            );
            MLSError::ContextNotInitialized
        })?;
        if pending.remove(&(group_id.clone(), target_epoch)).is_some() {
            crate::info_log!(
                "[MLS-FFI] 🗑️ discard_incoming_commit: dropped staged commit for group {} epoch {}",
                hex::encode(&group_id),
                target_epoch
            );
        } else {
            crate::debug_log!(
                "[MLS-FFI] discard_incoming_commit: no staged commit to drop for group {} epoch {} (already merged, discarded, or never staged)",
                hex::encode(&group_id),
                target_epoch
            );
        }
        Ok(())
    }

    /// Task #33 (transitional): wrapper that runs `process_message` and
    /// immediately merges any incoming staged commit, preserving the
    /// pre-refactor auto-merge behavior.
    ///
    /// **DEPRECATED.** This exists only for platforms (iOS, Android, catmos)
    /// that have not yet migrated to the explicit stage/merge contract.
    /// New code should call `process_message` + (`merge_incoming_commit` or
    /// `discard_incoming_commit`).
    ///
    /// Logs a warning on every invocation — see server logs for migration
    /// progress.
    pub fn process_message_legacy_automerge(
        &self,
        group_id: Vec<u8>,
        message_data: Vec<u8>,
    ) -> Result<ProcessedContent, MLSError> {
        crate::warn_log!(
            "[MLS-FFI] ⚠️ DEPRECATED: process_message_legacy_automerge called for group {} — migrate the caller to explicit process_message + merge_incoming_commit",
            hex::encode(&group_id)
        );

        let processed = self.process_message(group_id.clone(), message_data)?;

        // Only StagedCommit results need the auto-merge step. Application/Proposal
        // results didn't stage anything and we simply return them unchanged.
        if let ProcessedContent::StagedCommit {
            new_epoch: target_epoch,
            ..
        } = &processed
        {
            let target_epoch = *target_epoch;
            // Best-effort: if merge fails, return the error. The staging was already
            // consumed by process_message, so the caller cannot retry.
            let merged_epoch = self.merge_incoming_commit(group_id.clone(), target_epoch)?;
            crate::info_log!(
                "[MLS-FFI] process_message_legacy_automerge: merged group {} to epoch {}",
                hex::encode(&group_id),
                merged_epoch
            );
        }

        Ok(processed)
    }

    /// Check if a group exists in local storage
    /// - Parameters:
    ///   - group_id: Group identifier to check
    /// - Returns: true if group exists, false otherwise
    pub fn group_exists(&self, group_id: Vec<u8>) -> bool {
        let _storage_operation = self.begin_storage_operation("group_exists");
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        match guard.as_ref() {
            Some(inner) => inner.has_group(&group_id),
            None => false, // Context is closed
        }
    }

    /// Get the current member count of a group
    ///
    /// - Parameters:
    ///   - group_id: Group identifier
    /// - Returns: Number of members in the group
    /// - Throws: MLSError if group not found
    pub fn get_group_member_count(&self, group_id: Vec<u8>) -> Result<u32, MLSError> {
        crate::debug_log!(
            "[MLS-FFI] get_group_member_count: Starting for group {}",
            hex::encode(&group_id)
        );

        let gid = GroupId::from_slice(&group_id);
        let _storage_operation = self.begin_storage_operation("get_group_member_count");
        let mut guard = self.inner.lock().map_err(|_| MLSError::InvalidInput {
            message: "Failed to acquire lock".to_string(),
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        inner.with_group(&gid, |group, _provider, _signer| {
            let member_count = group.members().count() as u32;
            crate::debug_log!(
                "[MLS-FFI] get_group_member_count: Group has {} members",
                member_count
            );
            Ok(member_count)
        })
    }

    /// Get detailed debug information about all group members
    ///
    /// Returns information about each member including their leaf index,
    /// credential identity, and credential type. Useful for diagnosing
    /// member duplication issues.
    ///
    /// - Parameters:
    ///   - group_id: Group identifier
    /// - Returns: GroupDebugInfo with all member details
    /// - Throws: MLSError if group not found
    pub fn debug_group_members(&self, group_id: Vec<u8>) -> Result<GroupDebugInfo, MLSError> {
        crate::debug_log!(
            "[MLS-FFI] 🔍 debug_group_members: Starting for group {}",
            hex::encode(&group_id)
        );

        let gid = GroupId::from_slice(&group_id);
        let _storage_operation = self.begin_storage_operation("debug_group_members");
        let mut guard = self.inner.lock().map_err(|_| MLSError::InvalidInput {
            message: "Failed to acquire lock".to_string(),
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        inner.with_group(&gid, |group, _provider, _signer| {
            let epoch = group.epoch().as_u64();
            let total_members = group.members().count() as u32;

            crate::debug_log!("[MLS-FFI] 🔍 Group epoch: {}", epoch);
            crate::debug_log!("[MLS-FFI] 🔍 Total members: {}", total_members);

            let mut members = Vec::new();
            let mut identity_counts = std::collections::HashMap::new();

            for (index, member) in group.members().enumerate() {
                let credential = member.credential;
                let identity = credential.serialized_content().to_vec();
                let credential_type = format!("{:?}", credential.credential_type());
                let leaf_index = member.index.u32();

                // Track duplicates
                let identity_hex = hex::encode(&identity);
                *identity_counts.entry(identity_hex.clone()).or_insert(0) += 1;

                crate::debug_log!(
                    "[MLS-FFI] 🔍 Member {}: leaf_index={}, identity={} ({} bytes), type={}",
                    index,
                    leaf_index,
                    truncate_str(&identity_hex, 16),
                    identity.len(),
                    credential_type
                );

                members.push(GroupMemberDebugInfo {
                    leaf_index,
                    credential_identity: identity,
                    credential_type,
                });
            }

            // Report duplicates
            crate::debug_log!("[MLS-FFI] 🔍 Unique identities: {}", identity_counts.len());
            for (identity, count) in identity_counts.iter() {
                if *count > 1 {
                    crate::warn_log!(
                        "[MLS-FFI] ⚠️ DUPLICATE: Identity {} appears {} times!",
                        truncate_str(identity, 16),
                        count
                    );
                }
            }

            Ok(GroupDebugInfo {
                group_id: group_id.clone(),
                epoch,
                total_members,
                members,
            })
        })
    }

    /// Export a group's state for persistent storage
    ///
    /// Returns serialized bytes that can be stored in the keychain
    /// and later restored with import_group_state.
    ///
    /// - Parameters:
    ///   - group_id: Group identifier to export
    /// - Returns: Serialized group state bytes
    /// - Throws: MLSError if group not found or serialization fails
    pub fn export_group_state(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        crate::debug_log!("[MLS-FFI] export_group_state: Starting");

        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let state_bytes = inner.export_group_state(&group_id)?;

        crate::debug_log!(
            "[MLS-FFI] export_group_state: Complete, {} bytes",
            state_bytes.len()
        );
        Ok(state_bytes)
    }

    /// Import a group's state from persistent storage
    ///
    /// Restores a previously exported group state. The group will be
    /// available for all MLS operations after import.
    ///
    /// - Parameters:
    ///   - state_bytes: Serialized group state from export_group_state
    /// - Returns: Group ID of the imported group
    /// - Throws: MLSError if deserialization fails
    pub fn import_group_state(&self, state_bytes: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        self.check_suspended()?;
        crate::debug_log!(
            "[MLS-FFI] import_group_state: Starting with {} bytes",
            state_bytes.len()
        );

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let group_id = inner.import_group_state(&state_bytes)?;

        crate::debug_log!(
            "[MLS-FFI] import_group_state: Complete, group ID: {}",
            hex::encode(&group_id)
        );
        Ok(group_id)
    }

    // Note: serialize_storage and deserialize_storage methods removed
    // With SqliteStorageProvider, persistence is automatic - no manual save/load needed
    // For per-DID isolation, just create separate contexts with different storage paths

    /// Get the number of key package bundles currently cached
    ///
    /// This provides a direct count of key package bundles available for
    /// processing Welcome messages. A count of 0 indicates that Welcome
    /// messages cannot be processed and bundles need to be created.
    ///
    /// - Returns: Number of cached key package bundles
    /// - Throws: MLSError if context is not initialized
    pub fn get_key_package_bundle_count(&self) -> Result<u64, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let count = inner.key_package_bundles().len() as u64;
        crate::debug_log!(
            "[MLS-FFI] get_key_package_bundle_count: {} bundles in cache",
            count
        );

        Ok(count)
    }

    /// 🔍 DEBUG: List all key package hashes from manifest storage
    ///
    /// Returns hex-encoded hash references for all key packages stored in the manifest.
    /// This is useful for diagnosing NoMatchingKeyPackage errors by comparing with
    /// the hash used in a Welcome message.
    ///
    /// - Returns: Array of hex-encoded hash references
    /// - Throws: MLSError if context is not initialized
    pub fn debug_list_key_package_hashes(&self) -> Result<Vec<String>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let hashes: Vec<String> = inner
            .key_package_bundles()
            .keys()
            .map(hex::encode)
            .collect();

        crate::info_log!(
            "[MLS-FFI] 🔍 debug_list_key_package_hashes: Found {} hashes in manifest storage",
            hashes.len()
        );
        for (i, hash) in hashes.iter().enumerate().take(10) {
            crate::debug_log!("[MLS-FFI]   [{}] {}", i, hash);
        }
        if hashes.len() > 10 {
            crate::debug_log!("[MLS-FFI]   ... and {} more", hashes.len() - 10);
        }

        Ok(hashes)
    }

    /// 🔍 DEBUG: Check if a specific key package hash exists in local manifest storage
    ///
    /// This checks the manifest storage (KeyPackageBundle cache) which is the source of truth
    /// for which key packages this device can use to process Welcome messages.
    ///
    /// NOTE: This only checks the manifest, not OpenMLS internal storage. The manifest
    /// is what we control and what should contain all bundles we've created.
    ///
    /// - Parameters:
    ///   - hash_hex: Hex-encoded hash reference to search for (raw bytes, not TLS-encoded)
    /// - Returns: true if found in manifest, false otherwise
    /// - Throws: MLSError if context is not initialized or hex is invalid
    pub fn debug_check_key_package_hash(&self, hash_hex: String) -> Result<bool, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let hash_bytes =
            hex::decode(&hash_hex).map_err(|_| MLSError::invalid_input("Invalid hex string"))?;

        // Check manifest storage (our source of truth for key package bundles)
        let in_manifest = inner.key_package_bundles().contains_key(&hash_bytes);

        crate::info_log!(
            "[MLS-FFI] 🔍 debug_check_key_package_hash: {} -> in_manifest: {}",
            &hash_hex[..32.min(hash_hex.len())],
            in_manifest
        );

        Ok(in_manifest)
    }

    /// Delete consumed key package bundles from storage
    ///
    /// Removes specific key package bundles from both in-memory cache and persistent storage.
    /// This is useful for cleaning up bundles that were consumed by the server but remain in local storage.
    ///
    /// - Parameters:
    ///   - hash_refs: Array of hash references (as returned by create_key_package) to delete
    /// - Returns: Number of bundles successfully deleted
    /// - Throws: MLSError if storage operation fails
    pub fn delete_key_package_bundles(&self, hash_refs: Vec<Vec<u8>>) -> Result<u64, MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        crate::info_log!(
            "[MLS-FFI] 🗑️ Deleting {} key package bundles",
            hash_refs.len()
        );

        // 1. Collect (hex_ref, encoded_ref) pairs under immutable borrow
        let bundle_pairs = {
            let bundles = inner.key_package_bundles();
            let mut pairs = Vec::new();
            for hash_ref in &hash_refs {
                if let Some(bundle) = bundles.get(hash_ref) {
                    let typed_ref = bundle
                        .key_package()
                        .hash_ref(inner.provider.crypto())
                        .map_err(|e| {
                            MLSError::Internal(format!("compute key package hash ref: {e:?}"))
                        })?;
                    let encoded_ref = serde_json::to_vec(&typed_ref).map_err(|e| {
                        MLSError::Internal(format!("serialize key package ref: {e:?}"))
                    })?;
                    pairs.push((hex::encode(hash_ref), encoded_ref));
                }
            }
            pairs
        };

        // 2. Delete from both tables in single SQLite transaction
        self.check_suspended()?;
        let persistent_deleted = inner
            .manifest_storage
            .delete_bundle_entries(&bundle_pairs)?;

        // 3. Force database flush after bundle deletion
        self.check_suspended()?;
        inner.flush_database().map_err(|e| {
            crate::error_log!(
                "[MLS-FFI] ⚠️ WARNING: Failed to flush database after bundle deletion: {:?}",
                e
            );
            e
        })?;
        crate::debug_log!("[MLS-FFI] ✅ Database flushed after bundle deletion");

        // 4. Delete from in-memory cache only after persistent deletion succeeds
        let mut deleted_count = 0u64;
        let bundles = inner.key_package_bundles_mut();
        for hash_ref in &hash_refs {
            if bundles.remove(hash_ref).is_some() {
                deleted_count += 1;
                crate::debug_log!("[MLS-FFI]   ✅ Deleted bundle: {}", hex::encode(hash_ref));
            } else {
                crate::debug_log!(
                    "[MLS-FFI]   ⚠️  Bundle not found in memory: {}",
                    hex::encode(hash_ref)
                );
            }
        }

        crate::info_log!(
            "[MLS-FFI] 📊 In-memory deletion: {} bundles removed, {} remain",
            deleted_count,
            bundles.len()
        );

        crate::info_log!(
            "[MLS-FFI] 💾 Persistent storage: {} bundles removed, {} remain",
            persistent_deleted,
            inner.manifest_storage.count_bundles()
        );

        crate::info_log!(
            "[MLS-FFI] ✅ Successfully deleted {} total bundles",
            deleted_count
        );

        Ok(deleted_count)
    }

    /// Force flush all pending database writes to disk
    ///
    /// This executes a SQLite WAL checkpoint to ensure all pending writes are
    /// durably persisted to the main database file. Call this after batch operations
    /// like creating multiple key packages to ensure they survive app restart.
    ///
    /// - Returns: Nothing on success
    /// - Throws: MLSError if flush fails
    pub fn flush_storage(&self) -> Result<(), MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        crate::info_log!("[MLS-FFI] 💾 Manual storage flush requested");
        inner.flush_database().map_err(|e| {
            crate::error_log!("[MLS-FFI] ❌ Failed to flush storage: {:?}", e);
            e
        })?;
        crate::info_log!("[MLS-FFI] ✅ Storage flushed successfully");
        Ok(())
    }

    /// Set the global MLS logger to receive Rust logs in Swift
    ///
    /// This allows forwarding internal MLS logs to OSLog or other Swift logging systems.
    /// The logger instance will be used for all subsequent MLS operations.
    ///
    /// - Parameters:
    ///   - logger: Logger implementation conforming to MLSLogger protocol
    pub fn set_logger(&self, logger: Box<dyn MLSLogger>) {
        crate::logging::set_logger(logger);
    }

    /// Compute the hash reference for a serialized KeyPackage
    ///
    /// Accepts either an MlsMessage-wrapped KeyPackage or raw KeyPackage bytes.
    /// This is useful when you need to compute a hash from KeyPackage bytes received from the server.
    ///
    /// - Parameters:
    ///   - key_package_bytes: Serialized KeyPackage data
    /// - Returns: Hash reference bytes
    /// - Throws: MLSError if deserialization or hashing fails
    pub fn compute_key_package_hash(
        &self,
        key_package_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        use openmls::prelude::*;

        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let crypto = inner.provider_crypto();
        let kp_in = deserialize_exact_key_package_in(&key_package_bytes)?;
        let kp = kp_in
            .validate(crypto, ProtocolVersion::default())
            .map_err(|_| MLSError::InvalidKeyPackage)?;
        Ok(kp
            .hash_ref(crypto)
            .map_err(|_| MLSError::OpenMLSError)?
            .as_slice()
            .to_vec())
    }

    /// Sign arbitrary bytes using the persistent MLS signer for an identity.
    ///
    /// This is used for declaration device proof-of-possession. The signature
    /// key is the same key used in MLS credentials/key packages for `identity`.
    pub fn sign_with_identity_key(
        &self,
        identity: String,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let signer = inner
            .get_signer_for_identity(&identity)
            .ok_or_else(|| MLSError::invalid_input("No signer registered for identity"))?;

        signer.sign(&payload).map_err(|_| MLSError::OpenMLSError)
    }

    /// 🔒 FIX #2: Force database synchronization
    ///
    /// Forces a full WAL checkpoint to ensure all MLS state is durably persisted.
    /// Call this after critical state transitions (Welcome processing, Commit merge)
    /// to prevent SecretReuseError from incomplete persistence.
    ///
    /// - Returns: Ok(()) on success
    /// - Throws: MLSError if flush fails
    pub fn sync_database(&self) -> Result<(), MLSError> {
        self.check_suspended()?;
        crate::info_log!("[MLS-FFI] sync_database: Forcing WAL checkpoint for durability");

        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        inner.flush_database().map_err(|e| {
            crate::error_log!("[MLS-FFI] sync_database: Failed to flush database: {:?}", e);
            e
        })?;

        crate::info_log!("[MLS-FFI] sync_database: Complete - all state durably persisted");
        Ok(())
    }

    /// 🔒 FIX #3: Validate GroupInfo format before upload
    ///
    /// Verifies that a GroupInfo blob can be successfully deserialized.
    /// Call this before uploading to server to catch corruption early.
    ///
    /// The GroupInfo is serialized as an MlsMessageOut wrapper containing the actual
    /// VerifiableGroupInfo. This function handles both the wrapped and unwrapped formats.
    ///
    /// - Parameters:
    ///   - group_info_bytes: The serialized GroupInfo (MlsMessageOut wrapper)
    /// - Returns: true if valid, false otherwise (with error logging)
    pub fn validate_group_info_format(&self, group_info_bytes: Vec<u8>) -> bool {
        crate::debug_log!(
            "[MLS-FFI] validate_group_info_format: Checking {} bytes",
            group_info_bytes.len()
        );

        // Basic size check
        if group_info_bytes.len() < 100 {
            crate::error_log!(
                "[MLS-FFI] validate_group_info_format: FAILED - Too small ({} bytes, minimum 100)",
                group_info_bytes.len()
            );
            return false;
        }

        // Check for base64 encoding issues (should be binary, not ASCII text)
        let is_ascii_only = group_info_bytes
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) || b == 0x0A || b == 0x0D);
        if is_ascii_only && group_info_bytes.len() > 50 {
            crate::error_log!("[MLS-FFI] validate_group_info_format: FAILED - Appears to be base64-encoded text, not binary MLS data");
            return false;
        }

        // GroupInfo is serialized as MlsMessageOut (wrapper format)
        // Try to deserialize as MlsMessageIn first (the input counterpart)
        match MlsMessageIn::tls_deserialize(&mut &*group_info_bytes) {
            Ok(mls_msg) => {
                // Verify it's actually a GroupInfo message
                match mls_msg.extract() {
                    MlsMessageBodyIn::GroupInfo(_) => {
                        crate::info_log!("[MLS-FFI] validate_group_info_format: SUCCESS - GroupInfo is valid (MlsMessage wrapper)");
                        true
                    }
                    _ => {
                        crate::error_log!("[MLS-FFI] validate_group_info_format: FAILED - MlsMessage is not GroupInfo type");
                        false
                    }
                }
            }
            Err(e) => {
                // Fallback: try raw VerifiableGroupInfo deserialization (older format)
                crate::debug_log!("[MLS-FFI] validate_group_info_format: MlsMessage wrapper failed, trying raw format...");
                match VerifiableGroupInfo::tls_deserialize(&mut &*group_info_bytes) {
                    Ok(_) => {
                        crate::info_log!("[MLS-FFI] validate_group_info_format: SUCCESS - GroupInfo is valid (raw format)");
                        true
                    }
                    Err(e2) => {
                        crate::error_log!(
                            "[MLS-FFI] validate_group_info_format: FAILED - Deserialization error"
                        );
                        crate::error_log!("[MLS-FFI]   MlsMessage wrapper error: {:?}", e);
                        crate::error_log!("[MLS-FFI]   Raw GroupInfo error: {:?}", e2);
                        false
                    }
                }
            }
        }
    }

    /// 🔍 DIAGNOSTIC: Get detailed debug state for a group
    ///
    /// Returns diagnostic information about a group's current state including:
    /// - Current epoch
    /// - Member count
    /// - Storage verification status
    ///
    /// This is useful for diagnosing SecretReuseError issues after app restart.
    ///
    /// - Parameters:
    ///   - group_id: Group identifier
    /// - Returns: JSON string with debug information
    /// - Throws: MLSError if group not found
    pub fn get_group_debug_state(&self, group_id: Vec<u8>) -> Result<String, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;

        let gid = GroupId::from_slice(&group_id);

        inner.with_group_ref(&gid, |group, provider| {
            let mut debug_info = HashMap::new();

            // Basic state
            debug_info.insert("group_id".to_string(), hex::encode(&group_id));
            debug_info.insert("epoch".to_string(), group.epoch().as_u64().to_string());
            debug_info.insert(
                "member_count".to_string(),
                group.members().count().to_string(),
            );

            // Verify storage round-trip
            match MlsGroup::load(provider.storage(), &gid) {
                Ok(Some(loaded)) => {
                    debug_info.insert("storage_accessible".to_string(), "true".to_string());
                    debug_info.insert(
                        "storage_epoch".to_string(),
                        loaded.epoch().as_u64().to_string(),
                    );
                    debug_info.insert(
                        "storage_member_count".to_string(),
                        loaded.members().count().to_string(),
                    );

                    let epoch_match = loaded.epoch() == group.epoch();
                    debug_info.insert("epoch_matches_storage".to_string(), epoch_match.to_string());
                }
                Ok(None) => {
                    debug_info.insert("storage_accessible".to_string(), "false".to_string());
                    debug_info.insert(
                        "error".to_string(),
                        "Group not found in storage".to_string(),
                    );
                }
                Err(e) => {
                    debug_info.insert("storage_accessible".to_string(), "error".to_string());
                    debug_info.insert("error".to_string(), format!("{:?}", e));
                }
            }

            // Serialize as JSON
            Ok(serde_json::to_string_pretty(&debug_info)
                .unwrap_or_else(|_| "Failed to serialize debug info".to_string()))
        })
    }
}

impl MLSContext {
    /// Move an authenticated standalone proposal from the short-lived
    /// authorization staging area into OpenMLS's durable proposal store.
    ///
    /// The handle is retained until the storage checkpoint succeeds. If the
    /// OpenMLS write succeeds but the checkpoint fails, a retry observes the
    /// exact proposal already queued, retries durability, and only then
    /// consumes the handle.
    fn accept_incoming_proposal(
        &self,
        group_id: Vec<u8>,
        proposal_ref: Vec<u8>,
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        let parsed_ref =
            openmls::prelude::hash_ref::ProposalRef::tls_deserialize_exact_bytes(&proposal_ref)
                .map_err(|_| MLSError::InvalidProposalRef)?;
        let key = (group_id.clone(), proposal_ref.clone());
        let _storage_operation = self.begin_storage_operation("accept_incoming_proposal");

        // Keep one lock order everywhere: OpenMLS context first, short-lived
        // proposal staging second. Decrypt paths use the same order.
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let mut pending = self.pending_incoming_proposals.lock().map_err(|_| {
            crate::error_log!(
                "[MLS-FFI] accept_incoming_proposal: pending proposal mutex poisoned"
            );
            MLSError::ContextNotInitialized
        })?;
        let staged = pending.get(&key).cloned();
        let gid = GroupId::from_slice(&group_id);

        let already_queued = inner.with_group_ref(&gid, |group, _provider| {
            Ok(group
                .pending_proposals()
                .any(|proposal| proposal.proposal_reference_ref() == &parsed_ref))
        })?;

        match staged {
            Some(proposal) => {
                if proposal.proposal_reference_ref() != &parsed_ref {
                    return Err(MLSError::Internal(
                        "staged proposal key does not match its authenticated reference"
                            .to_string(),
                    ));
                }
                if !already_queued {
                    inner.with_group(&gid, |group, provider, _signer| {
                        group
                            .store_pending_proposal(provider.storage(), proposal)
                            .map_err(|error| {
                                crate::error_log!(
                                    "[MLS-FFI] Failed to store authorized incoming proposal: {:?}",
                                    error
                                );
                                MLSError::StorageFailed
                            })
                    })?;
                }
            }
            None if !already_queued => {
                return Err(MLSError::InvalidProposalRef);
            }
            None => {
                // Idempotent retry after a prior acceptance completed and its
                // staging handle was already consumed.
            }
        }

        inner.flush_database()?;
        inner.maybe_truncate_checkpoint();
        pending.remove(&key);
        Ok(())
    }

    /// Drop a proposal that has not passed application-level sender
    /// authorization. Since staged proposals are not yet visible to OpenMLS,
    /// discarding is an in-memory operation and cannot race with auto-commit.
    fn discard_incoming_proposal(
        &self,
        group_id: Vec<u8>,
        proposal_ref: Vec<u8>,
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        // Reject malformed/crafted handles even though the map lookup itself
        // is byte-exact.
        openmls::prelude::hash_ref::ProposalRef::tls_deserialize_exact_bytes(&proposal_ref)
            .map_err(|_| MLSError::InvalidProposalRef)?;
        let mut pending = self.pending_incoming_proposals.lock().map_err(|_| {
            crate::error_log!(
                "[MLS-FFI] discard_incoming_proposal: pending proposal mutex poisoned"
            );
            MLSError::ContextNotInitialized
        })?;
        pending.remove(&(group_id, proposal_ref));
        Ok(())
    }

    fn begin_storage_operation(&self, label: &str) -> StorageOperationGuard {
        self.storage_registry.begin_operation(label)
    }

    #[doc(hidden)]
    pub fn debug_hold_storage_lock_for_test(
        &self,
        started: Arc<AtomicBool>,
        duration: std::time::Duration,
    ) -> Result<(), MLSError> {
        self.storage_registry
            .busy_contexts
            .fetch_add(1, Ordering::AcqRel);
        self.storage_registry
            .set_last_operation("debug_hold_storage_lock_for_test");
        started.store(true, Ordering::Release);
        std::thread::sleep(duration);
        self.storage_registry
            .busy_contexts
            .fetch_sub(1, Ordering::AcqRel);
        Ok(())
    }
}

// Non-exported (in-process only) methods. Deliberately OUTSIDE the
// `#[uniffi::export]` impl block so UniFFI never sees them.
impl MLSContext {
    #[cfg(any(feature = "test-utils", feature = "e2e-aad"))]
    pub fn self_update_with_aad_for_test(
        &self,
        group_id: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<AddMembersResult, MLSError> {
        self.set_group_aad_for_test(&group_id, aad)?;
        let result = self.self_update(group_id.clone());
        self.set_group_aad_for_test(&group_id, Vec::new())?;
        result
    }

    /// Canonical application encryption used by every shipping orchestrator.
    /// This Rust provider method is deliberately outside the UniFFI export.
    pub fn encrypt_message_with_aad(
        &self,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
        aad: Vec<u8>,
        expected_epoch: u64,
    ) -> Result<EncryptResult, MLSError> {
        self.check_suspended()?;
        if aad.is_empty() || aad.len() > 16 * 1024 {
            return Err(MLSError::invalid_input(
                "Invalid canonical application AAD length",
            ));
        }
        let _operation = self.begin_storage_operation("encrypt_message_with_aad");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        let ciphertext = inner.with_group(&gid, |group, provider, signer| {
            if group.epoch().as_u64() != expected_epoch {
                return Err(MLSError::invalid_input(
                    "Canonical application epoch changed before encryption",
                ));
            }
            group.set_aad(aad);
            let result = group
                .create_message(provider, signer, &plaintext)
                .map_err(|_| MLSError::EncryptionFailed)
                .and_then(|message| {
                    message
                        .tls_serialize_detached()
                        .map_err(|_| MLSError::SerializationError)
                });
            group.set_aad(Vec::new());
            result
        })?;
        let padded_size =
            u32::try_from(ciphertext.len()).map_err(|_| MLSError::SerializationError)?;
        Ok(EncryptResult {
            ciphertext,
            padded_size,
        })
    }

    /// [`MlsCryptoContext::reserve_application_send`] on this context's account database: the
    /// cached group encrypts through a provider bound to the write transaction that journals the
    /// candidate `sendCounter` and send, so both commit or neither does. The accepted-counter
    /// watermark advances only after a verified response or own echo. A rolled-back write fires
    /// the cache-eviction hook, and the group reloads from storage before any ratchet reuse.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_application_send(
        &self,
        group_id: Vec<u8>,
        expected_epoch: u64,
        conversation_id: &str,
        message_id: &str,
        plaintext: Vec<u8>,
        aad: Vec<u8>,
        complete: &dyn Fn(u64, &[u8]) -> Result<ReservedApplicationSend, MLSError>,
    ) -> Result<ReservedApplicationSend, MLSError> {
        self.check_suspended()?;
        if aad.is_empty() || aad.len() > 16 * 1024 {
            return Err(MLSError::invalid_input(
                "Invalid canonical application AAD length",
            ));
        }
        let _operation = self.begin_storage_operation("reserve_application_send");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let db = Arc::clone(inner.account_db());
        let existing = |tx: &crate::storage::SqlReadTx<'_>| {
            let Some(raw) = tx.get_message_pending_op(
                ORCHESTRATOR_APPLICATION_SEND_OP,
                conversation_id,
                message_id,
            )?
            else {
                return Ok(None);
            };
            let reserved: ReservedApplicationSend =
                serde_json::from_str(&raw).map_err(|_| MLSError::SerializationError)?;
            if reserved.conversation_id != conversation_id || reserved.message_id != message_id {
                return Err(MLSError::invalid_input("reserved send identity mismatch"));
            }
            Ok(Some(reserved))
        };
        if let Some(reserved) = db.read_tx(existing)? {
            return Ok(reserved);
        }
        let gid = GroupId::from_slice(&group_id);
        inner.with_group(&gid, |group, _, signer| {
            if group.epoch().as_u64() != expected_epoch {
                return Err(MLSError::invalid_input(
                    "Canonical application epoch changed before encryption",
                ));
            }
            db.write_tx(|tx| {
                if let Some(reserved) = existing(tx)? {
                    return Ok(reserved);
                }
                let counter_key = crate::client::chat_wire::send_counter_key(conversation_id);
                let send_counter = crate::client::chat_wire::next_send_counter(
                    tx.get_account_meta(&counter_key)?.as_deref(),
                )?;
                let provider = tx.openmls_provider();
                group.set_aad(aad);
                let message = group
                    .create_message(&provider, signer, &plaintext)
                    .map_err(|_| MLSError::EncryptionFailed);
                group.set_aad(Vec::new());
                let ciphertext = message?
                    .tls_serialize_detached()
                    .map_err(|_| MLSError::SerializationError)?;
                let reserved = complete(send_counter, &ciphertext)?;
                if reserved.conversation_id != conversation_id || reserved.message_id != message_id
                {
                    return Err(MLSError::invalid_input("reserved send identity mismatch"));
                }
                let now_ms = chrono::Utc::now().timestamp_millis();
                tx.put_pending_op(
                    ORCHESTRATOR_APPLICATION_SEND_OP,
                    message_id,
                    &serde_json::to_string(&reserved).map_err(|_| MLSError::SerializationError)?,
                    now_ms,
                )?;
                Ok(reserved)
            })
        })
    }

    /// [`MlsCryptoContext::discard_application_send`].
    pub fn discard_application_send(
        &self,
        message_id: &str,
        stale_send: bool,
    ) -> Result<(), MLSError> {
        self.discard_application_send_scoped(None, message_id, stale_send)
    }

    fn discard_application_send_scoped(
        &self,
        conversation_id: Option<&str>,
        message_id: &str,
        stale_send: bool,
    ) -> Result<(), MLSError> {
        self.account_db()?.write_tx(|tx| {
            let stored_cid;
            let cid = match conversation_id {
                Some(cid) => cid,
                None => {
                    let (count, candidate): (i64, Option<String>) = tx.conn().query_row(
                        "SELECT count(*), min(message_conversation) FROM pending_ops WHERE op_kind = ?1 AND op_key = ?2",
                        [ORCHESTRATOR_APPLICATION_SEND_OP, message_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    ).map_err(|e| MLSError::Internal(format!("resolve send reservation: {e}")))?;
                    if count > 1 {
                        return Err(MLSError::invalid_input("send reservation requires conversation ID"));
                    }
                    let Some(cid) = candidate else { return Ok(()) };
                    stored_cid = cid;
                    &stored_cid
                }
            };
            if stale_send {
                if let Some(raw) = tx.get_message_pending_op(ORCHESTRATOR_APPLICATION_SEND_OP, cid, message_id)? {
                    let reserved: ReservedApplicationSend =
                        serde_json::from_str(&raw).map_err(|_| MLSError::SerializationError)?;
                    let send_counter = reserved.body["sendCounter"]
                        .as_u64()
                        .ok_or(MLSError::SerializationError)?;
                    let counter_key = crate::client::chat_wire::send_counter_key(cid);
                    let confirmed = crate::client::chat_wire::confirmed_send_counter(
                        tx.get_account_meta(&counter_key)?.as_deref(),
                        send_counter,
                    )?;
                    tx.put_account_meta(
                        &counter_key,
                        &confirmed.to_string(),
                        chrono::Utc::now().timestamp_millis(),
                    )?;
                }
            }
            tx.delete_message_pending_op(ORCHESTRATOR_APPLICATION_SEND_OP, cid, message_id)
                .map(drop)
        })
    }

    /// [`MlsCryptoContext::spend_application_send`].
    pub fn spend_application_send(
        &self,
        message_id: &str,
        proof: &OwnEchoProof,
    ) -> Result<(), MLSError> {
        let (key_hex, payload_json) = crate::mls_context::own_echo_proof_row(proof)?;
        self.account_db()?.write_tx(|tx| {
            if let Some(raw) = tx.get_message_pending_op(
                ORCHESTRATOR_APPLICATION_SEND_OP,
                &proof.conversation_id,
                message_id,
            )? {
                let reserved: ReservedApplicationSend =
                    serde_json::from_str(&raw).map_err(|_| MLSError::SerializationError)?;
                if reserved.message_id != message_id
                    || reserved.ciphertext_sha256 != proof.ciphertext_sha256
                {
                    return Err(MLSError::invalid_input(
                        "send proof does not match reservation",
                    ));
                }
                let send_counter = reserved.body["sendCounter"]
                    .as_u64()
                    .ok_or(MLSError::SerializationError)?;
                let counter_key =
                    crate::client::chat_wire::send_counter_key(&reserved.conversation_id);
                let confirmed = crate::client::chat_wire::confirmed_send_counter(
                    tx.get_account_meta(&counter_key)?.as_deref(),
                    send_counter,
                )?;
                tx.put_account_meta(
                    &counter_key,
                    &confirmed.to_string(),
                    chrono::Utc::now().timestamp_millis(),
                )?;
            }
            tx.put_pending_op(
                "own_echo_proof",
                &key_hex,
                &payload_json,
                chrono::Utc::now().timestamp_millis(),
            )?;
            tx.delete_message_pending_op(
                ORCHESTRATOR_APPLICATION_SEND_OP,
                &proof.conversation_id,
                message_id,
            )
            .map(drop)
        })
    }

    /// [`MlsCryptoContext::reserved_application_send`].
    pub fn reserved_application_send(
        &self,
        conversation_id: &str,
        ciphertext_sha256: &[u8; 32],
    ) -> Result<Option<ReservedApplicationSend>, MLSError> {
        self.account_db()?.read_tx(|tx| {
            let mut stmt = tx
                .conn()
                .prepare("SELECT payload_json FROM pending_ops WHERE op_kind = ?1")
                .map_err(|e| MLSError::Internal(format!("reserved sends.prepare: {e}")))?;
            let rows = stmt
                .query_map([ORCHESTRATOR_APPLICATION_SEND_OP], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|e| MLSError::Internal(format!("reserved sends.query: {e}")))?;
            for row in rows {
                let raw = row.map_err(|e| MLSError::Internal(format!("reserved send: {e}")))?;
                let reserved: ReservedApplicationSend =
                    serde_json::from_str(&raw).map_err(|_| MLSError::SerializationError)?;
                if reserved.conversation_id == conversation_id
                    && &reserved.ciphertext_sha256 == ciphertext_sha256
                {
                    return Ok(Some(reserved));
                }
            }
            Ok(None)
        })
    }

    #[cfg(any(feature = "test-utils", feature = "e2e-aad"))]
    pub fn encrypt_message_with_aad_for_test(
        &self,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<EncryptResult, MLSError> {
        self.check_suspended()?;
        let _storage_operation = self.begin_storage_operation("encrypt_message_with_aad_for_test");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        let ciphertext = inner.with_group(&gid, |group, provider, signer| {
            group.set_aad(aad);
            let result = group
                .create_message(provider, signer, &plaintext)
                .map_err(|_| MLSError::EncryptionFailed)
                .and_then(|message| {
                    message
                        .tls_serialize_detached()
                        .map_err(|_| MLSError::SerializationError)
                });
            group.set_aad(Vec::new());
            result
        })?;
        let (ciphertext, padded_size) = pad_ciphertext(&ciphertext);
        Ok(EncryptResult {
            ciphertext,
            padded_size,
        })
    }

    #[cfg(any(feature = "test-utils", feature = "e2e-aad"))]
    fn set_group_aad_for_test(&self, group_id: &[u8], aad: Vec<u8>) -> Result<(), MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(group_id);
        inner.with_group(&gid, |group, _, _| {
            group.set_aad(aad);
            Ok(())
        })
    }

    /// Look up the persistent identity signer, creating + registering one if
    /// absent. Must be called with the inner lock held.
    fn resolve_or_create_signer(
        inner: &mut MLSContextInner,
        identity: &str,
    ) -> Result<SignatureKeyPair, MLSError> {
        // Use persistent identity keypair instead of generating new one each time
        crate::debug_log!(
            "[CREATE-KEY-PACKAGE] Looking for signer for identity: {}",
            identity
        );
        match inner.get_signer_for_identity(identity) {
            Some(existing_signer) => {
                crate::debug_log!(
                    "[CREATE-KEY-PACKAGE] Reusing existing signer, PK: {}",
                    hex::encode(existing_signer.public())
                );
                Ok(existing_signer)
            }
            None => {
                // No existing signer - create a new persistent one
                crate::info_log!(
                    "[CREATE-KEY-PACKAGE] Creating NEW signer for identity: {}",
                    identity
                );
                let new_keys = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(|e| {
                    MLSError::OpenMLS(format!("Failed to create SignatureKeyPair: {:?}", e))
                })?;

                let signer_public_key = new_keys.public().to_vec();
                crate::debug_log!(
                    "[CREATE-KEY-PACKAGE]   New signer PK: {}",
                    hex::encode(&signer_public_key)
                );

                // Store in OpenMLS storage
                crate::debug_log!("[CREATE-KEY-PACKAGE]   Calling new_keys.store()...");
                new_keys.store(inner.provider.storage()).map_err(|e| {
                    MLSError::OpenMLS(format!("Failed to store SignatureKeyPair: {:?}", e))
                })?;
                crate::debug_log!("[CREATE-KEY-PACKAGE]   store() completed without error");

                // Verify the signer can be loaded back immediately
                match SignatureKeyPair::read(
                    inner.provider.storage(),
                    &signer_public_key,
                    SignatureScheme::ED25519,
                ) {
                    Some(_) => {
                        crate::debug_log!("[CREATE-KEY-PACKAGE]   VERIFIED: Signer can be loaded back from storage");
                    }
                    None => {
                        crate::error_log!("[CREATE-KEY-PACKAGE]   CRITICAL: Signer NOT found in storage immediately after store()!");
                    }
                }

                // Register the signer for this identity so it can be found later
                inner.register_signer(identity, signer_public_key.clone())?;
                crate::debug_log!("[CREATE-KEY-PACKAGE]   Registered signer mapping");

                Ok(new_keys)
            }
        }
    }

    /// Build ONE key package and stage it: caches the bundle in memory and
    /// returns the FFI result plus the (hex hash_ref, base64 bundle JSON)
    /// persistence row for the caller's batched insert. Must be called with
    /// the inner lock held. Does not write bundle rows or checkpoint — the
    /// caller persists the whole batch in one pass (note: OpenMLS itself
    /// stores the private key during `.build()`).
    /// Rust-only helper to create a KeyPackage optionally carrying a `0xFF02`
    /// `partridge_epoch_floor` LeafNode extension (`Workstream D §1a`).
    pub fn create_key_package_with_partridge_ext(
        &self,
        identity_bytes: Vec<u8>,
        partridge_ext: Option<&crate::client::PartridgeEpochFloorExt>,
    ) -> Result<KeyPackageResult, MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let identity = String::from_utf8(identity_bytes)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8"))?;
        let signature_keys = Self::resolve_or_create_signer(inner, &identity)?;
        let (result, row) = Self::build_key_package_locked_with_partridge_ext(
            inner,
            &identity,
            &signature_keys,
            false,
            partridge_ext,
        )?;
        inner.manifest_storage.insert_bundles(&[row])?;
        let _ = inner.flush_database();
        Ok(result)
    }

    fn build_key_package_locked(
        inner: &mut MLSContextInner,
        identity: &str,
        signature_keys: &SignatureKeyPair,
        last_resort: bool,
    ) -> Result<(KeyPackageResult, (String, String)), MLSError> {
        Self::build_key_package_locked_with_partridge_ext(
            inner,
            identity,
            signature_keys,
            last_resort,
            None,
        )
    }

    fn build_key_package_locked_with_partridge_ext(
        inner: &mut MLSContextInner,
        identity: &str,
        signature_keys: &SignatureKeyPair,
        last_resort: bool,
        partridge_ext: Option<&crate::client::PartridgeEpochFloorExt>,
    ) -> Result<(KeyPackageResult, (String, String)), MLSError> {
        let credential = Credential::new(CredentialType::Basic, identity.as_bytes().to_vec());

        let ciphersuite = crate::CLEAN_CHAT_CIPHERSUITE;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let lifetime =
            openmls::prelude::Lifetime::init(now.saturating_sub(60), now + 29 * 24 * 60 * 60);
        #[cfg(feature = "test-utils")]
        let mut extension_caps = vec![
            openmls::prelude::ExtensionType::RatchetTree,
            openmls::prelude::ExtensionType::AppDataDictionary,
        ];
        #[cfg(not(feature = "test-utils"))]
        let mut extension_caps = vec![];
        if last_resort {
            extension_caps.push(openmls::prelude::ExtensionType::LastResort);
        }
        if partridge_ext.is_some() {
            extension_caps.push(crate::client::partridge_epoch_floor_extension_type());
        }

        #[cfg(feature = "test-utils")]
        let proposals: &[openmls::prelude::ProposalType] =
            &[openmls::prelude::ProposalType::AppDataUpdate];
        #[cfg(not(feature = "test-utils"))]
        let proposals: &[openmls::prelude::ProposalType] = &[];

        let capabilities = Capabilities::new(
            Some(&[openmls::prelude::ProtocolVersion::Mls10]),
            Some(&[ciphersuite]),
            Some(&extension_caps),
            Some(proposals),
            Some(&[CredentialType::Basic]),
        );
        let mut builder = KeyPackage::builder()
            .key_package_lifetime(lifetime)
            .leaf_node_capabilities(capabilities);
        if let Some(ext) = partridge_ext {
            builder = builder.leaf_node_extensions(crate::client::partridge_leaf_extensions(ext)?);
        }
        if last_resort {
            builder = builder.mark_as_last_resort();
        }
        let key_package_bundle = builder
            .build(
                ciphersuite,
                &inner.provider,
                signature_keys,
                CredentialWithKey {
                    credential,
                    signature_key: signature_keys.public().into(),
                },
            )
            .map_err(|e| MLSError::OpenMLS(format!("Failed to build KeyPackage: {:?}", e)))?;

        // Serialize key package wrapped in MlsMessage framing (canonical wire format)
        let key_package = key_package_bundle.key_package().clone();
        let key_package_msg = openmls::prelude::MlsMessageOut::from(key_package.clone());
        let key_package_data = key_package_msg
            .tls_serialize_detached()
            .map_err(|_| MLSError::SerializationError)?;
        // Get hash reference (keep both typed and bytes versions)
        let hash_ref_typed = key_package.hash_ref(inner.provider_crypto()).map_err(|e| {
            MLSError::OpenMLS(format!("Failed to compute KeyPackage hash_ref: {:?}", e))
        })?;
        let hash_ref = hash_ref_typed.as_slice().to_vec();

        // CRITICAL FIX: Store the bundle in the cache for serialization and Welcome message processing
        // This ensures the private key material is available when processing Welcome messages
        crate::info_log!(
            "[MLS-WELCOME-DEBUG] 📦 Key package CREATED: hash_ref = {}",
            hex::encode(&hash_ref)
        );
        inner
            .key_package_bundles_mut()
            .insert(hash_ref.clone(), key_package_bundle.clone());
        crate::debug_log!(
            "[MLS-FFI] Bundle cached successfully, cache now has {} bundles",
            inner.key_package_bundles_mut().len()
        );

        // 🔥 PERSISTENCE FIX: Serialize the bundle using serde_json for storage.
        // We can't use OpenMLS's write_key_package() because it causes UNIQUE constraint violations
        // (OpenMLS already persists the private key during .build(), but not the full bundle)
        let bundle_json = serde_json::to_vec(&key_package_bundle).map_err(|e| {
            crate::error_log!("[MLS-FFI] ❌ Failed to serialize bundle: {:?}", e);
            MLSError::SerializationError
        })?;

        let hex_ref = hex::encode(&hash_ref);
        let bundle_b64 = base64::engine::general_purpose::STANDARD.encode(&bundle_json);

        Ok((
            KeyPackageResult {
                key_package_data,
                hash_ref,
                signature_public_key: signature_keys.public().to_vec(),
            },
            (hex_ref, bundle_b64),
        ))
    }

    /// Class-preserving decrypt (N38).
    ///
    /// Identical to the FFI-exported [`MLSContext::decrypt_message`] except
    /// that OpenMLS process failures keep the typed [`MLSError`] classes
    /// produced by `map_process_message_error` (`InvalidCommit`,
    /// `WireFormatPolicyViolation`, `TlsCodec`, and `OpenMLS` strings that
    /// preserve `WrongEpoch`). Used by the `MlsCryptoContext` trait impl so
    /// the orchestrator's WrongEpoch silent-skip arm and Layer-3 peer-bad
    /// quarantine classifier (`messaging.rs`) are reachable with REAL crypto
    /// errors. Platform FFI callers must go through `decrypt_message`, which
    /// re-flattens these classes to `DecryptionFailed`.
    pub(crate) fn decrypt_message_classified(
        &self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<MlsDecryptOutcome, MLSError> {
        self.check_suspended()?;
        validate_inbound_mls_message_len(ciphertext.len(), "ciphertext")?;
        let raw_ciphertext_sha256: [u8; 32] = sha2::Sha256::digest(&ciphertext).into();
        let wire_fingerprint = incoming_commit_wire_fingerprint(&ciphertext);
        // 🔍 DIAGNOSTIC: Thread tracking
        let thread_id = std::thread::current().id();
        let timestamp = std::time::SystemTime::now();

        crate::debug_log!(
            "[DECRYPT] 🧵 Thread {:?} starting decrypt_message at {:?}",
            thread_id,
            timestamp
        );
        crate::debug_log!(
            "[DECRYPT] Group ID: {} ({} bytes)",
            hex::encode(&group_id),
            group_id.len()
        );
        crate::debug_log!("[DECRYPT] Ciphertext size: {} bytes", ciphertext.len());

        // 🔍 DIAGNOSTIC: Lock acquisition tracking
        crate::debug_log!(
            "[DECRYPT] 🔒 Thread {:?} attempting to acquire lock",
            thread_id
        );
        let lock_start = std::time::SystemTime::now();

        let _storage_operation = self.begin_storage_operation("decrypt_message");
        let mut guard = self.inner.lock().map_err(|e| {
            crate::error_log!(
                "[DECRYPT] ❌ Thread {:?} failed to acquire lock: {:?}",
                thread_id,
                e
            );
            MLSError::ContextNotInitialized
        })?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;

        let lock_duration = lock_start.elapsed().unwrap_or_default();
        crate::debug_log!(
            "[DECRYPT] ✅ Thread {:?} acquired lock (waited {:?})",
            thread_id,
            lock_duration
        );

        let gid = GroupId::from_slice(&group_id);

        // Capture epoch manager for staged commit auto-merge
        let epoch_manager = inner.epoch_secret_manager().clone();

        // Strip padding envelope before MLS deserialization
        let ciphertext = strip_padding(&ciphertext);

        // Deserialize to peek at message epoch for diagnostics (outside with_group)
        let mls_msg = deserialize_exact_mls_message(&ciphertext).map_err(|e| {
            crate::error_log!("[DECRYPT] ❌ Failed to deserialize MlsMessage: {:?}", e);
            e
        })?;
        crate::debug_log!("[DECRYPT] MlsMessage deserialized (0 bytes remaining)");

        let protocol_msg: ProtocolMessage = mls_msg.try_into().map_err(|e| {
            crate::error_log!("[DECRYPT] ❌ Failed to convert to ProtocolMessage: {:?}", e);
            MLSError::DecryptionFailed
        })?;

        let message_epoch = protocol_msg.epoch().as_u64();

        // 🔍 DIAGNOSTIC: Replay detection check (using per-context storage)
        // Note: We can't extract generation without processing, so we track by epoch only for now
        {
            let group_history = inner
                .processed_messages
                .entry(group_id.clone())
                .or_insert_with(Vec::new);

            // Check if we've seen this exact epoch recently (simple replay detection)
            let recent_epochs: Vec<u64> = group_history.iter().map(|(e, _)| *e).collect();
            // Get current epoch from group for comparison
            let current_epoch = inner
                .groups
                .get(&group_id)
                .map(|gs| gs.group.epoch().as_u64())
                .unwrap_or(0);

            if recent_epochs.contains(&message_epoch) && message_epoch < current_epoch {
                crate::error_log!(
                    "[DECRYPT] 🔴 REPLAY SUSPECTED: Message from epoch {} was already processed!",
                    message_epoch
                );
                crate::error_log!("[DECRYPT]   Current epoch: {}", current_epoch);
                crate::error_log!("[DECRYPT]   Recent processed epochs: {:?}", recent_epochs);
            }

            crate::debug_log!(
                "[DECRYPT] Recently processed epochs for this group: {:?}",
                recent_epochs
            );
        }

        let stage = inner.with_group(&gid, |group, provider, _signer| {
            // 🔍 DIAGNOSTIC: Get current epoch and estimated generation BEFORE processing
            let current_epoch = group.epoch().as_u64();
            crate::info_log!("[DECRYPT] 📊 PRE-PROCESSING STATE:");
            crate::info_log!("[DECRYPT]   Group: {}", hex::encode(&group_id));
            crate::info_log!("[DECRYPT]   Current epoch: {}", current_epoch);
            crate::info_log!("[DECRYPT]   Thread: {:?}", thread_id);

            // 🔍 DIAGNOSTIC: Message metadata
            crate::info_log!("[DECRYPT] 📨 MESSAGE METADATA:");
            crate::info_log!("[DECRYPT]   Message epoch: {}", message_epoch);
            crate::info_log!("[DECRYPT]   Message wire format: {:?}", protocol_msg.wire_format());

            // 🔍 DIAGNOSTIC: Epoch mismatch check
            if message_epoch != current_epoch {
                crate::warn_log!("[DECRYPT] ⚠️ EPOCH MISMATCH DETECTED!");
                crate::warn_log!("[DECRYPT]   Message epoch: {}, Group epoch: {}", message_epoch, current_epoch);
                if message_epoch < current_epoch {
                    crate::warn_log!("[DECRYPT]   Message is from PAST epoch (likely replayed or delayed)");
                } else {
                    crate::warn_log!("[DECRYPT]   Message is from FUTURE epoch (group out of sync)");
                }
            }

            crate::debug_log!("[DECRYPT] 🔄 Calling OpenMLS process_message...");
            let process_start = std::time::SystemTime::now();

            let processed =
                process_protocol_message(group, provider, protocol_msg, "DECRYPT").map_err(|e| {
                    crate::error_log!("[DECRYPT] ❌ OpenMLS process_message FAILED!");
                    crate::error_log!("[DECRYPT]   Error: {:?}", e);
                    crate::error_log!("[DECRYPT]   Message epoch: {}", message_epoch);
                    crate::error_log!("[DECRYPT]   Group epoch: {}", current_epoch);

                    let error_str = format!("{:?}", e);
                    if error_str.contains("SecretReuse") {
                        crate::error_log!("[DECRYPT] 🔴 SECRET REUSE ERROR DETECTED!");
                        crate::error_log!("[DECRYPT]   This indicates either:");
                        crate::error_log!("[DECRYPT]   1. Message replay (same message processed twice)");
                        crate::error_log!("[DECRYPT]   2. Concurrent access (multiple threads racing)");
                        crate::error_log!("[DECRYPT]   3. Storage corruption (secret tree not persisted correctly)");
                    }
                    e
                })?;

            let process_duration = process_start.elapsed().unwrap_or_default();
            crate::debug_log!("[DECRYPT] ✅ OpenMLS process_message succeeded (took {:?})", process_duration);

            // 🔍 DIAGNOSTIC: Post-processing state
            let epoch_after = group.epoch().as_u64();
            crate::info_log!("[DECRYPT] 📊 POST-PROCESSING STATE:");
            crate::info_log!("[DECRYPT]   Epoch after: {}", epoch_after);
            if epoch_after != current_epoch {
                crate::warn_log!("[DECRYPT]   ⚠️ Epoch CHANGED during processing! {} -> {}", current_epoch, epoch_after);
            }

            match processed.content() {
                ProcessedMessageContent::OwnPrivateMessage => {
                    let aad_sha256 = sha2::Sha256::digest(processed.aad()).into();
                    return Ok(ControlFlow::Break(MlsDecryptOutcome::OwnPrivateMessage {
                        epoch: message_epoch,
                        aad_sha256,
                        // Digest of the padded wire ciphertext, captured before
                        // `strip_padding` shadowed `ciphertext`, so it matches the
                        // send-side proof over the exact submitted bytes.
                        ciphertext_sha256: raw_ciphertext_sha256,
                    }));
                }
                ProcessedMessageContent::OwnPendingCommit => {
                    return Ok(ControlFlow::Break(MlsDecryptOutcome::OwnPendingCommit));
                }
                _ => {}
            }

            // Extract sender credential BEFORE consuming the processed message
            let sender_leaf_binding = match processed.sender() {
                Sender::Member(leaf_index) => group
                    .members()
                    .find(|m| m.index == *leaf_index)
                    .map(|m| (m.credential.serialized_content().to_vec(), m.signature_key)),
                _ => None,
            };
            let sender_cred = processed.credential().clone();
            let sender_credential = CredentialData {
                credential_type: format!("{:?}", sender_cred.credential_type()),
                identity: sender_cred.serialized_content().to_vec(),
            };
            crate::debug_log!("[DECRYPT] Sender credential extracted: {} bytes", sender_credential.identity.len());

            match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(app_msg) => {
                    let bytes = app_msg.into_bytes();
                    crate::debug_log!("[DECRYPT] ApplicationMessage processed: {} bytes", bytes.len());
                    Ok(ControlFlow::Continue((
                        bytes,
                        message_epoch,
                        sender_credential,
                        DecryptContentType::Application,
                        None,
                        None,
                        sender_leaf_binding,
                    )))
                },
                ProcessedMessageContent::ProposalMessage(prop) => {
                    crate::debug_log!("[DECRYPT] ProposalMessage received: {:?}", std::any::type_name_of_val(&prop));
                    Ok(ControlFlow::Continue((
                        vec![],
                        message_epoch,
                        sender_credential,
                        DecryptContentType::Proposal,
                        Some(*prop),
                        None,
                        sender_leaf_binding,
                    )))
                },
                ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                    crate::warn_log!("[DECRYPT] ExternalJoinProposalMessage rejected: explicit authorization is not wired");
                    Err(MLSError::external_join_proposal_authorization_required())
                },
                ProcessedMessageContent::StagedCommitMessage(staged) => {
                    // Task #33: stage the incoming commit instead of auto-merging.
                    // Platform must explicitly call `merge_incoming_commit(group_id, target_epoch)`
                    // to advance the epoch (or `discard_incoming_commit` to abandon).
                    let target_epoch = staged.group_context().epoch().as_u64();
                    crate::info_log!(
                        "[DECRYPT] StagedCommitMessage received - STAGING for explicit merge (target epoch {})",
                        target_epoch
                    );

                    // Export current epoch secret now (forward-secrecy window includes pre-merge epoch)
                    crate::async_runtime::block_on(
                        epoch_manager.export_current_epoch_secret(group, provider)
                    )
                    .map_err(|error| {
                        crate::error_log!("[DECRYPT] Failed to durably export epoch secret before staging: {:?}", error);
                        error
                    })?;

                    // Return the staged commit in the 4th tuple slot; the caller (decrypt_message)
                    // will stash it in `pending_incoming_merges` keyed by (group_id, target_epoch).
                    Ok(ControlFlow::Continue((
                        vec![],
                        target_epoch,
                        sender_credential,
                        DecryptContentType::Commit,
                        None,
                        Some(staged),
                        sender_leaf_binding,
                    )))
                },
                ProcessedMessageContent::OwnPrivateMessage
                | ProcessedMessageContent::OwnPendingCommit => {
                    Err(MLSError::Internal(
                        "own message variant escaped initial check".to_string(),
                    ))
                }
                ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                    Err(MLSError::Internal(
                        "unresolved AppData commit escaped process_protocol_message".to_string(),
                    ))
                }
            }
        })?;

        let (
            plaintext,
            epoch,
            sender_credential,
            content_type,
            queued_proposal_opt,
            staged_commit_opt,
            sender_leaf_binding,
        ) = match stage {
            ControlFlow::Continue(stage) => stage,
            ControlFlow::Break(outcome) => return Ok(outcome),
        };

        let proposal_ref = if let Some(proposal) = queued_proposal_opt {
            Some(stage_pending_incoming_proposal(
                &self.pending_incoming_proposals,
                &group_id,
                proposal,
                "DECRYPT",
            )?)
        } else {
            None
        };

        // Task #33: if an incoming StagedCommit was produced, stash it for explicit confirmation.
        // Preserve the first distinct commit for the epoch; only the same wire
        // message may be retried idempotently.
        if let Some(staged) = staged_commit_opt {
            stage_pending_incoming_commit(
                &self.pending_incoming_merges,
                &group_id,
                epoch,
                wire_fingerprint,
                staged,
                sender_leaf_binding,
                "DECRYPT",
            )?;
        }

        let total_duration = timestamp.elapsed().unwrap_or_default();
        crate::debug_log!(
            "[DECRYPT] 🧵 Thread {:?} completed decrypt_message in {:?}",
            thread_id,
            total_duration
        );
        crate::debug_log!("[DECRYPT] ✅ Plaintext size: {} bytes", plaintext.len());

        // 🔍 DIAGNOSTIC: Record this successful processing (using per-context storage)
        // Note: We still don't have generation here, but we record the epoch
        {
            let group_history = inner
                .processed_messages
                .entry(group_id.clone())
                .or_insert_with(Vec::new);

            // Keep only last 100 messages per group to avoid unbounded growth
            if group_history.len() >= 100 {
                group_history.remove(0);
            }

            // Record (epoch, generation=0) since we don't track generation separately
            group_history.push((message_epoch, 0));
            crate::debug_log!(
                "[DECRYPT] Recorded message processing: epoch {}",
                message_epoch
            );
        }

        // Increment and get sequence number for this group (using per-context storage)
        let sequence_number = {
            let counter = inner.sequence_counters.entry(group_id.clone()).or_insert(0);
            *counter += 1;
            *counter
        };

        crate::debug_log!(
            "[DECRYPT] Message metadata - epoch: {}, sequence_number: {}",
            epoch,
            sequence_number
        );

        Ok(MlsDecryptOutcome::Message(DecryptResult {
            plaintext,
            epoch,
            sequence_number,
            sender_credential,
            content_type,
            proposal_ref,
        }))
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Sender-side three-phase commit API on MLSContext (task #62)
//
// Mirrors the `MLSOrchestrator::{stage_commit, confirm_commit, discard_pending}`
// surface for platforms that call MLSContext directly (iOS MLSClient,
// catmos-cli) instead of going through OrchestratorBridge. The registry is
// duplicated from the orchestrator rather than shared: MLSContext and
// MLSOrchestrator are used by disjoint platform populations, so a per-layer
// registry keeps the std-mutex / tokio-mutex boundary clean and avoids
// coupling the orchestrator's async pending map to the FFI's sync pending
// map. See `PendingOutgoingCommitMeta` doc for the full rationale.
//
// Post-commit bookkeeping (storage writes, GroupInfo publish, group-state
// cache update, epoch-secret cleanup) is deliberately NOT performed here:
// those are orchestrator-level concerns, and iOS/catmos-cli own equivalent
// plumbing at the platform layer.
// ═══════════════════════════════════════════════════════════════════════════

/// Sentinel the caller passes when it has no meaningful server epoch to
/// fence against (mirror of `SKIP_SERVER_EPOCH_FENCE` on the orchestrator
/// side). When `server_epoch == SKIP_SERVER_EPOCH_FENCE`, `confirm_commit`
/// skips the fence check.
pub fn mls_skip_server_epoch_fence() -> u64 {
    SKIP_SERVER_EPOCH_FENCE
}

/// Value of [`mls_skip_server_epoch_fence`] exposed as a Rust constant for
/// in-crate callers.
pub const SKIP_SERVER_EPOCH_FENCE: u64 = 0;

impl MLSContext {
    /// Export GroupInfo for a newly-constructed direct staged commit, rolling
    /// back the OpenMLS pending commit on every export failure. The registry
    /// nonce is allocated only after this succeeds, so neither failure branch
    /// can publish a caller-visible handle for an unusable plan.
    fn export_staged_group_info_or_cleanup(
        &self,
        group_id: Vec<u8>,
        signer_identity_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, crate::MLSCommitError> {
        match self.export_group_info(group_id.clone(), signer_identity_bytes) {
            Ok(group_info) => Ok(group_info),
            Err(primary_error) => match self.clear_pending_commit(group_id) {
                Ok(()) => Err(primary_error.into()),
                Err(cleanup_error) => Err(MLSError::Internal(format!(
                    "recovery-critical staged GroupInfo export failure ({primary_error}); pending commit cleanup also failed ({cleanup_error})"
                ))
                .into()),
            },
        }
    }
    #[cfg(feature = "test-utils")]
    #[doc(hidden)]
    pub fn stage_app_data_update_for_test(
        &self,
        group_id: Vec<u8>,
        component_id: u16,
        data: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, MLSError> {
        let _storage_operation = self.begin_storage_operation("stage_app_data_update_for_test");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        inner.with_group(&gid, |group, provider, signer| {
            use openmls::messages::proposals::AppDataUpdateOperation;
            let operation = match data {
                Some(bytes) => AppDataUpdateOperation::Update(bytes.into()),
                None => AppDataUpdateOperation::Remove,
            };
            let (_prop_msg, _prop_ref) = group
                .propose_app_data_update(provider, signer, component_id, operation)
                .map_err(|e| MLSError::OpenMLS(format!("propose_app_data_update: {:?}", e)))?;

            let commit_builder = group.commit_builder().force_self_update(true);
            let mut commit_stage = commit_builder
                .load_psks(provider.storage())
                .map_err(|e| MLSError::OpenMLS(format!("load_psks: {:?}", e)))?;
            let mut updater = commit_stage.app_data_dictionary_updater();
            for proposal in commit_stage.app_data_update_proposals() {
                let op = proposal.operation();
                let comp_id = proposal.component_id();
                match op {
                    AppDataUpdateOperation::Update(d) => {
                        updater.set(ComponentData::from_parts(comp_id, d.clone()));
                    }
                    AppDataUpdateOperation::Remove => {
                        updater.remove(&comp_id);
                    }
                }
            }
            let changes = updater.changes();
            commit_stage.with_app_data_dictionary_updates(changes);
            let commit_bundle = commit_stage
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|e| MLSError::OpenMLS(format!("build: {:?}", e)))?
                .stage_commit(provider)
                .map_err(|e| MLSError::OpenMLS(format!("stage: {:?}", e)))?;
            let (commit_msg, _, _) = commit_bundle.into_contents();
            let commit_bytes = commit_msg
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;
            Ok(commit_bytes)
        })
    }
}
impl MLSContext {
    /// Stage a commit without sending it to the delivery service or merging
    /// it locally. Returns a [`crate::orchestrator_bridge::FFICommitPlan`]
    /// the caller ships to the DS; the caller then passes the embedded
    /// handle back to [`confirm_commit`](Self::confirm_commit) on success or
    /// [`discard_pending`](Self::discard_pending) on failure.
    ///
    /// `signer_identity_bytes` is the UTF-8 DID of the caller — used to
    /// export GroupInfo for the pre-merge group state (identical shape to
    /// [`MLSContext::export_group_info`]).
    ///
    /// Only one pending commit may exist per group at a time (OpenMLS
    /// constraint). Staging a second commit while one is already pending
    /// returns `MLSError::InvalidInput`.
    ///
    /// Add/Swap authority is derived from the exact multiset of bare DID roots
    /// embedded in the supplied KeyPackage credentials. The direct context has
    /// no platform credential resolver, so authorized-device-key resolution
    /// remains the responsibility of the higher-level orchestrator; callers
    /// that need that policy must use `OrchestratorBridge::stage_commit`.
    pub fn stage_commit(
        &self,
        conversation_id: String,
        kind: crate::orchestrator::types::CommitKind,
        signer_identity_bytes: Vec<u8>,
    ) -> Result<crate::orchestrator::types::CommitPlan, crate::MLSCommitError> {
        use crate::orchestrator::types::{CommitKind, CommitPlan, StagedCommitHandle};

        // Enforce count, per-package, and aggregate byte ceilings before
        // converting the raw FFI vectors or asking a TLS parser to inspect
        // attacker-controlled bytes.
        match &kind {
            CommitKind::AddMembers { key_packages, .. } => {
                let raw_kps: Vec<Vec<u8>> = key_packages.iter().map(|kp| kp.data.clone()).collect();
                validate_outbound_raw_key_package_batch(&raw_kps)?;
            }
            CommitKind::SwapMembers {
                add_key_packages, ..
            } => {
                let raw_kps: Vec<Vec<u8>> =
                    add_key_packages.iter().map(|kp| kp.data.clone()).collect();
                validate_outbound_raw_key_package_batch(&raw_kps)?;
            }
            CommitKind::RemoveMembers { .. } | CommitKind::UpdateMetadata { .. } => {}
        }

        let group_id_bytes = hex::decode(&conversation_id)
            .map_err(|_| MLSError::invalid_input("Invalid hex group ID"))?;

        // OpenMLS allows at most one pending commit per group. Refuse to
        // stage another while one is already tracked.
        {
            let pending = self
                .pending_outgoing_commits
                .lock()
                .map_err(|_| MLSError::ContextNotInitialized)?;
            if pending.contains_key(&conversation_id) {
                return Err(MLSError::invalid_input(format!(
                    "A staged commit already exists for conversation {}; confirm or discard it before staging another",
                    conversation_id
                ))
                .into());
            }
        }

        let source_epoch = self.get_epoch(group_id_bytes.clone())?;

        let (commit_bytes, welcome_bytes, next_confirmation_tag, next_group_context_hash) =
            match kind {
                CommitKind::AddMembers {
                    member_dids,
                    key_packages,
                } => {
                    crate::orchestrator::credential_binding::enforce_outbound_key_package_did_bindings(
                    &member_dids,
                    &key_packages,
                )
                .map_err(|error| MLSError::invalid_input(error.to_string()))?;
                    let add_result = self.add_members(group_id_bytes.clone(), key_packages)?;
                    (
                        add_result.commit_data,
                        Some(add_result.welcome_data),
                        add_result.next_confirmation_tag,
                        add_result.next_group_context_hash,
                    )
                }
                CommitKind::RemoveMembers { member_dids } => {
                    let member_identities: Vec<Vec<u8>> = member_dids
                        .iter()
                        .map(|did| did.as_bytes().to_vec())
                        .collect();
                    let commit = self.remove_members(group_id_bytes.clone(), member_identities)?;
                    (commit, None, None, None)
                }
                CommitKind::SwapMembers {
                    remove_dids,
                    add_dids,
                    add_key_packages,
                } => {
                    let remove_ids: Vec<Vec<u8>> =
                        remove_dids.iter().map(|d| d.as_bytes().to_vec()).collect();
                    crate::orchestrator::credential_binding::enforce_outbound_key_package_did_bindings(
                    &add_dids,
                    &add_key_packages,
                )
                .map_err(|error| MLSError::invalid_input(error.to_string()))?;
                    let swap_result =
                        self.swap_members(group_id_bytes.clone(), remove_ids, add_key_packages)?;
                    (
                        swap_result.commit_data,
                        Some(swap_result.welcome_data),
                        swap_result.next_confirmation_tag,
                        swap_result.next_group_context_hash,
                    )
                }
                CommitKind::UpdateMetadata {
                    group_info_extension,
                } => {
                    let commit =
                        self.update_group_metadata(group_id_bytes.clone(), group_info_extension)?;
                    (commit, None, None, None)
                }
            };

        // Export GroupInfo from the pre-merge group state. OpenMLS will
        // re-export after merge; platforms that batch operations may want
        // to ship this pre-merge blob alongside the commit.
        let group_info = self
            .export_staged_group_info_or_cleanup(group_id_bytes.clone(), signer_identity_bytes)?;

        let nonce = self
            .staged_commit_nonce
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let target_epoch = source_epoch.saturating_add(1);

        self.pending_outgoing_commits
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?
            .insert(
                conversation_id.clone(),
                PendingOutgoingCommitMeta {
                    nonce,
                    source_epoch,
                    target_epoch,
                    merge_started: false,
                },
            );

        crate::debug_log!(
            "[MLS-FFI] stage_commit: conversation_id={}, nonce={}, source_epoch={}, target_epoch={}",
            conversation_id,
            nonce,
            source_epoch,
            target_epoch
        );

        Ok(CommitPlan {
            handle: StagedCommitHandle {
                group_id: conversation_id,
                nonce,
            },
            commit_bytes,
            welcome_bytes,
            group_info,
            source_epoch,
            target_epoch,
            next_confirmation_tag,
            next_group_context_hash,
        })
    }

    /// Confirm a previously staged commit: merge it locally, advance the
    /// epoch, and remove the handle from the pending map.
    pub fn confirm_commit(
        &self,
        handle: crate::orchestrator::types::StagedCommitHandle,
        server_epoch: u64,
    ) -> Result<crate::orchestrator::types::ConfirmedCommit, crate::MLSCommitError> {
        use crate::orchestrator::types::ConfirmedCommit;

        // Preserve the exact handle until the epoch fence, merge, and durability
        // barrier all succeed. Holding the map lock serializes confirm/discard.
        let mut pending = self
            .pending_outgoing_commits
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let meta = match pending.get(&handle.group_id) {
            Some(existing) if existing.nonce == handle.nonce => existing.clone(),
            Some(_) => {
                return Err(MLSError::invalid_input(format!(
                    "Staged commit handle nonce mismatch for conversation {} (already confirmed or superseded)",
                    handle.group_id
                ))
                .into());
            }
            None => {
                return Err(MLSError::invalid_input(format!(
                    "No staged commit found for conversation {} (already confirmed or discarded)",
                    handle.group_id
                ))
                .into());
            }
        };

        // Server epoch fence. Skipped when caller passes the sentinel.
        if server_epoch != SKIP_SERVER_EPOCH_FENCE && server_epoch != meta.target_epoch {
            return Err(crate::MLSCommitError::EpochMismatch {
                local: meta.target_epoch,
                remote: server_epoch,
            });
        }

        let group_id_bytes = hex::decode(&handle.group_id)
            .map_err(|_| MLSError::invalid_input("Invalid hex group ID"))?;

        let current_before = self.get_epoch(group_id_bytes.clone())?;
        if current_before == meta.target_epoch && !meta.merge_started {
            return Err(crate::MLSCommitError::EpochMismatch {
                local: current_before,
                remote: meta.source_epoch,
            });
        }
        if current_before != meta.source_epoch && current_before != meta.target_epoch {
            return Err(crate::MLSCommitError::EpochMismatch {
                local: current_before,
                remote: meta.source_epoch,
            });
        }

        let merge_result = self.merge_pending_commit_with_epoch_fence(
            group_id_bytes.clone(),
            Some(PendingCommitEpochFence {
                source_epoch: meta.source_epoch,
                target_epoch: meta.target_epoch,
                allow_target_retry: meta.merge_started,
            }),
        );
        let new_epoch = match merge_result {
            Ok(result) => result.new_epoch,
            Err(error) => {
                // If this exact source-epoch attempt advanced crypto before the
                // barrier failed, authorize only a barrier-only retry.
                if current_before == meta.source_epoch
                    && self.get_epoch(group_id_bytes).ok() == Some(meta.target_epoch)
                {
                    if let Some(entry) = pending.get_mut(&handle.group_id) {
                        entry.merge_started = true;
                    }
                }
                crate::error_log!(
                    "[MLS-FFI] confirm_commit: merge/durability failed for conversation={}, target_epoch={}: {:?}; preserving handle",
                    handle.group_id,
                    meta.target_epoch,
                    error
                );
                return Err(crate::MLSCommitError::from(error));
            }
        };

        pending.remove(&handle.group_id).ok_or_else(|| {
            crate::MLSCommitError::from(MLSError::Internal(format!(
                "Staged commit handle disappeared after durable confirmation for conversation {}",
                handle.group_id
            )))
        })?;
        drop(pending);

        crate::debug_log!(
            "[MLS-FFI] confirm_commit: conversation_id={}, new_epoch={}",
            handle.group_id,
            new_epoch
        );

        Ok(ConfirmedCommit {
            new_epoch,
            // Metadata key / reference plumbing is reserved for a future
            // trait extension on `MlsCryptoContext`. See the same field on
            // the orchestrator-side `ConfirmedCommit`.
            metadata_key: None,
            metadata_reference: None,
        })
    }

    /// Discard a previously staged commit without advancing the epoch.
    /// Clears the OpenMLS pending commit (so future sends can construct a
    /// new one) and removes the handle from the pending map.
    ///
    /// Calling `discard_pending` on an unknown or already-consumed handle
    /// returns `MLSError::InvalidInput`.
    pub fn discard_pending(
        &self,
        handle: crate::orchestrator::types::StagedCommitHandle,
    ) -> Result<(), crate::MLSCommitError> {
        // Keep the exact handle registered until OpenMLS confirms its pending
        // state is cleared. Holding this map lock serializes a concurrent
        // confirm/discard for the same handle; neither can consume the handle
        // while crypto cleanup is in flight.
        let mut pending = self
            .pending_outgoing_commits
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let meta = match pending.get(&handle.group_id) {
            Some(existing) if existing.nonce == handle.nonce => existing.clone(),
            Some(_) => {
                return Err(MLSError::invalid_input(format!(
                    "Staged commit handle nonce mismatch for conversation {} (already discarded or confirmed)",
                    handle.group_id
                ))
                .into());
            }
            None => {
                return Err(MLSError::invalid_input(format!(
                    "No staged commit found for conversation {} (already discarded or confirmed)",
                    handle.group_id
                ))
                .into());
            }
        };

        let group_id_bytes = hex::decode(&handle.group_id)
            .map_err(|_| MLSError::invalid_input("Invalid hex group ID"))?;
        self.clear_pending_commit(group_id_bytes).map_err(|error| {
            crate::error_log!(
                "[MLS-FFI] discard_pending: clear_pending_commit failed for conversation={}: {:?}; preserving handle",
                handle.group_id,
                error
            );
            crate::MLSCommitError::from(error)
        })?;

        pending.remove(&handle.group_id).ok_or_else(|| {
            crate::MLSCommitError::from(MLSError::Internal(format!(
                "Staged commit handle disappeared after crypto cleanup for conversation {}",
                handle.group_id
            )))
        })?;
        drop(pending);

        crate::debug_log!(
            "[MLS-FFI] discard_pending: conversation_id={}, nonce={}, source_epoch={}",
            handle.group_id,
            handle.nonce,
            meta.source_epoch
        );

        Ok(())
    }
}

// Free functions exported to UniFFI

/// Set the global MLS logger to receive Rust logs in Swift
/// This allows forwarding internal MLS logs to OSLog or other Swift logging systems
pub fn mls_set_logger(logger: Box<dyn MLSLogger>) {
    crate::logging::set_logger(logger);
}

/// Compute the hash reference for a serialized KeyPackage
/// Accepts either an MlsMessage-wrapped KeyPackage or raw KeyPackage bytes
/// This is useful when you need to compute a hash from KeyPackage bytes received from the server
pub fn mls_compute_key_package_hash(key_package_bytes: Vec<u8>) -> Result<Vec<u8>, MLSError> {
    use openmls::prelude::*;
    use openmls_libcrux_crypto::Provider as LibcruxProvider;

    let provider = LibcruxProvider::default();
    let kp_in = deserialize_exact_key_package_in(&key_package_bytes)?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::default())
        .map_err(|_| MLSError::InvalidKeyPackage)?;
    Ok(kp
        .hash_ref(provider.crypto())
        .map_err(|_| MLSError::OpenMLSError)?
        .as_slice()
        .to_vec())
}

/// Classify a serialized KeyPackage against an expected DID and, when
/// available, the DID-resolved set of authorized MLS signing keys.
pub fn mls_classify_key_package_binding(
    expected_did: String,
    key_package_bytes: Vec<u8>,
    authorized_signature_keys: Option<Vec<Vec<u8>>>,
) -> FfiKeyPackageBindingClassification {
    let expected_root =
        crate::orchestrator::credential_binding::credential_root_did(&expected_did).to_string();

    let claimed_identity = match mls_extract_key_package_identity(key_package_bytes.clone()) {
        Ok(identity) => identity,
        Err(e) => {
            return FfiKeyPackageBindingClassification {
                status: FfiKeyPackageBindingStatus::Unverifiable,
                identity_matches: false,
                signing_key_matches: None,
                expected_root_did: expected_root,
                claimed_identity: None,
                claimed_root_did: None,
                signature_public_key: None,
                signature_algorithm: None,
                reason: Some(format!("key package identity extraction failed: {e}")),
            };
        }
    };
    let claimed_root =
        crate::orchestrator::credential_binding::credential_root_did(&claimed_identity).to_string();
    // DID method-specific identifiers are case-sensitive unless the method
    // specification says otherwise. Never normalize a principal boundary.
    let identity_matches = !claimed_root.is_empty() && claimed_root == expected_root;

    let signature_public_key =
        match mls_extract_key_package_signature_public_key(key_package_bytes.clone()) {
            Ok(key) => key,
            Err(e) => {
                return FfiKeyPackageBindingClassification {
                    status: FfiKeyPackageBindingStatus::Unverifiable,
                    identity_matches,
                    signing_key_matches: None,
                    expected_root_did: expected_root,
                    claimed_identity: Some(claimed_identity),
                    claimed_root_did: Some(claimed_root),
                    signature_public_key: None,
                    signature_algorithm: None,
                    reason: Some(format!("key package signing-key extraction failed: {e}")),
                };
            }
        };
    let signature_algorithm = mls_extract_key_package_signature_algorithm(key_package_bytes).ok();
    let signing_key_matches = authorized_signature_keys.as_ref().map(|keys| {
        keys.iter()
            .any(|key| key.as_slice() == signature_public_key.as_slice())
    });

    let (status, reason) = if !identity_matches {
        (
            FfiKeyPackageBindingStatus::IdentityMismatch,
            Some(format!(
                "credential root DID `{claimed_root}` does not match expected DID `{expected_root}`"
            )),
        )
    } else {
        match signing_key_matches {
            Some(true) => (FfiKeyPackageBindingStatus::Verified, None),
            Some(false) => (
                FfiKeyPackageBindingStatus::SigningKeyMismatch,
                Some(format!(
                    "leaf signature key is not authorized for `{expected_root}`"
                )),
            ),
            None => (
                FfiKeyPackageBindingStatus::SigningKeyUnavailable,
                Some("authorized signing-key resolution unavailable".to_string()),
            ),
        }
    };

    FfiKeyPackageBindingClassification {
        status,
        identity_matches,
        signing_key_matches,
        expected_root_did: expected_root,
        claimed_identity: Some(claimed_identity),
        claimed_root_did: Some(claimed_root),
        signature_public_key: Some(signature_public_key),
        signature_algorithm,
        reason,
    }
}

/// Classify an MLS processing error using the same Layer-3 peer-bad rules the
/// orchestrator applies before it increments quarantine-trigger counters.
pub fn mls_classify_peer_bad_error(
    error_kind: FfiMlsErrorKind,
    error_message: String,
    local_epoch: Option<u64>,
    message_epoch: u64,
) -> FfiPeerBadErrorClassification {
    if let Some(local) = local_epoch {
        if local < message_epoch {
            return FfiPeerBadErrorClassification {
                peer_bad: false,
                quarantine_trigger_eligible: false,
                wrong_epoch: false,
                reason: format!(
                    "local epoch {local} is behind message epoch {message_epoch}; catching up"
                ),
            };
        }
    }

    let wrong_epoch = matches!(
        error_kind,
        FfiMlsErrorKind::OpenMls | FfiMlsErrorKind::CommitProcessingFailed
    ) && error_message.contains("WrongEpoch");
    if wrong_epoch {
        return FfiPeerBadErrorClassification {
            peer_bad: false,
            quarantine_trigger_eligible: false,
            wrong_epoch: true,
            reason: "WrongEpoch is treated as self/catch-up, not peer-bad".to_string(),
        };
    }

    let peer_bad = ffi_error_kind_is_peer_bad(&error_kind, &error_message);
    FfiPeerBadErrorClassification {
        peer_bad,
        quarantine_trigger_eligible: peer_bad,
        wrong_epoch: false,
        reason: if peer_bad {
            "error class is eligible for Layer-3 peer-bad quarantine counters".to_string()
        } else {
            "error class is not eligible for Layer-3 peer-bad quarantine counters".to_string()
        },
    }
}

/// Extract the credential identity from a serialized KeyPackage
/// This returns the identity string (e.g., "did:plc:xxx" or "did:plc:xxx#deviceUUID")
/// embedded in the key package's leaf node credential.
///
/// This is useful for deduplicating key packages by device on the client side.
pub fn mls_extract_key_package_identity(key_package_bytes: Vec<u8>) -> Result<String, MLSError> {
    use openmls::prelude::*;
    use openmls_libcrux_crypto::Provider as LibcruxProvider;

    let provider = LibcruxProvider::default();
    let kp_in = deserialize_exact_key_package_in(&key_package_bytes)?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::default())
        .map_err(|_| MLSError::InvalidKeyPackage)?;
    let identity_bytes = kp.leaf_node().credential().serialized_content();
    String::from_utf8(identity_bytes.to_vec())
        .map_err(|_| MLSError::invalid_input("Credential identity is not valid UTF-8"))
}

/// Extract the MLS leaf signature public key from a serialized KeyPackage.
///
/// The returned key is the device key used to sign MLS leaf nodes/commits.
pub fn mls_extract_key_package_signature_public_key(
    key_package_bytes: Vec<u8>,
) -> Result<Vec<u8>, MLSError> {
    use openmls::prelude::*;
    use openmls_libcrux_crypto::Provider as LibcruxProvider;

    let provider = LibcruxProvider::default();
    let kp_in = deserialize_exact_key_package_in(&key_package_bytes)?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::default())
        .map_err(|_| MLSError::InvalidKeyPackage)?;
    Ok(kp.leaf_node().signature_key().as_slice().to_vec())
}

/// Extract the MLS leaf signature algorithm from a serialized KeyPackage.
///
/// Returns a normalized lowercase algorithm label (e.g. "ed25519", "p256").
pub fn mls_extract_key_package_signature_algorithm(
    key_package_bytes: Vec<u8>,
) -> Result<String, MLSError> {
    use openmls::prelude::*;
    use openmls_libcrux_crypto::Provider as LibcruxProvider;

    fn normalize_alg_label(ciphersuite_debug: &str) -> String {
        let lower = ciphersuite_debug.to_lowercase();
        if lower.contains("ed25519") {
            "ed25519".to_string()
        } else if lower.contains("p256") || lower.contains("secp256r1") || lower.contains("ecdsa") {
            "p256".to_string()
        } else {
            "unknown".to_string()
        }
    }

    let provider = LibcruxProvider::default();
    let kp_in = deserialize_exact_key_package_in(&key_package_bytes)?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::default())
        .map_err(|_| MLSError::InvalidKeyPackage)?;
    Ok(normalize_alg_label(&format!("{:?}", kp.ciphersuite())))
}

/// Generate a random Pre-Shared Key (PSK) for external commit authentication
/// Returns 32 random bytes (256 bits) suitable for use as a PSK
pub fn mls_generate_psk() -> Result<Vec<u8>, MLSError> {
    use openmls_libcrux_crypto::Provider as LibcruxProvider;
    use openmls_traits::random::OpenMlsRand;

    let provider = LibcruxProvider::default();
    let bytes = provider
        .rand()
        .random_array::<32>()
        .map_err(|_| MLSError::OpenMLSError)?;
    Ok(bytes.to_vec())
}

/// Hash a Pre-Shared Key (PSK) using SHA256
/// Returns a hex-encoded string (64 characters) that can be used as a PSK identifier
pub fn mls_hash_psk(psk: Vec<u8>) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(&psk);
    let result = hasher.finalize();
    hex::encode(result)
}

// ---------------------------------------------------------------------------
// MlsCryptoContext trait implementation — delegates directly to MLSContext methods
// ---------------------------------------------------------------------------

impl MlsCryptoContext for MLSContext {
    fn decrypt_direct_request_introduction(
        &self,
        input: &crate::orchestrator::direct_request_bootstrap::DirectRequestWelcomeInput,
    ) -> Result<
        crate::orchestrator::direct_request_bootstrap::DirectRequestIntroductionResult,
        MLSError,
    > {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("decrypt_direct_request_introduction");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_bootstrap::decrypt_introduction(inner, input)
    }
    fn process_direct_request_welcome(
        &self,
        input: &crate::orchestrator::direct_request_bootstrap::DirectRequestWelcomeInput,
    ) -> Result<WelcomeResult, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("process_direct_request_welcome");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_bootstrap::adopt_request_welcome(inner, input)
    }
    fn supports_direct_request_bootstrap(&self) -> bool {
        true
    }

    fn prepare_direct_request_bootstrap(
        &self,
        input: &crate::orchestrator::direct_request_bootstrap::DirectRequestBootstrapInput,
    ) -> Result<crate::orchestrator::direct_request_journal::DirectRequestJournal, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("prepare_direct_request_bootstrap");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::prepare(inner, input)
    }

    fn list_direct_request_journal(
        &self,
    ) -> Result<Vec<crate::orchestrator::direct_request_journal::DirectRequestJournal>, MLSError>
    {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("list_direct_request_journal");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::native::list(&inner.manifest_storage)
    }

    fn persist_direct_request_publish(
        &self,
        request_id: &str,
        exact_signed_bytes: &[u8],
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("persist_direct_request_publish");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::persist_publish(
            inner,
            request_id,
            exact_signed_bytes,
        )
    }

    fn confirm_published_bootstrap(
        &self,
        request_id: &str,
        receipt: &[u8],
        pinned_authority_key: &[u8],
    ) -> Result<crate::orchestrator::direct_request_journal::DirectRequestJournal, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("confirm_published_bootstrap");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::resolve(
            inner,
            request_id,
            receipt,
            pinned_authority_key,
            true,
        )
    }

    fn abandon_rejected_bootstrap(
        &self,
        request_id: &str,
        receipt: &[u8],
        pinned_authority_key: &[u8],
    ) -> Result<crate::orchestrator::direct_request_journal::DirectRequestJournal, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("abandon_rejected_bootstrap");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::resolve(
            inner,
            request_id,
            receipt,
            pinned_authority_key,
            false,
        )
    }

    fn mark_direct_request_projected(&self, request_id: &str) -> Result<(), MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("mark_direct_request_projected");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::projected(inner, request_id)
    }

    fn read_direct_request_intent(&self, draft_id: &str) -> Result<Option<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("read_direct_request_intent");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::intent_read(&inner.manifest_storage, draft_id)
    }

    fn compare_exchange_direct_request_intent(
        &self,
        draft_id: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("compare_exchange_direct_request_intent");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::intent_cas(
            &inner.manifest_storage,
            draft_id,
            expected,
            next,
        )
    }

    fn list_direct_request_intents(&self) -> Result<Vec<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("list_direct_request_intents");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::intent_list(&inner.manifest_storage)
    }
    fn read_direct_request_projection(
        &self,
        conversation_id: &str,
    ) -> Result<Option<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("read_direct_request_projection");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::projection_read(
            &inner.manifest_storage,
            conversation_id,
        )
    }

    fn compare_exchange_direct_request_projection(
        &self,
        conversation_id: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("compare_exchange_direct_request_projection");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::projection_cas(
            &inner.manifest_storage,
            conversation_id,
            expected,
            next,
        )
    }

    fn commit_closed_direct_request_projection(
        &self,
        cid: &str,
        expected: &[u8],
        next: &[u8],
    ) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("commit_closed_direct_request_projection");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::commit_closed_projection(
            inner, cid, expected, next,
        )
    }
    fn list_direct_request_projections(&self) -> Result<Vec<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("list_direct_request_projections");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_journal::projection_list(&inner.manifest_storage)
    }

    fn read_request_value(&self, namespace: &str, id: &str) -> Result<Option<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("read_request_value");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::subscription::request_value_read(
            &inner.manifest_storage,
            namespace,
            id,
        )
    }

    fn has_request_value(&self, namespace: &str, id: &str) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("has_request_value");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::subscription::request_value_exists(
            &inner.manifest_storage,
            namespace,
            id,
        )
    }

    fn compare_exchange_request_value(
        &self,
        namespace: &str,
        id: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("compare_exchange_request_value");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::subscription::request_value_cas(
            &inner.manifest_storage,
            namespace,
            id,
            expected,
            next,
        )
    }

    fn list_request_values(&self, namespace: &str) -> Result<Vec<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("list_request_values");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::subscription::request_values_list(&inner.manifest_storage, namespace)
    }

    fn delete_request_value(&self, namespace: &str, id: &str) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("delete_request_value");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::subscription::request_value_delete(
            &inner.manifest_storage,
            namespace,
            id,
        )
    }

    fn request_values_total_bytes(&self, namespace: &str) -> Result<u64, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("request_values_total_bytes");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::subscription::request_values_total_bytes(
            &inner.manifest_storage,
            namespace,
        )
    }

    fn read_direct_request_key_publication(
        &self,
        device: &str,
    ) -> Result<Option<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("read_direct_request_key_publication");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_keys::native::read(&inner.manifest_storage, device)
    }
    fn prepare_direct_request_key_publication(
        &self,
        input: &crate::orchestrator::direct_request_keys::DirectRequestKeyPublicationInput,
        expected: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("prepare_direct_request_key_publication");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_keys::native::prepare(inner, input, expected)
    }
    fn acknowledge_direct_request_key_publication(
        &self,
        device: &str,
        expected: &[u8],
        next: &[u8],
    ) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let _operation = self.begin_storage_operation("acknowledge_direct_request_key_publication");
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::direct_request_keys::native::cas(
            &inner.manifest_storage,
            device,
            expected,
            next,
        )
    }

    fn create_key_package(&self, identity: Vec<u8>) -> Result<KeyPackageResult, MLSError> {
        self.create_key_package(identity)
    }

    fn record_replenish_intent(&self, needed: u32, identity: &str) -> Result<String, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.record_replenish_intent(needed, identity)
    }

    fn clear_replenish_intent(&self) -> Result<(), MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.clear_replenish_intent()
    }

    fn create_last_resort_key_package(
        &self,
        identity: Vec<u8>,
    ) -> Result<KeyPackageResult, MLSError> {
        self.create_last_resort_key_package(identity)
    }

    fn export_identity_key(&self, identity: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        let id = String::from_utf8(identity)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8 identity"))?;
        // Inherent MLSContext::export_identity_key(String); inherent wins over
        // the trait method in resolution (same pattern as create_key_package).
        self.export_identity_key(id)
    }

    fn import_identity_key(&self, identity: Vec<u8>, key_data: Vec<u8>) -> Result<(), MLSError> {
        let id = String::from_utf8(identity)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8 identity"))?;
        self.import_identity_key(id, key_data)
    }

    fn identity_public_key(&self, identity: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        let id = String::from_utf8(identity)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8 identity"))?;
        self.identity_public_key(id)
    }

    fn sign_with_identity_key(
        &self,
        identity: Vec<u8>,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let id = String::from_utf8(identity)
            .map_err(|_| MLSError::invalid_input("Invalid UTF-8 identity"))?;
        MLSContext::sign_with_identity_key(self, id, payload)
    }
    fn add_members_with_aad(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
        aad: Option<Vec<u8>>,
    ) -> Result<AddMembersResult, MLSError> {
        self.add_members_with_aad(group_id, key_packages, aad)
    }
    fn export_metadata_key(&self, group_id: Vec<u8>, epoch: u64) -> Result<Vec<u8>, MLSError> {
        self.export_metadata_key(group_id, epoch)
    }
    fn export_metadata_key_from_pending(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<Vec<u8>, MLSError> {
        MLSContext::export_metadata_key_from_pending(self, group_id, target_epoch)
    }
    fn export_canonical_metadata_key(
        &self,
        group_id: Vec<u8>,
        coordinates: &serde_json::Value,
    ) -> Result<Vec<u8>, MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        inner.with_group(
            &GroupId::from_slice(&group_id),
            |group, provider, _signer| {
                Ok(
                    crate::orchestrator::direct_request_bootstrap::request_metadata_key(
                        group,
                        provider,
                        coordinates,
                    )?
                    .to_vec(),
                )
            },
        )
    }
    fn export_canonical_metadata_key_from_pending(
        &self,
        group_id: Vec<u8>,
        coordinates: &serde_json::Value,
    ) -> Result<Vec<u8>, MLSError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        inner.with_group(
            &GroupId::from_slice(&group_id),
            |group, provider, _signer| {
                let staged = group
                    .pending_commit()
                    .ok_or_else(|| MLSError::Internal("no pending commit".into()))?;
                Ok(
                crate::orchestrator::direct_request_bootstrap::request_metadata_key_from_staged(
                    staged,
                    provider.crypto(),
                    coordinates,
                )?
                .to_vec(),
            )
            },
        )
    }

    fn get_current_metadata(
        &self,
        group_id: Vec<u8>,
    ) -> Result<Option<crate::types::CurrentMetadataInfo>, MLSError> {
        // Inherent MLSContext::get_current_metadata(Vec<u8>) wins over the trait
        // default (same pattern as create_key_package / export_identity_key).
        self.get_current_metadata(group_id)
    }

    fn list_key_package_hashes(&self) -> Result<Vec<String>, MLSError> {
        // Live in-memory bundle keys, kept in sync with the OpenMLS store by
        // reconcile_key_package_bundles — i.e. the refs we still hold a private
        // key for. Drives the syncKeyPackages orphan-drain in replenish.
        self.debug_list_key_package_hashes()
    }

    fn set_suspended(&self, value: bool) {
        MLSContext::set_suspended(self, value);
    }

    fn interrupt_storage(&self) -> usize {
        self.interrupt();
        self.storage_registry.connection_count() as usize
    }

    fn flush_and_prepare_close(&self) -> Result<(), MLSError> {
        MLSContext::flush_and_prepare_close(self)
    }

    fn ensure_storage_durable(&self) -> Result<(), MLSError> {
        MLSContext::flush_storage(self)
    }

    fn put_prepared_control(
        &self,
        record: &crate::orchestrator::control_journal::PreparedControlRecord,
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::control_journal::native::put(&inner.manifest_storage, record)
    }

    fn get_prepared_control(
        &self,
        group: &str,
    ) -> Result<Option<crate::orchestrator::control_journal::PreparedControlRecord>, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::control_journal::native::get(&inner.manifest_storage, group)
    }

    fn list_prepared_controls(
        &self,
    ) -> Result<Vec<crate::orchestrator::control_journal::PreparedControlRecord>, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::control_journal::native::list(&inner.manifest_storage)
    }

    fn remove_prepared_control(&self, group: &str, transition: &str) -> Result<(), MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::control_journal::native::remove_rejected(
            &inner.manifest_storage,
            group,
            transition,
        )
    }

    fn storage_lifecycle_status(&self) -> StorageLifecycleStatus {
        MLSContext::storage_lifecycle_status(self)
    }

    fn create_group(
        &self,
        identity: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<GroupCreationResult, MLSError> {
        self.create_group(identity, config)
    }

    fn create_group_with_id(
        &self,
        identity: Vec<u8>,
        group_id: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<GroupCreationResult, MLSError> {
        self.create_group_with_id(identity, group_id, config)
    }

    fn add_members(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
    ) -> Result<AddMembersResult, MLSError> {
        self.add_members(group_id, key_packages)
    }

    fn add_members_with_metadata(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<KeyPackageData>,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<AddMembersResult, MLSError> {
        // Disambiguate from the trait method (4-arg) — call the inherent 6-arg
        // method which performs the add + post-epoch metadata reseal.
        MLSContext::add_members_with_metadata(
            self,
            group_id,
            key_packages,
            title,
            description,
            None,
            None,
        )
    }

    fn remove_members(
        &self,
        group_id: Vec<u8>,
        member_identities: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, MLSError> {
        self.remove_members(group_id, member_identities)
    }

    fn remove_members_with_aad(
        &self,
        group_id: Vec<u8>,
        member_identities: Vec<Vec<u8>>,
        aad: Option<Vec<u8>>,
    ) -> Result<RemoveMembersResult, MLSError> {
        self.remove_members_with_aad(group_id, member_identities, aad)
    }

    fn swap_members(
        &self,
        group_id: Vec<u8>,
        remove_identities: Vec<Vec<u8>>,
        add_key_packages: Vec<KeyPackageData>,
    ) -> Result<AddMembersResult, MLSError> {
        self.swap_members(group_id, remove_identities, add_key_packages)
    }

    fn swap_members_with_aad(
        &self,
        group_id: Vec<u8>,
        remove_identities: Vec<Vec<u8>>,
        add_key_packages: Vec<KeyPackageData>,
        aad: Option<Vec<u8>>,
    ) -> Result<AddMembersResult, MLSError> {
        MLSContext::swap_members_with_aad(self, group_id, remove_identities, add_key_packages, aad)
    }

    fn group_member_identities(&self, group_id: Vec<u8>) -> Result<Vec<Vec<u8>>, MLSError> {
        let info = self.debug_group_members(group_id)?;
        Ok(info
            .members
            .into_iter()
            .map(|m| m.credential_identity)
            .collect())
    }

    fn merge_pending_commit(&self, group_id: Vec<u8>) -> Result<u64, MLSError> {
        self.merge_pending_commit_with_epoch_fence(group_id, None)
            .map(|result| result.new_epoch)
    }

    fn clear_pending_commit(&self, group_id: Vec<u8>) -> Result<(), MLSError> {
        self.clear_pending_commit(group_id)
    }

    fn get_epoch(&self, group_id: Vec<u8>) -> Result<u64, MLSError> {
        self.get_epoch(group_id)
    }

    fn group_exists(&self, group_id: Vec<u8>) -> bool {
        MLSContext::group_exists(self, group_id)
    }

    fn list_local_group_ids(&self) -> Result<Vec<Vec<u8>>, MLSError> {
        let _storage_operation = self.begin_storage_operation("list_local_group_ids");
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        Ok(inner.local_group_ids())
    }

    fn get_confirmation_tag(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        self.get_confirmation_tag(group_id)
    }

    fn get_group_context_hash(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        self.get_group_context_hash(group_id)
    }

    fn epoch_authenticator(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        self.epoch_authenticator(group_id)
    }

    fn export_group_info(
        &self,
        group_id: Vec<u8>,
        signer_identity: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        self.export_group_info(group_id, signer_identity)
    }

    fn encrypt_message(
        &self,
        group_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<EncryptResult, MLSError> {
        self.encrypt_message(group_id, plaintext)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_application_send(
        &self,
        group_id: Vec<u8>,
        expected_epoch: u64,
        conversation_id: &str,
        message_id: &str,
        plaintext: Vec<u8>,
        aad: Vec<u8>,
        complete: &dyn Fn(u64, &[u8]) -> Result<ReservedApplicationSend, MLSError>,
    ) -> Result<ReservedApplicationSend, MLSError> {
        MLSContext::reserve_application_send(
            self,
            group_id,
            expected_epoch,
            conversation_id,
            message_id,
            plaintext,
            aad,
            complete,
        )
    }

    fn discard_application_send(&self, message_id: &str, stale_send: bool) -> Result<(), MLSError> {
        MLSContext::discard_application_send(self, message_id, stale_send)
    }

    fn discard_application_send_in_conversation(
        &self,
        conversation_id: &str,
        message_id: &str,
        stale_send: bool,
    ) -> Result<(), MLSError> {
        self.discard_application_send_scoped(Some(conversation_id), message_id, stale_send)
    }

    fn spend_application_send(
        &self,
        message_id: &str,
        proof: &OwnEchoProof,
    ) -> Result<(), MLSError> {
        MLSContext::spend_application_send(self, message_id, proof)
    }

    fn reserved_application_send(
        &self,
        conversation_id: &str,
        ciphertext_sha256: &[u8; 32],
    ) -> Result<Option<ReservedApplicationSend>, MLSError> {
        MLSContext::reserved_application_send(self, conversation_id, ciphertext_sha256)
    }

    fn decrypt_message(
        &self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<DecryptResult, MLSError> {
        match self.decrypt_message_classified(group_id, ciphertext)? {
            MlsDecryptOutcome::Message(result) => Ok(result),
            MlsDecryptOutcome::OwnPrivateMessage { .. } | MlsDecryptOutcome::OwnPendingCommit => {
                Err(MLSError::DecryptionFailed)
            }
        }
    }

    fn decrypt_message_outcome(
        &self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<MlsDecryptOutcome, MLSError> {
        self.decrypt_message_classified(group_id, ciphertext)
    }

    fn merge_incoming_commit(&self, group_id: Vec<u8>, target_epoch: u64) -> Result<u64, MLSError> {
        self.merge_incoming_commit(group_id, target_epoch)
    }

    fn merge_incoming_commit_with_outcome(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<IncomingCommitMergeOutcome, MLSError> {
        MLSContext::merge_incoming_commit_with_outcome(self, group_id, target_epoch)
    }

    fn group_is_active(&self, group_id: Vec<u8>) -> Result<bool, MLSError> {
        MLSContext::group_is_active(self, group_id)
    }

    fn verified_incoming_removal(
        &self,
        group_id: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<Option<u64>, MLSError> {
        MLSContext::verified_incoming_removal(self, group_id, message)
    }

    fn discard_incoming_commit(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<(), MLSError> {
        self.discard_incoming_commit(group_id, target_epoch)
    }

    fn accept_incoming_proposal(
        &self,
        group_id: Vec<u8>,
        proposal_ref: Vec<u8>,
    ) -> Result<(), MLSError> {
        MLSContext::accept_incoming_proposal(self, group_id, proposal_ref)
    }

    fn discard_incoming_proposal(
        &self,
        group_id: Vec<u8>,
        proposal_ref: Vec<u8>,
    ) -> Result<(), MLSError> {
        MLSContext::discard_incoming_proposal(self, group_id, proposal_ref)
    }

    fn create_external_commit(
        &self,
        group_info: Vec<u8>,
        identity: Vec<u8>,
    ) -> Result<ExternalCommitResult, MLSError> {
        self.create_external_commit(group_info, identity)
    }

    fn discard_pending_external_join(&self, group_id: Vec<u8>) -> Result<(), MLSError> {
        self.discard_pending_external_join(group_id)
    }

    fn delete_group(&self, group_id: Vec<u8>) -> Result<(), MLSError> {
        self.delete_group(group_id)
    }

    fn update_group_metadata(
        &self,
        group_id: Vec<u8>,
        metadata_json: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        self.update_group_metadata(group_id, metadata_json)
    }
    #[cfg(feature = "test-utils")]
    fn stage_app_data_update_for_test(
        &self,
        group_id: Vec<u8>,
        component_id: u16,
        data: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, MLSError> {
        self.stage_app_data_update_for_test(group_id, component_id, data)
    }

    fn update_group_metadata_encrypted(
        &self,
        group_id: Vec<u8>,
        title: Option<String>,
        description: Option<String>,
        avatar_blob_locator: Option<String>,
        avatar_content_type: Option<String>,
        aad: Option<Vec<u8>>,
    ) -> Result<UpdateGroupMetadataResultFfi, MLSError> {
        self.update_group_metadata_encrypted_with_aad(
            group_id,
            title,
            description,
            avatar_blob_locator,
            avatar_content_type,
            aad,
        )
    }

    fn process_welcome(
        &self,
        welcome_data: Vec<u8>,
        identity: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<WelcomeResult, MLSError> {
        self.process_welcome(welcome_data, identity, config)
    }

    fn process_welcome_delivery(
        &self,
        delivery: &crate::orchestrator::welcome_ack::WelcomeDelivery,
        identity: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<WelcomeResult, MLSError> {
        self.check_suspended()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::welcome_ack::native::adopt(inner, delivery, &identity, config)
    }

    fn get_conversation_policy(
        &self,
        user_did: &str,
        conversation_id: &str,
    ) -> Result<Option<crate::atproto::chat::defs::ConversationState>, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::admission::native::get(
            &inner.manifest_storage,
            user_did,
            conversation_id,
        )
    }

    fn get_conversation_departure(
        &self,
        user_did: &str,
        conversation_id: &str,
    ) -> Result<Option<crate::atproto::chat::defs::ConversationCoordinates>, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::admission::native::get_departure(
            &inner.manifest_storage,
            user_did,
            conversation_id,
        )
    }

    fn put_conversation_departure(
        &self,
        user_did: &str,
        coordinate: &crate::atproto::chat::defs::ConversationCoordinates,
    ) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::admission::native::put_departure(
            &inner.manifest_storage,
            user_did,
            coordinate,
        )
    }

    fn put_conversation_policy(
        &self,
        user_did: &str,
        state: &crate::atproto::chat::defs::ConversationState,
    ) -> Result<bool, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::admission::native::put(&inner.manifest_storage, user_did, state)
    }

    fn list_account_exits(
        &self,
    ) -> Result<Vec<crate::orchestrator::account_exit::AccountExitRecord>, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::account_exit::native::list(&inner.manifest_storage)
    }

    fn put_account_exit(
        &self,
        record: &crate::orchestrator::account_exit::AccountExitRecord,
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::account_exit::native::put(&inner.manifest_storage, record)
    }

    fn list_welcome_acceptances(
        &self,
    ) -> Result<Vec<crate::orchestrator::welcome_ack::WelcomeAcceptance>, MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::welcome_ack::native::list(&inner.manifest_storage)
    }

    fn update_welcome_acceptance(
        &self,
        record: &crate::orchestrator::welcome_ack::WelcomeAcceptance,
    ) -> Result<(), MLSError> {
        self.check_suspended()?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        crate::orchestrator::welcome_ack::native::update(&inner.manifest_storage, record)
    }

    fn cleanup_epoch_secrets(
        &self,
        group_id: Vec<u8>,
        current_epoch: u64,
        retention_epochs: u64,
    ) -> Result<(), MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        let actual_epoch =
            inner.with_group_ref(&gid, |group, _provider| Ok(group.epoch().as_u64()))?;
        validate_projected_epoch(actual_epoch, current_epoch)?;
        let epoch_manager = inner.epoch_secret_manager().clone();
        drop(guard);

        if current_epoch <= retention_epochs {
            return Ok(());
        }
        crate::async_runtime::block_on(epoch_manager.cleanup_old_epochs(
            &group_id,
            current_epoch,
            retention_epochs,
        ))
        .map(|_| ())
    }

    /// Fork resolution via readd -- gated behind fork-resolution feature.
    #[cfg(feature = "fork-resolution")]
    fn recover_fork_by_readding(
        &self,
        group_id: Vec<u8>,
        key_packages: Vec<Vec<u8>>,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), MLSError> {
        use openmls::prelude::*;
        use tls_codec::Serialize as TlsSerialize;

        crate::info_log!(
            "[MLS-FFI] recover_fork_by_readding: group={}, kps={}",
            hex::encode(&group_id),
            key_packages.len()
        );
        let mut guard = self
            .inner
            .lock()
            .map_err(|e| MLSError::Internal(format!("Lock failed: {e}")))?;
        let inner = guard.as_mut().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);

        inner.with_group(&gid, |group, provider, signer| {
            let mut validated_by_identity = std::collections::HashMap::<Vec<u8>, KeyPackage>::new();
            for (idx, kp_bytes) in key_packages.iter().enumerate() {
                let kp_in = deserialize_exact_key_package_in(kp_bytes)?;
                let kp = kp_in
                    .validate(provider.crypto(), ProtocolVersion::default())
                    .map_err(|_| MLSError::InvalidKeyPackage)?;

                let identity = kp.leaf_node().credential().serialized_content().to_vec();
                if validated_by_identity.insert(identity.clone(), kp).is_some() {
                    crate::warn_log!(
                        "[MLS-FFI] recover_fork_by_readding: duplicate key package for identity {} at index {}",
                        String::from_utf8_lossy(&identity),
                        idx
                    );
                }
            }

            let own_partition = [group.own_leaf_index()];
            let builder = group
                .recover_fork_by_readding(&own_partition)
                .map_err(|e| MLSError::Internal(format!("Fork recovery failed: {e}")))?;

            let mut readd_key_packages = Vec::new();
            for member in builder.complement_partition() {
                let identity = member.credential.serialized_content().to_vec();
                let kp = validated_by_identity.remove(&identity).ok_or_else(|| {
                    MLSError::InvalidInput {
                        message: format!(
                            "missing key package for fork complement member {}",
                            String::from_utf8_lossy(&identity)
                        ),
                    }
                })?;
                readd_key_packages.push(kp);
            }

            if readd_key_packages.is_empty() {
                return Err(MLSError::InvalidInput {
                    message: "fork recovery complement is empty".to_string(),
                });
            }

            let commit_bundle = builder
                .provide_key_packages(readd_key_packages)
                .load_psks(provider.storage())
                .map_err(|e| MLSError::OpenMLS(format!("fork recovery load_psks: {e:?}")))?
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|e| MLSError::OpenMLS(format!("fork recovery build: {e:?}")))?
                .stage_commit(provider)
                .map_err(|e| MLSError::OpenMLS(format!("fork recovery stage: {e:?}")))?;

            let (commit, welcome, _gi) = commit_bundle.into_contents();
            let cb = commit
                .tls_serialize_detached()
                .map_err(|_| MLSError::SerializationError)?;
            let wb = welcome
                .map(|w| w.tls_serialize_detached())
                .transpose()
                .map_err(|_| MLSError::SerializationError)?;
            Ok((cb, wb))
        })
    }

    fn safe_export_secret(
        &self,
        group_id: Vec<u8>,
        component_id: u16,
    ) -> Result<Vec<u8>, MLSError> {
        self.safe_export_secret(group_id, component_id)
    }

    fn safe_export_secret_from_pending(
        &self,
        group_id: Vec<u8>,
        component_id: u16,
    ) -> Result<Vec<u8>, MLSError> {
        self.safe_export_secret_from_pending(group_id, component_id)
    }

    fn propose_self_remove(&self, group_id: Vec<u8>) -> Result<Vec<u8>, MLSError> {
        MLSContext::propose_self_remove(self, group_id)
    }

    fn commit_pending_proposals(&self, group_id: Vec<u8>) -> Result<RemoveMembersResult, MLSError> {
        MLSContext::commit_pending_proposals(self, group_id)
    }

    fn store_own_echo_proof(&self, proof: &OwnEchoProof) -> Result<(), MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.store_own_echo_proof(proof)
    }

    fn has_own_echo_proof(
        &self,
        conversation_id: &str,
        group_id: &[u8],
        server_entry_id: &str,
        mls_epoch: u64,
        aad_sha256: &[u8; 32],
        ciphertext_sha256: &[u8; 32],
    ) -> Result<bool, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.has_own_echo_proof(
            conversation_id,
            group_id,
            server_entry_id,
            mls_epoch,
            aad_sha256,
            ciphertext_sha256,
        )
    }

    fn preview_welcome_leaf_bindings(
        &self,
        welcome_data: Vec<u8>,
        config: Option<GroupConfig>,
    ) -> Result<Option<crate::orchestrator::mls_provider::LeafBindingPairs>, MLSError> {
        self.check_suspended()?;
        let _storage_operation = self.begin_storage_operation("preview_welcome_leaf_bindings");
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        let clean = strip_padding(&welcome_data);
        let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            use openmls::prelude::tls_codec::DeserializeBytes;
            MlsMessageIn::tls_deserialize_bytes(&clean)
        }))
        .map_err(|_| MLSError::SerializationError)?;
        let Ok((mls_msg, remainder)) = parsed else {
            return Ok(None);
        };
        if !remainder.is_empty() {
            return Err(MLSError::SerializationError);
        }
        let MlsMessageBodyIn::Welcome(welcome) = mls_msg.extract() else {
            return Ok(None);
        };

        struct PreviewWelcomeProvider<'a> {
            storage: openmls_memory_storage::MemoryStorage,
            crypto: &'a openmls_libcrux_crypto::CryptoProvider,
        }
        impl OpenMlsProvider for PreviewWelcomeProvider<'_> {
            type CryptoProvider = openmls_libcrux_crypto::CryptoProvider;
            type RandProvider = openmls_libcrux_crypto::CryptoProvider;
            type StorageProvider = openmls_memory_storage::MemoryStorage;
            fn storage(&self) -> &Self::StorageProvider {
                &self.storage
            }
            fn crypto(&self) -> &Self::CryptoProvider {
                self.crypto
            }
            fn rand(&self) -> &Self::RandProvider {
                self.crypto
            }
        }

        let mem_storage = openmls_memory_storage::MemoryStorage::default();
        for secret in welcome.secrets() {
            let member_ref = secret.new_member();
            let bundle: Option<KeyPackageBundle> = inner
                .provider
                .storage()
                .key_package(&member_ref)
                .ok()
                .flatten()
                .or_else(|| {
                    inner
                        .key_package_bundles()
                        .get(member_ref.as_slice())
                        .cloned()
                });
            if let Some(bundle) = bundle {
                let _ = mem_storage.write_key_package(&member_ref, &bundle);
            }
        }
        let preview_provider = PreviewWelcomeProvider {
            storage: mem_storage,
            crypto: inner.provider_crypto(),
        };

        let group_config = config.unwrap_or_default();
        let join_config = MlsGroupJoinConfig::builder()
            .max_past_epochs(group_config.max_past_epochs as usize)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                group_config.out_of_order_tolerance,
                group_config.maximum_forward_distance,
            ))
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(crate::messaging::receive::LIVE_MLS_PADDING_SIZE)
            .use_ratchet_tree_extension(true)
            .build();
        let Ok(staged) =
            StagedWelcome::build_from_welcome(&preview_provider, &join_config, welcome)
                .and_then(|builder| builder.build())
        else {
            return Ok(None);
        };
        let bindings = staged
            .members()
            .map(|m| (m.credential.serialized_content().to_vec(), m.signature_key))
            .collect();
        Ok(Some(bindings))
    }

    fn group_member_leaf_bindings(
        &self,
        group_id: Vec<u8>,
    ) -> Result<Option<crate::orchestrator::mls_provider::LeafBindingPairs>, MLSError> {
        self.check_suspended()?;
        let _storage_operation = self.begin_storage_operation("group_member_leaf_bindings");
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        let gid = GroupId::from_slice(&group_id);
        inner.with_group_ref(&gid, |group, _provider| {
            let bindings = group
                .members()
                .map(|m| (m.credential.serialized_content().to_vec(), m.signature_key))
                .collect();
            Ok(Some(bindings))
        })
    }

    fn staged_incoming_commit_leaf_bindings(
        &self,
        group_id: Vec<u8>,
        target_epoch: u64,
    ) -> Result<Option<crate::orchestrator::mls_provider::LeafBindingPairs>, MLSError> {
        self.check_suspended()?;
        let _storage_operation =
            self.begin_storage_operation("staged_incoming_commit_leaf_bindings");
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        let pending = self
            .pending_incoming_merges
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let Some(entry) = pending.get(&(group_id.clone(), target_epoch)) else {
            return Err(MLSError::invalid_input(format!(
                "no pending staged commit for epoch {target_epoch}"
            )));
        };
        let Some(staged) = entry.staged.as_ref() else {
            return Ok(Some(entry.sender_leaf_binding.iter().cloned().collect()));
        };
        let gid = GroupId::from_slice(&group_id);
        inner.with_group_ref(&gid, |group, _provider| {
            let mut bindings = Vec::new();
            if let Some(sender_binding) = &entry.sender_leaf_binding {
                bindings.push(sender_binding.clone());
            }
            for queued in staged.add_proposals() {
                let ln = queued.add_proposal().key_package().leaf_node();
                bindings.push((
                    ln.credential().serialized_content().to_vec(),
                    ln.signature_key().as_slice().to_vec(),
                ));
            }
            for queued in staged.update_proposals() {
                let ln = queued.update_proposal().leaf_node();
                let new_id = ln.credential().serialized_content().to_vec();
                if let Sender::Member(leaf_idx) = queued.sender() {
                    if let Some(old_member) = group.members().find(|m| m.index == *leaf_idx) {
                        if old_member.credential.serialized_content() != new_id.as_slice() {
                            return Err(MLSError::InvalidCommit);
                        }
                    } else {
                        return Err(MLSError::InvalidCommit);
                    }
                } else {
                    return Err(MLSError::InvalidCommit);
                }
                bindings.push((new_id, ln.signature_key().as_slice().to_vec()));
            }
            if let Some(ln) = staged.update_path_leaf_node() {
                bindings.push((
                    ln.credential().serialized_content().to_vec(),
                    ln.signature_key().as_slice().to_vec(),
                ));
            }
            Ok(Some(bindings))
        })
    }

    fn staged_incoming_proposal_leaf_bindings(
        &self,
        group_id: Vec<u8>,
        proposal_ref: Vec<u8>,
    ) -> Result<Option<crate::orchestrator::mls_provider::LeafBindingPairs>, MLSError> {
        self.check_suspended()?;
        let _storage_operation =
            self.begin_storage_operation("staged_incoming_proposal_leaf_bindings");
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        let pending = self
            .pending_incoming_proposals
            .lock()
            .map_err(|_| MLSError::ContextNotInitialized)?;
        let Some(queued) = pending.get(&(group_id.clone(), proposal_ref)) else {
            return Err(MLSError::InvalidProposalRef);
        };
        let gid = GroupId::from_slice(&group_id);
        inner.with_group_ref(&gid, |group, _provider| {
            let mut bindings = Vec::new();
            let Sender::Member(sender_idx) = queued.sender() else {
                return Err(MLSError::invalid_input(
                    "standalone proposal sender must be an active member",
                ));
            };
            let Some(sender_member) = group.members().find(|m| m.index == *sender_idx) else {
                return Err(MLSError::invalid_input(
                    "standalone proposal sender leaf is not in the group",
                ));
            };
            let sender_identity = sender_member.credential.serialized_content().to_vec();
            bindings.push((sender_identity.clone(), sender_member.signature_key));
            match queued.proposal() {
                Proposal::Add(add) => {
                    let ln = add.key_package().leaf_node();
                    bindings.push((
                        ln.credential().serialized_content().to_vec(),
                        ln.signature_key().as_slice().to_vec(),
                    ));
                }
                Proposal::Update(upd) => {
                    let ln = upd.leaf_node();
                    let new_identity = ln.credential().serialized_content().to_vec();
                    if new_identity != sender_identity {
                        return Err(MLSError::invalid_input(
                            "Update proposal cannot change credential identity",
                        ));
                    }
                    bindings.push((new_identity, ln.signature_key().as_slice().to_vec()));
                }
                _ => {}
            }
            Ok(Some(bindings))
        })
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Metadata blob encryption / decryption (ChaCha20-Poly1305)
// ═══════════════════════════════════════════════════════════════════════════

/// Encrypt a group metadata JSON blob using ChaCha20-Poly1305.
///
/// - `key`: 32-byte symmetric key derived from the MLS epoch exporter.
/// - `group_id_hex`: Hex-encoded MLS group ID (used in AAD construction).
/// - `epoch`: MLS epoch number (used in AAD construction).
/// - `metadata_version`: Monotonic metadata version counter (used in AAD).
/// - `metadata_json`: JSON-encoded `GroupMetadataV1` payload.
///
/// Returns the encrypted blob: `nonce (12) || ciphertext || tag (16)`.
pub fn mls_encrypt_metadata_blob(
    key: Vec<u8>,
    group_id_hex: String,
    epoch: u64,
    metadata_version: u64,
    metadata_json: Vec<u8>,
) -> Result<Vec<u8>, MLSError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| MLSError::invalid_input("metadata key must be 32 bytes"))?;
    let group_id =
        hex::decode(&group_id_hex).map_err(|e| MLSError::invalid_input(format!("{e}")))?;
    let metadata: crate::metadata::GroupMetadataV1 = serde_json::from_slice(&metadata_json)?;
    crate::metadata::encrypt_metadata_blob(&key, &group_id, epoch, metadata_version, &metadata)
        .map_err(|e| MLSError::Internal(format!("{e}")))
}

/// Decrypt a group metadata blob back into JSON.
///
/// - `key`: 32-byte symmetric key derived from the MLS epoch exporter.
/// - `group_id_hex`: Hex-encoded MLS group ID (used in AAD construction).
/// - `epoch`: MLS epoch number (used in AAD construction).
/// - `metadata_version`: Monotonic metadata version counter (used in AAD).
/// - `ciphertext`: Encrypted blob: `nonce (12) || ciphertext || tag (16)`.
///
/// Returns JSON-encoded `GroupMetadataV1`.
pub fn mls_decrypt_metadata_blob(
    key: Vec<u8>,
    group_id_hex: String,
    epoch: u64,
    metadata_version: u64,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, MLSError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| MLSError::invalid_input("metadata key must be 32 bytes"))?;
    let group_id =
        hex::decode(&group_id_hex).map_err(|e| MLSError::invalid_input(format!("{e}")))?;
    let metadata = crate::metadata::decrypt_metadata_blob(
        &key,
        &group_id,
        epoch,
        metadata_version,
        &ciphertext,
    )
    .map_err(|e| MLSError::Internal(format!("{e}")))?;
    serde_json::to_vec(&metadata).map_err(MLSError::from)
}

/// Encrypt raw avatar image bytes using ChaCha20-Poly1305.
///
/// Uses domain-separated AAD (appends `b"avatar"`) to prevent confusion
/// with metadata blobs encrypted under the same key.
pub fn mls_encrypt_avatar_blob(
    key: Vec<u8>,
    group_id_hex: String,
    epoch: u64,
    metadata_version: u64,
    avatar_bytes: Vec<u8>,
) -> Result<Vec<u8>, MLSError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| MLSError::invalid_input("metadata key must be 32 bytes"))?;
    let group_id =
        hex::decode(&group_id_hex).map_err(|e| MLSError::invalid_input(format!("{e}")))?;
    crate::metadata::encrypt_avatar_blob(&key, &group_id, epoch, metadata_version, &avatar_bytes)
        .map_err(|e| MLSError::Internal(format!("{e}")))
}

/// Decrypt an avatar blob back into raw image bytes.
///
/// Uses domain-separated AAD (appends `b"avatar"`).
pub fn mls_decrypt_avatar_blob(
    key: Vec<u8>,
    group_id_hex: String,
    epoch: u64,
    metadata_version: u64,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, MLSError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| MLSError::invalid_input("metadata key must be 32 bytes"))?;
    let group_id =
        hex::decode(&group_id_hex).map_err(|e| MLSError::invalid_input(format!("{e}")))?;
    crate::metadata::decrypt_avatar_blob(&key, &group_id, epoch, metadata_version, &ciphertext)
        .map_err(|e| MLSError::Internal(format!("{e}")))
}

// ─────────────────────────────────────────────────────────────────────────────
// Field-level (envelope) encryption — UniFFI surface
// ─────────────────────────────────────────────────────────────────────────────
//
// Exposes `crate::field_encryption` (AES-256-GCM payload encryption +
// HKDF-derived per-conversation keys + HMAC-SHA256 entry chain) to Swift /
// Kotlin via UniFFI. The content root key is held in-memory inside
// `MLSContextInner` and supplied by the platform; this layer never persists
// it.
impl MLSContext {
    /// Install the content root key used by all subsequent
    /// encrypt/decrypt/hmac calls. Must be exactly 32 bytes.
    pub fn set_content_root_key(&self, key: Vec<u8>) -> Result<(), MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|e| MLSError::lock_poisoned(format!("inner lock: {}", e)))?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.set_content_root_key(key)
    }

    /// Drop the in-memory content root key.
    pub fn clear_content_root_key(&self) {
        if let Ok(guard) = self.inner.lock() {
            if let Some(inner) = guard.as_ref() {
                inner.clear_content_root_key();
            }
        }
    }

    /// Encrypt `plaintext` for `conversation_id` using the installed content
    /// root key. Returns the wire-format bytes: `[version(1) | nonce(12) |
    /// ciphertext+tag]`.
    pub fn encrypt_message_payload(
        &self,
        conversation_id: String,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|e| MLSError::lock_poisoned(format!("inner lock: {}", e)))?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.with_content_root_key(|root| {
            crate::field_encryption::encrypt_payload(root, &conversation_id, &plaintext)
                .map_err(|e| MLSError::Cryptography(e.to_string()))
        })
    }

    /// Decrypt a wire-format payload produced by
    /// [`encrypt_message_payload`] for the same `conversation_id`.
    pub fn decrypt_message_payload(
        &self,
        conversation_id: String,
        wire: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|e| MLSError::lock_poisoned(format!("inner lock: {}", e)))?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.with_content_root_key(|root| {
            crate::field_encryption::decrypt_payload(root, &conversation_id, &wire)
                .map_err(|e| MLSError::Cryptography(e.to_string()))
        })
    }

    /// Compute the chained HMAC tag for a message entry:
    /// `HMAC(K_hmac, prev_hmac || message_id || payload_wire)`. Use
    /// `prev_hmac = None` for the first entry in a chain (seeded with zeros).
    pub fn compute_message_hmac(
        &self,
        conversation_id: String,
        prev_hmac: Option<Vec<u8>>,
        message_id: String,
        payload_wire: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|e| MLSError::lock_poisoned(format!("inner lock: {}", e)))?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.with_content_root_key(|root| {
            let h = crate::field_encryption::compute_entry_hmac(
                root,
                &conversation_id,
                prev_hmac.as_deref(),
                &message_id,
                &payload_wire,
            )
            .map_err(|e| MLSError::Cryptography(e.to_string()))?;
            Ok(h.to_vec())
        })
    }

    /// Constant-time verify a previously-computed HMAC tag against the
    /// chain inputs.
    pub fn verify_message_hmac(
        &self,
        conversation_id: String,
        prev_hmac: Option<Vec<u8>>,
        message_id: String,
        payload_wire: Vec<u8>,
        expected: Vec<u8>,
    ) -> Result<bool, MLSError> {
        let guard = self
            .inner
            .lock()
            .map_err(|e| MLSError::lock_poisoned(format!("inner lock: {}", e)))?;
        let inner = guard.as_ref().ok_or(MLSError::ContextClosed)?;
        inner.with_content_root_key(|root| {
            crate::field_encryption::verify_entry_hmac(
                root,
                &conversation_id,
                prev_hmac.as_deref(),
                &message_id,
                &payload_wire,
                &expected,
            )
            .map_err(|e| MLSError::Cryptography(e.to_string()))
        })
    }
}

#[cfg(test)]
mod padding_tests {
    use super::*;

    #[test]
    fn inbound_mls_message_limit_accepts_boundary_without_allocating_it() {
        assert!(
            validate_inbound_mls_message_len(MAX_INBOUND_MLS_MESSAGE_BYTES, "ciphertext").is_ok()
        );
    }

    #[test]
    fn inbound_mls_message_limit_rejects_over_boundary_without_allocating_it() {
        let error =
            validate_inbound_mls_message_len(MAX_INBOUND_MLS_MESSAGE_BYTES + 1, "ciphertext")
                .expect_err("an oversized inbound MLS message must fail closed");

        assert!(matches!(error, MLSError::InvalidInput { .. }));
        assert!(error.to_string().contains("ciphertext length"));
    }

    /// Build a fake MLS ciphertext of the given size starting with wire format byte 0x02.
    /// Real MLS ciphertexts start with a wire format byte in 0x00..=0x04;
    /// strip_padding requires this to recognise the padding envelope.
    fn fake_mls_ciphertext(len: usize) -> Vec<u8> {
        let mut ct = Vec::with_capacity(len);
        if len > 0 {
            ct.push(0x02); // valid MLS wire format byte
            for i in 1..len {
                ct.push((i % 256) as u8);
            }
        }
        ct
    }

    #[test]
    fn test_pad_strip_roundtrip_small() {
        let original = fake_mls_ciphertext(11);
        let (padded, size) = pad_ciphertext(&original);
        assert_eq!(size as usize, padded.len());
        assert!(padded.len() >= original.len() + 4); // 4-byte header
        let stripped = strip_padding(&padded);
        assert_eq!(stripped, original);
    }

    #[test]
    fn test_pad_strip_roundtrip_various_sizes() {
        // strip_padding requires data[4] (first byte of ciphertext) to be a
        // valid MLS wire format byte (0x00..=0x04), so we use fake_mls_ciphertext.
        for size in [1, 10, 100, 500, 1000, 2000, 4000, 8000, 16000] {
            let original = fake_mls_ciphertext(size);
            let (padded, padded_size) = pad_ciphertext(&original);
            assert_eq!(padded_size as usize, padded.len());
            let stripped = strip_padding(&padded);
            assert_eq!(stripped, original, "Roundtrip failed for size {}", size);
        }
    }

    #[test]
    fn test_padding_bucket_sizes() {
        // Verify padded output snaps to expected bucket boundaries
        let ct = fake_mls_ciphertext(10);
        let (padded, _) = pad_ciphertext(&ct);
        assert_eq!(
            padded.len(),
            512,
            "Small payload should snap to 512-byte bucket"
        );

        let ct = fake_mls_ciphertext(600);
        let (padded, _) = pad_ciphertext(&ct);
        assert_eq!(
            padded.len(),
            1024,
            "~600-byte payload should snap to 1024-byte bucket"
        );
    }

    #[test]
    fn test_strip_padding_unpadded_data() {
        // Data that was never padded should pass through unchanged
        let data = b"just raw bytes without padding";
        let stripped = strip_padding(data);
        assert_eq!(stripped, data);
    }

    #[test]
    fn test_strip_padding_mls_ciphertext() {
        // MLS ciphertext starts with 0x00-0x04 wire format byte.
        // If someone passes raw MLS ciphertext (not padded), strip_padding should NOT modify it.
        let mut mls_ct = vec![0x00, 0x01, 0x02, 0x03]; // first 4 bytes read as length
        mls_ct.extend_from_slice(&[0xAA; 100]);
        let stripped = strip_padding(&mls_ct);
        // claimed_len = 0x00010203 = 66051, which > data.len() - 4 = 100
        // so strip_padding returns data as-is
        assert_eq!(stripped, mls_ct);
    }

    #[test]
    fn test_strip_padding_short_data() {
        // Data shorter than 5 bytes should pass through unchanged
        let data = b"hi";
        let stripped = strip_padding(data);
        assert_eq!(stripped, data);

        let empty: &[u8] = b"";
        let stripped = strip_padding(empty);
        assert_eq!(stripped, empty);
    }
}

#[cfg(test)]
mod epoch_projection_tests {
    use super::validate_projected_epoch;
    use crate::error::MLSError;

    #[test]
    fn epoch_cleanup_requires_exact_durable_projection() {
        assert!(validate_projected_epoch(8, 8).is_ok());
        assert!(matches!(
            validate_projected_epoch(8, 7),
            Err(MLSError::EpochMismatch {
                local: 8,
                remote: 7
            })
        ));
        assert!(matches!(
            validate_projected_epoch(8, 9),
            Err(MLSError::EpochMismatch {
                local: 8,
                remote: 9
            })
        ));
    }
}

#[cfg(test)]
mod incoming_removal_receipt_tests {
    use super::IncomingRemovalReceipt;

    #[test]
    fn unconfirmed_removal_requires_exact_inactive_successor() {
        let receipt = IncomingRemovalReceipt {
            version: 1,
            group_id: vec![1, 2],
            wire_fingerprint: [3; 32],
            source_epoch: 4,
            target_epoch: 5,
            target_credential_identity: b"did:plc:bob#phone".to_vec(),
            expected_context_hash: [6; 32],
            confirmed_context_hash: None,
        };
        assert!(receipt.proves_removal(&[1, 2], [3; 32], 5, false, [6; 32]));
        assert!(!receipt.proves_removal(&[1, 2], [3; 32], 5, true, [6; 32]));
        assert!(!receipt.proves_removal(&[1, 2], [3; 32], 4, false, [6; 32]));
        assert!(!receipt.proves_removal(&[1, 2], [3; 32], 5, false, [7; 32]));
        assert!(!receipt.proves_removal(&[1, 2], [7; 32], 5, false, [6; 32]));
        assert!(!receipt.proves_removal(&[1, 3], [3; 32], 5, false, [6; 32]));

        // A source-epoch inactive state is safe only after this exact staged
        // self-removal was confirmed in the original merge process.
        let mut confirmed = receipt;
        confirmed.confirmed_context_hash = Some([8; 32]);
        assert!(confirmed.proves_removal(&[1, 2], [3; 32], 4, false, [8; 32]));
        assert!(!confirmed.proves_removal(&[1, 2], [3; 32], 4, true, [8; 32]));
        assert!(!confirmed.proves_removal(&[1, 2], [3; 32], 6, false, [8; 32]));
    }
}

#[cfg(test)]
mod f11_f12_security_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemKeychain(Mutex<HashMap<String, Vec<u8>>>);

    #[async_trait::async_trait]
    impl crate::keychain::KeychainAccess for MemKeychain {
        async fn read(&self, key: String) -> Result<Option<Vec<u8>>, MLSError> {
            Ok(self.0.lock().unwrap().get(&key).cloned())
        }
        async fn write(&self, key: String, value: Vec<u8>) -> Result<(), MLSError> {
            self.0.lock().unwrap().insert(key, value);
            Ok(())
        }
        async fn delete(&self, key: String) -> Result<(), MLSError> {
            self.0.lock().unwrap().remove(&key);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemEpochStorage(Mutex<HashMap<(String, u64), Vec<u8>>>);

    #[async_trait::async_trait]
    impl crate::types::EpochSecretStorage for MemEpochStorage {
        async fn store_epoch_secret(
            &self,
            conversation_id: String,
            epoch: u64,
            secret_data: Vec<u8>,
        ) -> bool {
            self.0
                .lock()
                .unwrap()
                .insert((conversation_id, epoch), secret_data);
            true
        }
        async fn get_epoch_secret(&self, conversation_id: String, epoch: u64) -> Option<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .get(&(conversation_id, epoch))
                .cloned()
        }
        async fn delete_epoch_secret(&self, conversation_id: String, epoch: u64) -> bool {
            self.0
                .lock()
                .unwrap()
                .remove(&(conversation_id, epoch))
                .is_some()
        }
        async fn delete_epochs_before(&self, conversation_id: String, cutoff_epoch: u64) -> u32 {
            let mut guard = self.0.lock().unwrap();
            let before = guard.len();
            guard.retain(|(cid, ep), _| !(cid == &conversation_id && *ep < cutoff_epoch));
            (before - guard.len()) as u32
        }
    }

    fn make_ctx(dir: &std::path::Path, name: &str) -> Arc<MLSContext> {
        let db = dir.join(format!("{name}.db")).to_string_lossy().to_string();
        let ctx = MLSContext::new(
            db,
            "test-key-1234567890123456".to_string(),
            Box::new(MemKeychain::default()),
        )
        .unwrap();
        ctx.set_epoch_secret_storage(Box::new(MemEpochStorage::default()))
            .unwrap();
        ctx
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f11_process_message_update_proposal_uses_sender_leaf_and_rejects_identity_change() {
        let dir = tempfile::tempdir().unwrap();
        let alice_ctx = make_ctx(dir.path(), "alice");
        let bob_ctx = make_ctx(dir.path(), "bob");

        let alice_id = b"did:plc:alice#dev1".to_vec();
        let bob_id = b"did:plc:bob#dev1".to_vec();

        alice_ctx.create_key_package(alice_id.clone()).unwrap();
        let group = alice_ctx.create_group(alice_id.clone(), None).unwrap();
        let bob_kp = bob_ctx.create_key_package(bob_id.clone()).unwrap();
        let add_res = alice_ctx
            .add_members(
                group.group_id.clone(),
                vec![KeyPackageData {
                    data: bob_kp.key_package_data,
                }],
            )
            .unwrap();
        alice_ctx
            .merge_pending_commit(group.group_id.clone())
            .unwrap();
        bob_ctx
            .process_welcome(add_res.welcome_data, bob_id.clone(), None)
            .unwrap();

        // Bob (leaf 1) sends a self-update proposal to Alice (leaf 0).
        let update_prop_sync = bob_ctx.propose_self_update(group.group_id.clone()).unwrap();
        let processed_sync = alice_ctx
            .process_message(group.group_id.clone(), update_prop_sync.proposal_message)
            .unwrap();
        match processed_sync {
            ProcessedContent::Proposal {
                proposal: ProposalInfo::Update { info },
                ..
            } => {
                assert_eq!(
                    info.leaf_index, 1,
                    "UpdateProposalInfo.leaf_index must be sender Bob's leaf (1), not receiver Alice's own_leaf_index (0)"
                );
                assert_eq!(info.old_credential.identity, bob_id);
                assert_eq!(info.new_credential.identity, bob_id);
            }
            _ => panic!("expected Proposal::Update"),
        }

        // Also verify `process_message_async` on a second update proposal from Bob.
        let alice_ctx_2 = make_ctx(dir.path(), "alice2");
        let bob_ctx_2 = make_ctx(dir.path(), "bob2");
        alice_ctx_2.create_key_package(alice_id.clone()).unwrap();
        let group_2 = alice_ctx_2.create_group(alice_id, None).unwrap();
        let bob_kp_2 = bob_ctx_2.create_key_package(bob_id.clone()).unwrap();
        let add_res_2 = alice_ctx_2
            .add_members(
                group_2.group_id.clone(),
                vec![KeyPackageData {
                    data: bob_kp_2.key_package_data,
                }],
            )
            .unwrap();
        alice_ctx_2
            .merge_pending_commit(group_2.group_id.clone())
            .unwrap();
        bob_ctx_2
            .process_welcome(add_res_2.welcome_data, bob_id.clone(), None)
            .unwrap();

        let update_prop_async = bob_ctx_2
            .propose_self_update(group_2.group_id.clone())
            .unwrap();
        let processed_async = alice_ctx_2
            .process_message_async(group_2.group_id.clone(), update_prop_async.proposal_message)
            .await
            .unwrap();
        match processed_async {
            ProcessedContent::Proposal {
                proposal: ProposalInfo::Update { info },
                ..
            } => {
                assert_eq!(
                    info.leaf_index, 1,
                    "process_message_async UpdateProposalInfo.leaf_index must be sender Bob's leaf (1)"
                );
                assert_eq!(info.old_credential.identity, bob_id);
                assert_eq!(info.new_credential.identity, bob_id);
            }
            _ => panic!("expected Proposal::Update"),
        }

        // Verify `build_update_proposal_info` rejects credential identity change
        // (e.g., if leaf 0 / Alice attempted to update leaf 0's credential to Bob's identity)
        // and rejects non-member senders.
        {
            let guard = alice_ctx_2.inner.lock().unwrap();
            let inner = guard.as_ref().unwrap();
            let pending_props = alice_ctx_2.pending_incoming_proposals.lock().unwrap();
            let group_state = inner.groups.get(&group_2.group_id).expect("group loaded");
            let mls_group = &group_state.group;
            let queued_update = pending_props
                .values()
                .find_map(|qp| match qp.proposal() {
                    Proposal::Update(up) => Some(up),
                    _ => None,
                })
                .expect("Bob's UpdateProposal should be staged in pending_incoming_proposals");

            // Bob's UpdateProposal carries `bob_id`, while leaf 0 is `alice_id`:
            assert!(matches!(
                build_update_proposal_info(
                    mls_group,
                    &Sender::Member(LeafNodeIndex::new(0)),
                    queued_update,
                ),
                Err(MLSError::InvalidInput { .. })
            ));

            assert!(matches!(
                build_update_proposal_info(mls_group, &Sender::NewMemberProposal, queued_update),
                Err(MLSError::InvalidInput { .. })
            ));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn f12_mls_message_and_key_package_reject_trailing_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let alice_ctx = make_ctx(dir.path(), "alice");
        let bob_ctx = make_ctx(dir.path(), "bob");
        let carol_ctx = make_ctx(dir.path(), "carol");

        let alice_id = b"did:plc:alice#dev1".to_vec();
        let bob_id = b"did:plc:bob#dev1".to_vec();
        let carol_id = b"did:plc:carol#dev1".to_vec();

        // 1. KeyPackage with trailing bytes must be rejected across all extractors + add_members.
        let bob_kp_trailing = {
            let kp = bob_ctx.create_key_package(bob_id.clone()).unwrap();
            let mut bytes = kp.key_package_data;
            bytes.extend_from_slice(&[0xde, 0xad]);
            bytes
        };
        assert!(matches!(
            mls_extract_key_package_identity(bob_kp_trailing.clone()),
            Err(MLSError::SerializationError)
        ));
        assert!(matches!(
            mls_extract_key_package_signature_public_key(bob_kp_trailing.clone()),
            Err(MLSError::SerializationError)
        ));
        assert!(matches!(
            mls_extract_key_package_signature_algorithm(bob_kp_trailing.clone()),
            Err(MLSError::SerializationError)
        ));
        assert!(matches!(
            mls_compute_key_package_hash(bob_kp_trailing.clone()),
            Err(MLSError::SerializationError)
        ));
        assert!(matches!(
            alice_ctx.compute_key_package_hash(bob_kp_trailing.clone()),
            Err(MLSError::SerializationError)
        ));

        alice_ctx.create_key_package(alice_id.clone()).unwrap();
        let group = alice_ctx.create_group(alice_id, None).unwrap();
        assert!(matches!(
            alice_ctx.add_members(
                group.group_id.clone(),
                vec![KeyPackageData {
                    data: bob_kp_trailing
                }],
            ),
            Err(MLSError::SerializationError)
        ));

        // 2. Welcome with trailing bytes must be rejected before consuming KeyPackage.
        let bob_kp_valid = bob_ctx.create_key_package(bob_id.clone()).unwrap();
        let add_res = alice_ctx
            .add_members(
                group.group_id.clone(),
                vec![KeyPackageData {
                    data: bob_kp_valid.key_package_data,
                }],
            )
            .unwrap();
        alice_ctx
            .merge_pending_commit(group.group_id.clone())
            .unwrap();

        let mut welcome_trailing = add_res.welcome_data.clone();
        welcome_trailing.extend_from_slice(&[0xde, 0xad]);
        assert!(matches!(
            bob_ctx.process_welcome(welcome_trailing, bob_id.clone(), None),
            Err(MLSError::SerializationError)
        ));

        // Clean Welcome still succeeds because KeyPackage was not consumed on deserialization error!
        bob_ctx
            .process_welcome(add_res.welcome_data, bob_id, None)
            .unwrap();

        // 3. Application ciphertext (unpadded raw MLS wire format) with trailing bytes must be rejected.
        let enc = alice_ctx
            .encrypt_message(group.group_id.clone(), b"hello".to_vec())
            .unwrap();
        let mut raw_ct_trailing = strip_padding(&enc.ciphertext).to_vec();
        raw_ct_trailing.extend_from_slice(&[0xde, 0xad]);
        assert!(matches!(
            bob_ctx.process_message(group.group_id.clone(), raw_ct_trailing.clone()),
            Err(MLSError::SerializationError)
        ));
        assert!(matches!(
            bob_ctx
                .process_message_async(group.group_id.clone(), raw_ct_trailing.clone())
                .await,
            Err(MLSError::SerializationError)
        ));
        assert!(matches!(
            bob_ctx.decrypt_message(group.group_id.clone(), raw_ct_trailing),
            Err(MLSError::SerializationError)
        ));

        // 4. Commit with trailing bytes must be rejected in `process_commit`.
        let carol_kp = carol_ctx.create_key_package(carol_id).unwrap();
        let add_carol = alice_ctx
            .add_members(
                group.group_id.clone(),
                vec![KeyPackageData {
                    data: carol_kp.key_package_data,
                }],
            )
            .unwrap();
        let mut commit_trailing = add_carol.commit_data.clone();
        commit_trailing.extend_from_slice(&[0xde, 0xad]);
        assert!(matches!(
            bob_ctx.process_commit(group.group_id.clone(), commit_trailing),
            Err(MLSError::SerializationError)
        ));
    }
}
