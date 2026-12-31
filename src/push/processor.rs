//! Synchronous, zero-Tokio push notification processor (`Spec §6.2`, `G1`).
//!
//! Enforces:
//! - `G1`: Zero Tokio worker pool; `OpenMode::PushExtension` (`cache_size = -512`, `mmap_size = 0`);
//!   lazy-loads **only** the target `MlsGroup` (never all groups or all KeyPackages).
//! - `I4` (`F-02`): Every `ApplicationMessage` sender leaf must match a DID-rooted authorized
//!   ATProto device signature key before persisting. All MLS Commits and control operations are
//!   unconditionally deferred to foreground sync via `NSE_DEFERRED_CONTROL_OP` so the NSE never
//!   executes PQ ratchet-tree mutations under iOS's 24 MB memory cap.
//! - `I6`: All network fetches (`fetch_missing_entries`) execute
//!   strictly **outside** `BEGIN IMMEDIATE`.
//! - `I7`: `MlsAccountDb::write_tx` reconciles `PRAGMA data_version` inside `BEGIN IMMEDIATE`.
//! - `I10`: Never refreshes OAuth; if `fetch_required`/gap needs network and cached `chat-dpop`
//!   is missing/expired (or `transport` is `None`), returns clean `"New encrypted message"` fallback.
//! - `I11`: Closes the SQLite handle completely and emits `blue.catbird.mls.nseDidCommit`.
//! - `I12`: Rejects inline ciphertext payloads exceeding `INLINE_CIPHERTEXT_MAX_BYTES` (`2200` B).
//! - `I13`: Verifies `PrivateMessageAadEnvelope` `archive_commitment` in constant time when present.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
#[cfg(test)]
use openmls::prelude::tls_codec::Deserialize as TlsDeserialize;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(test)]
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::chat_v2::transcript::SignedMutationKind;
#[cfg(test)]
use crate::client::verify_control_entry_receipt_with_key;
use crate::client::{chat_wire, CatbirdMlsClient, PlatformHttpHeader};
use crate::error::MLSError;
use crate::keychain::KeychainAccess;
use crate::metadata::{decrypt_metadata_snapshot, derive_metadata_key_from_group};
use crate::storage::{
    ConversationRow, GroupMetadataRow, MessageRow, MlsAccountDb, OpenMlsKvStorage, OpenMode,
    RusqliteKvBackend, SqlReadTx, SqlTx,
};
#[cfg(test)]
use crate::storage::{KvWriteBatch, KvWriteOverlay};

use super::{
    should_inline_push_ciphertext, DARWIN_NSE_DID_COMMIT_NOTIFICATION, INLINE_CIPHERTEXT_MAX_BYTES,
    NSE_DEFERRED_CONTROL_OP,
};

pub(crate) const NATIVE_ARCHIVE_RECEIPT_OP: &str = "native_archive_receipt";

/// Normalized classification of a [`PushWakePayload::kind`] value (`P0 S4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum PushWakeKind {
    Application,
    Commit,
    ControlTransition,
    Welcome,
    Request,
    GroupJoinFulfillmentNeeded,
    GroupJoinRequestPending,
    DeviceAdded,
    Other { raw: String },
}

impl PushWakeKind {
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "deviceAdded" | "device_added" | "device-added" | "mls_device_added" => {
                Self::DeviceAdded
            }
            "application"
            | "applicationMessage"
            | "application_message"
            | "message"
            | "mls_message" => Self::Application,
            "commit" => Self::Commit,
            "controlTransition" | "control_transition" => Self::ControlTransition,
            "welcome" => Self::Welcome,
            "request" | "directRequest" | "direct_request" | "mls_message_request" => Self::Request,
            "groupJoinFulfillmentNeeded" | "group_join_fulfillment_needed" => {
                Self::GroupJoinFulfillmentNeeded
            }
            "groupJoinRequestPending" | "group_join_request_pending" => {
                Self::GroupJoinRequestPending
            }
            other => Self::Other {
                raw: other.to_owned(),
            },
        }
    }
}

/// Structured metadata-only push wake delivered via `nest` (`Spec §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct PushWakePayload {
    pub kind: String,
    pub conversation_id: String,
    pub generation: i64,
    pub entry_seq: i64,
    pub message_id: String,
    pub recipient_account_hash: String,
    pub fetch_required: bool,
    pub sender_did: Option<String>,
    pub inline_ciphertext: Option<Vec<u8>>,
}

/// Authorized peer device signing key published in the user's ATProto repo (`ADR-009` / `I4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct AuthorizedPeerDeviceKey {
    pub did: String,
    pub device_id: String,
    pub signature_public_key: Vec<u8>,
}

/// Sequenced `chat.entries` item fetched during push gap catch-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct FetchedPushEntry {
    pub entry_id: String,
    pub seq: i64,
    pub epoch: i64,
    pub entry_kind: String,
    pub sender_did: String,
    pub mls_bytes: Vec<u8>,
    /// JSON-encoded actor-signed request returned by `getEntries`.
    #[serde(default)]
    pub signed_request: Option<Vec<u8>>,
    /// JSON-encoded sequencer receipt returned by `getEntries`.
    #[serde(default)]
    pub sequencer_receipt: Option<Vec<u8>>,
}

/// Encrypted `chat.metadata_snapshots` blob fetched on group metadata cache miss (`1A`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct FetchedMetadataSnapshot {
    pub epoch: i64,
    pub metadata_version: i64,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Response bundle returned by [`PushFetchTransport::fetch_missing_entries`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct PushFetchBundle {
    pub entries: Vec<FetchedPushEntry>,
    pub metadata_snapshot: Option<FetchedMetadataSnapshot>,
    /// Legacy transport hints. Device authorization uses repository-proven directory rows.
    pub authorized_device_keys: Vec<AuthorizedPeerDeviceKey>,
}

/// Decrypted `INSendMessageIntent` / Android FCM notification fields (`Spec §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct NotificationPreview {
    pub message_id: String,
    pub conversation_id: String,
    pub sender_did: String,
    pub sender_display_name: Option<String>,
    pub group_title: Option<String>,
    pub body: String,
    pub epoch: i64,
    pub seq: i64,
    pub from_cache: bool,
    pub fallback_generic: bool,
    pub darwin_notification_name: String,
    pub receipt_verified: bool,
    pub is_own_sibling_sender: bool,
    /// A decrypted control frame is silent even when its body is empty. The default
    /// keeps existing host-created fallback and device-added previews visible.
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = true))]
    #[serde(default = "legacy_preview_is_displayable")]
    pub is_displayable: bool,
}

fn legacy_preview_is_displayable() -> bool {
    true
}

/// Synchronous keystore interface for NSE / FCM (`sha256(normalized_did)`-keyed, zero OAuth refresh).
pub trait PushKeystore: Send + Sync {
    /// Load the 32-byte raw SQLCipher DB key for `<account_did_hash>.db`.
    fn load_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError>;

    /// Load a serialized OpenMLS signature keypair from platform Keychain/Keystore if stored externally.
    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError>;

    /// Return a non-expired cached `chat-dpop` / service-auth JWT, or `None` if missing/expired (`I10`).
    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, MLSError>;
}

/// Synchronous blocking HTTP transport for NSE / FCM catch-up (`G1` — zero Tokio runtime).
pub trait PushFetchTransport: Send + Sync {
    /// Fetch getEntries at the configured service with this exact query, signed headers, and cached authorization.
    fn fetch_missing_entries(
        &self,
        canonical_query: String,
        read_headers: Vec<PlatformHttpHeader>,
        chat_dpop_token: String,
    ) -> Result<PushFetchBundle, MLSError>;

    /// Legacy callback retained for host compatibility. The foreground SDK verifies repository proofs.
    fn get_authorized_device_keys(
        &self,
        did: String,
        chat_dpop_token: Option<String>,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError>;
}

struct PushKeychainAdapter {
    keystore: Arc<dyn PushKeystore>,
}

#[async_trait::async_trait]
impl KeychainAccess for PushKeychainAdapter {
    async fn read(&self, key: String) -> Result<Option<Vec<u8>>, MLSError> {
        self.keystore.load_signature_keypair(key)
    }

    async fn write(&self, _key: String, _value: Vec<u8>) -> Result<(), MLSError> {
        Ok(())
    }

    async fn delete(&self, _key: String) -> Result<(), MLSError> {
        Ok(())
    }
}

#[cfg(test)]
fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn resolve_push_db_path(storage_root: &Path, account_did_hash: &str) -> Result<PathBuf, MLSError> {
    if account_did_hash.len() != 64 || !account_did_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MLSError::invalid_input(
            "account_did_hash must be 64 hexadecimal characters (sha256(normalized_did))",
        ));
    }
    let normalized_hash = account_did_hash.to_ascii_lowercase();
    let filename = format!("{normalized_hash}.db");
    if storage_root
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name == "catbird-mls")
    {
        Ok(storage_root.join(filename))
    } else {
        Ok(storage_root.join("catbird-mls").join(filename))
    }
}

pub(crate) fn root_did_from_credential_bytes(
    identity_bytes: &[u8],
) -> Result<(String, String), MLSError> {
    let identity_str = std::str::from_utf8(identity_bytes).map_err(|_| {
        MLSError::insufficient_permissions("I4/F-02: MLS leaf credential identity is not UTF-8")
    })?;
    let root_did = identity_str
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if !root_did.starts_with("did:") {
        return Err(MLSError::insufficient_permissions(format!(
            "I4/F-02: MLS leaf credential `{identity_str}` does not start with a valid DID"
        )));
    }
    let device_id = identity_str
        .split_once('#')
        .map(|(_, dev)| dev.to_string())
        .unwrap_or_default();
    Ok((root_did, device_id))
}

pub(crate) fn extract_classified_body_and_verify_aad(
    decrypted_bytes: &[u8],
    aad_bytes: &[u8],
) -> Result<
    (
        crate::messaging::receive::ParsedMessageBody,
        Option<[u8; 32]>,
        Option<crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope>,
    ),
    MLSError,
> {
    crate::messaging::receive::extract_classified_body_and_verify_aad(decrypted_bytes, aad_bytes)
}

pub(crate) fn classify_canonical_message_body(
    payload_bytes: &[u8],
) -> Result<crate::messaging::receive::ParsedMessageBody, MLSError> {
    crate::messaging::receive::classify_canonical_message_body(payload_bytes)
}

fn deserialize_cbor_bytes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    struct Bytes;
    impl<'de> serde::de::Visitor<'de> for Bytes {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a CBOR byte string")
        }
        fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
            Ok(bytes.to_vec())
        }
        fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(bytes)
        }
    }
    deserializer.deserialize_bytes(Bytes)
}

fn authenticated_application_message_id(
    aad: &[u8],
    conversation_id: &str,
    _fixture_message_id: &str,
) -> Result<String, MLSError> {
    if let Some(cbor) = aad.strip_prefix(b"CATBIRD-CHAT-MLS-AAD-MESSAGE\0") {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ApplicationIdentity {
            #[serde(deserialize_with = "deserialize_cbor_bytes")]
            conversation_id: Vec<u8>,
            #[serde(deserialize_with = "deserialize_cbor_bytes")]
            message_id: Vec<u8>,
        }
        let identity: ApplicationIdentity = serde_ipld_dagcbor::from_slice(cbor).map_err(|e| {
            MLSError::Cryptography(format!("invalid application identity AAD: {e}"))
        })?;
        let cid = uuid::Uuid::parse_str(conversation_id).map_err(|e| {
            MLSError::Cryptography(format!("invalid application conversation UUID: {e}"))
        })?;
        let message_id = uuid::Uuid::from_slice(&identity.message_id).map_err(|e| {
            MLSError::Cryptography(format!("invalid application message UUID: {e}"))
        })?;
        if identity.conversation_id.as_slice() != cid.as_bytes()
            || message_id.get_version_num() != 4
        {
            return Err(MLSError::Cryptography(
                "application AAD conversation/message identity mismatch".into(),
            ));
        }
        return Ok(message_id.to_string());
    }
    #[cfg(any(test, feature = "sim", feature = "test-utils"))]
    if crate::messaging::receive::PrivateMessageAadEnvelope::from_aad_bytes(aad).is_ok() {
        // Standalone MLS fixtures predate the canonical transport; never a production fallback.
        return Ok(_fixture_message_id.to_owned());
    }
    Err(MLSError::Cryptography(
        "push application is missing canonical authenticated identity".into(),
    ))
}

pub(crate) trait DeviceKeyAuthorization {
    fn authorizes(
        &self,
        did: &str,
        device_id: &str,
        signature_key: &[u8],
    ) -> Result<bool, MLSError>;
}

impl DeviceKeyAuthorization for HashMap<String, Vec<AuthorizedPeerDeviceKey>> {
    fn authorizes(
        &self,
        did: &str,
        device_id: &str,
        signature_key: &[u8],
    ) -> Result<bool, MLSError> {
        let Some(keys) = self.get(did) else {
            return Err(MLSError::insufficient_permissions(format!(
                "I4/F-02: no verified ATProto device keys found for sender DID `{did}`"
            )));
        };
        Ok(keys.iter().any(|key| {
            key.did == did
                && key.signature_public_key == signature_key
                && (device_id.is_empty() || key.device_id.is_empty() || key.device_id == device_id)
        }))
    }
}

/// Read only the exact sender's directory inside the transaction that applies the MLS entry.
/// Only the foreground repository verifier can establish the digest for this row.
impl DeviceKeyAuthorization for SqlTx<'_> {
    fn authorizes(
        &self,
        did: &str,
        device_id: &str,
        signature_key: &[u8],
    ) -> Result<bool, MLSError> {
        let Some(raw) = self.get_account_meta(&format!("authorized_device_keys:{did}"))? else {
            return Ok(false);
        };
        let proof = self.get_account_meta(&crate::client::verified_device_directory_key(did))?;
        if device_id.is_empty()
            || proof != Some(crate::client::verified_device_directory_digest(&raw))
        {
            return Ok(false);
        }
        let keys: Vec<AuthorizedPeerDeviceKey> = serde_json::from_str(&raw)?;
        let matches = keys.iter().any(|key| {
            key.did == did
                && key.device_id == device_id
                && key.signature_public_key == signature_key
        });
        let revoked_device =
            crate::client::deletion_authority::verified_device_revocation_key(did, device_id);
        let retired_key = format!(
            "native.verified_archive_key_cutoff:{did}:{}",
            hex::encode(signature_key)
        );
        Ok(matches
            && self.get_account_meta(&revoked_device)?.is_none()
            && self.get_account_meta(&retired_key)?.is_none())
    }
}

/// What the refusal of an unverified leaf says before the device it names.
pub(crate) const UNVERIFIED_LEAF_KEY: &str = "I4/F-02: unverified MLS leaf signature key for";

pub(crate) fn verify_leaf_binding_i4(
    identity_bytes: &[u8],
    signature_key: &[u8],
    owner_did: Option<&str>,
    authorized_map: &impl DeviceKeyAuthorization,
) -> Result<(String, String), MLSError> {
    let (root_did, device_id) = root_did_from_credential_bytes(identity_bytes)?;
    let _ = owner_did;

    if !authorized_map.authorizes(&root_did, &device_id, signature_key)? {
        return Err(MLSError::insufficient_permissions(format!(
            "{UNVERIFIED_LEAF_KEY} `{root_did}#{device_id}`"
        )));
    }
    Ok((root_did, device_id))
}

pub(crate) fn verify_staged_commit_i4(
    group: &MlsGroup,
    sender: &Sender,
    staged: &StagedCommit,
    owner_did: Option<&str>,
    authorized_map: &impl DeviceKeyAuthorization,
) -> Result<(), MLSError> {
    if let Sender::Member(leaf_idx) = sender {
        let sender_member = group
            .members()
            .find(|m| m.index == *leaf_idx)
            .ok_or_else(|| {
                MLSError::insufficient_permissions("I4/F-02: Commit sender leaf missing from group")
            })?;
        verify_leaf_binding_i4(
            sender_member.credential.serialized_content(),
            &sender_member.signature_key,
            owner_did,
            authorized_map,
        )?;
    } else {
        return Err(MLSError::insufficient_permissions(
            "I4/F-02: external/non-member Commit rejected in push processor",
        ));
    }

    for queued in staged.add_proposals() {
        let ln = queued.add_proposal().key_package().leaf_node();
        verify_leaf_binding_i4(
            ln.credential().serialized_content(),
            ln.signature_key().as_slice(),
            owner_did,
            authorized_map,
        )?;
    }

    for queued in staged.update_proposals() {
        let ln = queued.update_proposal().leaf_node();
        let new_id = ln.credential().serialized_content();
        if let Sender::Member(leaf_idx) = queued.sender() {
            let old_member = group
                .members()
                .find(|m| m.index == *leaf_idx)
                .ok_or(MLSError::InvalidCommit)?;
            if old_member.credential.serialized_content() != new_id {
                return Err(MLSError::InvalidCommit);
            }
        } else {
            return Err(MLSError::InvalidCommit);
        }
        verify_leaf_binding_i4(
            new_id,
            ln.signature_key().as_slice(),
            owner_did,
            authorized_map,
        )?;
    }

    if let Some(ln) = staged.update_path_leaf_node() {
        verify_leaf_binding_i4(
            ln.credential().serialized_content(),
            ln.signature_key().as_slice(),
            owner_did,
            authorized_map,
        )?;
    }

    Ok(())
}

fn fetched_entry_kind_matches(actual: &str, expected: &str) -> bool {
    if actual == expected {
        return true;
    }
    let fragment = expected.rsplit('#').next().unwrap_or(expected);
    actual == fragment
        || fragment.strip_suffix("Entry") == Some(actual)
        || (expected == crate::chat_v2::wire::APPLICATION_ENTRY_KIND
            && matches!(actual, "application_message" | "applicationMessage"))
}

#[cfg(test)]
struct VerifiedPushCommit {
    kind: SignedMutationKind,
    body: Value,
    next: Value,
    actor_is_own: bool,
    sequenced_at_ms: i64,
}

const FOREGROUND_SYNC_REQUIRED: &str = "NseForegroundSyncRequired";

fn foreground_sync_required() -> MLSError {
    MLSError::InvalidState(FOREGROUND_SYNC_REQUIRED.into())
}

/// Channel `postPolicy` check for a pushed post. State that is stored but unreadable defers the
/// post to foreground sync instead of falling back to "everyone may post".
fn require_push_channel_post_allowed(
    tx: &SqlTx<'_>,
    conversation_id: &str,
    sender_did: &str,
    seq: i64,
) -> Result<(), MLSError> {
    fn stored<T: serde::de::DeserializeOwned>(
        tx: &SqlTx<'_>,
        key: &str,
    ) -> Result<Option<T>, MLSError> {
        tx.get_account_meta(key)?
            .map(|raw| serde_json::from_str(&raw).map_err(|_| foreground_sync_required()))
            .transpose()
    }

    let is_channel = tx
        .get_account_meta(&format!("conversation_kind:{conversation_id}"))?
        .is_some_and(|kind| kind == "channel");
    let binding: Option<crate::metadata::WorkspaceBinding> = match stored(
        tx,
        &crate::workspaces::channel_workspace_binding_meta_key(conversation_id),
    )? {
        Some(binding) => Some(binding),
        None => tx
            .get_group_metadata(conversation_id)?
            .as_ref()
            .map(chat_wire::group_metadata_v1_from_row)
            .and_then(|meta| meta.workspace_binding),
    };
    if !is_channel && binding.is_none() {
        return Ok(());
    }
    let timeline: crate::workspaces::ChannelRoleTimeline = stored(
        tx,
        &crate::workspaces::channel_role_timeline_key(conversation_id),
    )?
    .unwrap_or_default();
    let fallback_policy = binding
        .map(|b| b.post_policy)
        .unwrap_or(crate::metadata::ChannelPostPolicy::AllMembers);
    let roster: Option<Value> = stored(tx, &chat_wire::conversation_roster_key(conversation_id))?;
    let fallback_role = chat_wire::active_roster_role(roster.as_ref(), sender_did);
    if matches!(
        timeline.evaluate_post_at_seq(sender_did, seq, fallback_policy, fallback_role),
        crate::workspaces::PostPolicyCheckOutcome::Rejected { .. }
    ) {
        return Err(foreground_sync_required());
    }
    Ok(())
}

struct VerifiedPushApplicationReceipt {
    receipt: Value,
    key: Vec<u8>,
    sender_did: String,
    sender_device_id: String,
}

fn cached_receipt_key(
    tx: &SqlTx<'_>,
    sequencer_did: &str,
    receipt: &Value,
    now_ms: i64,
) -> Result<Vec<u8>, MLSError> {
    let kid = chat_wire::sequencer_receipt_kid(sequencer_did, receipt)?;
    let document =
        crate::client::did_resolution::fresh_cached_did_document_in_tx(tx, sequencer_did, now_ms)?
            .ok_or_else(foreground_sync_required)?;
    chat_wire::decode_p256_sec1_from_did_doc(&document, sequencer_did, kid)
}

fn verify_push_application_receipt(
    tx: &SqlTx<'_>,
    entry: &FetchedPushEntry,
    conversation: &ConversationRow,
    now_ms: i64,
) -> Result<VerifiedPushApplicationReceipt, MLSError> {
    let receipt: Value =
        serde_json::from_slice(entry.sequencer_receipt.as_deref().ok_or_else(|| {
            MLSError::Cryptography("push application missing sequencerReceipt".into())
        })?)
        .map_err(|error| {
            MLSError::Cryptography(format!("push application sequencerReceipt JSON: {error}"))
        })?;
    let sequencer_did = tx.effective_conversation_sequencer(
        &conversation.conversation_id,
        conversation.generation,
        &conversation.sequencer_did,
    )?;
    let key = cached_receipt_key(tx, &sequencer_did, &receipt, now_ms)?;
    let verified = chat_wire::verify_pruned_application_receipt(
        &receipt,
        &key,
        &sequencer_did,
        &conversation.conversation_id,
        &conversation.group_id,
        &entry.entry_id,
        entry.seq,
    )?;
    if verified.generation != conversation.generation
        || (!entry.sender_did.is_empty() && entry.sender_did != verified.sender_did)
    {
        return Err(MLSError::Cryptography(
            "push application receipt generation or sender mismatch".into(),
        ));
    }
    Ok(VerifiedPushApplicationReceipt {
        receipt,
        key,
        sender_did: verified.sender_did,
        sender_device_id: verified.sender_device_id,
    })
}

/// The `sendCounter` of an application entry's signed request, when the request verifies under
/// the sender's MLS leaf key and names exactly this sender device, generation and epoch.
fn verified_push_send_counter(
    entry: &FetchedPushEntry,
    leaf_key: &[u8],
    sender_did: &str,
    sender_device_id: &str,
    generation: i64,
    epoch: i64,
) -> Option<u64> {
    let signed: Value = serde_json::from_slice(entry.signed_request.as_deref()?).ok()?;
    let body = chat_wire::verify_signed_mutation_body(
        &signed,
        SignedMutationKind::ApplicationSend,
        leaf_key,
    )
    .ok()?;
    let binds = body["actorDid"].as_str() == Some(sender_did)
        && body["actorDeviceId"].as_str() == Some(sender_device_id)
        && body["prior"]["generation"].as_i64() == Some(generation)
        && body["prior"]["epoch"].as_i64() == Some(epoch);
    binds.then(|| body["sendCounter"].as_u64()).flatten()
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn verify_push_commit_control<P: OpenMlsProvider>(
    tx: &SqlTx<'_>,
    entry: &FetchedPushEntry,
    conversation: &ConversationRow,
    group: &MlsGroup,
    provider: &P,
    owner_did: Option<&str>,
    authorized_keys: &impl DeviceKeyAuthorization,
    now_ms: i64,
) -> Result<VerifiedPushCommit, MLSError> {
    let signed_request: Value = serde_json::from_slice(
        entry
            .signed_request
            .as_deref()
            .ok_or_else(|| MLSError::Cryptography("push control missing signedRequest".into()))?,
    )
    .map_err(|e| MLSError::Cryptography(format!("push control signedRequest JSON: {e}")))?;
    let kind = signed_request
        .pointer("/body/$type")
        .and_then(Value::as_str)
        .and_then(SignedMutationKind::from_type_id)
        .filter(|kind| {
            matches!(
                kind,
                SignedMutationKind::CommitTransition
                    | SignedMutationKind::LeafRecoveryFulfillment
                    | SignedMutationKind::LeaveCommitFulfillment
            )
        })
        .ok_or_else(|| MLSError::Cryptography("push control is not a Commit transition".into()))?;
    let expected_kind = chat_wire::entry_kind_of(kind)
        .ok_or_else(|| MLSError::Cryptography("push control has no entry kind".into()))?;
    if !fetched_entry_kind_matches(&entry.entry_kind, expected_kind) {
        return Err(MLSError::Cryptography(
            "push control entry kind differs from its signed body".into(),
        ));
    }

    let unverified_body = &signed_request["body"];
    let actor_did = unverified_body["actorDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("push control missing actorDid".into()))?;
    let actor_device_id = unverified_body["actorDeviceId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("push control missing actorDeviceId".into()))?;
    let actor_member = group
        .members()
        .find(|member| {
            root_did_from_credential_bytes(member.credential.serialized_content())
                .is_ok_and(|(did, device)| did == actor_did && device == actor_device_id)
        })
        .ok_or_else(|| {
            MLSError::insufficient_permissions(
                "I4/F-02: push control actor is not a current MLS leaf",
            )
        })?;
    verify_leaf_binding_i4(
        actor_member.credential.serialized_content(),
        &actor_member.signature_key,
        owner_did,
        authorized_keys,
    )?;
    let (body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &signed_request,
        kind,
        &actor_member.signature_key,
    )?;
    let commit_bytes = body
        .pointer("/commit/bytes")
        .ok_or_else(|| MLSError::Cryptography("push Commit body missing bytes".into()))
        .and_then(chat_wire::json_bytes)?;
    if commit_bytes != entry.mls_bytes {
        return Err(MLSError::Cryptography(
            "push Commit bytes differ from signedRequest".into(),
        ));
    }

    let prior = chat_wire::canonicalize_wire_coordinate(
        &body["prior"],
        Some(&conversation.conversation_id),
    )?;
    let next = chat_wire::canonicalize_wire_coordinate(
        &body["next"],
        Some(&conversation.conversation_id),
    )?;
    let stepped_state_version = prior["stateVersion"]
        .as_i64()
        .and_then(|version| version.checked_add(1));
    if prior["generation"].as_i64() != Some(conversation.generation)
        || next["generation"].as_i64() != Some(conversation.generation)
        || next["stateVersion"].as_i64() != stepped_state_version
        || next["epoch"].as_u64() != group.epoch().as_u64().checked_add(1)
        || prior["lifecycle"].as_str() != Some("active")
        || next["lifecycle"].as_str() != Some("active")
    {
        return Err(MLSError::Cryptography(
            "push Commit does not step the local conversation coordinate".into(),
        ));
    }
    chat_wire::require_coordinate_names_group(&prior, group, provider)?;

    let receipt: Value =
        serde_json::from_slice(entry.sequencer_receipt.as_deref().ok_or_else(|| {
            MLSError::Cryptography("push control missing sequencerReceipt".into())
        })?)
        .map_err(|e| MLSError::Cryptography(format!("push control sequencerReceipt JSON: {e}")))?;
    let receipt_key = cached_receipt_key(tx, &conversation.sequencer_did, &receipt, now_ms)?;
    verify_control_entry_receipt_with_key(
        &conversation.sequencer_did,
        &conversation.conversation_id,
        &entry.entry_id,
        entry.seq,
        &receipt,
        &body,
        &request_digest,
        &receipt_key,
        None,
    )?;

    let actor_is_own = group.own_leaf_node().is_some_and(|own| {
        own.credential().serialized_content() == actor_member.credential.serialized_content()
            && own.signature_key().as_slice() == actor_member.signature_key.as_slice()
    });
    let sequenced_at_ms = receipt["issuedAtMs"].as_i64().ok_or_else(|| {
        MLSError::Cryptography("verified push control receipt has no issue time".into())
    })?;
    Ok(VerifiedPushCommit {
        sequenced_at_ms,
        kind,
        body,
        next,
        actor_is_own,
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn stage_verified_push_commit(
    tx: &SqlTx<'_>,
    keychain: Arc<dyn KeychainAccess>,
    hooks: &crate::sim_hooks::SimClientHooks,
    conversation: &ConversationRow,
    entry: &FetchedPushEntry,
    verified: &VerifiedPushCommit,
    owner_did: Option<&str>,
    authorized_keys: &impl DeviceKeyAuthorization,
) -> Result<(KvWriteBatch, bool, u64), MLSError> {
    let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
    let storage = OpenMlsKvStorage::with_keychain(&overlay, keychain);
    let provider = hooks.openmls_provider(storage);
    if verified.actor_is_own {
        let transition_id = verified.body["transitionId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("own push Commit missing transitionId".into()))?;
        let raw = tx
            .get_pending_op("commit_transition", transition_id)?
            .ok_or_else(|| {
                MLSError::Cryptography("own push Commit has no pending journal".into())
            })?;
        let pending: chat_wire::PendingCommitTransition = serde_json::from_str(&raw)
            .map_err(|e| MLSError::Internal(format!("parse pending push Commit: {e}")))?;
        let commit_sha256: [u8; 32] = Sha256::digest(&entry.mls_bytes).into();
        let pending_prior = chat_wire::canonicalize_wire_coordinate(
            &pending.prior,
            Some(&conversation.conversation_id),
        )?;
        let pending_next = chat_wire::canonicalize_wire_coordinate(
            &pending.next,
            Some(&conversation.conversation_id),
        )?;
        if pending.conversation_id != conversation.conversation_id
            || pending.transition_id != transition_id
            || pending.commit_sha256 != commit_sha256
            || pending_next != verified.next
        {
            return Err(MLSError::Cryptography(
                "own push Commit differs from pending journal".into(),
            ));
        }
        let current_group = MlsGroup::load(
            provider.storage(),
            &GroupId::from_slice(&conversation.group_id),
        )
        .map_err(|e| MLSError::Internal(format!("load pending push group: {e:?}")))?
        .ok_or_else(|| MLSError::GroupNotFound {
            message: format!(
                "MlsGroup missing for conversation {}",
                conversation.conversation_id
            ),
        })?;
        chat_wire::require_coordinate_names_group(&pending_prior, &current_group, &provider)?;
        pending.kv_batch.apply(&overlay)?;
        let group = MlsGroup::load(
            provider.storage(),
            &GroupId::from_slice(&conversation.group_id),
        )
        .map_err(|e| MLSError::Internal(format!("load applied pending push group: {e:?}")))?
        .ok_or_else(|| MLSError::GroupNotFound {
            message: format!(
                "MlsGroup missing after pending Commit for conversation {}",
                conversation.conversation_id
            ),
        })?;
        chat_wire::require_coordinate_names_group(&verified.next, &group, &provider)?;
        // The journal authenticates our earlier proposal. Recheck every device binding it
        // installs against today's authorization before applying the journal to durable storage.
        let prior_members: HashMap<_, _> = current_group.members().map(|m| (m.index, m)).collect();
        for member in group.members() {
            if !prior_members.get(&member.index).is_some_and(|old| {
                old.credential == member.credential && old.signature_key == member.signature_key
            }) {
                verify_leaf_binding_i4(
                    member.credential.serialized_content(),
                    &member.signature_key,
                    owner_did,
                    authorized_keys,
                )?;
            }
        }
        return Ok((pending.kv_batch, false, group.epoch().as_u64()));
    }
    let mut group = MlsGroup::load(
        provider.storage(),
        &GroupId::from_slice(&conversation.group_id),
    )
    .map_err(|e| MLSError::Internal(format!("load staged push group: {e:?}")))?
    .ok_or_else(|| MLSError::GroupNotFound {
        message: format!(
            "MlsGroup missing for conversation {}",
            conversation.conversation_id
        ),
    })?;
    let protocol_message = MlsMessageIn::tls_deserialize_exact(&entry.mls_bytes)
        .map_err(|e| MLSError::Cryptography(format!("deserialize push Commit: {e:?}")))?
        .try_into_protocol_message()
        .map_err(|e| MLSError::Cryptography(format!("push Commit protocol message: {e:?}")))?;
    if protocol_message.epoch() != group.epoch() {
        return Err(MLSError::Cryptography(
            "push Commit is not for the local MLS epoch".into(),
        ));
    }
    let processed = group
        .process_message(&provider, protocol_message)
        .map_err(|e| MLSError::Cryptography(format!("process push Commit: {e:?}")))?;
    let sender = processed.sender().clone();
    let actor_did = verified.body["actorDid"].as_str().unwrap_or_default();
    let actor_device_id = verified.body["actorDeviceId"].as_str().unwrap_or_default();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        return Err(MLSError::Cryptography(
            "push control is not the authenticated Commit kind".into(),
        ));
    };
    let Sender::Member(sender_index) = sender else {
        return Err(MLSError::insufficient_permissions(
            "I4/F-02: push Commit sender is not a member",
        ));
    };
    let sender_member = group
        .members()
        .find(|member| member.index == sender_index)
        .ok_or_else(|| {
            MLSError::insufficient_permissions("I4/F-02: push Commit sender leaf is missing")
        })?;
    let (sender_did, sender_device_id) =
        root_did_from_credential_bytes(sender_member.credential.serialized_content())?;
    if sender_did != actor_did || sender_device_id != actor_device_id {
        return Err(MLSError::Cryptography(
            "push Commit MLS sender differs from signed actor".into(),
        ));
    }
    verify_staged_commit_i4(
        &group,
        &Sender::Member(sender_index),
        &staged,
        owner_did,
        authorized_keys,
    )?;
    chat_wire::peer_membership::verify_staged_membership(
        tx,
        &conversation.conversation_id,
        verified.kind,
        &verified.body,
        &group,
        &staged,
        &provider,
        verified.sequenced_at_ms,
    )?;
    let removed_self = staged.self_removed();
    group
        .merge_staged_commit(&provider, *staged)
        .map_err(|e| MLSError::Cryptography(format!("merge push Commit: {e:?}")))?;
    chat_wire::require_coordinate_names_group(&verified.next, &group, &provider)?;
    Ok((overlay.into_batch(), removed_self, group.epoch().as_u64()))
}

#[cfg(target_vendor = "apple")]
fn post_darwin_nse_commit_notification() {
    use std::ffi::CString;
    extern "C" {
        fn notify_post(name: *const std::os::raw::c_char) -> u32;
    }
    if let Ok(c_name) = CString::new(DARWIN_NSE_DID_COMMIT_NOTIFICATION) {
        // SAFETY: `c_name` is a valid NUL-terminated C string for the duration of `notify_post`.
        unsafe {
            let _ = notify_post(c_name.as_ptr());
        }
    }
}

#[cfg(not(target_vendor = "apple"))]
fn post_darwin_nse_commit_notification() {}

fn is_verified_sibling_sender(
    owner_did: Option<&str>,
    own_device_id: Option<&str>,
    account_did_hash: &str,
    verified_sender_did: &str,
    verified_device_id: &str,
) -> bool {
    if verified_sender_did.trim().is_empty() || verified_device_id.trim().is_empty() {
        return false;
    }
    let Ok(canonical_sender) = crate::client::normalize_account_did(verified_sender_did) else {
        return false;
    };
    let matches_account = if let Some(owner) = owner_did {
        crate::client::normalize_account_did(owner)
            .is_ok_and(|canonical_owner| canonical_owner == canonical_sender)
    } else {
        crate::client::account_did_hash_hex(&canonical_sender)
            .is_ok_and(|hash| hash.eq_ignore_ascii_case(account_did_hash))
    };
    if !matches_account {
        return false;
    }
    match own_device_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(own_id) => !own_id.eq_ignore_ascii_case(verified_device_id.trim()),
        None => true,
    }
}

fn sender_display_name(tx: &SqlReadTx<'_>, sender_did: &str) -> Result<Option<String>, MLSError> {
    tx.conn()
        .query_row(
            "SELECT display_name FROM participant_profiles WHERE did = ?1",
            [sender_did],
            |row| row.get(0),
        )
        .optional()
        .map(Option::flatten)
        .map_err(|error| MLSError::Internal(format!("query sender profile: {error}")))
}

fn cached_push_preview(
    tx: &SqlReadTx<'_>,
    wake: &PushWakePayload,
    supplied_message_id: Option<&str>,
    group_title: Option<&str>,
    owner_did: Option<&str>,
    own_device_id: Option<&str>,
    account_did_hash: &str,
) -> Result<Option<NotificationPreview>, MLSError> {
    let row: Option<(String, String, String, String, i64, i64)> = tx
        .conn()
        .query_row(
            "SELECT message_id, sender_did, sender_device_id, plaintext_json, epoch, seq
         FROM messages WHERE conversation_id = ?1 AND (seq = ?2 OR message_id = ?3)
         ORDER BY (message_id = ?3) DESC, (seq = ?2) DESC LIMIT 1",
            rusqlite::params![wake.conversation_id, wake.entry_seq, supplied_message_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(|error| MLSError::Internal(format!("query cached push message: {error}")))?;
    let Some((message_id, sender_did, device, plaintext, epoch, seq)) = row else {
        return Ok(None);
    };
    if seq != wake.entry_seq {
        return Err(MLSError::Cryptography(
            "push wake seq differs from the cached message".into(),
        ));
    }
    if supplied_message_id.is_some_and(|supplied| supplied != message_id) {
        return Err(MLSError::Cryptography(
            "push wake messageId differs from authenticated MLS AAD".into(),
        ));
    }
    if supplied_message_id.is_none() {
        let ambiguous: bool = tx.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE conversation_id = ?1 AND seq = ?2 AND message_id != ?3)",
            rusqlite::params![wake.conversation_id, seq, message_id],
            |row| row.get(0),
        ).map_err(|e| MLSError::Internal(format!("check cached push identities: {e}")))?;
        if ambiguous {
            return Ok(Some(build_generic_fallback_preview(
                wake,
                group_title.map(str::to_owned),
            )));
        }
    }
    let parsed = classify_canonical_message_body(plaintext.as_bytes())?;
    let body = if parsed.is_displayable {
        parsed.display_body.unwrap_or_default()
    } else {
        String::new()
    };
    Ok(Some(NotificationPreview {
        receipt_verified: has_persisted_verified_receipt(
            tx.conn(),
            &wake.conversation_id,
            &message_id,
            seq,
            &sender_did,
            &device,
            &plaintext,
        )?,
        is_own_sibling_sender: is_verified_sibling_sender(
            owner_did,
            own_device_id,
            account_did_hash,
            &sender_did,
            &device,
        ),
        sender_display_name: sender_display_name(tx, &sender_did)?,
        sender_did,
        message_id,
        conversation_id: wake.conversation_id.clone(),
        group_title: group_title.map(str::to_owned),
        body,
        epoch,
        seq,
        from_cache: true,
        fallback_generic: false,
        darwin_notification_name: DARWIN_NSE_DID_COMMIT_NOTIFICATION.to_string(),
        is_displayable: parsed.is_displayable,
    }))
}

fn build_device_added_preview(wake: &PushWakePayload) -> NotificationPreview {
    let device_id = wake.conversation_id.trim();
    let message_id = if wake.message_id.trim().is_empty() {
        format!("device-added-{device_id}")
    } else {
        wake.message_id.clone()
    };
    NotificationPreview {
        message_id,
        conversation_id: wake.conversation_id.clone(),
        sender_did: wake.sender_did.clone().unwrap_or_default(),
        sender_display_name: None,
        group_title: Some("New device on your account".to_string()),
        body: "A device just signed in to your encrypted chats. If it isn't yours, open Catbird to remove it."
            .to_string(),
        epoch: 0,
        seq: wake.entry_seq,
        from_cache: false,
        fallback_generic: false,
        receipt_verified: false,
        darwin_notification_name: DARWIN_NSE_DID_COMMIT_NOTIFICATION.to_string(),
        is_own_sibling_sender: false,
        is_displayable: true,
    }
}

#[cfg(test)]
static PUSH_DB_GUARD_PREPARE_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// RAII guard ensuring `MlsAccountDb::prepare_for_background()` runs on every exit path (`I11`).
struct PushDbBackgroundGuard {
    db: MlsAccountDb,
}

impl PushDbBackgroundGuard {
    fn new(db: MlsAccountDb) -> Self {
        Self { db }
    }
}

impl std::ops::Deref for PushDbBackgroundGuard {
    type Target = MlsAccountDb;

    fn deref(&self) -> &Self::Target {
        &self.db
    }
}

impl Drop for PushDbBackgroundGuard {
    fn drop(&mut self) {
        let _ = self.db.prepare_for_background();
        #[cfg(test)]
        PUSH_DB_GUARD_PREPARE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn map_push_process_message_error<StorageError: std::fmt::Debug>(
    error: ProcessMessageError<StorageError>,
) -> MLSError {
    use openmls::framing::errors::MessageDecryptionError;
    match error {
        ProcessMessageError::ValidationError(
            ValidationError::WrongEpoch
            | ValidationError::NoPastEpochData
            | ValidationError::UnknownMember
            | ValidationError::UnableToDecrypt(
                MessageDecryptionError::GenerationOutOfBound
                | MessageDecryptionError::AeadError
                | MessageDecryptionError::SecretTreeError(_),
            ),
        ) => foreground_sync_required(),
        other => MLSError::Cryptography(format!("process_message failed: {other:?}")),
    }
}

fn fallback_body_for_wake_kind(kind: &PushWakeKind) -> &'static str {
    match kind {
        PushWakeKind::Welcome => "You were invited to an encrypted chat",
        PushWakeKind::Request => "New message request",
        PushWakeKind::ControlTransition => "Chat membership or settings updated",
        PushWakeKind::GroupJoinFulfillmentNeeded => "A member is waiting to finish joining",
        PushWakeKind::GroupJoinRequestPending => "New request to join a group chat",
        PushWakeKind::DeviceAdded => {
            "A device just signed in to your encrypted chats. If it isn't yours, open Catbird to remove it."
        }
        PushWakeKind::Application | PushWakeKind::Commit | PushWakeKind::Other { .. } => {
            "New encrypted message"
        }
    }
}

fn build_generic_fallback_preview(
    wake: &PushWakePayload,
    group_title: Option<String>,
) -> NotificationPreview {
    let kind = PushWakeKind::parse(&wake.kind);
    if matches!(kind, PushWakeKind::DeviceAdded) {
        return build_device_added_preview(wake);
    }
    NotificationPreview {
        message_id: wake.message_id.clone(),
        conversation_id: wake.conversation_id.clone(),
        sender_did: wake.sender_did.clone().unwrap_or_default(),
        sender_display_name: None,
        group_title,
        body: fallback_body_for_wake_kind(&kind).to_string(),
        epoch: 0,
        seq: wake.entry_seq,
        from_cache: false,
        fallback_generic: true,
        receipt_verified: false,
        darwin_notification_name: DARWIN_NSE_DID_COMMIT_NOTIFICATION.to_string(),
        is_own_sibling_sender: false,
        is_displayable: true,
    }
}

/// Shared synchronous push processor for iOS `NotificationServiceExtension` and Android FCM (`Spec §6.2`).
pub fn process_push_notification(
    storage_root: &Path,
    account_did_hash: &str,
    keystore: Arc<dyn PushKeystore>,
    transport: Option<Arc<dyn PushFetchTransport>>,
    wake: &PushWakePayload,
) -> Result<NotificationPreview, MLSError> {
    process_push_notification_with_hooks(
        storage_root,
        account_did_hash,
        keystore,
        transport,
        wake,
        &crate::sim_hooks::SimClientHooks::system_default(),
    )
}

/// Deterministic simulation entry point for [`process_push_notification`], routing wall-clock
/// timestamps and OpenMLS provider randomness through [`crate::sim_hooks::SimClientHooks`].
pub fn process_push_notification_with_hooks(
    storage_root: &Path,
    account_did_hash: &str,
    keystore: Arc<dyn PushKeystore>,
    transport: Option<Arc<dyn PushFetchTransport>>,
    wake: &PushWakePayload,
    hooks: &crate::sim_hooks::SimClientHooks,
) -> Result<NotificationPreview, MLSError> {
    use openmls::prelude::tls_codec::Deserialize as TlsDeserialize;

    if !wake.recipient_account_hash.is_empty()
        && !wake
            .recipient_account_hash
            .eq_ignore_ascii_case(account_did_hash)
    {
        return Err(MLSError::invalid_input(
            "wake.recipient_account_hash does not match target account_did_hash",
        ));
    }

    let wake_kind = PushWakeKind::parse(&wake.kind);

    // P0 S4: handle `DeviceAdded` security wakes authoritatively across iOS NSE and Android FCM
    // before touching any conversation lookup (`wake.conversation_id` carries the new `device_id`).
    if matches!(wake_kind, PushWakeKind::DeviceAdded) {
        return Ok(build_device_added_preview(wake));
    }

    // I12: enforce 2,200-byte inline push ciphertext cap strictly before touching crypto.
    if let Some(ref ct) = wake.inline_ciphertext {
        if !should_inline_push_ciphertext(ct) {
            return Err(MLSError::invalid_input(format!(
                "I12 violation: inline push ciphertext ({} bytes) exceeds INLINE_CIPHERTEXT_MAX_BYTES ({INLINE_CIPHERTEXT_MAX_BYTES})",
                ct.len()
            )));
        }
    }
    let supplied_message_id = wake.message_id.trim();
    let legacy_missing_id = supplied_message_id
        .strip_prefix("msg-")
        .and_then(|seq| seq.parse::<i64>().ok())
        == Some(wake.entry_seq);
    let supplied_message_id =
        (!supplied_message_id.is_empty() && !legacy_missing_id).then_some(supplied_message_id);

    let db_path = resolve_push_db_path(storage_root, account_did_hash)?;
    if !db_path.exists() {
        return Ok(build_generic_fallback_preview(wake, None));
    }

    let raw_key_vec = Zeroizing::new(keystore.load_db_key(account_did_hash.to_ascii_lowercase())?);
    let db_key_32: Zeroizing<[u8; 32]> =
        Zeroizing::new(<[u8; 32]>::try_from(raw_key_vec.as_slice()).map_err(|_| {
            MLSError::invalid_input("PushKeystore::load_db_key must return exactly 32 bytes")
        })?);

    let db = PushDbBackgroundGuard::new(MlsAccountDb::open_native(
        &db_path,
        &db_key_32,
        OpenMode::PushExtension,
    )?);
    let keychain_adapter: Arc<dyn KeychainAccess> = Arc::new(PushKeychainAdapter {
        keystore: Arc::clone(&keystore),
    });
    db.set_keychain(Arc::clone(&keychain_adapter));

    // -------------------------------------------------------------------------
    // Phase 1: Read-only pre-flight (no write lock, lazy single-group load).
    // -------------------------------------------------------------------------
    struct PreflightState {
        cached_preview: Option<NotificationPreview>,
        convo: Option<ConversationRow>,
        cached_title: Option<String>,
        owner_did: Option<String>,
        own_device_id: Option<String>,
        is_channel: bool,
        channel_leaf_count: u32,
        channel_notification_mode: crate::client::channel_scaling::ChannelNotificationMode,
    }

    let is_direct_non_message_wake = matches!(
        wake_kind,
        PushWakeKind::Welcome
            | PushWakeKind::Request
            | PushWakeKind::GroupJoinFulfillmentNeeded
            | PushWakeKind::GroupJoinRequestPending
    );

    let preflight = db.read_tx(|tx| {
        let owner_did = tx.get_account_meta("owner_did")?;
        let own_device_id = tx.get_account_meta("device_id")?;
        let convo = tx.get_conversation(&wake.conversation_id)?;
        let cached_meta = tx.get_group_metadata(&wake.conversation_id)?;
        let cached_title = cached_meta
            .as_ref()
            .and_then(|m| m.title.clone())
            .or_else(|| convo.as_ref().and_then(|c| c.title.clone()));

        let is_channel = tx
            .get_account_meta(&format!("conversation_kind:{}", wake.conversation_id))?
            .as_deref()
            == Some("channel");
        let channel_leaf_count = tx
            .get_account_meta(&crate::client::channel_scaling::channel_leaf_count_key(
                &wake.conversation_id,
            ))?
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let channel_member_count = tx
            .get_account_meta(&crate::client::channel_scaling::channel_member_count_key(
                &wake.conversation_id,
            ))?
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or_else(|| {
                tx.get_account_meta(&chat_wire::conversation_roster_key(&wake.conversation_id))
                    .ok()
                    .flatten()
                    .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                    .and_then(|v| v.as_object().map(|m| m.len() as u32))
                    .unwrap_or(0)
            });
        let channel_notification_mode = tx
            .get_account_meta(&crate::client::channel_scaling::channel_notification_mode_key(
                &wake.conversation_id,
            ))?
            .and_then(|raw| {
                crate::client::channel_scaling::ChannelNotificationMode::from_wire_str(&raw).ok()
            })
            .unwrap_or_else(|| {
                crate::client::channel_scaling::ChannelNotificationMode::default_for_channel_member_count(
                    channel_member_count,
                )
            });

        let cached_preview = if is_direct_non_message_wake {
            None
        } else {
            cached_push_preview(
                tx,
                wake,
                supplied_message_id,
                cached_title.as_deref(),
                owner_did.as_deref(),
                own_device_id.as_deref(),
                account_did_hash,
            )?
        };
        Ok(PreflightState {
            cached_preview,
            convo,
            cached_title,
            owner_did,
            own_device_id,
            is_channel,
            channel_leaf_count,
            channel_notification_mode,
        })
    })?;

    if is_direct_non_message_wake {
        return Ok(build_generic_fallback_preview(wake, preflight.cached_title));
    }

    if let Some(cached) = preflight.cached_preview {
        return Ok(cached);
    }

    let Some(convo) = preflight.convo else {
        return Ok(build_generic_fallback_preview(wake, None));
    };

    // Phase 2 Scalable MLS Channels push policy (`Spec §6.2 #7`, `§6.5`, `7A`):
    // 1. Per-channel notification mode (`mentions` default >50 members; `muted` suppresses):
    //    under `7A` (zero mention hints), `Mentions` and `Muted` suppress background application
    //    wakes without loading `MlsGroup` or fetching from `mls-ds`.
    // 2. Content-free wakes for large channels (`> 100` active leaves): NEVER load the large
    //    `MlsGroup` ratchet tree or call `fetch_missing_entries` inside the 24 MB iOS NSE /
    //    Android push processor; return a content-free displayable fallback so the main app
    //    decrypts on foreground/sync.
    if preflight.is_channel {
        if matches!(wake_kind, PushWakeKind::Application)
            && !preflight
                .channel_notification_mode
                .allows_background_application_wake()
        {
            let mut suppressed = build_generic_fallback_preview(wake, preflight.cached_title);
            suppressed.is_displayable = false;
            suppressed.epoch = convo.epoch;
            return Ok(suppressed);
        }
        if preflight.channel_leaf_count
            > crate::client::channel_scaling::CHANNEL_CONTENT_FREE_WAKE_LEAF_THRESHOLD
        {
            let mut preview = build_generic_fallback_preview(wake, preflight.cached_title);
            preview.epoch = convo.epoch;
            if matches!(wake_kind, PushWakeKind::Application) {
                preview.body = "New channel message".to_string();
            }
            return Ok(preview);
        }
    }

    // A wake carries no signed I13 receipt. Fetch the sequenced entry even when ciphertext was
    // inlined so the NSE cannot advance a cursor from wake/server metadata alone. When offline,
    // a contiguous inline application may still produce a verified preview, but its transaction
    // is rolled back because the wake cannot authorize a durable sequence advance.
    // -------------------------------------------------------------------------
    // Phase 2: Network fetch STRICTLY OUTSIDE any SQLite write transaction (I6, I10).
    // -------------------------------------------------------------------------
    let chat_dpop_token = if transport.is_some() {
        keystore
            .load_cached_chat_dpop_token(account_did_hash.to_ascii_lowercase())
            .ok()
            .flatten()
            .filter(|token| !token.trim().is_empty())
    } else {
        None
    };
    let network = transport.as_ref().zip(chat_dpop_token.as_ref());
    // The wake a gateway delivers names no message id, only the conversation, generation and
    // sequence. That is enough: a canonical application message carries its own id in its
    // authenticated data, which is where the preview's id comes from. An id the wake does
    // supply is still cross-checked against it below.
    const MAX_PUSH_CATCHUP_ENTRIES: usize = 100;
    const MAX_PUSH_ENTRY_MLS_BYTES: usize = 2 * 1024 * 1024;
    const MAX_PUSH_BUNDLE_TOTAL_BYTES: usize = 4 * 1024 * 1024;
    let inline_preview = if !wake.fetch_required
        && fetched_entry_kind_matches(&wake.kind, crate::chat_v2::wire::APPLICATION_ENTRY_KIND)
    {
        wake.inline_ciphertext
            .as_ref()
            .filter(|ct| ct.len() <= MAX_PUSH_ENTRY_MLS_BYTES)
            .map(|ciphertext| (supplied_message_id.unwrap_or_default(), ciphertext))
    } else {
        None
    };
    let mut preview_only = false;
    let inline_bundle = |message_id: &str, inline_ciphertext: &[u8]| PushFetchBundle {
        entries: vec![FetchedPushEntry {
            entry_id: message_id.to_owned(),
            seq: wake.entry_seq,
            epoch: convo.epoch,
            entry_kind: crate::chat_v2::wire::APPLICATION_ENTRY_KIND.to_owned(),
            sender_did: wake.sender_did.clone().unwrap_or_default(),
            mls_bytes: inline_ciphertext.to_vec(),
            signed_request: None,
            sequencer_receipt: None,
        }],
        metadata_snapshot: None,
        authorized_device_keys: Vec::new(),
    };
    let fetch_bundle = if let Some((net, token)) = network {
        let signed_read = db.read_tx(|tx| {
            let did = tx
                .get_account_meta("owner_did")?
                .ok_or_else(|| MLSError::InvalidState("missing enrolled push account".into()))?;
            if !crate::client::account_did_hash_hex(&did)?.eq_ignore_ascii_case(account_did_hash) {
                return Err(MLSError::InvalidState(
                    "push account differs from stored identity".into(),
                ));
            }
            let device = tx
                .get_account_meta("device_id")?
                .and_then(|id| uuid::Uuid::parse_str(&id).ok())
                .filter(|id| {
                    id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122
                })
                .ok_or_else(|| MLSError::InvalidState("missing enrolled push device".into()))?
                .to_string();
            let query = chat_wire::canonical_query_string(&[
                ("actorDeviceId", &device),
                ("afterSeq", &convo.last_seq.to_string()),
                ("conversationId", &wake.conversation_id),
                ("limit", "25"),
            ]);
            let headers = chat_wire::build_chat_read_headers(
                "blue.catbird.chat.getEntries",
                &query,
                &did,
                &device,
                &CatbirdMlsClient::enrolled_signer_in(tx)?,
                hooks.now_ms(),
            )?;
            Ok((query, headers))
        });
        match signed_read
            .and_then(|(query, headers)| net.fetch_missing_entries(query, headers, token.clone()))
        {
            Ok(bundle) => bundle,
            Err(_error) => {
                let Some((message_id, inline_ciphertext)) = inline_preview else {
                    return Ok(build_generic_fallback_preview(wake, preflight.cached_title));
                };
                preview_only = true;
                inline_bundle(message_id, inline_ciphertext)
            }
        }
    } else if let Some((message_id, inline_ciphertext)) = inline_preview {
        preview_only = true;
        inline_bundle(message_id, inline_ciphertext)
    } else {
        // I10: never refresh OAuth in NSE; render wake-aware fallback text cleanly.
        return Ok(build_generic_fallback_preview(wake, preflight.cached_title));
    };
    let bundle_bytes = fetch_bundle
        .metadata_snapshot
        .as_ref()
        .map_or(0usize, |snap| {
            snap.nonce.len().saturating_add(snap.ciphertext.len())
        })
        .saturating_add(fetch_bundle.entries.iter().fold(0usize, |acc, e| {
            acc.saturating_add(e.mls_bytes.len())
                .saturating_add(e.signed_request.as_ref().map_or(0, Vec::len))
                .saturating_add(e.sequencer_receipt.as_ref().map_or(0, Vec::len))
        }));
    if fetch_bundle.entries.len() > MAX_PUSH_CATCHUP_ENTRIES
        || bundle_bytes > MAX_PUSH_BUNDLE_TOTAL_BYTES
        || fetch_bundle
            .entries
            .iter()
            .any(|e| e.mls_bytes.len() > MAX_PUSH_ENTRY_MLS_BYTES)
    {
        return Ok(build_generic_fallback_preview(wake, preflight.cached_title));
    }
    // -------------------------------------------------------------------------
    // Phase 3: Atomic BEGIN IMMEDIATE write transaction (I7, I4, I13).
    // -------------------------------------------------------------------------
    let mut unsequenced_preview = None;
    let preview_res = db.write_tx(|tx| {
        let result = (|| {
        // Re-check inside BEGIN IMMEDIATE in case the foreground app already inserted this message.
        let mut current_convo = tx
            .get_conversation(&wake.conversation_id)?
            .ok_or_else(|| MLSError::GroupNotFound {
                message: format!("conversation {} missing in write_tx", wake.conversation_id),
            })?;
        current_convo.sequencer_did = tx.effective_conversation_sequencer(
            &wake.conversation_id,
            current_convo.generation,
            &current_convo.sequencer_did,
        )?;

        let mut resolved_title = tx
            .get_group_metadata(&wake.conversation_id)?
            .and_then(|m| m.title)
            .or_else(|| current_convo.title.clone());

        if let Some(cached) = cached_push_preview(
            tx, wake, supplied_message_id, resolved_title.as_deref(), preflight.owner_did.as_deref(),
            preflight.own_device_id.as_deref(), account_did_hash,
        )? {
            return Ok(cached);
        }

        let now_ms = hooks.now_ms();

        let storage = OpenMlsKvStorage::with_keychain(
            RusqliteKvBackend(tx.conn()),
            Arc::clone(&keychain_adapter),
        );
        let provider = hooks.openmls_provider(storage);
        // Lazy-load `MlsGroup` only when an application entry actually requires decryption so
        // Commit/control pushes defer without deserializing a 50-100 leaf PQ ratchet tree in NSE.
        let mut group: Option<MlsGroup> = None;

        let mut entries_to_apply = fetch_bundle.entries;
        entries_to_apply.sort_by_key(|entry| entry.seq);
        let fetched_metadata_snapshot = fetch_bundle.metadata_snapshot;

        let mut target_decrypted: Option<(String, String, String, String, bool, i64, i64)> = None;

        for entry in entries_to_apply {
            if entry.seq <= current_convo.last_seq {
                continue;
            }
            // Stored entries must be contiguous. A wake-only preview stores nothing (its
            // transaction is rolled back), so it may be ahead of what this device has synced:
            // otherwise only the first message since the app was last open could ever show
            // text. MLS decides whether it can be read: a later message of the same epoch
            // decrypts, one behind an unseen commit does not and falls back.
            if entry.seq != current_convo.last_seq.saturating_add(1) && !preview_only {
                return Err(foreground_sync_required());
            }
            let is_application = fetched_entry_kind_matches(
                &entry.entry_kind,
                crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
            );
            if !is_application {
                // P0-1: Unconditionally defer all incoming MLS Commits and control operations to
                // foreground sync so the main app owns all PQ ratchet-tree mutations and NSE stays
                // safely below iOS's 24 MB extension memory cap.
                tx.put_pending_op(
                    NSE_DEFERRED_CONTROL_OP,
                    &wake.conversation_id,
                    &entry.seq.to_string(),
                    now_ms,
                )?;
                break;
            }
            let verified_application_receipt = if !preview_only {
                match verify_push_application_receipt(tx, &entry, &current_convo, now_ms) {
                    Ok(receipt) => Some(receipt),
                    Err(_) => return Err(foreground_sync_required()),
                }
            } else {
                None
            };
            if entry.mls_bytes.is_empty() {
                // An `I14`-pruned entry carries nothing the NSE can verify: stop catching up
                // below it. Foreground sync verifies it under its own receipt.
                break;
            }

            let group = match group.as_mut() {
                Some(group) => group,
                None => {
                    let loaded = MlsGroup::load(
                        provider.storage(),
                        &GroupId::from_slice(&current_convo.group_id),
                    )
                    .map_err(|e| MLSError::Internal(format!("MlsGroup::load failed: {e:?}")))?
                    .ok_or_else(|| MLSError::GroupNotFound {
                        message: format!(
                            "MlsGroup missing for conversation {}",
                            wake.conversation_id
                        ),
                    })?;
                    group.insert(loaded)
                }
            };

            let mls_in = MlsMessageIn::tls_deserialize_exact(&entry.mls_bytes).map_err(|e| {
                MLSError::InvalidInput {
                    message: format!("invalid MLS message bytes for {}: {e:?}", entry.entry_id),
                }
            })?;
            let protocol_msg = mls_in.try_into_protocol_message().map_err(|_| {
                MLSError::InvalidInput {
                    message: format!("expected ProtocolMessage for {}", entry.entry_id),
                }
            })?;
            // Defense-in-depth: even if an envelope is labeled as application, never process
            // non-application MLS content (Commits or Proposals) in NSE.
            if protocol_msg.content_type() != ContentType::Application {
                tx.put_pending_op(
                    NSE_DEFERRED_CONTROL_OP,
                    &wake.conversation_id,
                    &entry.seq.to_string(),
                    now_ms,
                )?;
                break;
            }

            let processed = group
                .process_message(&provider, protocol_msg)
                .map_err(map_push_process_message_error)?;
            let aad_bytes = processed.aad().to_vec();
            let msg_epoch = processed.epoch().as_u64() as i64;
            let sender = processed.sender().clone();

            match processed.into_content() {
                ProcessedMessageContent::StagedCommitMessage(_) => {
                    tx.put_pending_op(
                        NSE_DEFERRED_CONTROL_OP,
                        &wake.conversation_id,
                        &entry.seq.to_string(),
                        now_ms,
                    )?;
                    break;
                }
                ProcessedMessageContent::ApplicationMessage(app_msg) => {
                    let sender_member = match sender {
                        Sender::Member(leaf_idx) => group
                            .members()
                            .find(|m| m.index == leaf_idx)
                            .ok_or_else(|| {
                                MLSError::insufficient_permissions(
                                    "I4/F-02: message sender leaf missing from MLS group",
                                )
                            })?,
                        _ => {
                            return Err(MLSError::insufficient_permissions(
                                "I4/F-02: non-member ApplicationMessage sender rejected",
                            ));
                        }
                    };

                    let (verified_sender_did, verified_device_id) = match verify_leaf_binding_i4(
                        sender_member.credential.serialized_content(), &sender_member.signature_key,
                        preflight.owner_did.as_deref(), tx,
                    ) {
                        Err(MLSError::InsufficientPermissions { .. }) => return Err(foreground_sync_required()),
                        result => result?,
                    };

                    if !entry.sender_did.is_empty() && entry.sender_did != verified_sender_did {
                        return Err(MLSError::insufficient_permissions(format!(
                            "I4/F-02: envelope sender_did `{}` does not match verified MLS leaf DID `{verified_sender_did}`",
                            entry.sender_did
                        )));
                    }

                    let decrypted_bytes = app_msg.into_bytes();
                    let (parsed, commitment_opt, original_sender_attestation) =
                        extract_classified_body_and_verify_aad(&decrypted_bytes, &aad_bytes)?;
                    let is_displayable = parsed.is_displayable;
                    let body = if is_displayable {
                        parsed.display_body.unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let plaintext_json = parsed.canonical_json;
                    let message_id = authenticated_application_message_id(
                        &aad_bytes, &wake.conversation_id, &entry.entry_id,
                    )?;
                    if entry.seq == wake.entry_seq
                        && supplied_message_id.is_some_and(|supplied| supplied != message_id)
                    {
                        return Err(MLSError::Cryptography(
                            "push wake messageId differs from authenticated MLS AAD".into(),
                        ));
                    }
                    let inner =
                        crate::messaging::receive::PrivateMessagePlaintextEnvelope::from_padded_bytes(
                            &decrypted_bytes,
                        )?;
                    let frame = std::str::from_utf8(&inner.canonical_payload_bytes)
                        .map_err(|e| MLSError::Cryptography(format!("push archive frame UTF-8: {e}")))?;
                    serde_json::from_str::<crate::orchestrator::MLSMessagePayload>(frame)
                        .map_err(|e| MLSError::Cryptography(format!("push archive payload: {e}")))?;
                    let commitment = commitment_opt.ok_or_else(|| {
                        MLSError::Cryptography(
                            "push message has no authenticated archive commitment".into(),
                        )
                    })?;
                    let original_sender_attestation =
                        original_sender_attestation.ok_or_else(|| {
                            MLSError::Cryptography(
                                "push message has no original sender archive attestation".into(),
                            )
                        })?;
                    if original_sender_attestation.sender_did != verified_sender_did
                        || original_sender_attestation.sender_device_id != verified_device_id
                        || original_sender_attestation.sender_transport_public_key.as_slice()
                            != sender_member.signature_key.as_slice()
                    {
                        return Err(MLSError::Cryptography(
                            "push original sender attestation differs from MLS sender leaf".into(),
                        ));
                    }
                    original_sender_attestation.verify(
                        &wake.conversation_id,
                        &message_id,
                        &commitment,
                    )?;
                    if preview_only
                        && (crate::client::deletion_authority::has_account_deletion_marker(
                            tx,
                            &wake.conversation_id,
                            &verified_sender_did,
                        )? || crate::client::deletion_authority::suppress_local_frame(
                            tx,
                            &wake.conversation_id,
                            &verified_sender_did,
                            &verified_device_id,
                            entry.seq,
                            None,
                        )?)
                    {
                        return Err(foreground_sync_required());
                    }
                    if preview_only {
                        target_decrypted = Some((
                            message_id,
                            verified_sender_did,
                            verified_device_id,
                            body,
                            is_displayable,
                            msg_epoch,
                            entry.seq,
                        ));
                        continue;
                    }
                    let Some(verified_receipt) = verified_application_receipt.as_ref() else {
                        return Err(foreground_sync_required());
                    };
                    let Ok(bound_epoch) = u64::try_from(msg_epoch) else {
                        return Err(foreground_sync_required());
                    };
                    let Ok((receipt_seq, receipt_generation, _)) =
                        chat_wire::parse_and_verify_i13_sequencer_receipt(
                            &verified_receipt.receipt,
                            &verified_receipt.key,
                            &current_convo.sequencer_did,
                            &wake.conversation_id,
                            &current_convo.group_id,
                            bound_epoch,
                            &entry.entry_id,
                            &message_id,
                            &commitment,
                            Some(&original_sender_attestation),
                        )
                    else {
                        return Err(foreground_sync_required());
                    };
                    if i64::try_from(receipt_seq).ok() != Some(entry.seq)
                        || i64::try_from(receipt_generation).ok()
                            != Some(current_convo.generation)
                        || verified_receipt.sender_did != verified_sender_did
                        || verified_receipt.sender_device_id != verified_device_id
                    {
                        return Err(foreground_sync_required());
                    }
                    // Count this entry for its sender device in the transaction that applies
                    // it, so foreground completion does not count it again.
                    let own_device = preflight.owner_did.as_deref()
                        == Some(verified_sender_did.as_str())
                        && preflight.own_device_id.as_deref() == Some(verified_device_id.as_str());
                    let recorded_send_counter = if own_device {
                        None
                    } else {
                        let counter = verified_push_send_counter(
                            &entry,
                            sender_member.signature_key.as_slice(),
                            &verified_sender_did,
                            &verified_device_id,
                            current_convo.generation,
                            msg_epoch,
                        );
                        if crate::client::send_counter::record_peer_send_counter(
                            tx,
                            &wake.conversation_id,
                            current_convo.generation,
                            msg_epoch,
                            &verified_sender_did,
                            &verified_device_id,
                            counter,
                            entry.seq,
                            now_ms,
                        )
                        .is_err()
                        {
                            return Err(foreground_sync_required());
                        }
                        Some(counter.map_or_else(|| json!("unknown"), |counter| json!(counter)))
                    };
                    // Erased on this device (unsent or deleted for me): never store its
                    // plaintext here. Foreground sync verifies the receipt and moves the cursor.
                    if crate::client::message_erase::is_frame_erased(
                        tx, &wake.conversation_id, &message_id, &verified_sender_did,
                        &plaintext_json,
                    )? {
                        return Err(foreground_sync_required());
                    }
                    if crate::client::deletion_authority::suppress_local_frame(
                        tx, &wake.conversation_id, &verified_sender_did, &verified_device_id,
                        entry.seq, verified_receipt.receipt["issuedAtMs"].as_i64(),
                    )? {
                        // Foreground verifies the canonical receipt and advances the cursor.
                        return Err(foreground_sync_required());
                    }
                    // Enforce channel `postPolicy` on the push path matching live sync (`Spec §5.4`).
                    require_push_channel_post_allowed(
                        tx,
                        &wake.conversation_id,
                        &verified_sender_did,
                        entry.seq,
                    )?;
                    // The full archive payload with the authenticated receive-time roster; the
                    // app enqueues it once the entry's I13 receipt verifies.
                    let evidence = crate::client::QueuedLabyrinthArchivePayload {
                        version: 1,
                        message_id: message_id.clone(),
                        conversation_id: wake.conversation_id.clone(),
                        group_id_hex: hex::encode(&current_convo.group_id),
                        epoch: msg_epoch,
                        expected_member_dids: group
                            .members()
                            .map(|m| {
                                root_did_from_credential_bytes(m.credential.serialized_content())
                                    .map(|(did, _)| did)
                            })
                            .collect::<Result<std::collections::BTreeSet<_>, _>>()?
                            .into_iter()
                            .collect(),
                        seq: entry.seq,
                        sender_did: verified_sender_did.clone(),
                        sender_device_id: verified_device_id.clone(),
                        sequencer_did: current_convo.sequencer_did.clone(),
                        space_uri: current_convo.space_uri.clone(),
                        plaintext_json: plaintext_json.clone(),
                        labyrinth_frame_json: frame.to_owned(),
                        mls_ciphertext_b64: STANDARD.encode(&entry.mls_bytes),
                        frame_nonce_b64: Some(STANDARD.encode(inner.frame_nonce)),
                        sequencer_receipt_json: None,
                        original_sender_attestation_json: Some(
                            serde_json::to_string(&original_sender_attestation).map_err(
                                |error| {
                                    MLSError::Internal(format!(
                                        "serialize push original sender attestation: {error}"
                                    ))
                                },
                            )?,
                        ),
                        created_at_ms: now_ms,
                    };
                    crate::client::archive_policy::observe_frame_tighten_only(tx, &evidence)?;
                    let mut evidence = serde_json::to_value(&evidence)?;
                    // Relay receipts can have different entry IDs from the canonical receipt.
                    // The verified issue time remains available to enforce deletion during handoff.
                    evidence["nse_verified_issued_at_ms"] = verified_receipt.receipt["issuedAtMs"].clone();
                    if let Some(recorded) = recorded_send_counter {
                        evidence[chat_wire::NSE_SEND_COUNTER_RECORDED] = recorded;
                    }
                    tx.put_labyrinth_state(
                        &format!("native.message:{}:{message_id}", wake.conversation_id),
                        &serde_json::to_vec(&evidence)?, now_ms,
                    )?;
                    tx.put_labyrinth_state(
                        &format!("push.verified_receipt:{}:{message_id}", wake.conversation_id),
                        b"1",
                        now_ms,
                    )?;
                    // `entryId` is sequencer-local and federation may rebind it. The authenticated
                    // message ID is the cross-sequencer identity; foreground sync verifies the
                    // canonical sequencer's I13 receipt before archiving.
                    tx.put_pending_op(
                        NATIVE_ARCHIVE_RECEIPT_OP, &message_id,
                        &json!({
                            "conversation_id": wake.conversation_id, "seq": entry.seq,
                            "entry_id": null,
                        }).to_string(),
                        now_ms,
                    )?;

                    let is_own = preflight
                        .owner_did
                        .as_deref()
                        .is_some_and(|o| o == verified_sender_did);

                    tx.insert_message(&MessageRow {
                        message_id: message_id.clone(),
                        conversation_id: wake.conversation_id.clone(),
                        group_id: current_convo.group_id.clone(),
                        epoch: msg_epoch,
                        seq: entry.seq,
                        sender_did: verified_sender_did.clone(),
                        sender_device_id: verified_device_id.clone(),
                        plaintext_json,
                        created_at_ms: now_ms,
                        is_own,
                    })?;

                    tx.conn()
                        .execute(
                            "UPDATE messages SET archive_commitment = ?1 WHERE conversation_id = ?2 AND message_id = ?3;",
                            rusqlite::params![commitment.as_slice(), wake.conversation_id, message_id],
                        )
                        .map_err(|e| {
                            MLSError::Internal(format!("persist archive_commitment: {e}"))
                        })?;

                    current_convo.last_seq = current_convo.last_seq.max(entry.seq);
                    if !is_own && is_displayable {
                        current_convo.unread_count = current_convo.unread_count.saturating_add(1);
                    }

                    if entry.seq == wake.entry_seq
                        || supplied_message_id.is_some_and(|supplied| supplied == message_id)
                        || target_decrypted.is_none()
                    {
                        target_decrypted = Some((
                            message_id,
                            verified_sender_did,
                            verified_device_id,
                            body,
                            is_displayable,
                            msg_epoch,
                            entry.seq,
                        ));
                    }
                }
                ProcessedMessageContent::ProposalMessage(_)
                | ProcessedMessageContent::ExternalJoinProposalMessage(_)
                | ProcessedMessageContent::OwnPendingCommit
                | ProcessedMessageContent::OwnPrivateMessage
                | ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                    tx.put_pending_op(
                        NSE_DEFERRED_CONTROL_OP,
                        &wake.conversation_id,
                        &entry.seq.to_string(),
                        now_ms,
                    )?;
                    break;
                }
            }
        }

        // Decrypt and cache fetched metadata_snapshots (1A) only when the group is already at the
        // snapshot's epoch (NSE never advances epochs via Commit).
        if let Some(snapshot) = fetched_metadata_snapshot.as_ref() {
            if current_convo.epoch == snapshot.epoch {
                let meta_group = match group.as_mut() {
                    Some(group) => Some(group),
                    None => MlsGroup::load(
                        provider.storage(),
                        &GroupId::from_slice(&current_convo.group_id),
                    )
                    .map_err(|e| MLSError::Internal(format!("MlsGroup::load failed: {e:?}")))?
                    .map(|loaded| group.insert(loaded)),
                };
                if let Some(group) = meta_group {
                    if group.epoch().as_u64() == snapshot.epoch as u64 {
                        let nonce_12: [u8; 12] =
                            snapshot.nonce.as_slice().try_into().map_err(|_| {
                                MLSError::invalid_input("metadata_snapshot nonce must be 12 bytes")
                            })?;
                        let meta_key = derive_metadata_key_from_group(
                            group,
                            provider.crypto(),
                            provider.storage(),
                            &current_convo.group_id,
                            snapshot.epoch as u64,
                        )
                        .map_err(|e| MLSError::Cryptography(format!("derive metadata key: {e}")))?;

                        let decrypted_meta = decrypt_metadata_snapshot(
                            &meta_key,
                            &current_convo.group_id,
                            snapshot.epoch as u64,
                            snapshot.metadata_version as u64,
                            &nonce_12,
                            &snapshot.ciphertext,
                        )
                        .map_err(|e| {
                            MLSError::Cryptography(format!("decrypt metadata snapshot: {e}"))
                        })?;

                        // A wake does not prove this snapshot was authored by a metadata transition.
                        // Store it verbatim, but foreground signed-entry replay is the only authority
                        // allowed to make a policy observation.
                        crate::client::archive_policy::accept_snapshot(
                            tx,
                            &wake.conversation_id,
                            wake.entry_seq,
                            &decrypted_meta,
                            crate::client::archive_policy::SnapshotPolicyAuthority::ExactCarry,
                            now_ms,
                        )?;

                        let meta_json = serde_json::to_string(&decrypted_meta).map_err(|e| {
                            MLSError::Internal(format!("serialize GroupMetadataV1: {e}"))
                        })?;

                        let title_opt = (!decrypted_meta.title.is_empty())
                            .then(|| decrypted_meta.title.clone());
                        let desc_opt = (!decrypted_meta.description.is_empty())
                            .then(|| decrypted_meta.description.clone());

                        tx.upsert_group_metadata(&GroupMetadataRow {
                            conversation_id: wake.conversation_id.clone(),
                            metadata_version: snapshot.metadata_version,
                            epoch: snapshot.epoch,
                            title: title_opt.clone(),
                            description: desc_opt,
                            avatar_setter_did: decrypted_meta
                                .space_avatar
                                .as_ref()
                                .map(|a| a.setter_did.clone()),
                            avatar_blob_cid: decrypted_meta
                                .space_avatar
                                .as_ref()
                                .map(|a| a.space_blob_cid.clone()),
                            avatar_sym_key: decrypted_meta
                                .space_avatar
                                .as_ref()
                                .map(|a| a.sym_key.clone()),
                            avatar_sha256: decrypted_meta
                                .space_avatar
                                .as_ref()
                                .map(|a| a.sha256.clone()),
                            avatar_mime_type: decrypted_meta
                                .space_avatar
                                .as_ref()
                                .and_then(|a| a.mime_type.clone()),
                            metadata_json: meta_json,
                            updated_at_ms: now_ms,
                        })?;

                        if title_opt.is_some() {
                            current_convo.title = title_opt.clone();
                            resolved_title = title_opt;
                        }
                    }
                }
            }
        }

        if let Some(ref group) = group {
            current_convo.epoch = group.epoch().as_u64() as i64;
        }
        current_convo.updated_at_ms = now_ms;
        tx.upsert_conversation(&current_convo)?;

        let Some((
            message_id,
            sender_did,
            sender_device_id,
            body,
            is_displayable,
            msg_epoch,
            msg_seq,
        )) = target_decrypted
        else {
            return Ok(build_generic_fallback_preview(wake, resolved_title));
        };
        let is_own_sibling_sender = is_verified_sibling_sender(
            preflight.owner_did.as_deref(),
            preflight.own_device_id.as_deref(),
            account_did_hash,
            &sender_did,
            &sender_device_id,
        );

        Ok(NotificationPreview {
            message_id,
            conversation_id: wake.conversation_id.clone(),
            sender_display_name: sender_display_name(tx, &sender_did)?,
            sender_did,
            group_title: resolved_title,
            body,
            epoch: msg_epoch,
            seq: msg_seq,
            from_cache: false,
            fallback_generic: false,
            receipt_verified: !preview_only,
            darwin_notification_name: DARWIN_NSE_DID_COMMIT_NOTIFICATION.to_string(),
            is_own_sibling_sender,
            is_displayable,
        })
        })();
        match (preview_only, result) {
            (true, Ok(preview)) => {
                unsequenced_preview = Some(preview);
                Err(foreground_sync_required())
            }
            (_, result) => result,
        }
    });

    // Phase 4: Always checkpoint passively and close the SQLite handle via `PushDbBackgroundGuard`
    // before returning or posting Darwin notifications (`I9`, `I11`).
    drop(db);

    let preview = match preview_res {
        Err(MLSError::InvalidState(code)) if code == FOREGROUND_SYNC_REQUIRED => {
            unsequenced_preview
                .unwrap_or_else(|| build_generic_fallback_preview(wake, preflight.cached_title))
        }
        result => result?,
    };
    if preview.receipt_verified && !preview.from_cache && !preview.fallback_generic {
        post_darwin_nse_commit_notification();
    }
    Ok(preview)
}

fn has_persisted_verified_receipt(
    conn: &rusqlite::Connection,
    conversation_id: &str,
    message_id: &str,
    seq: i64,
    sender_did: &str,
    device_id: &str,
    plaintext: &str,
) -> Result<bool, MLSError> {
    let push_key = format!("push.verified_receipt:{conversation_id}:{message_id}");
    let has_push_marker: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM labyrinth_state WHERE state_key = ?1);",
            rusqlite::params![push_key],
            |row| row.get(0),
        )
        .map_err(|e| MLSError::Internal(format!("query push.verified_receipt: {e}")))?;
    if has_push_marker {
        return Ok(true);
    }

    let native_key = format!("native.message:{conversation_id}:{message_id}");
    let native_bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value_bytes FROM labyrinth_state WHERE state_key = ?1;",
            rusqlite::params![native_key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| MLSError::Internal(format!("query native.message receipt: {e}")))?;
    let matches_message = |bytes: &[u8]| -> Option<bool> {
        let evidence: Value = serde_json::from_slice(bytes).ok()?;
        if evidence["message_id"].as_str()? != message_id
            || evidence["conversation_id"].as_str()? != conversation_id
        {
            return Some(false);
        }
        let receipt: chat_wire::StoredArchivedReceipt =
            serde_json::from_str(evidence["sequencer_receipt_json"].as_str()?).ok()?;
        let commitment: [u8; 32] = receipt.archive_commitment.try_into().ok()?;
        let nonce: [u8; 32] = STANDARD
            .decode(evidence["frame_nonce_b64"].as_str()?)
            .ok()?
            .try_into()
            .ok()?;
        let frame = evidence["labyrinth_frame_json"].as_str()?;
        if evidence["plaintext_json"].as_str().unwrap_or(frame) != plaintext {
            return Some(false);
        }
        let attestation = receipt.original_sender_attestation?;
        Some(
            receipt.conversation_id == conversation_id
                && i64::try_from(receipt.seq).ok() == Some(seq)
                && attestation.sender_did == sender_did
                && attestation.sender_device_id == device_id
                && bool::from(
                    labyrinth_protocol::receipt::compute_archive_commitment(
                        &nonce,
                        frame.as_bytes(),
                    )
                    .ct_eq(&commitment),
                )
                && attestation
                    .verify(conversation_id, message_id, &commitment)
                    .is_ok(),
        )
    };
    if native_bytes.as_deref().and_then(matches_message) == Some(true) {
        return Ok(true);
    }

    // A sequence number is not an authenticated message identity. Historical sequencer
    // rows and an unrelated queue item at the same sequence cannot qualify this preview.
    let queue_bytes: Option<Vec<u8>> = conn.query_row(
        "SELECT payload_bytes FROM labyrinth_queue WHERE conversation_id = ?1 AND item_id = ?2 AND seq = ?3",
        rusqlite::params![conversation_id, message_id, seq],
        |row| row.get(0),
    ).optional().map_err(|e| MLSError::Internal(format!("query message archive receipt: {e}")))?;
    Ok(queue_bytes.as_deref().and_then(matches_message) == Some(true))
}

#[cfg(test)]
pub(crate) mod test_exports {
    use super::*;

    pub(crate) fn fetched_entry_kind_matches_for_test(actual: &str, expected: &str) -> bool {
        super::fetched_entry_kind_matches(actual, expected)
    }

    pub(crate) fn verify_push_application_receipt_for_test(
        tx: &SqlTx<'_>,
        entry: &FetchedPushEntry,
        conversation: &ConversationRow,
    ) -> Result<(Value, Vec<u8>, String, String), MLSError> {
        let verified =
            super::verify_push_application_receipt(tx, entry, conversation, unix_now_ms())?;
        Ok((
            verified.receipt,
            verified.key,
            verified.sender_did,
            verified.sender_device_id,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_push_commit_control_for_test<P: OpenMlsProvider>(
        tx: &SqlTx<'_>,
        entry: &FetchedPushEntry,
        conversation: &ConversationRow,
        group: &MlsGroup,
        provider: &P,
        owner_did: Option<&str>,
        authorized_keys: &HashMap<String, Vec<AuthorizedPeerDeviceKey>>,
    ) -> Result<(SignedMutationKind, Value, Value, bool), MLSError> {
        let verified = super::verify_push_commit_control(
            tx,
            entry,
            conversation,
            group,
            provider,
            owner_did,
            authorized_keys,
            unix_now_ms(),
        )?;
        Ok((
            verified.kind,
            verified.body,
            verified.next,
            verified.actor_is_own,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_verified_push_commit_for_test(
        tx: &SqlTx<'_>,
        keychain: Arc<dyn KeychainAccess>,
        hooks: &crate::sim_hooks::SimClientHooks,
        conversation: &ConversationRow,
        entry: &FetchedPushEntry,
        kind: SignedMutationKind,
        body: Value,
        next: Value,
        actor_is_own: bool,
        owner_did: Option<&str>,
        authorized_keys: &HashMap<String, Vec<AuthorizedPeerDeviceKey>>,
    ) -> Result<(KvWriteBatch, bool, u64), MLSError> {
        let verified = super::VerifiedPushCommit {
            sequenced_at_ms: 0,
            kind,
            body,
            next,
            actor_is_own,
        };
        super::stage_verified_push_commit(
            tx,
            keychain,
            hooks,
            conversation,
            entry,
            &verified,
            owner_did,
            authorized_keys,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::Ordering;

    struct StaticPushKeystore {
        db_key: Vec<u8>,
        token: Result<Option<String>, MLSError>,
    }

    impl PushKeystore for StaticPushKeystore {
        fn load_db_key(&self, _account_did_hash: String) -> Result<Vec<u8>, MLSError> {
            Ok(self.db_key.clone())
        }

        fn load_signature_keypair(&self, _key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
            Ok(None)
        }

        fn load_cached_chat_dpop_token(
            &self,
            _account_did_hash: String,
        ) -> Result<Option<String>, MLSError> {
            match &self.token {
                Ok(val) => Ok(val.clone()),
                Err(err) => Err(MLSError::Internal(err.to_string())),
            }
        }
    }

    struct FailingPushTransport;

    impl PushFetchTransport for FailingPushTransport {
        fn fetch_missing_entries(
            &self,
            _canonical_query: String,
            _read_headers: Vec<PlatformHttpHeader>,
            _chat_dpop_token: String,
        ) -> Result<PushFetchBundle, MLSError> {
            Err(MLSError::Internal("network fetch timeout".into()))
        }

        fn get_authorized_device_keys(
            &self,
            _did: String,
            _chat_dpop_token: Option<String>,
        ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
            Err(MLSError::Internal("offline".into()))
        }
    }

    #[test]
    fn push_wake_kind_parse_maps_all_seven_mls_ds_wire_values() {
        let canonical = [
            ("applicationMessage", PushWakeKind::Application),
            ("controlTransition", PushWakeKind::ControlTransition),
            ("directRequest", PushWakeKind::Request),
            ("welcome", PushWakeKind::Welcome),
            (
                "groupJoinFulfillmentNeeded",
                PushWakeKind::GroupJoinFulfillmentNeeded,
            ),
            (
                "groupJoinRequestPending",
                PushWakeKind::GroupJoinRequestPending,
            ),
            ("deviceAdded", PushWakeKind::DeviceAdded),
        ];

        for (wire, expected) in canonical {
            let parsed = PushWakeKind::parse(wire);
            assert_eq!(parsed, expected, "wire value {wire:?}");
            assert!(
                !matches!(parsed, PushWakeKind::Other { .. }),
                "canonical mls-ds wake kind {wire:?} must not fall into PushWakeKind::Other"
            );
        }

        // Legacy & snake_case aliases
        assert_eq!(
            PushWakeKind::parse("application"),
            PushWakeKind::Application
        );
        assert_eq!(
            PushWakeKind::parse("application_message"),
            PushWakeKind::Application
        );
        assert_eq!(PushWakeKind::parse("message"), PushWakeKind::Application);
        assert_eq!(
            PushWakeKind::parse("mls_message"),
            PushWakeKind::Application
        );
        assert_eq!(PushWakeKind::parse("commit"), PushWakeKind::Commit);
        assert_eq!(
            PushWakeKind::parse("control_transition"),
            PushWakeKind::ControlTransition
        );
        assert_eq!(PushWakeKind::parse("request"), PushWakeKind::Request);
        assert_eq!(PushWakeKind::parse("direct_request"), PushWakeKind::Request);
        assert_eq!(
            PushWakeKind::parse("mls_message_request"),
            PushWakeKind::Request
        );
        assert_eq!(
            PushWakeKind::parse("group_join_fulfillment_needed"),
            PushWakeKind::GroupJoinFulfillmentNeeded
        );
        assert_eq!(
            PushWakeKind::parse("group_join_request_pending"),
            PushWakeKind::GroupJoinRequestPending
        );
        assert_eq!(
            PushWakeKind::parse("device_added"),
            PushWakeKind::DeviceAdded
        );
        assert_eq!(
            PushWakeKind::parse("device-added"),
            PushWakeKind::DeviceAdded
        );
        assert_eq!(
            PushWakeKind::parse("mls_device_added"),
            PushWakeKind::DeviceAdded
        );
        assert_eq!(
            PushWakeKind::parse("unknownFutureKind"),
            PushWakeKind::Other {
                raw: "unknownFutureKind".into()
            }
        );
    }

    #[test]
    fn non_message_wake_kinds_produce_distinct_preview_text() {
        let tmp = tempfile::TempDir::new().unwrap();
        let account_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let keystore = Arc::new(StaticPushKeystore {
            db_key: vec![0x42; 32],
            token: Ok(None),
        });

        let non_message_kinds = [
            "deviceAdded",
            "welcome",
            "directRequest",
            "controlTransition",
            "groupJoinFulfillmentNeeded",
            "groupJoinRequestPending",
        ];

        let mut bodies = HashSet::new();
        for kind in non_message_kinds {
            let wake = PushWakePayload {
                kind: kind.to_string(),
                conversation_id: "11111111-1111-4111-8111-111111111111".to_string(),
                generation: 0,
                entry_seq: 1,
                message_id: format!("wake-{kind}"),
                recipient_account_hash: account_hash.to_string(),
                fetch_required: true,
                sender_did: None,
                inline_ciphertext: None,
            };
            let preview =
                process_push_notification(tmp.path(), account_hash, keystore.clone(), None, &wake)
                    .unwrap_or_else(|e| panic!("wake kind {kind} must succeed: {e:?}"));
            assert!(
                !preview.body.is_empty(),
                "wake kind {kind} must have non-empty body"
            );
            assert_ne!(
                preview.body, "New encrypted message",
                "non-message wake kind {kind} must not use generic message text"
            );
            assert!(
                bodies.insert(preview.body.clone()),
                "non-message wake kind {kind} produced duplicate preview text: {:?}",
                preview.body
            );
        }
        assert_eq!(bodies.len(), non_message_kinds.len());

        // Application wake fallback still renders generic encrypted message copy.
        let app_wake = PushWakePayload {
            kind: "applicationMessage".to_string(),
            conversation_id: "11111111-1111-4111-8111-111111111111".to_string(),
            generation: 0,
            entry_seq: 1,
            message_id: "wake-app".to_string(),
            recipient_account_hash: account_hash.to_string(),
            fetch_required: true,
            sender_did: None,
            inline_ciphertext: None,
        };
        let app_preview =
            process_push_notification(tmp.path(), account_hash, keystore, None, &app_wake)
                .expect("applicationMessage fallback must succeed");
        assert!(app_preview.fallback_generic);
        assert_eq!(app_preview.body, "New encrypted message");
    }

    #[test]
    fn map_push_process_message_error_maps_recoverable_errors_to_foreground_sync() {
        use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};

        let recoverable: [ProcessMessageError<()>; 6] = [
            ProcessMessageError::ValidationError(ValidationError::WrongEpoch),
            ProcessMessageError::ValidationError(ValidationError::NoPastEpochData),
            ProcessMessageError::ValidationError(ValidationError::UnknownMember),
            ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
                MessageDecryptionError::AeadError,
            )),
            ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
                MessageDecryptionError::GenerationOutOfBound,
            )),
            ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
                MessageDecryptionError::SecretTreeError(SecretTreeError::SecretReuseError),
            )),
        ];
        for err in recoverable {
            let mapped = map_push_process_message_error(err);
            assert!(
                matches!(&mapped, MLSError::InvalidState(code) if code == FOREGROUND_SYNC_REQUIRED),
                "expected foreground sync fallback, got {mapped:?}"
            );
        }

        let fatal: [ProcessMessageError<()>; 2] = [
            ProcessMessageError::ValidationError(ValidationError::WrongGroupId),
            ProcessMessageError::ValidationError(ValidationError::WrongWireFormat),
        ];
        for err in fatal {
            let mapped = map_push_process_message_error(err);
            assert!(
                matches!(&mapped, MLSError::Cryptography(_)),
                "expected Cryptography error, got {mapped:?}"
            );
        }
    }

    #[test]
    fn fetch_failure_without_inline_ciphertext_checkpoints_sqlite_and_returns_fallback() {
        let tmp = tempfile::TempDir::new().unwrap();
        let owner_did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let account_hash = crate::client::account_did_hash_hex(owner_did).unwrap();
        let db_key = [0x5Au8; 32];
        let db_dir = tmp.path().join("catbird-mls");
        std::fs::create_dir_all(&db_dir).unwrap();
        let db_path = db_dir.join(format!("{account_hash}.db"));
        let convo_id = "22222222-2222-4222-8222-222222222222";

        let db = MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).unwrap();
        db.write_tx(|tx| {
            tx.put_account_meta("owner_did", owner_did, 1_700_000_000_000)?;
            tx.put_account_meta(
                "device_id",
                "33333333-3333-4333-8333-333333333333",
                1_700_000_000_000,
            )?;
            tx.upsert_conversation(&ConversationRow {
                conversation_id: convo_id.to_string(),
                group_id: b"push-guard-test-group-id-32bytes".to_vec(),
                generation: 0,
                epoch: 1,
                last_seq: 1,
                sequencer_did: "did:web:ds.example".to_string(),
                space_uri: None,
                title: Some("Checkpoint Nest".to_string()),
                unread_count: 0,
                updated_at_ms: 1_700_000_000_000,
            })?;
            Ok(())
        })
        .unwrap();
        let _ = db.prepare_for_background();
        drop(db);

        let keystore = Arc::new(StaticPushKeystore {
            db_key: db_key.to_vec(),
            token: Ok(Some("cached-dpop-token".into())),
        });
        let wake = PushWakePayload {
            kind: "applicationMessage".to_string(),
            conversation_id: convo_id.to_string(),
            generation: 0,
            entry_seq: 2,
            message_id: "msg-large-fetch-fail".to_string(),
            recipient_account_hash: account_hash.clone(),
            fetch_required: true,
            sender_did: Some("did:plc:bob000000000000000000000".to_string()),
            inline_ciphertext: None,
        };

        let before_count = PUSH_DB_GUARD_PREPARE_COUNT.load(Ordering::SeqCst);
        let preview = process_push_notification_with_hooks(
            tmp.path(),
            &account_hash,
            keystore.clone(),
            Some(Arc::new(FailingPushTransport)),
            &wake,
            &crate::sim_hooks::SimClientHooks::system_default(),
        )
        .expect("fetch failure without inline ciphertext must return fallback preview");
        let after_count = PUSH_DB_GUARD_PREPARE_COUNT.load(Ordering::SeqCst);

        assert!(preview.fallback_generic);
        assert!(!preview.receipt_verified);
        assert_eq!(preview.body, "New encrypted message");
        assert_eq!(preview.group_title.as_deref(), Some("Checkpoint Nest"));
        assert!(
            after_count > before_count,
            "PushDbBackgroundGuard must execute prepare_for_background() on fetch failure"
        );

        // Expired/failing cached token also falls back cleanly while checkpointing SQLite.
        let expired_token_keystore = Arc::new(StaticPushKeystore {
            db_key: db_key.to_vec(),
            token: Err(MLSError::Internal("token expired".into())),
        });
        let before_token_fail = PUSH_DB_GUARD_PREPARE_COUNT.load(Ordering::SeqCst);
        let token_fallback = process_push_notification_with_hooks(
            tmp.path(),
            &account_hash,
            expired_token_keystore,
            Some(Arc::new(FailingPushTransport)),
            &wake,
            &crate::sim_hooks::SimClientHooks::system_default(),
        )
        .expect("expired token must return fallback preview");
        assert!(token_fallback.fallback_generic);
        assert!(
            PUSH_DB_GUARD_PREPARE_COUNT.load(Ordering::SeqCst) > before_token_fail,
            "PushDbBackgroundGuard must execute prepare_for_background() on expired token fallback"
        );

        // Fatal validation errors must still return Err.
        let wrong_hash_wake = PushWakePayload {
            recipient_account_hash:
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
            ..wake.clone()
        };
        assert!(matches!(
            process_push_notification(
                tmp.path(),
                &account_hash,
                keystore.clone(),
                None,
                &wrong_hash_wake
            ),
            Err(MLSError::InvalidInput { .. })
        ));

        let oversized_wake = PushWakePayload {
            fetch_required: false,
            inline_ciphertext: Some(vec![0xAB; INLINE_CIPHERTEXT_MAX_BYTES + 1]),
            ..wake.clone()
        };
        assert!(matches!(
            process_push_notification(tmp.path(), &account_hash, keystore, None, &oversized_wake),
            Err(MLSError::InvalidInput { .. })
        ));

        let bad_key_keystore = Arc::new(StaticPushKeystore {
            db_key: vec![0x11; 16],
            token: Ok(None),
        });
        assert!(matches!(
            process_push_notification(tmp.path(), &account_hash, bad_key_keystore, None, &wake),
            Err(MLSError::InvalidInput { .. })
        ));
    }

    #[test]
    fn test_push_processor_rejects_non_admin_post_in_admins_only_channel() {
        let mut timeline = crate::workspaces::ChannelRoleTimeline::default();
        timeline
            .record_role(
                1,
                "did:plc:member000000000000000000",
                crate::groups::lifecycle::MemberRole::Member,
                true,
            )
            .unwrap();
        timeline
            .record_post_policy(1, crate::metadata::ChannelPostPolicy::AdminsOnly)
            .unwrap();
        let outcome = timeline.evaluate_post_at_seq(
            "did:plc:member000000000000000000",
            2,
            crate::metadata::ChannelPostPolicy::AdminsOnly,
            Some(crate::groups::lifecycle::MemberRole::Member),
        );
        assert!(matches!(
            outcome,
            crate::workspaces::PostPolicyCheckOutcome::Rejected { .. }
        ));

        // The stored state behind that check: anything present but unreadable defers the post.
        const MEMBER: &str = "did:plc:member000000000000000000";
        let convo_id = "22222222-2222-4222-8222-222222222233";
        let tmp = tempfile::tempdir().unwrap();
        let db =
            MlsAccountDb::open_native(tmp.path().join("policy.db"), &[0x5Au8; 32], OpenMode::App)
                .unwrap();
        let allowed = || {
            db.write_tx(|tx| Ok(require_push_channel_post_allowed(tx, convo_id, MEMBER, 2).is_ok()))
                .unwrap()
        };
        let put = |key: String, value: &str| {
            db.write_tx(|tx| tx.put_account_meta(&key, value, 1))
                .unwrap()
        };
        assert!(allowed(), "not a channel");
        put(format!("conversation_kind:{convo_id}"), "channel");
        assert!(allowed(), "no policy recorded");
        let timeline_key = crate::workspaces::channel_role_timeline_key(convo_id);
        put(
            timeline_key.clone(),
            &serde_json::to_string(&timeline).unwrap(),
        );
        assert!(!allowed(), "admins-only policy");
        put(timeline_key.clone(), "{not json");
        assert!(!allowed(), "unreadable timeline");
        put(
            timeline_key,
            &serde_json::to_string(&crate::workspaces::ChannelRoleTimeline::default()).unwrap(),
        );
        assert!(allowed());
        put(
            crate::workspaces::channel_workspace_binding_meta_key(convo_id),
            "{not json",
        );
        assert!(!allowed(), "unreadable workspace binding");
    }
}
