//! Encrypted group metadata — epoch-bound, exporter-derived keys.
//!
//! Every group member can independently derive the metadata encryption key from
//! the MLS exporter (RFC 9420 §8). Metadata is stored as an opaque encrypted
//! blob on the server; a lightweight `MetadataReference` in the MLS group
//! context points to the blob by locator and integrity hash.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use openmls::prelude::*;
use openmls::storage::StorageProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

// ═══════════════════════════════════════════════════════════════════════════
// Error type
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Debug, Error)]
pub enum MetadataError {
    #[error("export secret failed: {0}")]
    ExportSecret(String),

    #[error("AEAD encryption failed: {0}")]
    Encryption(String),

    #[error("AEAD decryption failed: {0}")]
    Decryption(String),

    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("ciphertext too short (need at least nonce + tag)")]
    CiphertextTooShort,
}

// ═══════════════════════════════════════════════════════════════════════════
// Data types
// ═══════════════════════════════════════════════════════════════════════════

/// Lightweight reference stored in `app_data_dictionary` inside the MLS
/// GroupContext. Points to an encrypted blob on the server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataReference {
    /// Schema identifier, e.g. `"blue.catbird/group-metadata/v1"`.
    pub schema: String,
    /// Monotonic counter incremented on each metadata content change.
    pub metadata_version: u64,
    /// Opaque UUIDv4 locator for the encrypted blob on the server.
    pub blob_locator: String,
    /// SHA-256 of the encrypted blob (nonce || ciphertext || tag) for
    /// integrity verification.
    pub ciphertext_hash: Vec<u8>,
}

/// Plaintext group metadata payload. Encrypted before storage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupMetadataV1 {
    /// Schema version (always 1 for this type).
    pub version: u32,
    /// Group display title (max 128 chars by convention).
    pub title: String,
    /// Group description (max 512 chars by convention).
    pub description: String,
    /// UUIDv4 locator for a separately-encrypted avatar blob, if set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_blob_locator: Option<String>,
    /// MIME type of the avatar image, e.g. `"image/jpeg"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_content_type: Option<String>,
    /// `1A` encrypted avatar blob pointer in `setter_did`'s conversation Space repo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_avatar: Option<crate::groups::metadata_v1::SpaceAvatarPointer>,
    /// Every field this build does not know, kept so a rebuild of the snapshot (re-title,
    /// add/remove, leaf recovery, reset, re-encryption for a new epoch) carries it unchanged.
    /// `disappearingTtlSecs` and `retentionDays` are reserved names: kept, never interpreted.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Reserved group-setting names this build preserves in [`GroupMetadataV1::extra`] and never
/// interprets.
pub const RESERVED_GROUP_SETTING_NAMES: [&str; 2] = ["disappearingTtlSecs", "retentionDays"];

impl GroupMetadataV1 {
    /// A version-1 snapshot with only a title and description set.
    pub fn new(title: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            version: 1,
            title: title.into(),
            description: description.into(),
            avatar_blob_locator: None,
            avatar_content_type: None,
            space_avatar: None,
            extra: serde_json::Map::new(),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Constants
// ═══════════════════════════════════════════════════════════════════════════

const EXPORTER_LABEL: &str = "blue.catbird/group-metadata/v1";
/// Private AppDataDictionary component ID used to store `MetadataReference`.
pub const METADATA_REFERENCE_COMPONENT_ID: u16 = 0x8001;

/// Retired plaintext GroupContext extension type ID (Phase A cutover).
///
/// Held only for the legacy-cleanup logic that still needs to:
///   * filter `0xff00` out of `RequiredCapabilities` on commits to old groups
///   * replace any leftover `0xff00` extension payload with empty bytes
///
/// New groups never advertise this extension type; encrypted metadata
/// lives at `METADATA_REFERENCE_COMPONENT_ID` (0x8001) in the
/// AppDataDictionary instead.
pub const RETIRED_PLAINTEXT_METADATA_EXTENSION_TYPE: u16 = 0xff00;

const EXPORTER_KEY_LENGTH: usize = 32;
/// AES-256-GCM nonce size in bytes.
const NONCE_SIZE: usize = 12;
/// AES-256-GCM authentication tag size in bytes.
const TAG_SIZE: usize = 16;
/// Fixed ciphertext buckets (`512B`, `2KB`, `8KB`, `16KB`) for encrypted `GroupMetadataV1`
/// snapshots (`P1 S5`, matching `MAX_METADATA_SNAPSHOT_BYTES = 16 KiB`).
pub const METADATA_CIPHERTEXT_BUCKETS: [usize; 4] = [512, 2048, 8192, 16 * 1024];
/// 4-byte big-endian plaintext length prefix inside bucket-padded metadata.
const METADATA_PAD_PREFIX: usize = 4;

// ═══════════════════════════════════════════════════════════════════════════
// Group state helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Read the current `MetadataReference` JSON from the group's
/// `AppDataDictionary`, if present.
pub fn current_metadata_reference_json(group: &MlsGroup) -> Option<Vec<u8>> {
    group
        .extensions()
        .app_data_dictionary()
        .and_then(|ext| ext.dictionary().get(&METADATA_REFERENCE_COMPONENT_ID))
        .map(|bytes| bytes.to_vec())
}

/// Read and decode the current `MetadataReference` from the group's
/// `AppDataDictionary`.
pub fn current_metadata_reference(group: &MlsGroup) -> Option<MetadataReference> {
    let json = current_metadata_reference_json(group)?;
    serde_json::from_slice(&json).ok()
}

// `metadata_payload_from_group` (legacy 0xff00 → encrypted-blob lift helper)
// removed in Phase F. After the metadata cutover + DB wipe, no group carries
// the retired plaintext extension; the lift was only useful during migration.

/// Compute the metadata version that should be used for the next epoch.
pub fn next_metadata_version(
    current_reference: Option<&MetadataReference>,
    had_metadata_before: bool,
    metadata_changed: bool,
) -> Option<u64> {
    match current_reference {
        Some(reference) => Some(if metadata_changed {
            reference.metadata_version.saturating_add(1)
        } else {
            reference.metadata_version
        }),
        None if metadata_changed && had_metadata_before => Some(2),
        None if metadata_changed || had_metadata_before => Some(1),
        None => None,
    }
}

/// Build the next epoch's `MetadataReference` JSON.
///
/// The ciphertext hash is intentionally left empty at commit-construction time.
/// The sender fills the referenced locator with the new blob later in the send
/// flow, but the locator and metadata version must already be stable so the
/// commit can persist them in the MLS state.
pub fn planned_metadata_reference_json(
    current_reference: Option<&MetadataReference>,
    had_metadata_before: bool,
    metadata_changed: bool,
) -> Result<Option<Vec<u8>>, MetadataError> {
    let Some(metadata_version) =
        next_metadata_version(current_reference, had_metadata_before, metadata_changed)
    else {
        return Ok(None);
    };

    let locator = Uuid::new_v4().to_string().to_lowercase();
    let reference = build_metadata_reference(metadata_version, &locator, &[]);
    Ok(Some(serde_json::to_vec(&reference)?))
}

// ═══════════════════════════════════════════════════════════════════════════
// Key derivation
// ═══════════════════════════════════════════════════════════════════════════

/// Derive the metadata encryption key from a staged commit's next-epoch
/// exporter secret.
///
/// The returned 32-byte key is suitable for AES-256-GCM AEAD (`exporterAes256Gcm1`) and is
/// identical for every group member that processes the same staged commit.
///
/// # Arguments
/// * `staged_commit` — the staged commit (pre-merge) exposing the next epoch's
///   exporter
/// * `crypto` — an OpenMLS crypto provider (e.g. `provider.crypto()`)
/// * `group_id` — raw MLS group ID bytes
/// * `epoch` — the **new** epoch the staged commit transitions to
pub fn derive_metadata_key(
    staged_commit: &StagedCommit,
    crypto: &impl OpenMlsCrypto,
    group_id: &[u8],
    epoch: u64,
) -> Result<[u8; 32], MetadataError> {
    let context = build_exporter_context(group_id, epoch);

    let secret = staged_commit
        .export_secret(crypto, EXPORTER_LABEL, &context, EXPORTER_KEY_LENGTH)
        .map_err(|e| MetadataError::ExportSecret(format!("{e:?}")))?;

    let mut key = [0u8; 32];
    key.copy_from_slice(secret.as_slice());
    Ok(key)
}

/// Derive the metadata encryption key from an existing `MlsGroup`'s current
/// epoch exporter secret.
///
/// Used after creation / after merge (read path, `get_current_metadata`,
/// `merge_pending_commit`) where the group is already at the target epoch.
///
/// **Must derive identically to [`derive_metadata_key`]** (the StagedCommit
/// variant used by every commit-time *seal*: `add_members_with_metadata`,
/// `update_group_metadata_encrypted`). Both use the RFC 9420 exporter
/// (`EXPORTER_LABEL` + `group_id || epoch` context) so that the member that
/// seals a blob and every member that later reads it derive the SAME key.
///
/// Previously this preferred OpenMLS `safe_export_secret` (PPRF) "when
/// available". But a `StagedCommit` can NOT produce a safe-export secret, so the
/// seal paths are forced onto `export_secret`; preferring safe-export here
/// yielded a DIFFERENT key whenever PPRF succeeded → joiners (and post-rename
/// reads) failed metadata decryption with an AEAD error. Plain `export_secret`
/// is the only derivation both sides can agree on, so it is the canonical one.
///
/// # Arguments
/// * `group` — the MLS group (at the target epoch)
/// * `crypto` — an OpenMLS crypto provider
/// * `storage` — retained for signature stability (was used by safe-export)
/// * `group_id` — raw MLS group ID bytes
/// * `epoch` — the current epoch of the group
pub fn derive_metadata_key_from_group<Crypto: OpenMlsCrypto, Storage: StorageProvider>(
    group: &mut MlsGroup,
    crypto: &Crypto,
    storage: &Storage,
    group_id: &[u8],
    epoch: u64,
) -> Result<[u8; 32], MetadataError> {
    let _ = storage;
    let context = build_exporter_context(group_id, epoch);
    let secret = group
        .export_secret(crypto, EXPORTER_LABEL, &context, EXPORTER_KEY_LENGTH)
        .map_err(|e| MetadataError::ExportSecret(format!("{e:?}")))?;

    let mut key = [0u8; 32];
    key.copy_from_slice(secret.as_slice());
    Ok(key)
}

/// Build the exporter context bytes: `group_id || to_be_bytes(epoch)`.
fn build_exporter_context(group_id: &[u8], epoch: u64) -> Vec<u8> {
    let mut context = Vec::with_capacity(group_id.len() + 8);
    context.extend_from_slice(group_id);
    context.extend_from_slice(&epoch.to_be_bytes());
    context
}

// ═══════════════════════════════════════════════════════════════════════════
// AEAD encrypt / decrypt helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Build the additional authenticated data (AAD) for metadata blobs.
fn build_metadata_aad(group_id: &[u8], epoch: u64, metadata_version: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(group_id.len() + 16);
    aad.extend_from_slice(group_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&metadata_version.to_be_bytes());
    aad
}

/// Build the additional authenticated data (AAD) for avatar blobs.
/// Identical to metadata AAD with `b"avatar"` appended for domain separation.
fn build_avatar_aad(group_id: &[u8], epoch: u64, metadata_version: u64) -> Vec<u8> {
    let mut aad = build_metadata_aad(group_id, epoch, metadata_version);
    aad.extend_from_slice(b"avatar");
    aad
}

/// Select the smallest fixed ciphertext bucket (`512B`, `2KB`, `8KB`, `16KB`) that can carry
/// `plaintext_len` bytes plus the 4-byte length prefix and 16-byte AES-GCM tag.
pub fn metadata_bucket_ciphertext_size(plaintext_len: usize) -> Result<usize, MetadataError> {
    let required_padded = METADATA_PAD_PREFIX
        .checked_add(plaintext_len)
        .ok_or_else(|| MetadataError::Encryption("metadata plaintext length overflow".into()))?;
    METADATA_CIPHERTEXT_BUCKETS
        .iter()
        .copied()
        .find(|&bucket| bucket - TAG_SIZE >= required_padded)
        .ok_or_else(|| {
            MetadataError::Encryption(format!(
                "metadata plaintext ({plaintext_len} bytes) exceeds 16 KiB bucket ceiling"
            ))
        })
}

/// Pad serialized `GroupMetadataV1` bytes to the minimal fixed bucket size (`bucket - TAG_SIZE`)
/// using `u32_be(len) || plaintext || 0x00*`.
pub fn pad_metadata_bucket(plaintext: &[u8]) -> Result<Vec<u8>, MetadataError> {
    let bucket = metadata_bucket_ciphertext_size(plaintext.len())?;
    let padded_len = bucket - TAG_SIZE;
    let len_u32 = u32::try_from(plaintext.len())
        .map_err(|_| MetadataError::Encryption("metadata plaintext exceeds u32 length".into()))?;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(plaintext);
    out.resize(padded_len, 0u8);
    Ok(out)
}

/// Strictly unpad a fixed-bucket padded metadata plaintext buffer, verifying minimal bucket
/// selection and all-zero trailing padding bytes.
pub fn unpad_metadata_bucket(padded: &[u8]) -> Result<Vec<u8>, MetadataError> {
    let Some((prefix, rest)) = padded.split_first_chunk::<METADATA_PAD_PREFIX>() else {
        return Err(MetadataError::Decryption(
            "metadata padded plaintext shorter than length prefix".into(),
        ));
    };
    let len = usize::try_from(u32::from_be_bytes(*prefix))
        .map_err(|_| MetadataError::Decryption("metadata length prefix overflow".into()))?;
    if len > rest.len() {
        return Err(MetadataError::Decryption(
            "metadata length prefix exceeds padded buffer".into(),
        ));
    }
    let expected_bucket = metadata_bucket_ciphertext_size(len)
        .map_err(|e| MetadataError::Decryption(e.to_string()))?;
    if padded.len() != expected_bucket - TAG_SIZE {
        return Err(MetadataError::Decryption(
            "metadata padded plaintext is not in its canonical fixed bucket".into(),
        ));
    }
    if rest[len..].iter().any(|&b| b != 0) {
        return Err(MetadataError::Decryption(
            "non-zero metadata bucket padding byte".into(),
        ));
    }
    Ok(rest[..len].to_vec())
}

/// Low-level AES-256-GCM AEAD encrypt: returns `nonce || ciphertext || tag`.
fn aead_encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, MetadataError> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| MetadataError::Encryption(format!("{e}")))?;
    let mut nonce_arr = [0u8; NONCE_SIZE];
    getrandom::fill(&mut nonce_arr).map_err(|e| MetadataError::Encryption(format!("{e}")))?;
    let nonce = Nonce::from(nonce_arr);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| MetadataError::Encryption(format!("{e}")))?;

    let mut out = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Low-level AES-256-GCM AEAD decrypt: expects `nonce || ciphertext || tag`.
fn aead_decrypt(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, MetadataError> {
    if blob.len() < NONCE_SIZE + TAG_SIZE {
        return Err(MetadataError::CiphertextTooShort);
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_SIZE);
    let nonce_arr: [u8; NONCE_SIZE] = nonce_bytes
        .try_into()
        .map_err(|_| MetadataError::CiphertextTooShort)?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| MetadataError::Decryption(format!("{e}")))?;
    cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| MetadataError::Decryption(format!("{e}")))
}

// ═══════════════════════════════════════════════════════════════════════════
// Public encrypt / decrypt — metadata
// ═══════════════════════════════════════════════════════════════════════════

/// Encrypt a `GroupMetadataV1` into a fixed-bucket-padded opaque blob (`nonce || ciphertext || tag`).
pub fn encrypt_metadata_blob(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    metadata: &GroupMetadataV1,
) -> Result<Vec<u8>, MetadataError> {
    let plaintext = serde_json::to_vec(metadata)?;
    let padded = pad_metadata_bucket(&plaintext)?;
    let aad = build_metadata_aad(group_id, epoch, metadata_version);
    aead_encrypt(key, &padded, &aad)
}

/// Decrypt a fixed-bucket-padded opaque blob back into `GroupMetadataV1`.
pub fn decrypt_metadata_blob(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    ciphertext: &[u8],
) -> Result<GroupMetadataV1, MetadataError> {
    let aad = build_metadata_aad(group_id, epoch, metadata_version);
    let padded = aead_decrypt(key, ciphertext, &aad)?;
    let plaintext = unpad_metadata_bucket(&padded)?;
    Ok(serde_json::from_slice(&plaintext)?)
}

/// Encrypt exact serialized `GroupMetadataV1` bytes with an explicit 12-byte nonce under
/// AES-256-GCM (`exporterAes256Gcm1`) with fixed bucket padding (`512B`, `2KB`, `8KB`, `16KB`),
/// returning only `ciphertext || tag`. Commit carry-forward uses this form so it never normalizes,
/// reorders, or adds fields to authenticated prior plaintext.
pub fn encrypt_metadata_snapshot_plaintext_with_nonce(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, MetadataError> {
    let padded = pad_metadata_bucket(plaintext)?;
    let aad = build_metadata_aad(group_id, epoch, metadata_version);
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| MetadataError::Encryption(format!("{e}")))?;
    let nonce_arr = Nonce::from(*nonce);
    cipher
        .encrypt(
            &nonce_arr,
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|e| MetadataError::Encryption(format!("{e}")))
}

/// Encrypt a typed `GroupMetadataV1` with an explicit 12-byte nonce.
pub fn encrypt_metadata_snapshot_with_nonce(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    nonce: &[u8; 12],
    metadata: &GroupMetadataV1,
) -> Result<Vec<u8>, MetadataError> {
    let plaintext = serde_json::to_vec(metadata)?;
    encrypt_metadata_snapshot_plaintext_with_nonce(
        key,
        group_id,
        epoch,
        metadata_version,
        nonce,
        &plaintext,
    )
}

/// Decrypt exact serialized `GroupMetadataV1` bytes from a clean-chat `metadataSnapshot`.
pub fn decrypt_metadata_snapshot_plaintext(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, MetadataError> {
    let aad = build_metadata_aad(group_id, epoch, metadata_version);
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| MetadataError::Decryption(format!("{e}")))?;
    let nonce_arr = Nonce::from(*nonce);
    let padded = cipher
        .decrypt(
            &nonce_arr,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| MetadataError::Decryption(format!("{e}")))?;
    unpad_metadata_bucket(&padded)
}

/// Decrypt a clean-chat `metadataSnapshot` into a typed `GroupMetadataV1`.
pub fn decrypt_metadata_snapshot(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<GroupMetadataV1, MetadataError> {
    let plaintext = decrypt_metadata_snapshot_plaintext(
        key,
        group_id,
        epoch,
        metadata_version,
        nonce,
        ciphertext,
    )?;
    Ok(serde_json::from_slice(&plaintext)?)
}

// ═══════════════════════════════════════════════════════════════════════════
// Public encrypt / decrypt — avatar
// ═══════════════════════════════════════════════════════════════════════════

/// Encrypt raw avatar image bytes into an opaque blob.
/// Uses domain-separated AAD (`|| b"avatar"`) to prevent confusion with
/// metadata blobs.
pub fn encrypt_avatar_blob(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    avatar_bytes: &[u8],
) -> Result<Vec<u8>, MetadataError> {
    let aad = build_avatar_aad(group_id, epoch, metadata_version);
    aead_encrypt(key, avatar_bytes, &aad)
}

/// Decrypt an opaque avatar blob back into raw image bytes.
pub fn decrypt_avatar_blob(
    key: &[u8; 32],
    group_id: &[u8],
    epoch: u64,
    metadata_version: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, MetadataError> {
    let aad = build_avatar_aad(group_id, epoch, metadata_version);
    aead_decrypt(key, ciphertext, &aad)
}

// ═══════════════════════════════════════════════════════════════════════════
// Helper
// ═══════════════════════════════════════════════════════════════════════════

/// Build a `MetadataReference` from its constituent parts.
///
/// Computes the `schema` field automatically as
/// `"blue.catbird/group-metadata/v1"`.
pub fn build_metadata_reference(
    metadata_version: u64,
    blob_locator: &str,
    ciphertext_hash: &[u8],
) -> MetadataReference {
    MetadataReference {
        schema: "blue.catbird/group-metadata/v1".to_string(),
        metadata_version,
        blob_locator: blob_locator.to_string(),
        ciphertext_hash: ciphertext_hash.to_vec(),
    }
}

/// Compute the SHA-256 hash of an encrypted blob for use in
/// `MetadataReference.ciphertext_hash`.
pub fn hash_ciphertext(ciphertext: &[u8]) -> Vec<u8> {
    Sha256::digest(ciphertext).to_vec()
}

// ═══════════════════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metadata() -> GroupMetadataV1 {
        GroupMetadataV1 {
            version: 1,
            title: "Engineering".to_string(),
            description: "The engineering team chat".to_string(),
            avatar_blob_locator: None,
            avatar_content_type: None,
            space_avatar: None,
            extra: Default::default(),
        }
    }

    fn sample_metadata_with_avatar() -> GroupMetadataV1 {
        GroupMetadataV1 {
            version: 1,
            title: "Design Team".to_string(),
            description: "UI/UX design discussions".to_string(),
            avatar_blob_locator: Some("a1b2c3d4-e5f6-7890-abcd-ef1234567890".to_string()),
            avatar_content_type: Some("image/jpeg".to_string()),
            space_avatar: None,
            extra: Default::default(),
        }
    }

    #[test]
    fn metadata_encrypt_decrypt_roundtrip() {
        let key = [42u8; 32];
        let group_id = b"test-group-001";
        let epoch = 7u64;
        let version = 3u64;
        let meta = sample_metadata();

        let blob = encrypt_metadata_blob(&key, group_id, epoch, version, &meta).unwrap();
        let decrypted = decrypt_metadata_blob(&key, group_id, epoch, version, &blob).unwrap();

        assert_eq!(decrypted, meta);
    }

    #[test]
    fn metadata_wrong_key_fails() {
        let key = [42u8; 32];
        let wrong_key = [99u8; 32];
        let group_id = b"test-group";
        let meta = sample_metadata();

        let blob = encrypt_metadata_blob(&key, group_id, 1, 1, &meta).unwrap();
        let result = decrypt_metadata_blob(&wrong_key, group_id, 1, 1, &blob);
        assert!(result.is_err());
    }

    #[test]
    fn metadata_wrong_epoch_fails() {
        let key = [42u8; 32];
        let group_id = b"test-group";
        let meta = sample_metadata();

        let blob = encrypt_metadata_blob(&key, group_id, 1, 1, &meta).unwrap();
        let result = decrypt_metadata_blob(&key, group_id, 2, 1, &blob);
        assert!(result.is_err());
    }

    /// Regression for the add-members metadata-reseal bug: a metadata blob is
    /// AAD-bound to a SPECIFIC epoch. A blob sealed at epoch N decrypts only
    /// with the AAD for epoch N; the SAME ciphertext fails to decrypt with the
    /// AAD for epoch N+1. This is exactly why `add_members_with_metadata` must
    /// re-seal the blob at the post-add epoch (`epoch + 1`): a Welcome'd member
    /// joins at the NEW epoch, and forward secrecy prevents them from deriving
    /// the creation-epoch key. Sealing at the join epoch is mandatory.
    ///
    /// (Full E2E — "added member actually decrypts metadata at join epoch" — is
    /// verified on-device; this focused test pins the epoch-binding mechanism.)
    #[test]
    fn metadata_blob_is_bound_to_seal_epoch() {
        let key = [42u8; 32];
        let group_id = b"reseal-on-add-group";
        let version = 3u64;
        let meta = sample_metadata();

        // Seal at epoch N.
        let epoch_n = 5u64;
        let blob = encrypt_metadata_blob(&key, group_id, epoch_n, version, &meta).unwrap();

        // Decrypt at epoch N with the SAME key + AAD → success.
        let decrypted = decrypt_metadata_blob(&key, group_id, epoch_n, version, &blob).unwrap();
        assert_eq!(decrypted, meta);

        // Decrypt the SAME ciphertext at epoch N+1 (the post-add epoch a joining
        // member would be at if the blob were NOT re-sealed) → AEAD auth failure.
        let next_epoch = epoch_n + 1;
        let wrong_epoch = decrypt_metadata_blob(&key, group_id, next_epoch, version, &blob);
        assert!(
            wrong_epoch.is_err(),
            "blob sealed at epoch {epoch_n} must NOT decrypt with epoch {next_epoch} AAD"
        );

        // And re-sealing the same content at N+1 yields a blob the joining member
        // CAN decrypt at their join epoch — the fix's invariant.
        let resealed = encrypt_metadata_blob(&key, group_id, next_epoch, version, &meta).unwrap();
        let resealed_decrypted =
            decrypt_metadata_blob(&key, group_id, next_epoch, version, &resealed).unwrap();
        assert_eq!(resealed_decrypted, meta);
    }

    #[test]
    fn metadata_wrong_version_fails() {
        let key = [42u8; 32];
        let group_id = b"test-group";
        let meta = sample_metadata();

        let blob = encrypt_metadata_blob(&key, group_id, 1, 1, &meta).unwrap();
        let result = decrypt_metadata_blob(&key, group_id, 1, 2, &blob);
        assert!(result.is_err());
    }

    #[test]
    fn metadata_wrong_group_id_fails() {
        let key = [42u8; 32];
        let meta = sample_metadata();

        let blob = encrypt_metadata_blob(&key, b"group-a", 1, 1, &meta).unwrap();
        let result = decrypt_metadata_blob(&key, b"group-b", 1, 1, &blob);
        assert!(result.is_err());
    }

    #[test]
    fn avatar_encrypt_decrypt_roundtrip() {
        let key = [7u8; 32];
        let group_id = b"avatar-test-group";
        let epoch = 5u64;
        let version = 1u64;
        let avatar_bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]; // fake JPEG header

        let blob = encrypt_avatar_blob(&key, group_id, epoch, version, &avatar_bytes).unwrap();
        let decrypted = decrypt_avatar_blob(&key, group_id, epoch, version, &blob).unwrap();

        assert_eq!(decrypted, avatar_bytes);
    }

    #[test]
    fn avatar_wrong_key_fails() {
        let key = [7u8; 32];
        let wrong_key = [8u8; 32];
        let avatar_bytes = b"image data";

        let blob = encrypt_avatar_blob(&key, b"g", 1, 1, avatar_bytes).unwrap();
        let result = decrypt_avatar_blob(&wrong_key, b"g", 1, 1, &blob);
        assert!(result.is_err());
    }

    #[test]
    fn metadata_and_avatar_blobs_not_interchangeable() {
        let key = [42u8; 32];
        let group_id = b"cross-domain-test";
        let epoch = 1u64;
        let version = 1u64;

        // Encrypt metadata, try to decrypt as avatar
        let meta = sample_metadata();
        let meta_blob = encrypt_metadata_blob(&key, group_id, epoch, version, &meta).unwrap();
        let result = decrypt_avatar_blob(&key, group_id, epoch, version, &meta_blob);
        assert!(result.is_err(), "metadata blob must not decrypt as avatar");

        // Encrypt avatar, try to decrypt as metadata
        let avatar_blob = encrypt_avatar_blob(&key, group_id, epoch, version, b"png data").unwrap();
        let result = decrypt_metadata_blob(&key, group_id, epoch, version, &avatar_blob);
        assert!(result.is_err(), "avatar blob must not decrypt as metadata");
    }

    #[test]
    fn ciphertext_too_short_is_rejected() {
        let key = [42u8; 32];
        let short = vec![0u8; NONCE_SIZE + TAG_SIZE - 1];
        let result = decrypt_metadata_blob(&key, b"g", 1, 1, &short);
        assert!(matches!(result, Err(MetadataError::CiphertextTooShort)));
    }

    #[test]
    fn build_metadata_reference_populates_all_fields() {
        let hash = vec![0xAB; 32];
        let r = build_metadata_reference(5, "uuid-locator", &hash);

        assert_eq!(r.schema, "blue.catbird/group-metadata/v1");
        assert_eq!(r.metadata_version, 5);
        assert_eq!(r.blob_locator, "uuid-locator");
        assert_eq!(r.ciphertext_hash, hash);
    }

    #[test]
    fn metadata_reference_serde_roundtrip() {
        let r = build_metadata_reference(1, "loc-123", &[0xDE, 0xAD]);
        let json = serde_json::to_vec(&r).unwrap();
        let decoded: MetadataReference = serde_json::from_slice(&json).unwrap();
        assert_eq!(decoded, r);
    }

    #[test]
    fn group_metadata_v1_serde_roundtrip() {
        let meta = sample_metadata_with_avatar();
        let json = serde_json::to_vec(&meta).unwrap();
        let decoded: GroupMetadataV1 = serde_json::from_slice(&json).unwrap();
        assert_eq!(decoded, meta);
    }

    #[test]
    fn group_metadata_v1_omits_none_fields() {
        let meta = sample_metadata();
        let json = String::from_utf8(serde_json::to_vec(&meta).unwrap()).unwrap();
        assert!(!json.contains("avatar_blob_locator"));
        assert!(!json.contains("avatar_content_type"));
    }

    #[test]
    fn hash_ciphertext_produces_32_bytes() {
        let blob = vec![1, 2, 3, 4, 5];
        let hash = hash_ciphertext(&blob);
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn hash_ciphertext_is_deterministic() {
        let blob = vec![0xCA, 0xFE];
        assert_eq!(hash_ciphertext(&blob), hash_ciphertext(&blob));
    }

    #[test]
    fn different_encryptions_produce_different_nonces() {
        let key = [42u8; 32];
        let meta = sample_metadata();
        let blob1 = encrypt_metadata_blob(&key, b"g", 1, 1, &meta).unwrap();
        let blob2 = encrypt_metadata_blob(&key, b"g", 1, 1, &meta).unwrap();
        // Nonces (first 12 bytes) should differ with overwhelming probability
        assert_ne!(&blob1[..NONCE_SIZE], &blob2[..NONCE_SIZE]);
    }

    #[test]
    fn large_avatar_roundtrip() {
        let key = [55u8; 32];
        let group_id = b"large-avatar-group";
        let avatar = vec![0xAB; 512 * 1024]; // 512 KB

        let blob = encrypt_avatar_blob(&key, group_id, 10, 2, &avatar).unwrap();
        let decrypted = decrypt_avatar_blob(&key, group_id, 10, 2, &blob).unwrap();
        assert_eq!(decrypted, avatar);
    }

    #[test]
    fn metadata_snapshot_uses_aes256_gcm_and_fixed_buckets() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let group_id = b"bucket-test-group";

        let short = GroupMetadataV1::new("Hi", "");
        let medium = GroupMetadataV1::new(
            "Engineering Team Alpha",
            "Longer description with plenty of details still under 492 bytes",
        );
        let ct_short =
            encrypt_metadata_snapshot_with_nonce(&key, group_id, 1, 1, &nonce, &short).unwrap();
        let ct_medium =
            encrypt_metadata_snapshot_with_nonce(&key, group_id, 1, 1, &nonce, &medium).unwrap();
        assert_eq!(ct_short.len(), 512);
        assert_eq!(ct_medium.len(), 512);

        // Verify the ciphertext is genuinely AES-256-GCM (matching `exporterAes256Gcm1`).
        let aad = build_metadata_aad(group_id, 1, 1);
        let raw_padded = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &ct_short,
                    aad: &aad,
                },
            )
            .expect("AES-256-GCM must open metadata snapshot");
        assert_eq!(raw_padded.len(), 512 - TAG_SIZE);
        let unpadded = unpad_metadata_bucket(&raw_padded).unwrap();
        assert_eq!(
            serde_json::from_slice::<GroupMetadataV1>(&unpadded).unwrap(),
            short
        );

        // Verify all 4 bucket boundaries: 512B, 2KB, 8KB, 16KB.
        for (plain_len, expected_ct_len) in [
            (0usize, 512usize),
            (492, 512),
            (493, 2048),
            (2028, 2048),
            (2029, 8192),
            (8172, 8192),
            (8173, 16 * 1024),
            (16 * 1024 - TAG_SIZE - METADATA_PAD_PREFIX, 16 * 1024),
        ] {
            let payload = vec![b'a'; plain_len];
            let ct = encrypt_metadata_snapshot_plaintext_with_nonce(
                &key, group_id, 2, 1, &nonce, &payload,
            )
            .unwrap();
            assert_eq!(ct.len(), expected_ct_len, "plain_len={plain_len}");
            let back =
                decrypt_metadata_snapshot_plaintext(&key, group_id, 2, 1, &nonce, &ct).unwrap();
            assert_eq!(back, payload);
        }

        // One byte over the 16 KiB bucket fails cleanly.
        let oversized = vec![b'x'; 16 * 1024 - TAG_SIZE - METADATA_PAD_PREFIX + 1];
        assert!(encrypt_metadata_snapshot_plaintext_with_nonce(
            &key, group_id, 2, 1, &nonce, &oversized
        )
        .is_err());
    }

    #[test]
    fn metadata_unpad_rejects_non_zero_and_non_canonical_buckets() {
        let mut padded = pad_metadata_bucket(b"{\"version\":1}").unwrap();
        assert_eq!(padded.len(), 512 - TAG_SIZE);
        // Non-zero trailing byte rejected.
        *padded.last_mut().unwrap() = 1;
        assert!(unpad_metadata_bucket(&padded).is_err());
        // Over-padded into 2KB bucket when 512B suffices is rejected.
        let mut non_minimal = vec![0u8; 2048 - TAG_SIZE];
        let msg = b"short";
        non_minimal[..4].copy_from_slice(&(msg.len() as u32).to_be_bytes());
        non_minimal[4..4 + msg.len()].copy_from_slice(msg);
        assert!(unpad_metadata_bucket(&non_minimal).is_err());
    }
}
