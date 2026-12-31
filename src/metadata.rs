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

    #[error("invalid workspace binding: {0}")]
    InvalidWorkspaceBinding(String),

    #[error(
        "workspace binding groupDid is immutable once set (expected `{expected}`, got `{actual}`)"
    )]
    ImmutableWorkspaceGroupDid { expected: String, actual: String },

    #[error("only an active MLS admin (`roleAtOrigin == \"admin\"`) may set or mutate workspaceBinding (got `{role}`)")]
    UnauthorizedWorkspaceBindingMutation { role: String },

    #[error("UnverifiedWorkspaceBinding: {0}")]
    UnverifiedWorkspaceBinding(String),
}

/// Who may post application messages in a workspace channel (`CHAT_PROTOCOL.md` §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum ChannelPostPolicy {
    AllMembers,
    ModeratorsAndAdmins,
    AdminsOnly,
}

impl ChannelPostPolicy {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::AllMembers => "allMembers",
            Self::ModeratorsAndAdmins => "moderatorsAndAdmins",
            Self::AdminsOnly => "adminsOnly",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, MetadataError> {
        match raw {
            "allMembers" => Ok(Self::AllMembers),
            "moderatorsAndAdmins" => Ok(Self::ModeratorsAndAdmins),
            "adminsOnly" => Ok(Self::AdminsOnly),
            other => Err(MetadataError::InvalidWorkspaceBinding(format!(
                "unsupported postPolicy `{other}`"
            ))),
        }
    }
}

/// Partridge v2 history visibility policy carried in a channel's workspace binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum ChannelHistoryPolicy {
    Shared,
    FromJoin,
}

impl ChannelHistoryPolicy {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::FromJoin => "fromJoin",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, MetadataError> {
        match raw {
            "shared" => Ok(Self::Shared),
            "fromJoin" => Ok(Self::FromJoin),
            other => Err(MetadataError::InvalidWorkspaceBinding(format!(
                "unsupported historyPolicy `{other}`"
            ))),
        }
    }
}

/// Typed, MLS admin-only workspace binding stored inside encrypted [`GroupMetadataV1`].
///
/// Establishes the MLS-authenticated reverse half of mandatory two-way channel binding
/// (`CHAT_PROTOCOL.md` §7.2):
/// - `group_did` is immutable forever once set.
/// - Only an active MLS `admin` (`metadataAuthorProof.roleAtOrigin == "admin"`, never `moderator`)
///   may set `workspace_binding` or update `channel_space_uri` / `channel_rkey` within the same
///   `group_did`.
/// - `history_policy` and `history_rolling_days` are fixed when the channel is created. Every member
///   reads them from here to decide what a later joiner may read, so they never change afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBinding {
    pub group_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub channel_mode: String,
    pub history_policy: ChannelHistoryPolicy,
    pub post_policy: ChannelPostPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_conversation_id: Option<String>,
    /// Rolling history window in days for a [`ChannelHistoryPolicy::Shared`] channel. `None` shares
    /// the whole history. Lives only in this encrypted, MLS-authenticated copy: the delivery
    /// service's `setWorkspaceBinding` body does not carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = None))]
    pub history_rolling_days: Option<u32>,
}

/// Longest rolling history window a channel may be created with.
pub const MAX_HISTORY_ROLLING_DAYS: u32 = 3650;

impl WorkspaceBinding {
    /// Restore the rolling window on a binding that came from a `setWorkspaceBinding` body, which
    /// cannot express it. Only fills a missing value from an authenticated prior binding with the
    /// same policy, so it can never hide a real change of history policy.
    pub fn with_rolling_days_from(mut self, prior: Option<&WorkspaceBinding>) -> Self {
        if self.history_rolling_days.is_none() {
            if let Some(prior) = prior {
                if prior.history_policy == self.history_policy {
                    self.history_rolling_days = prior.history_rolling_days;
                }
            }
        }
        self
    }
}

/// Result of verifying two-way cryptographic binding between a group's `blue.catbird.chat.channel`
/// Space record and an MLS conversation's admin-signed `GroupMetadataV1.workspace_binding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum WorkspaceBindingStatus {
    /// Both directions match and `workspace_binding` was authored by an MLS `admin`.
    Verified,
    /// Temporary `group-host` outage; non-blocking banner while existing MLS chat continues.
    HostUnreachable { reason: String },
    /// Channel record was deleted on `group-host`; non-blocking banner while existing MLS chat continues.
    ChannelUnlinked,
    /// Fail-closed mismatch (spoofed group DID, space URI, rkey, conversation ID, or non-admin author).
    UnverifiedWorkspaceBinding { reason: String },
}

/// Observation of the forward direction (Atmosphere Group `blue.catbird.chat.channel` Space record)
/// fed into [`verify_two_way_workspace_binding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceSpaceRecordObservation<'a> {
    Found {
        group_did: &'a str,
        channel_space_uri: &'a str,
        channel_rkey: &'a str,
        record_conversation_id: &'a str,
        record_sequencer_did: &'a str,
    },
    HostUnreachable {
        reason: &'a str,
    },
    RecordDeleted,
}

/// Space type NSID for workspace channel directory Spaces.
pub const WORKSPACE_CHANNELS_SPACE_TYPE: &str = "blue.catbird.chat.channels";

/// Validate a [`WorkspaceBinding`]'s DID, Space URI authority/type, record key, and channel mode.
pub fn validate_workspace_binding(binding: &WorkspaceBinding) -> Result<(), MetadataError> {
    let group_did = petrel_core::Did::parse(binding.group_did.as_str()).map_err(|e| {
        MetadataError::InvalidWorkspaceBinding(format!(
            "invalid groupDid `{}`: {e}",
            binding.group_did
        ))
    })?;
    if binding.group_did.contains('#') || binding.group_did.contains('?') {
        return Err(MetadataError::InvalidWorkspaceBinding(
            "groupDid must be a bare ATProto DID".into(),
        ));
    }
    let space_ref =
        petrel_core::SpaceRef::parse(binding.channel_space_uri.as_str()).map_err(|e| {
            MetadataError::InvalidWorkspaceBinding(format!(
                "invalid channelSpaceUri `{}`: {e}",
                binding.channel_space_uri
            ))
        })?;
    if binding.channel_space_uri.contains('#') {
        return Err(MetadataError::InvalidWorkspaceBinding(
            "channelSpaceUri must not carry a fragment".into(),
        ));
    }
    if space_ref.space_did().as_str() != group_did.as_str() {
        return Err(MetadataError::InvalidWorkspaceBinding(format!(
            "channelSpaceUri authority `{}` does not match groupDid `{}`",
            space_ref.space_did().as_str(),
            group_did.as_str()
        )));
    }
    if space_ref.space_type().as_str() != WORKSPACE_CHANNELS_SPACE_TYPE {
        return Err(MetadataError::InvalidWorkspaceBinding(format!(
            "channelSpaceUri space type `{}` must be `{WORKSPACE_CHANNELS_SPACE_TYPE}`",
            space_ref.space_type().as_str()
        )));
    }
    if space_ref.skey().as_str().is_empty() {
        return Err(MetadataError::InvalidWorkspaceBinding(
            "channelSpaceUri skey must not be empty".into(),
        ));
    }
    let rkey_trimmed = binding.channel_rkey.trim();
    if rkey_trimmed.is_empty()
        || rkey_trimmed != binding.channel_rkey
        || rkey_trimmed.parse::<petrel_core::RecordKey>().is_err()
    {
        return Err(MetadataError::InvalidWorkspaceBinding(format!(
            "invalid channelRkey `{}`",
            binding.channel_rkey
        )));
    }
    if binding.channel_mode != "mls" {
        return Err(MetadataError::InvalidWorkspaceBinding(format!(
            "unsupported channelMode `{}` (expected `mls`)",
            binding.channel_mode
        )));
    }
    if let Some(ref pred) = binding.predecessor_conversation_id {
        let parsed = Uuid::parse_str(pred).map_err(|e| {
            MetadataError::InvalidWorkspaceBinding(format!(
                "invalid predecessorConversationId `{pred}`: {e}"
            ))
        })?;
        if parsed.get_version_num() != 4 || parsed.hyphenated().to_string() != *pred {
            return Err(MetadataError::InvalidWorkspaceBinding(format!(
                "predecessorConversationId `{pred}` must be canonical lowercase UUIDv4"
            )));
        }
    }
    if let Some(days) = binding.history_rolling_days {
        if binding.history_policy != ChannelHistoryPolicy::Shared {
            return Err(MetadataError::InvalidWorkspaceBinding(
                "historyRollingDays requires the shared history policy".into(),
            ));
        }
        if !(1..=MAX_HISTORY_ROLLING_DAYS).contains(&days) {
            return Err(MetadataError::InvalidWorkspaceBinding(format!(
                "historyRollingDays `{days}` must be within 1..={MAX_HISTORY_ROLLING_DAYS}"
            )));
        }
    }
    Ok(())
}

/// Enforce `CHAT_PROTOCOL.md` §7.2 authorization and immutability rules on a `workspace_binding`
/// metadata transition:
/// - Any set or mutation requires `role_at_origin == "admin"` (rejecting `"moderator"` and `"member"`).
/// - Once set, `group_did` is immutable forever (cannot change `group_did` or clear the binding).
/// - An active MLS `admin` MAY update `channel_space_uri` / `channel_rkey` (and `post_policy`)
///   within the same `group_did`.
/// - `history_policy` and `history_rolling_days` are immutable once set: members hand past keys to
///   joiners under the policy they joined with, so a later change could not take back what was
///   already shared and would leave devices disagreeing about what to share next.
pub fn validate_workspace_binding_transition(
    prior: Option<&WorkspaceBinding>,
    next: Option<&WorkspaceBinding>,
    role_at_origin: &str,
) -> Result<(), MetadataError> {
    if prior == next {
        if let Some(binding) = next {
            validate_workspace_binding(binding)?;
        }
        return Ok(());
    }
    if role_at_origin != "admin" {
        return Err(MetadataError::UnauthorizedWorkspaceBindingMutation {
            role: role_at_origin.to_owned(),
        });
    }
    match (prior, next) {
        (Some(p), None) => Err(MetadataError::ImmutableWorkspaceGroupDid {
            expected: p.group_did.clone(),
            actual: "<removed>".into(),
        }),
        (Some(p), Some(n)) => {
            validate_workspace_binding(n)?;
            if n.group_did != p.group_did {
                return Err(MetadataError::ImmutableWorkspaceGroupDid {
                    expected: p.group_did.clone(),
                    actual: n.group_did.clone(),
                });
            }
            if n.history_policy != p.history_policy
                || n.history_rolling_days != p.history_rolling_days
            {
                return Err(MetadataError::InvalidWorkspaceBinding(
                    "channel history visibility cannot change after the channel is created".into(),
                ));
            }
            Ok(())
        }
        (None, Some(n)) => validate_workspace_binding(n),
        (None, None) => Ok(()),
    }
}

/// Verify mandatory two-way cryptographic binding between a group's `blue.catbird.chat.channel`
/// Space record and an MLS conversation's admin-signed `GroupMetadataV1.workspace_binding`.
///
/// Fails closed (`WorkspaceBindingStatus::UnverifiedWorkspaceBinding`) on any spoof or mismatch
/// (including a different `groupDid`, mismatched Space/rkey, mismatched `conversationId` or
/// `sequencerDid`, absent MLS `workspace_binding`, or non-admin `roleAtOrigin`). Returns
/// non-blocking [`WorkspaceBindingStatus::HostUnreachable`] or
/// [`WorkspaceBindingStatus::ChannelUnlinked`] when the MLS binding itself is valid and the group
/// host is temporarily unreachable or the Space record was deleted.
pub fn verify_two_way_workspace_binding(
    conversation_id: &str,
    sequencer_did: &str,
    mls_binding: Option<&WorkspaceBinding>,
    metadata_role_at_origin: Option<&str>,
    space_observation: WorkspaceSpaceRecordObservation<'_>,
) -> WorkspaceBindingStatus {
    let Some(binding) = mls_binding else {
        return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
            reason: "MLS GroupMetadataV1 carries no workspaceBinding".into(),
        };
    };
    if let Err(err) = validate_workspace_binding(binding) {
        return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
            reason: err.to_string(),
        };
    }
    if metadata_role_at_origin != Some("admin") {
        return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
            reason: format!(
                "workspaceBinding metadataAuthorProof.roleAtOrigin must be `admin` (got `{}`)",
                metadata_role_at_origin.unwrap_or("<missing>")
            ),
        };
    }

    match space_observation {
        WorkspaceSpaceRecordObservation::HostUnreachable { reason } => {
            WorkspaceBindingStatus::HostUnreachable {
                reason: reason.to_owned(),
            }
        }
        WorkspaceSpaceRecordObservation::RecordDeleted => WorkspaceBindingStatus::ChannelUnlinked,
        WorkspaceSpaceRecordObservation::Found {
            group_did,
            channel_space_uri,
            channel_rkey,
            record_conversation_id,
            record_sequencer_did,
        } => {
            if binding.group_did != group_did {
                return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                    reason: format!(
                        "two-way binding groupDid mismatch: Space claims `{group_did}`, MLS metadata binds `{}`",
                        binding.group_did
                    ),
                };
            }
            if binding.channel_space_uri != channel_space_uri {
                return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                    reason: format!(
                        "two-way binding channelSpaceUri mismatch: Space `{channel_space_uri}` != MLS metadata `{}`",
                        binding.channel_space_uri
                    ),
                };
            }
            if binding.channel_rkey != channel_rkey {
                return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                    reason: format!(
                        "two-way binding channelRkey mismatch: Space `{channel_rkey}` != MLS metadata `{}`",
                        binding.channel_rkey
                    ),
                };
            }
            if record_conversation_id != conversation_id {
                return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                    reason: format!(
                        "two-way binding conversationId mismatch: Space `{record_conversation_id}` != MLS `{conversation_id}`"
                    ),
                };
            }
            let local_seq = sequencer_did.split('#').next().unwrap_or(sequencer_did);
            let remote_seq = record_sequencer_did
                .split('#')
                .next()
                .unwrap_or(record_sequencer_did);
            if local_seq != remote_seq {
                return WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                    reason: format!(
                        "two-way binding sequencerDid mismatch: Space `{remote_seq}` != MLS `{local_seq}`"
                    ),
                };
            }
            WorkspaceBindingStatus::Verified
        }
    }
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
    /// Typed, MLS admin-only Atmosphere Group workspace binding (`CHAT_PROTOCOL.md` §7.2).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "workspaceBinding"
    )]
    pub workspace_binding: Option<WorkspaceBinding>,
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
            workspace_binding: None,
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
            workspace_binding: None,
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
            workspace_binding: None,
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

    fn sample_workspace_binding(group_did: &str, skey: &str, rkey: &str) -> WorkspaceBinding {
        WorkspaceBinding {
            group_did: group_did.to_owned(),
            channel_space_uri: format!("at:space/{group_did}/blue.catbird.chat.channels/{skey}"),
            channel_rkey: rkey.to_owned(),
            channel_mode: "mls".to_owned(),
            history_policy: ChannelHistoryPolicy::Shared,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
            history_rolling_days: None,
        }
    }

    #[test]
    fn test_two_way_binding_spoof_fails_closed() {
        let victim_group = "did:plc:victimgroupaaaaaaaaaaaaa";
        let rogue_group = "did:plc:roguegroupbbbbbbbbbbbbbb";
        let convo_id = "11111111-1111-4111-8111-111111111111";
        let seq_did = "did:web:chat.catbird.blue";
        let victim_binding = sample_workspace_binding(victim_group, "default", "3k2a4b5c6d7e8");

        // 1. Valid two-way binding succeeds.
        assert_eq!(
            verify_two_way_workspace_binding(
                convo_id,
                seq_did,
                Some(&victim_binding),
                Some("admin"),
                WorkspaceSpaceRecordObservation::Found {
                    group_did: victim_group,
                    channel_space_uri: &victim_binding.channel_space_uri,
                    channel_rkey: &victim_binding.channel_rkey,
                    record_conversation_id: convo_id,
                    record_sequencer_did: seq_did,
                },
            ),
            WorkspaceBindingStatus::Verified
        );

        // 2. Rogue Atmosphere Group lists victim's conversationId in rogue's channels Space -> FAIL CLOSED!
        let rogue_space = format!("at:space/{rogue_group}/blue.catbird.chat.channels/default");
        assert!(matches!(
            verify_two_way_workspace_binding(
                convo_id,
                seq_did,
                Some(&victim_binding),
                Some("admin"),
                WorkspaceSpaceRecordObservation::Found {
                    group_did: rogue_group,
                    channel_space_uri: &rogue_space,
                    channel_rkey: "3k2a4b5c6d7e8",
                    record_conversation_id: convo_id,
                    record_sequencer_did: seq_did,
                },
            ),
            WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. }
        ));

        // 3. Rogue Atmosphere Group lists an unbound private group (workspace_binding == None) -> FAIL CLOSED!
        assert!(matches!(
            verify_two_way_workspace_binding(
                convo_id,
                seq_did,
                None,
                Some("admin"),
                WorkspaceSpaceRecordObservation::Found {
                    group_did: rogue_group,
                    channel_space_uri: &rogue_space,
                    channel_rkey: "3k2a4b5c6d7e8",
                    record_conversation_id: convo_id,
                    record_sequencer_did: seq_did,
                },
            ),
            WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. }
        ));

        // 4. Non-admin metadataAuthorProof.roleAtOrigin -> FAIL CLOSED!
        assert!(matches!(
            verify_two_way_workspace_binding(
                convo_id,
                seq_did,
                Some(&victim_binding),
                Some("moderator"),
                WorkspaceSpaceRecordObservation::Found {
                    group_did: victim_group,
                    channel_space_uri: &victim_binding.channel_space_uri,
                    channel_rkey: &victim_binding.channel_rkey,
                    record_conversation_id: convo_id,
                    record_sequencer_did: seq_did,
                },
            ),
            WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. }
        ));

        // 5. Outage / deleted record stays non-blocking for valid admin-bound channels.
        assert!(matches!(
            verify_two_way_workspace_binding(
                convo_id,
                seq_did,
                Some(&victim_binding),
                Some("admin"),
                WorkspaceSpaceRecordObservation::HostUnreachable {
                    reason: "503 Service Unavailable",
                },
            ),
            WorkspaceBindingStatus::HostUnreachable { .. }
        ));
        assert_eq!(
            verify_two_way_workspace_binding(
                convo_id,
                seq_did,
                Some(&victim_binding),
                Some("admin"),
                WorkspaceSpaceRecordObservation::RecordDeleted,
            ),
            WorkspaceBindingStatus::ChannelUnlinked
        );
    }

    #[test]
    fn test_moderator_cannot_move_workspace_binding_space() {
        let group_a = "did:plc:groupaaaaaaaaaaaaaaaaaaa";
        let group_b = "did:plc:groupbbbbbbbbbbbbbbbbbbb";
        let initial = sample_workspace_binding(group_a, "default", "3k2a4b5c6d7e8");
        let moved_same_group = sample_workspace_binding(group_a, "3k9private000", "3k9rkey000001");
        let moved_cross_group = sample_workspace_binding(group_b, "default", "3k9rkey000002");

        // Moderator attempting to move channel_space_uri / channel_rkey -> REJECTED.
        assert!(matches!(
            validate_workspace_binding_transition(
                Some(&initial),
                Some(&moved_same_group),
                "moderator"
            ),
            Err(MetadataError::UnauthorizedWorkspaceBindingMutation { ref role }) if role == "moderator"
        ));

        // Member attempting to set initial binding -> REJECTED.
        assert!(matches!(
            validate_workspace_binding_transition(None, Some(&initial), "member"),
            Err(MetadataError::UnauthorizedWorkspaceBindingMutation { ref role }) if role == "member"
        ));

        // Admin moving channel between Spaces within the SAME group_did -> ALLOWED.
        assert!(validate_workspace_binding_transition(
            Some(&initial),
            Some(&moved_same_group),
            "admin"
        )
        .is_ok());

        // Even admin changing group_did once set -> REJECTED (immutable group_did).
        assert!(matches!(
            validate_workspace_binding_transition(
                Some(&initial),
                Some(&moved_cross_group),
                "admin"
            ),
            Err(MetadataError::ImmutableWorkspaceGroupDid { .. })
        ));

        // Even admin clearing workspace_binding once set -> REJECTED.
        assert!(matches!(
            validate_workspace_binding_transition(Some(&initial), None, "admin"),
            Err(MetadataError::ImmutableWorkspaceGroupDid { .. })
        ));

        // Carrying unchanged workspace_binding across epoch Commit -> ALLOWED.
        assert!(
            validate_workspace_binding_transition(Some(&initial), Some(&initial), "member").is_ok()
        );
    }
}
