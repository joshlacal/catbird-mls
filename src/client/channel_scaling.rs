//! Scalable MLS Channels core algorithms, wire parsers, and shared DTOs (`Phase 2`, Task W2-3).
//!
//! Pure, `#![forbid(unsafe_code)]`, `wasm32`-compatible building blocks shared by native
//! [`crate::client::CatbirdMlsClient`] (Swift / Kotlin UniFFI / GPUI / CLI), `catbird-mls-web`
//! (browser WASM), and `catbird-sim`:
//!
//! - Out-of-band `RatchetTree` threshold (>128 KiB or `channel`) and `O8` tree-hash binding
//! - Canonical 32-byte `rosterHash` (`CATBIRD-CHAT-ROSTER-HASH-V1\0`) for compact `0xFF01`
//!   attestations verified against paginated `blue.catbird.chat.getConversationRoster`
//! - Multi-recipient RFC 9420 `MLSMessage(Welcome)` TLS component extraction, single-recipient
//!   reconstruction, and per-component SHA-256 verification (`sharedEncryptedGroupInfoSha256` +
//!   `encryptedGroupSecretsSha256`)
//! - Strict batch composition planner & validator for `signedBatchMembershipFulfillment` (1..=64
//!   items, strictly splitting `joinAdd` batches from `add`/`replace`/`leave` batches so `0xFF03`
//!   never reaches a `pending_approval` sibling device — `D-2`/`O13`)
//! - Deterministic-jitter committer spreading (`SHA256(cid || epoch || deviceId)` in `0..=3000 ms`
//!   for channels >10 leaves; zero desktop/daemon priority)
//! - Tree healing (24-hour jittered foreground join self-update + >128-ciphertext blank-subtree
//!   hash lottery, rate-limited per channel) + RFC 9420 `PublicMessage(Commit)` UpdatePath HPKE
//!   ciphertext counter
//! - Relaxed active-sender PCS cadence on `channel` (≥500 sent msgs or ≥14d while actively posting)
//! - Scheduled `D-1` device-key verification progress & prioritization state (bounded 5-way
//!   background backlog, recent senders first, `O12` per-author quarantine records)
//! - 60-day dormant-leaf batch cleanup selector & per-channel push notification modes (`all`,
//!   `mentions`, `muted`, defaulting to `mentions` >50 members; content-free wakes >100 leaves).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ipld_core::ipld::Ipld;
use openmls::prelude::Sender;
use openmls::treesync::RatchetTree;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tls_codec::{
    Deserialize as TlsDeserialize, DeserializeBytes as TlsDeserializeBytes,
    Serialize as TlsSerialize, Size as TlsSize, TlsDeserialize as DeriveTlsDeserialize,
    TlsSerialize as DeriveTlsSerialize, TlsSize as DeriveTlsSize, VLBytes,
};

use crate::error::MLSError;

/// Ratchet trees larger than 128 KiB (and all `channel` Welcomes) omit inline extension `2`
/// and serve the tree out-of-band via `blue.catbird.chat.getRatchetTree` (`Spec §6.2 #1`).
pub const OUT_OF_BAND_RATCHET_TREE_THRESHOLD_BYTES: usize = 128 * 1024;

/// Domain prefix (including trailing NUL) for the canonical 32-byte `rosterHash` attested in
/// compact `0xFF01` Welcome extensions and returned by `blue.catbird.chat.getConversationRoster`.
///
/// Exact formula aligned with `mls-ds` (`W2-2`):
/// `SHA256(b"CATBIRD-CHAT-ROSTER-HASH-V1\0" || canonical-DAG-CBOR(participants))`
/// where `participants` is an array sorted strictly by `userDid` UTF-8 bytes and each map carries
/// `{ "userDid", "role", "status" }` plus optional `"invitationProvenance"` iff `status == "pending"`
/// and provenance is present.
pub const ROSTER_HASH_DOMAIN: &[u8] = b"CATBIRD-CHAT-ROSTER-HASH-V1\0";

/// Maximum items (recoveries + leaves + removals) in one `signedBatchMembershipFulfillment` Commit.
pub const MAX_BATCH_MEMBERSHIP_ITEMS: usize = 64;

/// Denial-list threshold at which a channel invite link auto-rotates (`Spec §6.2 #2`).
pub const CHANNEL_INVITE_DENIAL_AUTO_ROTATE_THRESHOLD: usize = 100;

/// Active leaf count above which deterministic-jitter committer spreading activates (`Spec §6.3 #3`).
pub const COMMITTER_SPREAD_LEAF_THRESHOLD: usize = 10;

/// Maximum deterministic-jitter delay (ms) for committer spreading (`0..=3,000 ms`, `Spec §6.3 #3`).
pub const COMMITTER_SPREAD_MAX_DELAY_MS: u64 = 3_000;

/// Minimum jittered delay (ms) before a newly joined channel leaf runs its join self-update (60 s).
pub const JOIN_HEALING_SELF_UPDATE_MIN_DELAY_MS: i64 = 60 * 1_000;

/// Maximum jittered delay (ms) before a newly joined channel leaf runs its join self-update (24 h).
pub const JOIN_HEALING_SELF_UPDATE_MAX_DELAY_MS: i64 = 24 * 60 * 60 * 1_000;

/// HPKE ciphertext count in a Commit's `UpdatePath` above which blank-subtree leaves become
/// eligible for the healing hash lottery (`Spec §6.3 #4`).
pub const TREE_HEALING_CIPHERTEXT_THRESHOLD: usize = 128;

/// Default per-channel rate limit (ms) between blank-subtree healing commits (10 minutes).
pub const TREE_HEALING_DEFAULT_RATE_LIMIT_MS: i64 = 10 * 60 * 1_000;

/// Active-sender PCS threshold: own sent messages since last path update (`Spec §6.3 #5`).
pub const CHANNEL_PCS_MAX_SENT_MESSAGES: u64 = 500;

/// Active-sender PCS threshold: days since last path update while actively posting (`Spec §6.3 #5`).
pub const CHANNEL_PCS_MAX_ACTIVE_AGE_MS: i64 = 14 * 24 * 60 * 60 * 1_000;

/// Maximum concurrent PDS `D-1` device-proof verifications in the background backlog (`Spec §6.4 #4`).
pub const CHANNEL_D1_BACKLOG_CONCURRENCY: usize = 5;

/// Inactivity threshold (days) for server-marked dormant leaves in `channel` (`Spec §6.4 #2`, `OQ-6`).
pub const CHANNEL_DORMANT_LEAF_INACTIVE_DAYS: u64 = 60;

/// Member count above which a channel's default push notification mode switches from `all` to
/// `mentions` (`Spec §6.5`, `OQ-7`).
pub const CHANNEL_DEFAULT_MENTIONS_MEMBER_THRESHOLD: u32 = 50;

/// Active leaf count above which a channel uses content-free push wakes (decrypted in main app,
/// never in the iOS NSE / Android push processor — `Spec §6.2 #7`).
pub const CHANNEL_CONTENT_FREE_WAKE_LEAF_THRESHOLD: u32 = 100;

/// Maximum `409 SnapshotChanged` restarts when paginating a complete channel roster.
pub const MAX_ROSTER_SNAPSHOT_RESTARTS: usize = 5;

/// Maximum pages fetched in one complete paginated roster walk (100 participants/page -> 10,000 cap).
pub const MAX_ROSTER_PAGES: usize = 100;

const JOIN_SELF_UPDATE_JITTER_DOMAIN: &[u8] = b"CATBIRD-CHAT-JOIN-SELF-UPDATE-JITTER-V1\0";
const TREE_HEALING_LOTTERY_DOMAIN: &[u8] = b"CATBIRD-CHAT-TREE-HEAL-LOTTERY-V1\0";

// ---------------------------------------------------------------------------
// Shared UniFFI + WASM DTOs
// ---------------------------------------------------------------------------

/// Per-channel push notification subscription mode (`Spec §6.5`, `OQ-7`).
///
/// Under `7A`, `All` receives normal blind background push wakes, while `Mentions` and `Muted`
/// suppress background application wakes (relying on live or foreground sync, with zero mention
/// hints sent to `mls-ds`). Default on channels with `> 50` members is `Mentions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum ChannelNotificationMode {
    All,
    Mentions,
    Muted,
}

impl ChannelNotificationMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Mentions => "mentions",
            Self::Muted => "muted",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, MLSError> {
        match raw.trim() {
            "all" => Ok(Self::All),
            "mentions" => Ok(Self::Mentions),
            "muted" => Ok(Self::Muted),
            other => Err(MLSError::invalid_input(format!(
                "invalid channel notification mode: `{other}`"
            ))),
        }
    }

    /// Default notification mode for a channel of `member_count` logical members (`Spec §6.5`).
    pub const fn default_for_channel_member_count(member_count: u32) -> Self {
        if member_count > CHANNEL_DEFAULT_MENTIONS_MEMBER_THRESHOLD {
            Self::Mentions
        } else {
            Self::All
        }
    }

    /// Whether background application wakes should be displayed under `7A`.
    pub const fn allows_background_application_wake(self) -> bool {
        matches!(self, Self::All)
    }
}

/// One logical participant returned by `blue.catbird.chat.getConversationRoster`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelRosterParticipant {
    pub user_did: String,
    pub role: String,
    pub status: String,
    pub leaf_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invitation_transition_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_by_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_by_device_id: Option<String>,
}

/// One MLS device leaf returned by `blue.catbird.chat.getConversationRoster`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelRosterLeaf {
    pub user_did: String,
    pub device_id: String,
    pub leaf_origin: String,
    pub key_id: String,
    pub device_status: String,
    pub is_dormant: bool,
}

/// Snapshot-committed page returned by `blue.catbird.chat.getConversationRoster` (`Spec §6.4 #1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct PaginatedRosterPage {
    pub conversation_id: String,
    pub roster_version: i64,
    pub roster_hash: Vec<u8>,
    pub member_count: u32,
    pub leaf_count: u32,
    pub participants: Vec<ChannelRosterParticipant>,
    pub leaves: Vec<ChannelRosterLeaf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Live `D-1` background verification progress for a channel (`Spec §6.4 #4`).
///
/// A channel is marked `fully_verified == true` ONLY once every leaf in the MLS tree (including
/// silent pre-join leaves) has passed PDS `blue.catbird.chat.device` verification with zero
/// pending and zero failed/conflicting proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelVerificationProgress {
    pub conversation_id: String,
    pub total_leaves: u32,
    pub verified_leaves: u32,
    pub pending_leaves: u32,
    pub failed_leaves: u32,
    pub fully_verified: bool,
    pub quarantined_leaf_identities: Vec<String>,
}

/// Deterministic `O12` quarantine record for an inbound channel message whose sender leaf failed
/// or conflicted with its PDS `blue.catbird.chat.device` proof (`Spec §6.4 #4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelD1QuarantineRecord {
    pub conversation_id: String,
    pub seq: i64,
    pub entry_id: String,
    pub claimed_sender_did: String,
    pub claimed_device_id: String,
    pub reason: String,
    pub recorded_at_ms: i64,
}

// ---------------------------------------------------------------------------
// Canonical 32-byte `rosterHash` (`CATBIRD-CHAT-ROSTER-HASH-V1\0`)
// ---------------------------------------------------------------------------

/// Compute the canonical 32-byte `rosterHash` over `participants` matching `mls-ds` (`W2-2`):
///
/// `SHA256(b"CATBIRD-CHAT-ROSTER-HASH-V1\0" || canonical-DAG-CBOR(participants))`
///
/// `participants` are sorted strictly by `userDid` UTF-8 bytes; duplicates are rejected.
/// Each participant map carries `{ "userDid", "role", "status" }` plus optional
/// `"invitationProvenance": { "invitationTransitionId", "invitedByDid", "invitedByDeviceId" }`
/// included iff `status == "pending"` and all three provenance fields are present.
pub fn compute_canonical_roster_hash(
    participants: &[ChannelRosterParticipant],
) -> Result<[u8; 32], MLSError> {
    let mut sorted: Vec<&ChannelRosterParticipant> = participants.iter().collect();
    sorted.sort_by(|a, b| a.user_did.as_bytes().cmp(b.user_did.as_bytes()));

    let mut list = Vec::with_capacity(sorted.len());
    let mut prev_did: Option<&str> = None;
    for p in sorted {
        if prev_did == Some(p.user_did.as_str()) {
            return Err(MLSError::Cryptography(format!(
                "duplicate userDid `{}` in rosterHash input",
                p.user_did
            )));
        }
        prev_did = Some(p.user_did.as_str());

        let mut map = BTreeMap::new();
        map.insert("userDid".to_owned(), Ipld::String(p.user_did.clone()));
        map.insert("role".to_owned(), Ipld::String(p.role.clone()));
        map.insert("status".to_owned(), Ipld::String(p.status.clone()));
        if p.status == "pending" {
            if let (Some(tid), Some(by_did), Some(by_dev)) = (
                p.invitation_transition_id
                    .as_ref()
                    .filter(|s| !s.is_empty()),
                p.invited_by_did.as_ref().filter(|s| !s.is_empty()),
                p.invited_by_device_id.as_ref().filter(|s| !s.is_empty()),
            ) {
                let mut prov = BTreeMap::new();
                prov.insert(
                    "invitationTransitionId".to_owned(),
                    Ipld::String(tid.clone()),
                );
                prov.insert("invitedByDid".to_owned(), Ipld::String(by_did.clone()));
                prov.insert("invitedByDeviceId".to_owned(), Ipld::String(by_dev.clone()));
                map.insert("invitationProvenance".to_owned(), Ipld::Map(prov));
            }
        }
        list.push(Ipld::Map(map));
    }

    let encoded = serde_ipld_dagcbor::to_vec(&Ipld::List(list)).map_err(|e| {
        MLSError::Cryptography(format!("encode canonical rosterHash DAG-CBOR: {e}"))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(ROSTER_HASH_DOMAIN);
    hasher.update(&encoded);
    Ok(hasher.finalize().into())
}

/// Compute the canonical 32-byte `rosterHash` from the local verified roster map
/// (`{ did -> { role, status, invitationProvenance? } }`).
pub fn compute_canonical_roster_hash_from_roster_value(
    roster: &Value,
) -> Result<[u8; 32], MLSError> {
    let obj = roster
        .as_object()
        .ok_or_else(|| MLSError::Cryptography("rosterHash: roster must be a JSON object".into()))?;
    let mut participants = Vec::with_capacity(obj.len());
    for (did, row) in obj {
        let role = row["role"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("rosterHash: missing participant role".into()))?;
        let status = row["status"].as_str().ok_or_else(|| {
            MLSError::Cryptography("rosterHash: missing participant status".into())
        })?;
        let prov = row.get("invitationProvenance").filter(|v| v.is_object());
        participants.push(ChannelRosterParticipant {
            user_did: did.clone(),
            role: role.to_owned(),
            status: status.to_owned(),
            leaf_count: 0,
            invitation_transition_id: prov
                .and_then(|p| p["invitationTransitionId"].as_str())
                .map(str::to_owned),
            invited_by_did: prov
                .and_then(|p| p["invitedByDid"].as_str())
                .map(str::to_owned),
            invited_by_device_id: prov
                .and_then(|p| p["invitedByDeviceId"].as_str())
                .map(str::to_owned),
        });
    }
    compute_canonical_roster_hash(&participants)
}

/// Convert a complete paginated roster into the local verified roster JSON map shape
/// (`{ did -> { role, status, invitationProvenance? } }`).
pub fn roster_value_from_paginated_participants(
    participants: &[ChannelRosterParticipant],
) -> Result<Value, MLSError> {
    let rows: Vec<Value> = participants
        .iter()
        .map(|p| {
            let mut row = serde_json::json!({
                "userDid": p.user_did,
                "role": p.role,
                "status": p.status,
            });
            if p.status == "pending" {
                if let (Some(tid), Some(by_did), Some(by_dev)) = (
                    p.invitation_transition_id
                        .as_ref()
                        .filter(|s| !s.is_empty()),
                    p.invited_by_did.as_ref().filter(|s| !s.is_empty()),
                    p.invited_by_device_id.as_ref().filter(|s| !s.is_empty()),
                ) {
                    row["invitationProvenance"] = serde_json::json!({
                        "invitationTransitionId": tid,
                        "invitedByDid": by_did,
                        "invitedByDeviceId": by_dev,
                    });
                }
            }
            row
        })
        .collect();
    crate::client::chat_wire::roster_from_participants(&Value::Array(rows))
}

// ---------------------------------------------------------------------------
// RFC 9420 Welcome TLS Component Extraction & Reconstruction (`Spec §6.3 #1`)
// ---------------------------------------------------------------------------

const MLS_PROTOCOL_VERSION_1_0: u16 = 0x0001;
const MLS_WIRE_FORMAT_WELCOME: u16 = 0x0003;

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireHpkeCiphertext {
    kem_output: VLBytes,
    ciphertext: VLBytes,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireEncryptedGroupSecrets {
    new_member: VLBytes,
    encrypted_group_secrets: WireHpkeCiphertext,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireWelcomeBody {
    cipher_suite: u16,
    secrets: Vec<WireEncryptedGroupSecrets>,
    encrypted_group_info: VLBytes,
}

/// One parsed `EncryptedGroupSecrets` element inside an RFC 9420 `MLSMessage(Welcome)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWelcomeSecret {
    /// 32-byte `KeyPackageRef` (`new_member`).
    pub key_package_ref: Vec<u8>,
    /// Exact TLS-serialized bytes of this `EncryptedGroupSecrets` element.
    pub raw_tls_bytes: Vec<u8>,
    /// `SHA256(raw_tls_bytes)` matching `batchWelcomeDelivery.encryptedGroupSecretsSha256`.
    pub sha256: [u8; 32],
}

/// Parsed components of an RFC 9420 `MLSMessage(Welcome)` (`Spec §6.3 #1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWelcomeComponents {
    pub ciphersuite: u16,
    pub secrets: Vec<ParsedWelcomeSecret>,
    /// Exact raw payload bytes of `Welcome.encrypted_group_info` (no TLS VL length prefix).
    pub encrypted_group_info: Vec<u8>,
    /// `SHA256(encrypted_group_info)` matching `batchWelcomeBundle.sharedEncryptedGroupInfoSha256`.
    pub shared_encrypted_group_info_sha256: [u8; 32],
}

/// Parse an exact RFC 9420 TLS-serialized `MLSMessage(Welcome)` into its ciphersuite,
/// per-recipient `EncryptedGroupSecrets` slices/hashes, and shared `encrypted_group_info` bytes/hash.
pub fn parse_welcome_wire_components(
    welcome_bytes: &[u8],
) -> Result<ParsedWelcomeComponents, MLSError> {
    let (version, rest) = u16::tls_deserialize_bytes(welcome_bytes)
        .map_err(|e| MLSError::Cryptography(format!("Welcome TLS version: {e:?}")))?;
    if version != MLS_PROTOCOL_VERSION_1_0 {
        return Err(MLSError::Cryptography(format!(
            "unsupported MLS Welcome protocol version: {version:#06x}"
        )));
    }
    let (wire_format, rest) = u16::tls_deserialize_bytes(rest)
        .map_err(|e| MLSError::Cryptography(format!("Welcome TLS wire_format: {e:?}")))?;
    if wire_format != MLS_WIRE_FORMAT_WELCOME {
        return Err(MLSError::Cryptography(format!(
            "MLSMessage wire_format {wire_format:#06x} is not Welcome (0x0003)"
        )));
    }
    let body = WireWelcomeBody::tls_deserialize_exact(rest)
        .map_err(|e| MLSError::Cryptography(format!("Welcome TLS body: {e:?}")))?;
    let mut secrets = Vec::with_capacity(body.secrets.len());
    for egs in &body.secrets {
        let raw_tls_bytes = egs.tls_serialize_detached().map_err(|e| {
            MLSError::Cryptography(format!("serialize EncryptedGroupSecrets: {e:?}"))
        })?;
        let sha256: [u8; 32] = Sha256::digest(&raw_tls_bytes).into();
        secrets.push(ParsedWelcomeSecret {
            key_package_ref: egs.new_member.as_slice().to_vec(),
            raw_tls_bytes,
            sha256,
        });
    }
    let encrypted_group_info = body.encrypted_group_info.as_slice().to_vec();
    let shared_encrypted_group_info_sha256: [u8; 32] = Sha256::digest(&encrypted_group_info).into();
    Ok(ParsedWelcomeComponents {
        ciphersuite: body.cipher_suite,
        secrets,
        encrypted_group_info,
        shared_encrypted_group_info_sha256,
    })
}

/// Rebuild a canonical single-recipient RFC 9420 `MLSMessage(Welcome)` from its ciphersuite,
/// exact single `EncryptedGroupSecrets` TLS bytes, and shared `encrypted_group_info` bytes.
pub fn rebuild_single_recipient_welcome(
    ciphersuite: u16,
    egs_raw_tls: &[u8],
    encrypted_group_info: &[u8],
) -> Result<Vec<u8>, MLSError> {
    let egs = WireEncryptedGroupSecrets::tls_deserialize_exact(egs_raw_tls)
        .map_err(|e| MLSError::Cryptography(format!("invalid EncryptedGroupSecrets TLS: {e:?}")))?;
    let body = WireWelcomeBody {
        cipher_suite: ciphersuite,
        secrets: vec![egs],
        encrypted_group_info: encrypted_group_info.to_vec().into(),
    };
    let mut out = Vec::with_capacity(4 + body.tls_serialized_len());
    MLS_PROTOCOL_VERSION_1_0
        .tls_serialize(&mut out)
        .map_err(|e| MLSError::Internal(format!("serialize Welcome version: {e:?}")))?;
    MLS_WIRE_FORMAT_WELCOME
        .tls_serialize(&mut out)
        .map_err(|e| MLSError::Internal(format!("serialize Welcome wire_format: {e:?}")))?;
    body.tls_serialize(&mut out)
        .map_err(|e| MLSError::Internal(format!("serialize Welcome body: {e:?}")))?;
    Ok(out)
}

/// Verify a server-rebuilt 1-recipient `Welcome` against the committer's signed
/// `batchMembershipFulfillmentBody` (`Spec §6.3 #1`):
/// - Rebuilt Welcome must contain exactly 1 `EncryptedGroupSecrets` entry.
/// - `SHA256(rebuilt.encrypted_group_info)` MUST equal `manifest.welcomeBundle.sharedEncryptedGroupInfoSha256`.
/// - `SHA256(rebuilt.secrets[0])` MUST equal the matching delivery's `encryptedGroupSecretsSha256`.
/// - The matching delivery's `recipientDid`, `recipientDeviceId`, `keyPackageRef`, and
///   `recoveryRequestId` MUST match an `addLeafByRecovery` entry in `manifest.leafChanges`.
/// - If `welcome_view` carries `sharedEncryptedGroupInfoSha256` / `encryptedGroupSecretsSha256`,
///   both MUST agree in constant time.
///
/// Returns `(canonical_next_coordinates, matched_recovery_request_id, matched_key_package_ref)`.
pub fn verify_rebuilt_batch_welcome_components(
    rebuilt_welcome_bytes: &[u8],
    signed_batch_body: &Value,
    cid: &str,
    did: &str,
    device: &str,
    welcome_view: Option<&Value>,
) -> Result<(Value, String, Vec<u8>), MLSError> {
    let refused = |what: &str| MLSError::Cryptography(format!("batch recovery Welcome: {what}"));
    if signed_batch_body["prior"]["conversationId"].as_str() != Some(cid)
        || signed_batch_body["next"]["conversationId"].as_str() != Some(cid)
    {
        return Err(refused("not this conversation's batch fulfillment"));
    }
    let components = parse_welcome_wire_components(rebuilt_welcome_bytes)?;
    let [secret] = components.secrets.as_slice() else {
        return Err(refused(
            "rebuilt Welcome must carry exactly one EncryptedGroupSecrets entry",
        ));
    };

    let manifest = &signed_batch_body["manifest"];
    let bundle = &manifest["welcomeBundle"];
    let expected_group_info_sha =
        crate::client::chat_wire::json_bytes(&bundle["sharedEncryptedGroupInfoSha256"])?;
    if expected_group_info_sha.len() != 32
        || expected_group_info_sha
            .as_slice()
            .ct_eq(&components.shared_encrypted_group_info_sha256)
            .unwrap_u8()
            != 1
    {
        return Err(refused("sharedEncryptedGroupInfoSha256 mismatch"));
    }

    let deliveries = bundle["deliveries"]
        .as_array()
        .filter(|arr| !arr.is_empty() && arr.len() <= MAX_BATCH_MEMBERSHIP_ITEMS)
        .ok_or_else(|| refused("invalid batch deliveries"))?;

    let mut matched_delivery: Option<(&Value, String)> = None;
    for delivery in deliveries {
        if delivery["recipientDid"].as_str() == Some(did)
            && delivery["recipientDeviceId"].as_str() == Some(device)
        {
            if matched_delivery.is_some() {
                return Err(refused("duplicate delivery for recipient device"));
            }
            let req_id = delivery["recoveryRequestId"]
                .as_str()
                .ok_or_else(|| refused("delivery missing recoveryRequestId"))?
                .to_owned();
            matched_delivery = Some((delivery, req_id));
        }
    }
    let (delivery, recovery_request_id) =
        matched_delivery.ok_or_else(|| refused("no delivery for this device"))?;

    let expected_kp_ref = crate::client::chat_wire::json_bytes(&delivery["keyPackageRef"])?;
    if expected_kp_ref != secret.key_package_ref {
        return Err(refused(
            "delivery keyPackageRef does not match Welcome secret",
        ));
    }
    let expected_egs_sha =
        crate::client::chat_wire::json_bytes(&delivery["encryptedGroupSecretsSha256"])?;
    if expected_egs_sha.len() != 32
        || expected_egs_sha
            .as_slice()
            .ct_eq(&secret.sha256)
            .unwrap_u8()
            != 1
    {
        return Err(refused("encryptedGroupSecretsSha256 mismatch"));
    }

    if let Some(view) = welcome_view {
        if let Some(v_gi) = view
            .get("sharedEncryptedGroupInfoSha256")
            .filter(|v| !v.is_null())
        {
            let v_gi_bytes = crate::client::chat_wire::json_bytes(v_gi)?;
            if v_gi_bytes
                .as_slice()
                .ct_eq(&components.shared_encrypted_group_info_sha256)
                .unwrap_u8()
                != 1
            {
                return Err(refused(
                    "welcomeView sharedEncryptedGroupInfoSha256 mismatch",
                ));
            }
        }
        if let Some(v_egs) = view
            .get("encryptedGroupSecretsSha256")
            .filter(|v| !v.is_null())
        {
            let v_egs_bytes = crate::client::chat_wire::json_bytes(v_egs)?;
            if v_egs_bytes.as_slice().ct_eq(&secret.sha256).unwrap_u8() != 1 {
                return Err(refused("welcomeView encryptedGroupSecretsSha256 mismatch"));
            }
        }
    }

    let req_ids = manifest["recoveryRequestIds"]
        .as_array()
        .ok_or_else(|| refused("manifest missing recoveryRequestIds"))?;
    if !req_ids
        .iter()
        .any(|id| id.as_str() == Some(recovery_request_id.as_str()))
    {
        return Err(refused(
            "delivery recoveryRequestId absent from manifest.recoveryRequestIds",
        ));
    }

    let leaf_changes = manifest["leafChanges"]
        .as_array()
        .ok_or_else(|| refused("manifest missing leafChanges"))?;
    let adds_device = leaf_changes.iter().any(|change| {
        change["$type"] == "blue.catbird.chat.defs#addLeafByRecovery"
            && change["userDid"] == did
            && change["deviceId"] == device
            && change["recoveryRequestId"] == recovery_request_id
            && crate::client::chat_wire::json_bytes(&change["keyPackageRef"])
                .is_ok_and(|kp| kp == secret.key_package_ref)
    });
    if !adds_device {
        return Err(refused("manifest.leafChanges does not add this device"));
    }

    let next = crate::client::chat_wire::canonicalize_wire_coordinate(
        &signed_batch_body["next"],
        Some(cid),
    )?;
    Ok((next, recovery_request_id, secret.key_package_ref.clone()))
}

// ---------------------------------------------------------------------------
// Strict Batch Composition Splitter & Validator (`Spec §6.3 #1`, `D-2`/`O13`)
// ---------------------------------------------------------------------------

/// Classification of a leaf-recovery request for batch splitting (`D-2`/`O13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BatchRecoveryKind {
    JoinAdd,
    Add,
    Replace,
}

impl BatchRecoveryKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "joinAdd" => Some(Self::JoinAdd),
            "add" => Some(Self::Add),
            "replace" => Some(Self::Replace),
            _ => None,
        }
    }

    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::JoinAdd => "joinAdd",
            Self::Add => "add",
            Self::Replace => "replace",
        }
    }
}

/// One validated candidate recovery request eligible for batch membership fulfillment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecoveryCandidate {
    pub recovery_request_id: String,
    pub requester_did: String,
    pub requester_device_id: String,
    pub recovery_kind: BatchRecoveryKind,
    pub requested_at: String,
}

/// One validated voluntary leave request eligible for batch membership fulfillment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLeaveCandidate {
    pub leave_request_id: String,
    pub requester_did: String,
    pub requested_at: String,
}

/// One admin/moderator removal (participant removal or dormant leaf removal) eligible for batching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRemovalCandidate {
    pub target_did: String,
    /// `None` removes the logical participant and all of their leaves; `Some(device_id)` removes
    /// only that specific leaf (e.g. 60-day dormant-leaf cleanup without participant removal).
    pub target_device_id: Option<String>,
}

/// Kind of one planned `signedBatchMembershipFulfillment` Commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlannedBatchKind {
    /// Exclusively `joinAdd` recoveries (safe to carry `0xFF03` history keys).
    JoinAddOnly,
    /// Exclusively `add` / `replace` recoveries, voluntary `requestLeave`s, and/or removals
    /// (NEVER carries `0xFF03` and NEVER contains a `joinAdd`).
    SiblingAndMaintenance,
}

/// One atomic planned batch (1..=64 items) guaranteed to obey the `D-2`/`O13` composition rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMembershipBatch {
    pub kind: PlannedBatchKind,
    pub recoveries: Vec<PendingRecoveryCandidate>,
    pub leaves: Vec<PendingLeaveCandidate>,
    pub admin_removals: Vec<AdminRemovalCandidate>,
}

impl PlannedMembershipBatch {
    pub fn total_items(&self) -> usize {
        self.recoveries.len() + self.leaves.len() + self.admin_removals.len()
    }
}

/// Enforce the mandatory `Spec §6.3 #1` / `D-2` / `O13` batch composition rule:
/// a batch containing ANY `joinAdd` MUST NEVER contain an `add` or `replace` recovery!
///
/// Fails closed with `MLSError::InvalidState("BatchMixedRecoveryKinds")`.
pub fn validate_batch_composition(kinds: &[BatchRecoveryKind]) -> Result<(), MLSError> {
    let has_join_add = kinds.contains(&BatchRecoveryKind::JoinAdd);
    let has_sibling_add_or_replace = kinds
        .iter()
        .any(|k| matches!(k, BatchRecoveryKind::Add | BatchRecoveryKind::Replace));
    if has_join_add && has_sibling_add_or_replace {
        return Err(MLSError::InvalidState("BatchMixedRecoveryKinds".into()));
    }
    Ok(())
}

/// Partition pending recoveries, leaves, and admin/dormant removals into 1..=64-item batches,
/// **strictly separating `joinAdd` batches from `add`/`replace`/`leave`/removal batches**
/// (`Spec §6.3 #1`, Review Focus #2).
///
/// Deduplicates conflicting targets within a single batch (for example, a device that is both
/// leaving/being removed and requesting recovery is excluded from the Add side).
pub fn plan_membership_fulfillment_batches(
    mut recoveries: Vec<PendingRecoveryCandidate>,
    mut leaves: Vec<PendingLeaveCandidate>,
    admin_removals: Vec<AdminRemovalCandidate>,
    max_batch_size: usize,
) -> Vec<PlannedMembershipBatch> {
    let cap = max_batch_size.clamp(1, MAX_BATCH_MEMBERSHIP_ITEMS);
    recoveries.sort_by(|a, b| {
        a.requested_at
            .cmp(&b.requested_at)
            .then_with(|| a.recovery_request_id.cmp(&b.recovery_request_id))
    });
    leaves.sort_by(|a, b| {
        a.requested_at
            .cmp(&b.requested_at)
            .then_with(|| a.leave_request_id.cmp(&b.leave_request_id))
    });

    // Participants departing via leave or full participant removal must not be added in the same plan.
    let departing_dids: BTreeSet<String> = leaves
        .iter()
        .map(|l| l.requester_did.clone())
        .chain(
            admin_removals
                .iter()
                .filter(|r| r.target_device_id.is_none())
                .map(|r| r.target_did.clone()),
        )
        .collect();

    let mut join_adds = Vec::new();
    let mut non_join_adds = Vec::new();
    let mut seen_devices: BTreeSet<(String, String)> = BTreeSet::new();

    for rec in recoveries {
        if departing_dids.contains(&rec.requester_did) {
            continue;
        }
        let dev_key = (rec.requester_did.clone(), rec.requester_device_id.clone());
        if !seen_devices.insert(dev_key) {
            continue;
        }
        match rec.recovery_kind {
            BatchRecoveryKind::JoinAdd => join_adds.push(rec),
            BatchRecoveryKind::Add | BatchRecoveryKind::Replace => non_join_adds.push(rec),
        }
    }

    let mut batches = Vec::new();

    // 1. Emit strictly `joinAdd`-only batches (chunked to `cap`).
    for chunk in join_adds.chunks(cap) {
        if !chunk.is_empty() {
            batches.push(PlannedMembershipBatch {
                kind: PlannedBatchKind::JoinAddOnly,
                recoveries: chunk.to_vec(),
                leaves: Vec::new(),
                admin_removals: Vec::new(),
            });
        }
    }

    // 2. Emit era-rolling maintenance batches (`leaves` + `admin_removals`, zero Welcomes)
    //    STRICTLY separated from Welcome-producing `add`/`replace` batches so a Welcome never
    //    rides an era-rolling Commit (where `eraRoot(E+1)` cannot be pre-computed for `0xFF01`).
    //    Running leaves/removals before sibling adds also evicts departing members prior to
    //    welcoming new sibling leaves.
    let mut cur_leaves = Vec::new();
    let mut cur_removals = Vec::new();
    let flush_maintenance = |lvs: &mut Vec<PendingLeaveCandidate>,
                             rems: &mut Vec<AdminRemovalCandidate>,
                             out: &mut Vec<PlannedMembershipBatch>| {
        if !lvs.is_empty() || !rems.is_empty() {
            out.push(PlannedMembershipBatch {
                kind: PlannedBatchKind::SiblingAndMaintenance,
                recoveries: Vec::new(),
                leaves: std::mem::take(lvs),
                admin_removals: std::mem::take(rems),
            });
        }
    };
    for leave in leaves {
        if cur_leaves.len() + cur_removals.len() >= cap {
            flush_maintenance(&mut cur_leaves, &mut cur_removals, &mut batches);
        }
        cur_leaves.push(leave);
    }
    for rem in admin_removals {
        if cur_leaves.len() + cur_removals.len() >= cap {
            flush_maintenance(&mut cur_leaves, &mut cur_removals, &mut batches);
        }
        cur_removals.push(rem);
    }
    flush_maintenance(&mut cur_leaves, &mut cur_removals, &mut batches);

    // 3. Emit sibling `add`/`replace` Welcome batches (chunked to `cap`, never mixed with
    //    `joinAdd` or era-rolling leaves/removals).
    for chunk in non_join_adds.chunks(cap) {
        if !chunk.is_empty() {
            batches.push(PlannedMembershipBatch {
                kind: PlannedBatchKind::SiblingAndMaintenance,
                recoveries: chunk.to_vec(),
                leaves: Vec::new(),
                admin_removals: Vec::new(),
            });
        }
    }

    batches
}

// ---------------------------------------------------------------------------
// Deterministic-Jitter Committer Spreading (`Spec §6.3 #3`)
// ---------------------------------------------------------------------------

/// Compute the deterministic-jitter committer delay in milliseconds (`Spec §6.3 #3`):
///
/// - For channels with `<= 10` active leaves: `0 ms` (immediate fulfillment).
/// - For channels with `> 10` active leaves: `SHA256(conversationId || epoch_be || deviceId)`
///   bucketed uniformly into `0..=3,000 ms` with **zero desktop/daemon/platform priority** so
///   commit leadership spreads across the tree every epoch.
pub fn compute_committer_jitter_delay_ms(
    conversation_id: &str,
    epoch: u64,
    device_id: &str,
    active_leaf_count: usize,
) -> u64 {
    if active_leaf_count <= COMMITTER_SPREAD_LEAF_THRESHOLD {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(conversation_id.as_bytes());
    hasher.update(epoch.to_be_bytes());
    hasher.update(device_id.as_bytes());
    let digest = hasher.finalize();
    let sample = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    sample % (COMMITTER_SPREAD_MAX_DELAY_MS + 1)
}

// ---------------------------------------------------------------------------
// Tree Healing (24h Join Self-Update + >128-CT Hash Lottery) & Relaxed PCS
// ---------------------------------------------------------------------------

/// Deterministic jittered delay in `[60_000, 86_400_000]` ms (within 24 hours) for a newly joined
/// channel leaf's one-time foreground self-update (`Spec §6.3 #4`).
pub fn compute_join_self_update_delay_ms(
    conversation_id: &str,
    generation: i64,
    device_id: &str,
) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(JOIN_SELF_UPDATE_JITTER_DOMAIN);
    hasher.update(conversation_id.as_bytes());
    hasher.update(generation.to_be_bytes());
    hasher.update(device_id.as_bytes());
    let digest = hasher.finalize();
    let sample = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let span =
        (JOIN_HEALING_SELF_UPDATE_MAX_DELAY_MS - JOIN_HEALING_SELF_UPDATE_MIN_DELAY_MS) as u64;
    JOIN_HEALING_SELF_UPDATE_MIN_DELAY_MS + (sample % (span + 1)) as i64
}

// Minimal RFC 9420 TLS wire mirrors for counting UpdatePath HPKE ciphertexts on PublicMessage(Commit).
#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitUpdatePathNode {
    public_key: VLBytes,
    encrypted_path_secrets: Vec<WireHpkeCiphertext>,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitCredential {
    credential_type: u16,
    serialized_content: VLBytes,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitCapabilities {
    versions: Vec<u16>,
    ciphersuites: Vec<u16>,
    extensions: Vec<u16>,
    proposals: Vec<u16>,
    credentials: Vec<u16>,
}

#[derive(Clone, Copy, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitLifetime {
    not_before: u64,
    not_after: u64,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
#[repr(u8)]
enum WireCommitLeafNodeSource {
    #[tls_codec(discriminant = 1)]
    KeyPackage(WireCommitLifetime),
    #[tls_codec(discriminant = 2)]
    Update,
    #[tls_codec(discriminant = 3)]
    Commit(VLBytes),
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitExtension {
    extension_type: u16,
    extension_data: VLBytes,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitLeafNodeTbs {
    encryption_key: VLBytes,
    signature_key: VLBytes,
    credential: WireCommitCredential,
    capabilities: WireCommitCapabilities,
    source: WireCommitLeafNodeSource,
    extensions: Vec<WireCommitExtension>,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitLeafNode {
    payload: WireCommitLeafNodeTbs,
    signature: VLBytes,
}

#[derive(Clone, Debug, DeriveTlsSerialize, DeriveTlsDeserialize, DeriveTlsSize)]
struct WireCommitUpdatePath {
    leaf_node: WireCommitLeafNode,
    nodes: Vec<WireCommitUpdatePathNode>,
}

/// Count the total number of HPKE ciphertexts in an RFC 9420 `MLSMessage(PublicMessage(Commit))`'s
/// `UpdatePath` (`Spec §6.3 #4`). Returns `Ok(0)` if the Commit omits an `UpdatePath`.
pub fn count_commit_update_path_ciphertexts(commit_bytes: &[u8]) -> Result<usize, MLSError> {
    if commit_bytes.len() < 4 {
        return Err(MLSError::Cryptography("Commit wire bytes too short".into()));
    }
    let (version, mut rest) = u16::tls_deserialize_bytes(commit_bytes)
        .map_err(|e| MLSError::Cryptography(format!("Commit version: {e:?}")))?;
    if version != MLS_PROTOCOL_VERSION_1_0 {
        return Err(MLSError::Cryptography(format!(
            "unsupported Commit MLS version {version:#06x}"
        )));
    }
    let (wire_format, after_wf) = u16::tls_deserialize_bytes(rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit wire_format: {e:?}")))?;
    // WireFormat::PublicMessage == 0x0001
    if wire_format != 0x0001 {
        return Err(MLSError::Cryptography(format!(
            "expected PublicMessage Commit wire_format 0x0001, got {wire_format:#06x}"
        )));
    }
    rest = after_wf;
    let _group_id = VLBytes::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit group_id: {e:?}")))?;
    let _epoch = u64::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit epoch: {e:?}")))?;
    let _sender = Sender::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit sender: {e:?}")))?;
    let _aad = VLBytes::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit aad: {e:?}")))?;
    let content_type = u8::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit content_type: {e:?}")))?;
    if content_type != 3 {
        return Err(MLSError::Cryptography(format!(
            "expected ContentType::Commit (3), got {content_type}"
        )));
    }
    let _proposals = VLBytes::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit proposals: {e:?}")))?;
    let has_path = u8::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit has_path: {e:?}")))?;
    if has_path == 0 {
        return Ok(0);
    }
    if has_path != 1 {
        return Err(MLSError::Cryptography(format!(
            "invalid Commit optional UpdatePath tag {has_path}"
        )));
    }
    let path = WireCommitUpdatePath::tls_deserialize(&mut rest)
        .map_err(|e| MLSError::Cryptography(format!("Commit UpdatePath: {e:?}")))?;
    Ok(path
        .nodes
        .iter()
        .map(|node| node.encrypted_path_secrets.len())
        .sum())
}

/// Zero-DOM `serde::Serializer` that extracts only the node-occupancy bitmap
/// (`occupied[node_idx] == node.is_some()`) from an exported OpenMLS [`RatchetTree`]
/// (`struct RatchetTree(Vec<Option<Node>>)`).
///
/// Crucially, `serialize_some` records `true` and returns immediately WITHOUT traversing the
/// inner `Node` payload — avoiding both `serde_json::Value` DOM allocation (tens/hundreds of MiB
/// for 1,000–2,000 PQ `0x0010` leaves) and per-node key copying. Total allocation is a single
/// `Vec<bool>` of `2L - 1` bytes (~4 KiB for 2,000 leaves).
#[derive(Debug)]
struct OccupancySerError;

impl std::fmt::Display for OccupancySerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unexpected RatchetTree serde layout")
    }
}

impl std::error::Error for OccupancySerError {}

impl serde::ser::Error for OccupancySerError {
    fn custom<T: std::fmt::Display>(_msg: T) -> Self {
        Self
    }
}

struct RatchetTreeOccupancyExtractor {
    occupied: Vec<bool>,
}

struct OccupancySeqExtractor<'a> {
    occupied: &'a mut Vec<bool>,
}

struct OccupancyOptionExtractor<'a> {
    occupied: &'a mut Vec<bool>,
}

impl serde::ser::SerializeSeq for OccupancySeqExtractor<'_> {
    type Ok = ();
    type Error = OccupancySerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(OccupancyOptionExtractor {
            occupied: self.occupied,
        })
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl<'a> serde::Serializer for OccupancyOptionExtractor<'a> {
    type Ok = ();
    type Error = OccupancySerError;
    type SerializeSeq = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeTuple = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeTupleStruct = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeTupleVariant = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeMap = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeStruct = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeStructVariant = serde::ser::Impossible<(), OccupancySerError>;

    fn serialize_none(self) -> Result<(), Self::Error> {
        self.occupied.push(false);
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, _value: &T) -> Result<(), Self::Error> {
        // Deliberately do NOT recurse into `_value`: we only need node presence (`O(1)` per slot).
        self.occupied.push(true);
        Ok(())
    }

    fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_char(self, _: char) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(OccupancySerError)
    }
}

impl<'a> serde::Serializer for &'a mut RatchetTreeOccupancyExtractor {
    type Ok = ();
    type Error = OccupancySerError;
    type SerializeSeq = OccupancySeqExtractor<'a>;
    type SerializeTuple = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeTupleStruct = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeTupleVariant = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeMap = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeStruct = serde::ser::Impossible<(), OccupancySerError>;
    type SerializeStructVariant = serde::ser::Impossible<(), OccupancySerError>;

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        if let Some(cap) = len {
            self.occupied.reserve(cap);
        }
        Ok(OccupancySeqExtractor {
            occupied: &mut self.occupied,
        })
    }

    fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_char(self, _: char) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(OccupancySerError)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(OccupancySerError)
    }
}

/// Extract a compact node-occupancy bitmap (`occupied[node_idx] == node.is_some()`) from an
/// exported OpenMLS [`RatchetTree`] in `O(L)` time and `O(L)` bytes without constructing any
/// `serde_json::Value` DOM or serializing node contents.
pub fn extract_ratchet_tree_occupancy(ratchet_tree: &RatchetTree) -> Vec<bool> {
    let mut extractor = RatchetTreeOccupancyExtractor {
        occupied: Vec::new(),
    };
    if ratchet_tree.serialize(&mut extractor).is_ok() {
        extractor.occupied
    } else {
        Vec::new()
    }
}

/// Evaluate whether `leaf_index` has at least one blank parent node along its RFC 9420 direct path
/// using a pre-extracted occupancy bitmap from [`extract_ratchet_tree_occupancy`] (`O(log L)`).
pub fn occupancy_leaf_has_blank_ancestor(occupied: &[bool], leaf_index: u32) -> bool {
    if occupied.len() <= 1 {
        return false;
    }
    let mut leaf_slots = 1usize;
    while 2 * leaf_slots - 1 < occupied.len() {
        leaf_slots *= 2;
    }
    let root = leaf_slots - 1;
    let mut cur = (leaf_index as usize).saturating_mul(2);
    if cur >= 2 * leaf_slots - 1 {
        return false;
    }
    while cur != root {
        let lvl = cur.trailing_ones() as usize;
        let next = lvl + 1;
        let branch = (cur >> next) & 1;
        cur = (cur | (1usize << lvl)) ^ (branch << next);
        if cur >= occupied.len() || !occupied[cur] {
            return true;
        }
    }
    false
}

/// Inspect an exported OpenMLS [`RatchetTree`] to determine whether `own_leaf_index` has at least
/// one blank parent node along its RFC 9420 direct path (making it eligible for blank-subtree
/// tree healing per `Spec §6.3 #4`).
///
/// For checking multiple leaves against the same tree, call [`extract_ratchet_tree_occupancy`]
/// once and evaluate [`occupancy_leaf_has_blank_ancestor`] per leaf (`O(L log L)` total).
pub fn ratchet_tree_leaf_has_blank_ancestor(
    ratchet_tree: &RatchetTree,
    own_leaf_index: u32,
) -> bool {
    let occupied = extract_ratchet_tree_occupancy(ratchet_tree);
    occupancy_leaf_has_blank_ancestor(&occupied, own_leaf_index)
}

/// Evaluate whether this leaf wins the deterministic blank-subtree healing hash lottery
/// (`Spec §6.3 #4`):
///
/// - Requires `latest_commit_ciphertexts > TREE_HEALING_CIPHERTEXT_THRESHOLD` (`> 128`).
/// - Requires `has_blank_ancestor == true`.
/// - Rate-limited per channel (`now_ms - last_heal_ms >= rate_limit_ms` when `last_heal_ms` set).
/// - Deterministic lottery over `SHA256(domain || conversationId || epoch || deviceId)` scaled by
///   `eligible_pool_estimate.max(1)` so ~1 leaf heals per heavy commit instead of a thundering herd.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_tree_healing_lottery(
    conversation_id: &str,
    epoch: u64,
    device_id: &str,
    latest_commit_ciphertexts: usize,
    has_blank_ancestor: bool,
    eligible_pool_estimate: usize,
    now_ms: i64,
    last_heal_ms: Option<i64>,
    rate_limit_ms: i64,
) -> bool {
    if latest_commit_ciphertexts <= TREE_HEALING_CIPHERTEXT_THRESHOLD || !has_blank_ancestor {
        return false;
    }
    if let Some(last) = last_heal_ms {
        if rate_limit_ms > 0 && now_ms.saturating_sub(last) < rate_limit_ms {
            return false;
        }
    }
    let pool = eligible_pool_estimate.max(1) as u64;
    let mut hasher = Sha256::new();
    hasher.update(TREE_HEALING_LOTTERY_DOMAIN);
    hasher.update(conversation_id.as_bytes());
    hasher.update(epoch.to_be_bytes());
    hasher.update(device_id.as_bytes());
    let digest = hasher.finalize();
    let sample = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let threshold = u64::MAX / pool;
    sample <= threshold
}

/// Evaluate relaxed active-sender PCS `self_update` cadence for `channel` (`Spec §6.3 #5`):
///
/// - Passive leaves (`own_sent_since_update == 0`) NEVER trigger periodic PCS `self_update`.
/// - Active senders trigger once `own_sent_since_update >= max_sent_messages` (default 500) OR
///   `now_ms - last_path_update_ms >= max_active_age_ms` (default 14 days).
pub fn should_run_channel_pcs_self_update(
    own_sent_since_update: u64,
    last_path_update_ms: i64,
    now_ms: i64,
    max_sent_messages: u64,
    max_active_age_ms: i64,
) -> bool {
    if own_sent_since_update == 0 {
        return false;
    }
    let due_by_messages = max_sent_messages > 0 && own_sent_since_update >= max_sent_messages;
    let due_by_age =
        max_active_age_ms > 0 && now_ms.saturating_sub(last_path_update_ms) >= max_active_age_ms;
    due_by_messages || due_by_age
}

// ---------------------------------------------------------------------------
// 60-Day Dormant-Leaf Cleanup Selector (`Spec §6.4 #2`)
// ---------------------------------------------------------------------------

/// Select up to `max_batch` (clamped to `1..=64`) server-marked dormant leaves (`deviceStatus ==
/// "dormant"`) from `roster_leaves`, strictly excluding `(own_did, own_device_id)` so a committer
/// never attempts self-removal.
pub fn select_dormant_leaves_for_batch_cleanup(
    roster_leaves: &[ChannelRosterLeaf],
    own_did: &str,
    own_device_id: &str,
    max_batch: usize,
) -> Vec<(String, String)> {
    let cap = max_batch.clamp(1, MAX_BATCH_MEMBERSHIP_ITEMS);
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for leaf in roster_leaves {
        if !(leaf.is_dormant || leaf.device_status.eq_ignore_ascii_case("dormant")) {
            continue;
        }
        if leaf.user_did == own_did && leaf.device_id == own_device_id {
            continue;
        }
        let key = (leaf.user_did.clone(), leaf.device_id.clone());
        if seen.insert(key.clone()) {
            selected.push(key);
            if selected.len() >= cap {
                break;
            }
        }
    }
    selected
}

// ---------------------------------------------------------------------------
// Scheduled `D-1` Device-Key Verification State (`Spec §6.4 #4`)
// ---------------------------------------------------------------------------

/// Verification state of one leaf tracked in a channel's scheduled `D-1` roster sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum ChannelD1LeafStatus {
    Verified,
    Pending,
    Failed { reason: String },
}

/// One leaf tracked in a channel's `D-1` verification backlog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelD1LeafRecord {
    pub did: String,
    pub device_id: String,
    pub signature_key_hex: String,
    pub status: ChannelD1LeafStatus,
    pub updated_at_ms: i64,
}

/// Durable per-channel `D-1` verification state persisted in `account_meta`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelD1VerificationState {
    /// Keyed by `"{did}#{device_id}"`.
    pub leaves: BTreeMap<String, ChannelD1LeafRecord>,
}

impl ChannelD1VerificationState {
    pub fn leaf_key(did: &str, device_id: &str) -> String {
        format!("{did}#{device_id}")
    }

    pub fn upsert_leaf(
        &mut self,
        did: &str,
        device_id: &str,
        signature_key: &[u8],
        status: ChannelD1LeafStatus,
        now_ms: i64,
    ) {
        let key = Self::leaf_key(did, device_id);
        self.leaves.insert(
            key,
            ChannelD1LeafRecord {
                did: did.to_owned(),
                device_id: device_id.to_owned(),
                signature_key_hex: hex::encode(signature_key),
                status,
                updated_at_ms: now_ms,
            },
        );
    }

    pub fn remove_leaf(&mut self, did: &str, device_id: &str) {
        self.leaves.remove(&Self::leaf_key(did, device_id));
    }

    pub fn remove_did(&mut self, did: &str) {
        self.leaves.retain(|_, rec| rec.did != did);
    }

    /// Reconcile against the live MLS tree's current leaves: drop removed leaves, and ensure any
    /// previously untracked leaf (or a leaf whose signature key rotated) enters as `Pending`.
    pub fn sync_with_live_leaves(
        &mut self,
        live_leaves: &[(String, String, Vec<u8>)],
        now_ms: i64,
    ) {
        let mut live_keys = BTreeSet::new();
        for (did, dev, sig_key) in live_leaves {
            let k = Self::leaf_key(did, dev);
            let sig_hex = hex::encode(sig_key);
            live_keys.insert(k.clone());
            match self.leaves.get(&k) {
                Some(existing) if existing.signature_key_hex == sig_hex => {}
                _ => {
                    self.leaves.insert(
                        k,
                        ChannelD1LeafRecord {
                            did: did.clone(),
                            device_id: dev.clone(),
                            signature_key_hex: sig_hex,
                            status: ChannelD1LeafStatus::Pending,
                            updated_at_ms: now_ms,
                        },
                    );
                }
            }
        }
        self.leaves.retain(|k, _| live_keys.contains(k));
    }

    /// Return unique DIDs that still have at least one `Pending` leaf, ordered with recently active
    /// senders (`recent_sender_seq` descending) first and deterministic DID order second.
    pub fn prioritized_pending_dids(
        &self,
        recent_sender_seq: &BTreeMap<String, i64>,
        max_dids: usize,
    ) -> Vec<String> {
        let mut pending: BTreeSet<&str> = BTreeSet::new();
        let mut failed: BTreeSet<&str> = BTreeSet::new();
        for rec in self.leaves.values() {
            match rec.status {
                ChannelD1LeafStatus::Pending => {
                    pending.insert(rec.did.as_str());
                }
                ChannelD1LeafStatus::Failed { .. } => {
                    failed.insert(rec.did.as_str());
                }
                ChannelD1LeafStatus::Verified => {}
            }
        }
        let mut ordered: Vec<&str> = pending.into_iter().collect();
        ordered.sort_by(|a, b| {
            let seq_a = recent_sender_seq.get(*a).copied().unwrap_or(0);
            let seq_b = recent_sender_seq.get(*b).copied().unwrap_or(0);
            seq_b.cmp(&seq_a).then_with(|| a.cmp(b))
        });
        let mut ordered_failed: Vec<&str> = failed.into_iter().collect();
        ordered_failed.sort_by(|a, b| {
            let seq_a = recent_sender_seq.get(*a).copied().unwrap_or(0);
            let seq_b = recent_sender_seq.get(*b).copied().unwrap_or(0);
            seq_b.cmp(&seq_a).then_with(|| a.cmp(b))
        });
        ordered.extend(ordered_failed);
        if max_dids > 0 && ordered.len() > max_dids {
            ordered.truncate(max_dids);
        }
        ordered.into_iter().map(str::to_owned).collect()
    }

    pub fn is_leaf_failed(&self, did: &str, device_id: &str) -> Option<&str> {
        match self.leaves.get(&Self::leaf_key(did, device_id)) {
            Some(ChannelD1LeafRecord {
                status: ChannelD1LeafStatus::Failed { reason },
                ..
            }) => Some(reason.as_str()),
            _ => None,
        }
    }

    pub fn to_progress(&self, conversation_id: &str) -> ChannelVerificationProgress {
        let mut verified = 0u32;
        let mut pending = 0u32;
        let mut failed = 0u32;
        let mut quarantined = Vec::new();
        for (identity, rec) in &self.leaves {
            match rec.status {
                ChannelD1LeafStatus::Verified => verified = verified.saturating_add(1),
                ChannelD1LeafStatus::Pending => pending = pending.saturating_add(1),
                ChannelD1LeafStatus::Failed { .. } => {
                    failed = failed.saturating_add(1);
                    quarantined.push(identity.clone());
                }
            }
        }
        let total = verified.saturating_add(pending).saturating_add(failed);
        ChannelVerificationProgress {
            conversation_id: conversation_id.to_owned(),
            total_leaves: total,
            verified_leaves: verified,
            pending_leaves: pending,
            failed_leaves: failed,
            fully_verified: total > 0 && pending == 0 && failed == 0,
            quarantined_leaf_identities: quarantined,
        }
    }
}

/// Storage metadata key helpers for channel Phase 2 state.
pub fn channel_d1_state_key(cid: &str) -> String {
    format!("channel_d1_state:{cid}")
}

pub fn channel_d1_quarantine_prefix(cid: &str) -> String {
    format!("channel_d1_quarantine:{cid}:")
}

pub fn channel_d1_quarantine_key(cid: &str, seq: i64) -> String {
    format!("channel_d1_quarantine:{cid}:{seq:020}")
}

pub fn channel_notification_mode_key(cid: &str) -> String {
    format!("channel_notification_mode:{cid}")
}

pub fn channel_member_count_key(cid: &str) -> String {
    format!("channel_member_count:{cid}")
}

pub fn channel_leaf_count_key(cid: &str) -> String {
    format!("channel_leaf_count:{cid}")
}

pub fn channel_join_self_update_due_key(cid: &str, generation: i64) -> String {
    format!("channel_join_self_update_due_ms:{cid}:{generation}")
}

pub fn channel_last_commit_ct_key(cid: &str) -> String {
    format!("channel_last_commit_ct:{cid}")
}

pub fn channel_tree_heal_last_ms_key(cid: &str) -> String {
    format!("channel_tree_heal_last_ms:{cid}")
}

pub fn channel_own_sent_since_update_key(cid: &str) -> String {
    format!("channel_own_sent_since_update:{cid}")
}

pub fn channel_last_path_update_ms_key(cid: &str) -> String {
    format!("channel_last_path_update_ms:{cid}")
}

pub fn channel_committer_spread_ready_key(cid: &str, epoch: u64) -> String {
    format!("channel_committer_spread_ready_ms:{cid}:{epoch}")
}

pub fn channel_invite_auto_rotate_key(cid: &str) -> String {
    format!("channel_invite_link_auto_rotate:{cid}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_roster_hash_is_order_independent_and_ignores_non_pending_provenance() {
        let alice = ChannelRosterParticipant {
            user_did: "did:plc:alice00000000000000000001".into(),
            role: "admin".into(),
            status: "active".into(),
            leaf_count: 2,
            invitation_transition_id: Some("ignored-for-active".into()),
            invited_by_did: Some("did:plc:creator".into()),
            invited_by_device_id: Some("dev-1".into()),
        };
        let bob = ChannelRosterParticipant {
            user_did: "did:plc:bob0000000000000000000002".into(),
            role: "member".into(),
            status: "pending".into(),
            leaf_count: 0,
            invitation_transition_id: Some("11111111-1111-4111-8111-111111111111".into()),
            invited_by_did: Some("did:plc:alice00000000000000000001".into()),
            invited_by_device_id: Some("22222222-2222-4222-8222-222222222222".into()),
        };
        let h1 = compute_canonical_roster_hash(&[alice.clone(), bob.clone()]).unwrap();
        let h2 = compute_canonical_roster_hash(&[bob.clone(), alice.clone()]).unwrap();
        assert_eq!(h1, h2);

        let mut alice_no_prov = alice.clone();
        alice_no_prov.invitation_transition_id = None;
        alice_no_prov.leaf_count = 8;
        let h3 = compute_canonical_roster_hash(&[alice_no_prov, bob.clone()]).unwrap();
        assert_eq!(
            h1, h3,
            "active provenance and leafCount must not affect rosterHash"
        );

        let mut bob_mod = bob;
        bob_mod.role = "moderator".into();
        let h4 = compute_canonical_roster_hash(&[alice, bob_mod]).unwrap();
        assert_ne!(h1, h4, "role change must change rosterHash");
    }

    #[test]
    fn batch_planner_strictly_splits_join_add_from_sibling_add_and_replace() {
        let candidates = vec![
            PendingRecoveryCandidate {
                recovery_request_id: "r1".into(),
                requester_did: "did:plc:alice".into(),
                requester_device_id: "dev-join".into(),
                recovery_kind: BatchRecoveryKind::JoinAdd,
                requested_at: "2026-12-28T00:00:01.000Z".into(),
            },
            PendingRecoveryCandidate {
                recovery_request_id: "r2".into(),
                requester_did: "did:plc:alice".into(),
                requester_device_id: "dev-sibling".into(),
                recovery_kind: BatchRecoveryKind::Add,
                requested_at: "2026-12-28T00:00:02.000Z".into(),
            },
            PendingRecoveryCandidate {
                recovery_request_id: "r3".into(),
                requester_did: "did:plc:bob".into(),
                requester_device_id: "dev-bob".into(),
                recovery_kind: BatchRecoveryKind::Replace,
                requested_at: "2026-12-28T00:00:03.000Z".into(),
            },
        ];
        let batches = plan_membership_fulfillment_batches(candidates, vec![], vec![], 64);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].kind, PlannedBatchKind::JoinAddOnly);
        assert_eq!(batches[0].recoveries.len(), 1);
        assert_eq!(
            batches[0].recoveries[0].recovery_kind,
            BatchRecoveryKind::JoinAdd
        );

        assert_eq!(batches[1].kind, PlannedBatchKind::SiblingAndMaintenance);
        assert_eq!(batches[1].recoveries.len(), 2);
        assert!(batches[1]
            .recoveries
            .iter()
            .all(|r| r.recovery_kind != BatchRecoveryKind::JoinAdd));

        assert!(
            validate_batch_composition(&[BatchRecoveryKind::JoinAdd, BatchRecoveryKind::Add,])
                .is_err()
        );
        assert!(validate_batch_composition(&[
            BatchRecoveryKind::JoinAdd,
            BatchRecoveryKind::Replace,
        ])
        .is_err());
        assert!(
            validate_batch_composition(&[BatchRecoveryKind::Add, BatchRecoveryKind::Replace,])
                .is_ok()
        );
    }

    #[test]
    fn committer_jitter_delay_respects_10_leaf_threshold_and_3000ms_bound() {
        assert_eq!(compute_committer_jitter_delay_ms("cid", 7, "dev-a", 10), 0);
        let mut seen = BTreeSet::new();
        for i in 0..50 {
            let delay = compute_committer_jitter_delay_ms("cid", 7, &format!("dev-{i}"), 25);
            assert!(delay <= COMMITTER_SPREAD_MAX_DELAY_MS);
            seen.insert(delay);
        }
        assert!(seen.len() > 20, "delays should spread across devices");
    }

    #[test]
    fn channel_notification_mode_defaults_to_mentions_above_50_members() {
        assert_eq!(
            ChannelNotificationMode::default_for_channel_member_count(50),
            ChannelNotificationMode::All
        );
        assert_eq!(
            ChannelNotificationMode::default_for_channel_member_count(51),
            ChannelNotificationMode::Mentions
        );
        assert!(ChannelNotificationMode::All.allows_background_application_wake());
        assert!(!ChannelNotificationMode::Mentions.allows_background_application_wake());
        assert!(!ChannelNotificationMode::Muted.allows_background_application_wake());
    }

    #[test]
    fn relaxed_pcs_never_triggers_for_passive_lurker() {
        assert!(!should_run_channel_pcs_self_update(
            0,
            0,
            CHANNEL_PCS_MAX_ACTIVE_AGE_MS * 10,
            CHANNEL_PCS_MAX_SENT_MESSAGES,
            CHANNEL_PCS_MAX_ACTIVE_AGE_MS,
        ));
        assert!(should_run_channel_pcs_self_update(
            500,
            1000,
            2000,
            CHANNEL_PCS_MAX_SENT_MESSAGES,
            CHANNEL_PCS_MAX_ACTIVE_AGE_MS,
        ));
        assert!(should_run_channel_pcs_self_update(
            1,
            0,
            CHANNEL_PCS_MAX_ACTIVE_AGE_MS,
            CHANNEL_PCS_MAX_SENT_MESSAGES,
            CHANNEL_PCS_MAX_ACTIVE_AGE_MS,
        ));
    }

    #[test]
    fn occupancy_bitmap_checks_blank_ancestors_in_o_l_log_l_without_json_dom() {
        // 4-leaf full binary tree: 7 nodes (0,2,4,6 leaves; 1,5 level-1 parents; 3 root).
        let full = vec![true; 7];
        for leaf in 0..4 {
            assert!(!occupancy_leaf_has_blank_ancestor(&full, leaf));
        }
        // Blank parent node 5 (above leaves 2 and 3): only leaves 2 and 3 have a blank ancestor.
        let mut blank_right = vec![true; 7];
        blank_right[5] = false;
        assert!(!occupancy_leaf_has_blank_ancestor(&blank_right, 0));
        assert!(!occupancy_leaf_has_blank_ancestor(&blank_right, 1));
        assert!(occupancy_leaf_has_blank_ancestor(&blank_right, 2));
        assert!(occupancy_leaf_has_blank_ancestor(&blank_right, 3));

        // 2,048-leaf tree (4,095 nodes): verify scanning all 2,048 leaves is exact and fast.
        let mut large = vec![true; 4095];
        large[4093] = false; // parent of leaves 2046 and 2047
        let eligible: usize = (0u32..2048)
            .filter(|&leaf| occupancy_leaf_has_blank_ancestor(&large, leaf))
            .count();
        assert_eq!(eligible, 2);
    }
}
