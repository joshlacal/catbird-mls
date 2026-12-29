//! Partridge v2 $O(1)$ Channel Archive Engine, Era State, Per-Era Owner Shards,
//! `channelKeyring` Persistence, Deterministic `k=2` Witnessing, and Archive Indexer
//! Scrollback Client w/ Transparent Shard Fallback (`Wave 3`, Tasks W3-1b + W3-3).
//!
//! Partridge v1 (`direct` & `group` conversations) remains 100% untouched.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::MLSError;
use crate::metadata::ChannelHistoryPolicy;
use crate::workspaces::ChannelHistoryVisibilityRecord;

#[cfg(feature = "labyrinth")]
pub use labyrinth::channel_archive::{
    channel_epoch_exporter_context, channel_era_space_ref, channel_era_space_uri,
    channel_keyring_rkey, derive_channel_epoch_mek_id, derive_channel_era_read_capability,
    derive_era_chain_key, derive_era_chain_key_0, derive_era_link_key, derive_era_read_secret,
    derive_mode_b_epoch_archive_key, derive_sender_batch_key, era_link_aad,
    era_root_exporter_context, merge_channel_keyring_entries, open_channel_keyring_chunk,
    open_channel_message, open_era_link, open_era_link_record, parse_channel_keyring_rkey,
    parse_conversation_id_bytes16, seal_channel_keyring_chunk, seal_channel_message, seal_era_link,
    seal_era_link_record, select_channel_witnesses, shard_channel_keyring_entries,
    should_committer_request_era_roll, should_device_witness, should_publish_era_link,
    step_era_chain_key, walk_era_links, witness_score, ChannelArchiveMode, ChannelBatchBuilder,
    ChannelEraAttestation, ChannelHistoryVisibility, ChannelKeyringChunk, ChannelKeyringEntry,
    ChannelKeyringFlushBuffer, CommitEraFactors, EpochArchiveKey, EraChainCursor, EraChainKey,
    EraKeyMaterial, EraLinkKey, EraLinkTarget, EraReadSecret, EraRoot, EraSecrets, EraState,
    EraTransition, HistoryKeyringTransfer, SenderBatchKey, TransferredEraEntry,
    WitnessLookbackWindow, WitnessSelection, CHANNEL_KEYRING_KDF_LABEL_V2,
    CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK, CHANNEL_WITNESS_COUNT, CHANNEL_WITNESS_LOOKBACK_ENTRIES,
    EPOCH_MEK_ID_INFO_V2, ERA_CHAIN_INIT_INFO_V2, ERA_CHAIN_STEP_DOMAIN_V2, ERA_LINK_KEY_INFO_V2,
    ERA_MSG_KEY_INFO_V2, ERA_READ_SECRET_INFO_V2, ERA_ROLL_ADVISORY_AGE_MS,
    ERA_ROLL_ADVISORY_EPOCHS, HISTORY_KEYRING_TRANSFER_EXTENSION_TYPE,
    HISTORY_KEYRING_TRANSFER_MAX_ERAS, MAX_ARCHIVE_SAFE_INT, MAX_ERA_CHAIN_STEPS,
    MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2, MLS_EXPORTER_LABEL_ERA_ROOT_V2, MLS_EXPORTER_SECRET_LEN,
    MODE_A_FLUSH_EPOCH_THRESHOLD, MODE_A_FLUSH_WINDOW_MS, SENDER_BATCH_KEY_INFO_V2,
};

// ═══════════════════════════════════════════════════════════════════════════
// Archive Indexer Protocol Constants (100% compatible with `archive-indexer`)
// ═══════════════════════════════════════════════════════════════════════════

/// Domain separator for `batchSha256` on `blue.catbird.partridge.putChannelArchiveBatch`.
pub const CHANNEL_ARCHIVE_ITEMS_HASH_DOMAIN_V1: &[u8] =
    b"CATBIRD-PARTRIDGE-CHANNEL-ARCHIVE-ITEMS-V1\0";

/// Domain separator for Ed25519 `writerSignature` on `blue.catbird.partridge.putChannelArchiveBatch`.
pub const CHANNEL_ARCHIVE_WRITER_SIG_DOMAIN_V1: &[u8] =
    b"CATBIRD-PARTRIDGE-CHANNEL-ARCHIVE-BATCH-V1\0";

/// Maximum TTL in seconds for `blue.catbird.chat.getChannelArchiveToken` (`Spec §7.2`).
pub const CHANNEL_ARCHIVE_TOKEN_MAX_TTL_SECS: i64 = 300;

/// Proactive refresh margin for cached `getChannelArchiveToken` JWTs (30 s before expiry).
pub const CHANNEL_ARCHIVE_TOKEN_REFRESH_MARGIN_MS: i64 = 30_000;

/// Default page size for `blue.catbird.partridge.getChannelArchivePage`.
pub const CHANNEL_ARCHIVE_DEFAULT_PAGE_LIMIT: u32 = 50;

/// Maximum page size for `blue.catbird.partridge.getChannelArchivePage`.
pub const CHANNEL_ARCHIVE_MAX_PAGE_LIMIT: u32 = 100;

/// Maximum `eraLink` hops walked in a single scrollback/sync pass.
pub const CHANNEL_ARCHIVE_MAX_ERA_LINK_HOPS: usize = 512;

/// ATProto XRPC NSIDs used by Partridge v2 channel archives & Indexer.
pub const GET_CHANNEL_ARCHIVE_TOKEN_NSID: &str = "blue.catbird.chat.getChannelArchiveToken";
pub const PUT_CHANNEL_ARCHIVE_BATCH_NSID: &str = "blue.catbird.partridge.putChannelArchiveBatch";
pub const GET_CHANNEL_ARCHIVE_PAGE_NSID: &str = "blue.catbird.partridge.getChannelArchivePage";
pub const REGISTER_CAPABILITY_NSID: &str = "com.atproto.space.registerCapability";
pub const AUTHORIZE_SPACE_SYNC_NSID: &str = "com.atproto.space.authorizeSpaceSync";
pub const APPLY_WRITES_SPACE_NSID: &str = "com.atproto.space.applyWrites";
pub const LIST_RECORDS_SPACE_NSID: &str = "com.atproto.space.listRecords";

// ═══════════════════════════════════════════════════════════════════════════
// FFI & WASM-Clean DTOs
// ═══════════════════════════════════════════════════════════════════════════

/// Channel history visibility policy (`shared`, `rollingDays`, or `fromJoin`, `Spec §5.2`, `§7.1`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum ChannelHistoryVisibilityDto {
    /// Mode B (`#historyShared`, no `rollingDays`): unlimited shared history via `0xFF03` + `eraLink`.
    #[default]
    Shared,
    /// Mode B (`#historyShared`, `rollingDays = N`): rolling window via `0xFF03`, NO `eraLink`s.
    RollingDays { rolling_days: u32 },
    /// Mode A (`#historyFromJoin`): per-epoch MLS-Exporter keys, zero pre-join history.
    FromJoin,
}

impl ChannelHistoryVisibilityDto {
    #[cfg(feature = "labyrinth")]
    pub fn to_labyrinth(self) -> ChannelHistoryVisibility {
        match self {
            Self::Shared => ChannelHistoryVisibility::SharedUnlimited,
            Self::RollingDays { rolling_days } => ChannelHistoryVisibility::SharedRollingDays {
                rolling_days: rolling_days.max(1),
            },
            Self::FromJoin => ChannelHistoryVisibility::FromJoin,
        }
    }

    #[cfg(feature = "labyrinth")]
    pub fn from_labyrinth(vis: ChannelHistoryVisibility) -> Self {
        match vis {
            ChannelHistoryVisibility::SharedUnlimited => Self::Shared,
            ChannelHistoryVisibility::SharedRollingDays { rolling_days } => {
                Self::RollingDays { rolling_days }
            }
            ChannelHistoryVisibility::FromJoin => Self::FromJoin,
        }
    }

    pub fn from_workspace_record(record: &ChannelHistoryVisibilityRecord) -> Self {
        match record {
            ChannelHistoryVisibilityRecord::Shared {
                rolling_days: Some(days),
            } if *days > 0 => Self::RollingDays {
                rolling_days: *days,
            },
            ChannelHistoryVisibilityRecord::Shared { .. } => Self::Shared,
            ChannelHistoryVisibilityRecord::FromJoin {} => Self::FromJoin,
        }
    }

    pub fn to_workspace_record(self) -> ChannelHistoryVisibilityRecord {
        match self {
            Self::Shared => ChannelHistoryVisibilityRecord::Shared { rolling_days: None },
            Self::RollingDays { rolling_days } => ChannelHistoryVisibilityRecord::Shared {
                rolling_days: Some(rolling_days.max(1)),
            },
            Self::FromJoin => ChannelHistoryVisibilityRecord::FromJoin {},
        }
    }

    pub fn from_history_policy(policy: ChannelHistoryPolicy, rolling_days: Option<u32>) -> Self {
        match policy {
            ChannelHistoryPolicy::FromJoin => Self::FromJoin,
            ChannelHistoryPolicy::Shared => match rolling_days {
                Some(days) if days > 0 => Self::RollingDays { rolling_days: days },
                _ => Self::Shared,
            },
        }
    }
}

/// FFI-ready snapshot of a channel's deterministic Partridge v2 archive era state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelEraStateDto {
    pub conversation_id: String,
    pub generation: u64,
    pub era_id: u64,
    pub opening_epoch: u64,
    pub history_visibility: ChannelHistoryVisibilityDto,
    pub known_era_count: u32,
    pub known_mode_a_epoch_count: u32,
    pub era_archive_unavailable: bool,
}

/// Source that served a [`ChannelScrollbackPage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum ChannelScrollbackSource {
    /// Served in 1 request from the untrusted Archive Indexer and fully verified locally.
    ArchiveIndexer,
    /// Served directly from per-era owner Space shards (Indexer unconfigured or offline).
    PerEraOwnerShards,
    /// Indexer returned a partial/gapped/tampered page and missing `seq`s were recovered from shards.
    IndexerWithShardFallback,
}

/// One cryptographically verified Partridge v2 channel archive message (`O11`/`O12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct VerifiedChannelArchiveMessage {
    pub message_id: String,
    pub conversation_id: String,
    pub generation: u64,
    pub era_id: u64,
    pub epoch: u64,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub sender_did: String,
    pub sender_device_id: String,
    pub writer_did: String,
    pub is_witness: bool,
    pub plaintext_json: String,
}

/// One page of verified channel scrollback messages returned by `fetch_channel_scrollback_page`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelScrollbackPage {
    pub conversation_id: String,
    pub generation: u64,
    pub messages: Vec<VerifiedChannelArchiveMessage>,
    pub source: ChannelScrollbackSource,
    pub next_before_seq: Option<u64>,
    pub next_after_seq: Option<u64>,
    pub has_more: bool,
    pub rejected_item_count: u32,
    pub fallback_reason: Option<String>,
    pub recovered_era_links: u32,
    pub witness_recovered_count: u32,
}

/// Summary of one Partridge v2 channel archive flush pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelArchiveFlushReport {
    pub conversation_id: String,
    pub generation: u64,
    pub era_id: u64,
    pub batches_written_to_shard: u32,
    pub batches_pushed_to_indexer: u32,
    pub items_archived: u32,
    pub witness_items_archived: u32,
    pub era_link_published: bool,
    pub capability_registered: bool,
    pub keyring_entries_flushed: u32,
    /// Guaranteed `0` for Partridge v2 channels (zero `blue.catbird.partridge.mek` records).
    pub mek_records_written: u32,
}

/// Result of cross-language verification against `labyrinth/vectors/partridge_v2_channel_eras.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct PartridgeV2GoldenVectorReport {
    pub schema_version: u32,
    pub checks_passed: u32,
    pub era0_space_uri: String,
    pub mode_a_mek_id_hex: String,
    pub mode_b_mek_id_hex: String,
    pub selected_witnesses: Vec<String>,
}

/// Configured standalone Archive Indexer target for a channel (sourced from `workspaceConfig`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelArchiveIndexerConfig {
    pub archive_indexer_did: Option<String>,
    pub archive_indexer_endpoint: Option<String>,
}

/// Cached `<300s` `blue.catbird.chat.getChannelArchiveToken` membership JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct CachedChannelArchiveToken {
    pub token: String,
    pub sequencer_did: String,
    pub kid: String,
    pub audience: String,
    pub expires_at_ms: i64,
}

/// Test/calibration fault configuration for per-era owner shard read-capability checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChannelEraShardFaultConfig {
    /// When `true` (or when `PlantedBug::ReusePreKickSpaceReadCapOnPostKickEraShard` is active),
    /// registers/uses the prior era's `eraReadSecret` on post-kick shards so negative fault tests
    /// prove non-vacuity.
    pub reuse_pre_kick_space_read_cap_on_post_kick_era_shard: bool,
}

/// Returns whether voluntary leave clears the departing member's conversation Space records.
///
/// - Partridge v1 (`direct`, `group`): `true` (unchanged `[CB-22]` flow).
/// - Partridge v2 (`channel`): `false` (`Spec §7.2`: voluntary channel leave NEVER calls
///   `clearRecords`, preserving the departing member's messages & media for remaining members
///   and late joiners; only `deleteAccountData` or `authorRedaction` remove records).
pub fn should_clear_shard_records_on_voluntary_leave(conversation_kind: &str) -> bool {
    !conversation_kind.eq_ignore_ascii_case("channel")
}

// ═══════════════════════════════════════════════════════════════════════════
// Cross-Language Golden Vector Verifier (`partridge_v2_channel_eras.json`)
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(feature = "labyrinth")]
fn decode_hex_32(raw: &str, field: &str) -> Result<[u8; 32], MLSError> {
    let bytes = hex::decode(raw)
        .map_err(|e| MLSError::Cryptography(format!("golden vector {field} invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| MLSError::Cryptography(format!("golden vector {field} must be 32 bytes")))
}

#[cfg(feature = "labyrinth")]
fn expect_eq_str(actual: &str, expected: &str, field: &str) -> Result<(), MLSError> {
    if actual != expected {
        return Err(MLSError::Cryptography(format!(
            "Partridge v2 golden vector mismatch at `{field}`: actual `{actual}` != expected `{expected}`"
        )));
    }
    Ok(())
}

/// Verify every derivation, extension encoding, deterministic `eraLink`, per-era shard capability,
/// and `k=2` witness selection vector in `labyrinth/vectors/partridge_v2_channel_eras.json`.
///
/// Exported via UniFFI (`verify_partridge_v2_golden_vectors`) and wasm32-clean Rust so Swift,
/// Kotlin, and browser WASM consumers can assert byte-for-byte parity with `labyrinth`.
#[cfg(feature = "labyrinth")]
pub fn verify_partridge_v2_golden_vectors_json(
    vectors_json: &str,
) -> Result<PartridgeV2GoldenVectorReport, MLSError> {
    let doc: Value = serde_json::from_str(vectors_json)
        .map_err(|e| MLSError::invalid_input(format!("invalid golden vectors JSON: {e}")))?;
    let schema_version = doc["schemaVersion"]
        .as_u64()
        .ok_or_else(|| MLSError::invalid_input("golden vectors missing schemaVersion"))?
        as u32;
    if schema_version != 1 {
        return Err(MLSError::invalid_input(format!(
            "unsupported golden vectors schemaVersion {schema_version}"
        )));
    }

    let mut checks: u32 = 0;

    // 1. Frozen domain labels (10 checks)
    let labels = &doc["labels"];
    let expect_label = |key: &str, actual: &str, checks: &mut u32| -> Result<(), MLSError> {
        let expected = labels[key]
            .as_str()
            .ok_or_else(|| MLSError::invalid_input(format!("missing labels.{key}")))?;
        expect_eq_str(actual, expected, &format!("labels.{key}"))?;
        *checks += 1;
        Ok(())
    };
    let expect_bytes_label = |key: &str, actual: &[u8], checks: &mut u32| -> Result<(), MLSError> {
        let expected_escaped = labels[key]
            .as_str()
            .ok_or_else(|| MLSError::invalid_input(format!("missing labels.{key}")))?;
        let actual_escaped = String::from_utf8_lossy(actual).replace('\0', "\\0");
        expect_eq_str(&actual_escaped, expected_escaped, &format!("labels.{key}"))?;
        *checks += 1;
        Ok(())
    };
    expect_label(
        "eraRootExporter",
        MLS_EXPORTER_LABEL_ERA_ROOT_V2,
        &mut checks,
    )?;
    expect_label(
        "channelEpochExporter",
        MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2,
        &mut checks,
    )?;
    expect_bytes_label("eraReadSecretInfo", ERA_READ_SECRET_INFO_V2, &mut checks)?;
    expect_bytes_label("eraChainInitInfo", ERA_CHAIN_INIT_INFO_V2, &mut checks)?;
    expect_bytes_label("eraChainStepDomain", ERA_CHAIN_STEP_DOMAIN_V2, &mut checks)?;
    expect_bytes_label("eraMsgKeyInfo", ERA_MSG_KEY_INFO_V2, &mut checks)?;
    expect_bytes_label("senderBatchKeyInfo", SENDER_BATCH_KEY_INFO_V2, &mut checks)?;
    expect_bytes_label("epochMekIdInfo", EPOCH_MEK_ID_INFO_V2, &mut checks)?;
    expect_bytes_label("eraLinkKeyInfo", ERA_LINK_KEY_INFO_V2, &mut checks)?;
    expect_label(
        "eraReadCapSalt",
        std::str::from_utf8(labyrinth_protocol::capability::CHANNEL_ERA_READ_CAP_SALT)
            .map_err(|_| MLSError::Internal("non-utf8 salt".into()))?,
        &mut checks,
    )?;

    // 2. Inputs & conversationId bytes16
    let cid = doc["inputs"]["conversationId"]
        .as_str()
        .ok_or_else(|| MLSError::invalid_input("missing inputs.conversationId"))?;
    let generation = doc["inputs"]["generation"]
        .as_u64()
        .ok_or_else(|| MLSError::invalid_input("missing inputs.generation"))?;
    let sender_did = doc["inputs"]["senderDid"]
        .as_str()
        .ok_or_else(|| MLSError::invalid_input("missing inputs.senderDid"))?;
    let cid_bytes16 = parse_conversation_id_bytes16(cid)
        .map_err(|e| MLSError::Cryptography(format!("parse_conversation_id_bytes16: {e}")))?;
    expect_eq_str(
        &hex::encode(cid_bytes16),
        doc["inputs"]["conversationIdBytes16Hex"]
            .as_str()
            .unwrap_or_default(),
        "inputs.conversationIdBytes16Hex",
    )?;
    checks += 1;

    let era0 = EraState {
        era_id: doc["inputs"]["era0"]["eraId"].as_u64().unwrap_or(0),
        opening_epoch: doc["inputs"]["era0"]["openingEpoch"].as_u64().unwrap_or(0),
    };
    let era1 = EraState {
        era_id: doc["inputs"]["era1"]["eraId"].as_u64().unwrap_or(1),
        opening_epoch: doc["inputs"]["era1"]["openingEpoch"].as_u64().unwrap_or(4),
    };

    // 3. Era 0 exporter context, eraReadSecret, chainKeys[0..4]
    let era0_ctx = era_root_exporter_context(cid, generation, era0)
        .map_err(|e| MLSError::Cryptography(format!("era0 exporter context: {e}")))?;
    expect_eq_str(
        &hex::encode(&era0_ctx),
        doc["era0"]["exporterContextCborHex"]
            .as_str()
            .unwrap_or_default(),
        "era0.exporterContextCborHex",
    )?;
    checks += 1;

    let era0_root = EraRoot::from_bytes(decode_hex_32(
        doc["era0"]["eraRootHex"].as_str().unwrap_or_default(),
        "era0.eraRootHex",
    )?);
    let era0_secrets = EraSecrets::from_era_root(era0, era0_root.clone());
    expect_eq_str(
        &hex::encode(era0_secrets.era_read_secret().as_bytes()),
        doc["era0"]["eraReadSecretHex"].as_str().unwrap_or_default(),
        "era0.eraReadSecretHex",
    )?;
    checks += 1;

    let expected_chain = doc["era0"]["chainKeysHex"]
        .as_array()
        .ok_or_else(|| MLSError::invalid_input("missing era0.chainKeysHex"))?;
    for (step, expected_val) in expected_chain.iter().enumerate() {
        let derived = derive_era_chain_key(&era0_root, step as u64)
            .map_err(|e| MLSError::Cryptography(format!("derive_era_chain_key({step}): {e}")))?;
        expect_eq_str(
            &hex::encode(derived.as_bytes()),
            expected_val.as_str().unwrap_or_default(),
            &format!("era0.chainKeysHex[{step}]"),
        )?;
        checks += 1;
    }

    // 4. Era 1 exporter context & eraRoot
    let era1_ctx = era_root_exporter_context(cid, generation, era1)
        .map_err(|e| MLSError::Cryptography(format!("era1 exporter context: {e}")))?;
    expect_eq_str(
        &hex::encode(&era1_ctx),
        doc["era1"]["exporterContextCborHex"]
            .as_str()
            .unwrap_or_default(),
        "era1.exporterContextCborHex",
    )?;
    checks += 1;
    let era1_root = EraRoot::from_bytes(decode_hex_32(
        doc["era1"]["eraRootHex"].as_str().unwrap_or_default(),
        "era1.eraRootHex",
    )?);

    // 5. Mode A (`fromJoin`)
    let mode_a_epoch = doc["modeA"]["epoch"].as_u64().unwrap_or(2);
    let mode_a_ctx = channel_epoch_exporter_context(cid, generation, mode_a_epoch)
        .map_err(|e| MLSError::Cryptography(format!("modeA exporter context: {e}")))?;
    expect_eq_str(
        &hex::encode(&mode_a_ctx),
        doc["modeA"]["exporterContextCborHex"]
            .as_str()
            .unwrap_or_default(),
        "modeA.exporterContextCborHex",
    )?;
    checks += 1;
    let mode_a_epoch_key = EpochArchiveKey::from_bytes(decode_hex_32(
        doc["modeA"]["epochArchiveKeyHex"]
            .as_str()
            .unwrap_or_default(),
        "modeA.epochArchiveKeyHex",
    )?);
    let mode_a_batch_key = derive_sender_batch_key(&mode_a_epoch_key, sender_did)
        .map_err(|e| MLSError::Cryptography(format!("modeA senderBatchKey: {e}")))?;
    expect_eq_str(
        &hex::encode(mode_a_batch_key.as_bytes()),
        doc["modeA"]["senderBatchKeyHex"]
            .as_str()
            .unwrap_or_default(),
        "modeA.senderBatchKeyHex",
    )?;
    checks += 1;
    let mode_a_mek_id =
        derive_channel_epoch_mek_id(&mode_a_epoch_key, cid, generation, mode_a_epoch)
            .map_err(|e| MLSError::Cryptography(format!("modeA mekId: {e}")))?;
    let mode_a_mek_id_hex = hex::encode(mode_a_mek_id);
    expect_eq_str(
        &mode_a_mek_id_hex,
        doc["modeA"]["mekIdHex"].as_str().unwrap_or_default(),
        "modeA.mekIdHex",
    )?;
    checks += 1;

    // 6. Mode B (`shared`)
    let mode_b_epoch = doc["modeB"]["epoch"].as_u64().unwrap_or(2);
    let mode_b_epoch_key = era0_secrets
        .epoch_archive_key_for_epoch(mode_b_epoch)
        .map_err(|e| MLSError::Cryptography(format!("modeB epochArchiveKey: {e}")))?;
    expect_eq_str(
        &hex::encode(mode_b_epoch_key.as_bytes()),
        doc["modeB"]["epochArchiveKeyHex"]
            .as_str()
            .unwrap_or_default(),
        "modeB.epochArchiveKeyHex",
    )?;
    checks += 1;
    let mode_b_batch_key = derive_sender_batch_key(&mode_b_epoch_key, sender_did)
        .map_err(|e| MLSError::Cryptography(format!("modeB senderBatchKey: {e}")))?;
    expect_eq_str(
        &hex::encode(mode_b_batch_key.as_bytes()),
        doc["modeB"]["senderBatchKeyHex"]
            .as_str()
            .unwrap_or_default(),
        "modeB.senderBatchKeyHex",
    )?;
    checks += 1;
    let mode_b_mek_id =
        derive_channel_epoch_mek_id(&mode_b_epoch_key, cid, generation, mode_b_epoch)
            .map_err(|e| MLSError::Cryptography(format!("modeB mekId: {e}")))?;
    let mode_b_mek_id_hex = hex::encode(mode_b_mek_id);
    expect_eq_str(
        &mode_b_mek_id_hex,
        doc["modeB"]["mekIdHex"].as_str().unwrap_or_default(),
        "modeB.mekIdHex",
    )?;
    checks += 1;

    // 7. Deterministic `eraLink(1)`
    let link_era_id = doc["eraLink"]["eraId"].as_u64().unwrap_or(1);
    let link_key = derive_era_link_key(&era1_root);
    expect_eq_str(
        &hex::encode(link_key.as_bytes()),
        doc["eraLink"]["eraLinkKeyHex"].as_str().unwrap_or_default(),
        "eraLink.eraLinkKeyHex",
    )?;
    checks += 1;
    let link_aad = era_link_aad(cid, generation, link_era_id)
        .map_err(|e| MLSError::Cryptography(format!("eraLink AAD: {e}")))?;
    expect_eq_str(
        &hex::encode(&link_aad),
        doc["eraLink"]["aadCborHex"].as_str().unwrap_or_default(),
        "eraLink.aadCborHex",
    )?;
    checks += 1;
    expect_eq_str(
        &hex::encode(labyrinth::channel_archive::extensions::ERA_LINK_DETERMINISTIC_NONCE),
        doc["eraLink"]["deterministicNonceHex"]
            .as_str()
            .unwrap_or_default(),
        "eraLink.deterministicNonceHex",
    )?;
    checks += 1;
    let prev_target = EraLinkTarget {
        prev_generation: doc["eraLink"]["prevGeneration"]
            .as_u64()
            .unwrap_or(generation),
        prev_era_id: doc["eraLink"]["prevEraId"].as_u64().unwrap_or(0),
        prev_opening_epoch: doc["eraLink"]["prevOpeningEpoch"].as_u64().unwrap_or(0),
        prev_era_root: era0_root.clone(),
    };
    let link_ct = seal_era_link(cid, generation, link_era_id, &era1_root, &prev_target)
        .map_err(|e| MLSError::Cryptography(format!("seal_era_link: {e}")))?;
    expect_eq_str(
        &hex::encode(&link_ct),
        doc["eraLink"]["ciphertextHex"].as_str().unwrap_or_default(),
        "eraLink.ciphertextHex",
    )?;
    checks += 1;
    let opened_target = open_era_link(cid, generation, link_era_id, &era1_root, &link_ct)
        .map_err(|e| MLSError::Cryptography(format!("open_era_link: {e}")))?;
    if opened_target != prev_target {
        return Err(MLSError::Cryptography(
            "eraLink open roundtrip target mismatch".into(),
        ));
    }
    checks += 1;

    // 8. Extensions `0xFF01` & `0xFF03`
    let ff01_att = era0_secrets
        .attestation_for_join(ChannelArchiveMode::Shared, mode_b_epoch)
        .map_err(|e| MLSError::Cryptography(format!("0xFF01 attestation: {e}")))?;
    let ff01_json = serde_json::to_value(&ff01_att)
        .map_err(|e| MLSError::Internal(format!("serialize 0xFF01: {e}")))?;
    if ff01_json != doc["extensions"]["ff01SharedJoinEpoch2"] {
        return Err(MLSError::Cryptography(
            "golden vector mismatch at extensions.ff01SharedJoinEpoch2".into(),
        ));
    }
    ff01_att
        .validate_for_join(ChannelArchiveMode::Shared, mode_b_epoch)
        .and_then(|()| {
            ff01_att.verify_against_observed_mek_id(cid, generation, mode_b_epoch, &mode_b_mek_id)
        })
        .map_err(|e| MLSError::Cryptography(format!("0xFF01 validate/verify: {e}")))?;
    checks += 2;

    let transfer = HistoryKeyringTransfer::from_eras_bounded(
        [
            TransferredEraEntry {
                generation,
                era_id: era0.era_id,
                opening_epoch: era0.opening_epoch,
                era_root: era0_root,
            },
            TransferredEraEntry {
                generation,
                era_id: era1.era_id,
                opening_epoch: era1.opening_epoch,
                era_root: era1_root,
            },
        ],
        generation,
        era1,
    )
    .map_err(|e| MLSError::Cryptography(format!("0xFF03 build: {e}")))?;
    let ff03_cbor = transfer
        .encode_cbor()
        .map_err(|e| MLSError::Cryptography(format!("0xFF03 encode: {e}")))?;
    expect_eq_str(
        &hex::encode(&ff03_cbor),
        doc["extensions"]["ff03CborHex"]
            .as_str()
            .unwrap_or_default(),
        "extensions.ff03CborHex",
    )?;
    let decoded_ff03 = HistoryKeyringTransfer::decode_cbor(&ff03_cbor)
        .map_err(|e| MLSError::Cryptography(format!("0xFF03 decode: {e}")))?;
    if decoded_ff03 != transfer {
        return Err(MLSError::Cryptography(
            "0xFF03 decode roundtrip mismatch".into(),
        ));
    }
    checks += 2;

    // 9. Per-era shard capability derivation
    let era0_space_uri = channel_era_space_uri(sender_did, cid, generation, era0.era_id);
    expect_eq_str(
        &era0_space_uri,
        doc["shardCapability"]["spaceUri"]
            .as_str()
            .unwrap_or_default(),
        "shardCapability.spaceUri",
    )?;
    let (cap_seed, cap_pk) = derive_channel_era_read_capability(
        era0_secrets.era_read_secret(),
        cid,
        generation,
        era0.era_id,
    );
    expect_eq_str(
        &hex::encode(cap_seed),
        doc["shardCapability"]["ed25519SeedHex"]
            .as_str()
            .unwrap_or_default(),
        "shardCapability.ed25519SeedHex",
    )?;
    expect_eq_str(
        &hex::encode(cap_pk),
        doc["shardCapability"]["ed25519PubkeyHex"]
            .as_str()
            .unwrap_or_default(),
        "shardCapability.ed25519PubkeyHex",
    )?;
    checks += 3;

    // 10. Deterministic `k=2` witness selection
    let ws_seq = doc["witnessSelection"]["seq"].as_u64().unwrap_or(128);
    let ws_sender = doc["witnessSelection"]["messageSenderDid"]
        .as_str()
        .unwrap_or(sender_did);
    let lookback_owned: Vec<String> = doc["witnessSelection"]["lookbackSenders"]
        .as_array()
        .ok_or_else(|| MLSError::invalid_input("missing witnessSelection.lookbackSenders"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| MLSError::invalid_input("lookbackSenders entry not string"))
        })
        .collect::<Result<_, _>>()?;
    let lookback_refs: Vec<&str> = lookback_owned.iter().map(String::as_str).collect();
    if let Some(scores) = doc["witnessSelection"]["candidateScores"].as_array() {
        for row in scores {
            let cand_did = row["did"].as_str().unwrap_or_default();
            let expected_hex = row["sha256Hex"].as_str().unwrap_or_default();
            let score = witness_score(cid, ws_seq, cand_did);
            expect_eq_str(
                &hex::encode(score),
                expected_hex,
                &format!("witnessSelection.candidateScores[{cand_did}]"),
            )?;
            checks += 1;
        }
    }
    let selection = select_channel_witnesses(
        cid,
        ws_seq,
        ws_sender,
        &WitnessLookbackWindow {
            preceding_app_senders: &lookback_refs,
            observed_from_channel_start: true,
        },
    )
    .map_err(|e| MLSError::Cryptography(format!("select_channel_witnesses: {e}")))?;
    let expected_witnesses: Vec<String> = doc["witnessSelection"]["selectedWitnesses"]
        .as_array()
        .ok_or_else(|| MLSError::invalid_input("missing witnessSelection.selectedWitnesses"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| MLSError::invalid_input("selectedWitnesses entry not string"))
        })
        .collect::<Result<_, _>>()?;
    let selected_witnesses = match selection {
        WitnessSelection::Selected(dids) => dids,
        WitnessSelection::Abstain => {
            return Err(MLSError::Cryptography(
                "golden vector witnessSelection unexpectedly abstained".into(),
            ));
        }
    };
    if selected_witnesses != expected_witnesses {
        return Err(MLSError::Cryptography(format!(
            "golden vector witnessSelection mismatch: {selected_witnesses:?} != {expected_witnesses:?}"
        )));
    }
    checks += 1;

    Ok(PartridgeV2GoldenVectorReport {
        schema_version,
        checks_passed: checks,
        era0_space_uri,
        mode_a_mek_id_hex,
        mode_b_mek_id_hex,
        selected_witnesses,
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// Archive Indexer Wire Protocol Builders & Verifiers (`W3-3`)
// ═══════════════════════════════════════════════════════════════════════════

/// Optional deterministic `eraLink` carried inline in `putChannelArchiveBatch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexedEraLinkWire {
    pub era_id: u64,
    pub opening_epoch: u64,
    pub ciphertext: Vec<u8>,
}

/// 43-character base64url-no-pad SHA-256 thumbprint of a 32-byte Ed25519 pubkey,
/// matching `archive-indexer/src/crypto.rs::ed25519_key_id`.
pub fn channel_archive_writer_key_id(pubkey: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(pubkey))
}

fn push_u32_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("channel archive field fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn hash_u32_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("channel archive field fits in u32");
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

/// Compute the deterministic `batchSha256` covering all items and optional `eraLink` in a
/// `blue.catbird.partridge.putChannelArchiveBatch` request — byte-identical to
/// `archive-indexer/src/crypto.rs::compute_batch_sha256`.
#[cfg(feature = "labyrinth")]
pub fn compute_channel_archive_batch_sha256(
    items: &[labyrinth::message::SealedMessage],
    era_link: Option<&IndexedEraLinkWire>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHANNEL_ARCHIVE_ITEMS_HASH_DOMAIN_V1);
    let count = u32::try_from(items.len()).expect("batch item count fits in u32");
    hasher.update(count.to_be_bytes());
    for item in items {
        hash_u32_len_prefixed(&mut hasher, item.message_id.as_bytes());
        let seq_u64 = item
            .seq
            .or_else(|| {
                item.sequencer_receipt
                    .as_ref()
                    .map(|r| r.signed.payload.seq)
            })
            .unwrap_or(0);
        hasher.update(seq_u64.to_be_bytes());
        hasher.update((item.timestamp as i64).to_be_bytes());
        hash_u32_len_prefixed(&mut hasher, &item.mek_id);
        hash_u32_len_prefixed(&mut hasher, &item.sender_transport_pub);
        hash_u32_len_prefixed(&mut hasher, &item.signed_enc_message);
    }
    match era_link {
        Some(link) => {
            hasher.update([1u8]);
            hasher.update(link.era_id.to_be_bytes());
            hasher.update(link.opening_epoch.to_be_bytes());
            hash_u32_len_prefixed(&mut hasher, &link.ciphertext);
        }
        None => {
            hasher.update([0u8]);
        }
    }
    hasher.finalize().into()
}

/// Build the domain-separated signing transcript for `writerSignature` on
/// `blue.catbird.partridge.putChannelArchiveBatch` — byte-identical to
/// `archive-indexer/src/crypto.rs::writer_batch_signing_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn channel_archive_writer_signing_bytes(
    conversation_id: &str,
    generation: u64,
    era_id: u64,
    epoch: u64,
    first_seq: u64,
    writer_did: &str,
    writer_device_id: &str,
    is_witness: bool,
    batch_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(CHANNEL_ARCHIVE_WRITER_SIG_DOMAIN_V1);
    push_u32_len_prefixed(&mut out, conversation_id.as_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&era_id.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&first_seq.to_be_bytes());
    push_u32_len_prefixed(&mut out, writer_did.as_bytes());
    push_u32_len_prefixed(&mut out, writer_device_id.as_bytes());
    out.push(u8::from(is_witness));
    out.extend_from_slice(batch_sha256);
    out
}

fn atproto_bytes_json(raw: &[u8]) -> Value {
    json!({ "$bytes": STANDARD.encode(raw) })
}

fn decode_atproto_bytes_json(val: &Value, field: &str) -> Result<Vec<u8>, MLSError> {
    let b64 = val
        .as_str()
        .or_else(|| val.get("$bytes").and_then(Value::as_str))
        .ok_or_else(|| MLSError::Cryptography(format!("invalid ATProto bytes at `{field}`")))?;
    let trimmed = b64.trim();
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|e| MLSError::Cryptography(format!("invalid base64 at `{field}`: {e}")))
}

/// Convert a [`labyrinth::message::SealedMessage`] into strict ATProto Lexicon JSON
/// (`blue.catbird.partridge.defs#sealedMessage`) accepted by `archive-indexer` & Spaces.
#[cfg(feature = "labyrinth")]
pub fn sealed_message_to_atproto_json(
    msg: &labyrinth::message::SealedMessage,
) -> Result<Value, MLSError> {
    let def = labyrinth::records::SealedMessageDef::from_message(msg);
    serde_json::to_value(&def)
        .map_err(|e| MLSError::Internal(format!("serialize SealedMessageDef: {e}")))
}

/// Parse strict ATProto Lexicon JSON (`blue.catbird.partridge.defs#sealedMessage`) back into
/// a [`labyrinth::message::SealedMessage`].
#[cfg(feature = "labyrinth")]
pub fn sealed_message_from_atproto_json(
    val: &Value,
) -> Result<labyrinth::message::SealedMessage, MLSError> {
    let def: labyrinth::records::SealedMessageDef = serde_json::from_value(val.clone())
        .map_err(|e| MLSError::Cryptography(format!("malformed sealedMessage JSON: {e}")))?;
    def.to_message()
        .map_err(|e| MLSError::Cryptography(format!("invalid sealedMessage structure: {e}")))
}

/// Build the complete signed JSON body for `POST /xrpc/blue.catbird.partridge.putChannelArchiveBatch`.
#[cfg(feature = "labyrinth")]
#[allow(clippy::too_many_arguments)]
pub fn build_put_channel_archive_batch_json(
    conversation_id: &str,
    generation: u64,
    era_id: u64,
    epoch: u64,
    first_seq: u64,
    writer_did: &str,
    writer_device_id: &str,
    writer_transport_pubkey: &[u8; 32],
    is_witness: bool,
    items: &[labyrinth::message::SealedMessage],
    era_link: Option<&IndexedEraLinkWire>,
    sign_fn: impl FnOnce(&[u8]) -> Result<[u8; 64], MLSError>,
) -> Result<Value, MLSError> {
    if items.is_empty() || items.len() > 256 {
        return Err(MLSError::invalid_input(
            "putChannelArchiveBatch requires 1..=256 items",
        ));
    }
    let batch_sha256 = compute_channel_archive_batch_sha256(items, era_link);
    let transcript = channel_archive_writer_signing_bytes(
        conversation_id,
        generation,
        era_id,
        epoch,
        first_seq,
        writer_did,
        writer_device_id,
        is_witness,
        &batch_sha256,
    );
    let writer_sig = sign_fn(&transcript)?;
    let wire_items: Vec<Value> = items
        .iter()
        .map(sealed_message_to_atproto_json)
        .collect::<Result<_, _>>()?;
    let mut obj = serde_json::Map::new();
    obj.insert("conversationId".into(), json!(conversation_id));
    obj.insert("generation".into(), json!(generation));
    obj.insert("eraId".into(), json!(era_id));
    obj.insert("epoch".into(), json!(epoch));
    obj.insert("firstSeq".into(), json!(first_seq));
    obj.insert("writerDid".into(), json!(writer_did));
    obj.insert("writerDeviceId".into(), json!(writer_device_id));
    obj.insert(
        "writerKeyId".into(),
        json!(channel_archive_writer_key_id(writer_transport_pubkey)),
    );
    obj.insert(
        "writerTransportPubkey".into(),
        atproto_bytes_json(writer_transport_pubkey),
    );
    obj.insert("batchSha256".into(), atproto_bytes_json(&batch_sha256));
    obj.insert("writerSignature".into(), atproto_bytes_json(&writer_sig));
    obj.insert("isWitness".into(), json!(is_witness));
    obj.insert("items".into(), Value::Array(wire_items));
    if let Some(link) = era_link {
        obj.insert(
            "eraLink".into(),
            json!({
                "eraId": link.era_id,
                "openingEpoch": link.opening_epoch,
                "ciphertext": atproto_bytes_json(&link.ciphertext),
            }),
        );
    }
    Ok(Value::Object(obj))
}

/// Build the query string for `GET /xrpc/blue.catbird.partridge.getChannelArchivePage`.
pub fn build_get_channel_archive_page_query(
    conversation_id: &str,
    generation: u64,
    before_seq: Option<u64>,
    after_seq: Option<u64>,
    era_id: Option<u64>,
    limit: Option<u32>,
) -> String {
    let mut params = vec![
        format!("conversationId={conversation_id}"),
        format!("generation={generation}"),
    ];
    if let Some(before) = before_seq {
        params.push(format!("beforeSeq={before}"));
    }
    if let Some(after) = after_seq {
        params.push(format!("afterSeq={after}"));
    }
    if let Some(era) = era_id {
        params.push(format!("eraId={era}"));
    }
    let clamped_limit = limit
        .unwrap_or(CHANNEL_ARCHIVE_DEFAULT_PAGE_LIMIT)
        .clamp(1, CHANNEL_ARCHIVE_MAX_PAGE_LIMIT);
    params.push(format!("limit={clamped_limit}"));
    params.join("&")
}

/// One parsed entry from `blue.catbird.partridge.getChannelArchivePage`.
#[cfg(feature = "labyrinth")]
#[derive(Debug, Clone)]
pub struct ParsedIndexedArchiveEntry {
    pub conversation_id: String,
    pub generation: u64,
    pub era_id: u64,
    pub epoch: u64,
    pub first_seq: u64,
    pub writer_did: String,
    pub writer_device_id: String,
    pub is_witness: bool,
    pub batch_sha256: Option<[u8; 32]>,
    pub writer_signature: Option<[u8; 64]>,
    pub item: labyrinth::message::SealedMessage,
}

/// One parsed deterministic `eraLink` returned alongside a scrollback page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIndexedEraLink {
    pub generation: u64,
    pub era_id: u64,
    pub opening_epoch: u64,
    pub ciphertext: Vec<u8>,
}

/// Parsed response from `GET /xrpc/blue.catbird.partridge.getChannelArchivePage`.
#[cfg(feature = "labyrinth")]
#[derive(Debug, Clone)]
pub struct ParsedChannelArchivePageWire {
    pub entries: Vec<ParsedIndexedArchiveEntry>,
    pub era_links: Vec<ParsedIndexedEraLink>,
    pub next_before_seq: Option<u64>,
    pub next_after_seq: Option<u64>,
    pub has_more: bool,
    /// Entries that failed even structural parsing (counted as rejected tamper/corruption).
    pub malformed_entry_count: u32,
}

/// Parse the JSON response from `blue.catbird.partridge.getChannelArchivePage`.
/// Malformed individual entries are counted in `malformed_entry_count` rather than aborting
/// the entire page so valid entries & shard fallback still recover cleanly.
#[cfg(feature = "labyrinth")]
pub fn parse_get_channel_archive_page_response(
    body: &[u8],
) -> Result<ParsedChannelArchivePageWire, MLSError> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| MLSError::Cryptography(format!("invalid getChannelArchivePage JSON: {e}")))?;
    let raw_entries = val["entries"]
        .as_array()
        .ok_or_else(|| MLSError::Cryptography("getChannelArchivePage missing entries".into()))?;
    let has_more = val["hasMore"].as_bool().unwrap_or(false);
    let next_before_seq = val.get("nextBeforeSeq").and_then(Value::as_u64);
    let next_after_seq = val.get("nextAfterSeq").and_then(Value::as_u64);

    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut malformed_entry_count = 0u32;
    for raw in raw_entries {
        let parsed = (|| -> Result<ParsedIndexedArchiveEntry, MLSError> {
            let conversation_id = raw["conversationId"]
                .as_str()
                .ok_or_else(|| MLSError::Cryptography("entry missing conversationId".into()))?
                .to_owned();
            let generation = raw["generation"]
                .as_u64()
                .ok_or_else(|| MLSError::Cryptography("entry missing generation".into()))?;
            let era_id = raw["eraId"]
                .as_u64()
                .ok_or_else(|| MLSError::Cryptography("entry missing eraId".into()))?;
            let epoch = raw["epoch"]
                .as_u64()
                .ok_or_else(|| MLSError::Cryptography("entry missing epoch".into()))?;
            let first_seq = raw["firstSeq"]
                .as_u64()
                .ok_or_else(|| MLSError::Cryptography("entry missing firstSeq".into()))?;
            let writer_did = raw["writerDid"]
                .as_str()
                .ok_or_else(|| MLSError::Cryptography("entry missing writerDid".into()))?
                .to_owned();
            let writer_device_id = raw["writerDeviceId"]
                .as_str()
                .ok_or_else(|| MLSError::Cryptography("entry missing writerDeviceId".into()))?
                .to_owned();
            let is_witness = raw
                .get("isWitness")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let batch_sha256 = raw
                .get("batchSha256")
                .map(|v| {
                    let b = decode_atproto_bytes_json(v, "batchSha256")?;
                    let arr: [u8; 32] = b.try_into().map_err(|_| {
                        MLSError::Cryptography("batchSha256 must be 32 bytes".into())
                    })?;
                    Ok::<_, MLSError>(arr)
                })
                .transpose()?;
            let writer_signature = raw
                .get("writerSignature")
                .map(|v| {
                    let b = decode_atproto_bytes_json(v, "writerSignature")?;
                    let arr: [u8; 64] = b.try_into().map_err(|_| {
                        MLSError::Cryptography("writerSignature must be 64 bytes".into())
                    })?;
                    Ok::<_, MLSError>(arr)
                })
                .transpose()?;
            let item = sealed_message_from_atproto_json(&raw["item"])?;
            Ok(ParsedIndexedArchiveEntry {
                conversation_id,
                generation,
                era_id,
                epoch,
                first_seq,
                writer_did,
                writer_device_id,
                is_witness,
                batch_sha256,
                writer_signature,
                item,
            })
        })();
        match parsed {
            Ok(entry) => entries.push(entry),
            Err(_) => malformed_entry_count = malformed_entry_count.saturating_add(1),
        }
    }

    let mut era_links = Vec::new();
    if let Some(raw_links) = val.get("eraLinks").and_then(Value::as_array) {
        for raw in raw_links {
            if let (Some(gen), Some(era_id), Some(opening_epoch), Ok(ct)) = (
                raw["generation"].as_u64(),
                raw["eraId"].as_u64(),
                raw["openingEpoch"].as_u64(),
                decode_atproto_bytes_json(&raw["ciphertext"], "eraLink.ciphertext"),
            ) {
                era_links.push(ParsedIndexedEraLink {
                    generation: gen,
                    era_id,
                    opening_epoch,
                    ciphertext: ct,
                });
            }
        }
    }

    Ok(ParsedChannelArchivePageWire {
        entries,
        era_links,
        next_before_seq,
        next_after_seq,
        has_more,
        malformed_entry_count,
    })
}

/// Cryptographically verify & open ONE archived channel item (`O11`/`O12`):
/// 1. Exact `(conversation_id, generation, era_id, epoch)` coordinate match.
/// 2. `is_witness` writer/author role invariant (`!is_witness => sender == writer`;
///    `is_witness => sender != writer`).
/// 3. `I13` sequencer receipt ES256 signature under `sequencer_did`'s `#mls-receipt-N` key.
/// 4. `originalSenderAttestation` Ed25519 signature + equality with receipt `(senderDid, senderDeviceId)`.
/// 5. `D-1` device authorization callback for BOTH original sender `(sender_did, sender_device_id, osa_pk)`
///    AND writer `(writer_did, writer_device_id, item.sender_transport_pub)`.
/// 6. Optional `writerSignature` over `(batch_sha256)` verified under `item.sender_transport_pub`.
/// 7. `labyrinth::channel_archive::open_channel_message` verifying `mekId`, writer Ed25519 sig,
///    v6 `MlsTranscriptBinding` (including per-era shard URI), AEAD tag, and `I13` `archive_commitment`.
#[cfg(feature = "labyrinth")]
#[allow(clippy::too_many_arguments)]
pub fn verify_and_open_channel_archive_item<FKey, FD1>(
    conversation_id: &str,
    generation: u64,
    sequencer_did: &str,
    era_id: u64,
    epoch: u64,
    writer_did: &str,
    writer_device_id: Option<&str>,
    is_witness: bool,
    batch_meta: Option<(u64 /* first_seq */, [u8; 32], [u8; 64])>,
    item: &labyrinth::message::SealedMessage,
    epoch_archive_key: &EpochArchiveKey,
    resolve_sequencer_receipt_key: &mut FKey,
    verify_d1_device_key: &mut FD1,
) -> Result<VerifiedChannelArchiveMessage, MLSError>
where
    FKey: FnMut(&str, &str) -> Result<Vec<u8>, MLSError>,
    FD1: FnMut(&str, Option<&str>, &[u8; 32], i64) -> Result<(), MLSError>,
{
    let receipt = item
        .sequencer_receipt
        .as_ref()
        .ok_or_else(|| MLSError::Cryptography("O11: archived item missing I13 receipt".into()))?;
    if receipt.signed.payload.conversation_id != conversation_id
        || receipt.generation != generation
        || receipt.signed.payload.epoch != epoch
    {
        return Err(MLSError::Cryptography(
            "O11: archived item receipt coordinates mismatch".into(),
        ));
    }
    if receipt.signed.payload.sequencer_did != sequencer_did {
        return Err(MLSError::Cryptography(format!(
            "O11: archived item sequencerDid `{}` != expected `{sequencer_did}`",
            receipt.signed.payload.sequencer_did
        )));
    }
    let seq = receipt.signed.payload.seq;
    if seq == 0 || item.seq.is_some_and(|s| s != seq) {
        return Err(MLSError::Cryptography(
            "O11: archived item seq invalid or disagrees with receipt".into(),
        ));
    }

    let (receipt_sender_did, receipt_sender_device_id) = receipt
        .signed
        .payload
        .split_sender_device()
        .map_err(|_| MLSError::Cryptography("O11: invalid receipt senderDevice".into()))?;
    if !is_witness && receipt_sender_did != writer_did {
        return Err(MLSError::Cryptography(
            "O11: non-witness writerDid != receipt senderDid".into(),
        ));
    }
    if is_witness && receipt_sender_did == writer_did {
        return Err(MLSError::Cryptography(
            "O11: witness writerDid must differ from receipt senderDid".into(),
        ));
    }

    // 1. Verify I13 sequencer receipt ES256 signature under sequencer_did's #mls-receipt-N key.
    let receipt_sec1 = resolve_sequencer_receipt_key(sequencer_did, &receipt.signed.key_id)?;
    labyrinth_protocol::receipt::verify_sequencer_receipt_sec1(
        &receipt_sec1,
        sequencer_did,
        &receipt.signed,
    )
    .map_err(|e| MLSError::Cryptography(format!("O11: I13 sequencer receipt invalid: {e}")))?;

    // 2. Verify originalSenderAttestation Ed25519 signature and binding to receipt.
    let osa = &receipt.original_sender_attestation;
    if osa.sender_did != receipt_sender_did || osa.sender_device_id != receipt_sender_device_id {
        return Err(MLSError::Cryptography(
            "O11: originalSenderAttestation identity differs from I13 receipt".into(),
        ));
    }
    osa.verify(
        conversation_id,
        &item.message_id,
        &receipt.signed.payload.archive_commitment,
    )
    .map_err(|e| {
        MLSError::Cryptography(format!("O11: originalSenderAttestation sig invalid: {e}"))
    })?;
    if !is_witness
        && osa
            .sender_transport_public_key
            .ct_eq(&item.sender_transport_pub)
            .unwrap_u8()
            != 1
    {
        return Err(MLSError::Cryptography(
            "O11: non-witness item transport pubkey differs from originalSenderAttestation".into(),
        ));
    }

    // 3. D-1 device authorization check (`O12`) on BOTH original sender AND writer (if witness).
    let issued_at_ms = receipt.signed.payload.issued_at_ms;
    verify_d1_device_key(
        &osa.sender_did,
        Some(&osa.sender_device_id),
        &osa.sender_transport_public_key,
        issued_at_ms,
    )?;
    if is_witness {
        verify_d1_device_key(
            writer_did,
            writer_device_id,
            &item.sender_transport_pub,
            issued_at_ms,
        )?;
    }

    // 4. Verify optional Indexer `writerSignature` over `batchSha256` under writer's key.
    if let (Some((first_seq, batch_sha256, writer_sig)), Some(w_dev)) =
        (batch_meta, writer_device_id)
    {
        let transcript = channel_archive_writer_signing_bytes(
            conversation_id,
            generation,
            era_id,
            epoch,
            first_seq,
            writer_did,
            w_dev,
            is_witness,
            &batch_sha256,
        );
        let vk = Ed25519VerifyingKey::from_bytes(&item.sender_transport_pub).map_err(|_| {
            MLSError::Cryptography("O11: invalid writer Ed25519 verifying key".into())
        })?;
        let sig = Ed25519Signature::from_bytes(&writer_sig);
        vk.verify_strict(&transcript, &sig).map_err(|_| {
            MLSError::Cryptography("O11: invalid batch writerSignature on indexed item".into())
        })?;
    }

    // 5. Open v6 AEAD ciphertext, checking mekId, writer Ed25519 sig over signedEncMessage,
    //    per-era shard URI MlsTranscriptBinding, and I13 archive_commitment over (nonce, payload).
    let (_frame_nonce, payload_bytes, _binding) = open_channel_message(
        item,
        epoch_archive_key,
        conversation_id,
        generation,
        era_id,
        epoch,
        writer_did,
    )
    .map_err(|e| MLSError::Cryptography(format!("O11: channel archive AEAD/binding open: {e}")))?;

    let plaintext_json = String::from_utf8(payload_bytes)
        .map_err(|e| MLSError::Cryptography(format!("archived plaintext not UTF-8: {e}")))?;

    Ok(VerifiedChannelArchiveMessage {
        message_id: item.message_id.clone(),
        conversation_id: conversation_id.to_owned(),
        generation,
        era_id,
        epoch,
        seq,
        timestamp_ms: item.timestamp,
        sender_did: osa.sender_did.clone(),
        sender_device_id: osa.sender_device_id.clone(),
        writer_did: writer_did.to_owned(),
        is_witness,
        plaintext_json,
    })
}

/// Detect whether `verified_seqs` has any missing `seq` inside the observed `[min_seq, max_seq]`
/// range (excluding known control-entry sequence numbers in `control_seqs`) or misses an explicit
/// `expected_seqs` hint. Used to trigger transparent per-era owner shard fallback (`Spec §7.2`).
pub fn detect_scrollback_seq_gaps(
    verified_seqs: &BTreeSet<u64>,
    control_seqs: &BTreeSet<u64>,
    expected_upper_exclusive: Option<u64>,
    expected_lower_exclusive: Option<u64>,
) -> Vec<u64> {
    let mut missing = Vec::new();
    let Some(&min_seen) = verified_seqs.first() else {
        return missing;
    };
    let Some(&max_seen) = verified_seqs.last() else {
        return missing;
    };
    let start = expected_lower_exclusive
        .map(|a| a.saturating_add(1).min(min_seen))
        .unwrap_or(min_seen);
    let end = expected_upper_exclusive
        .and_then(|b| b.checked_sub(1))
        .map(|b| b.max(max_seen))
        .unwrap_or(max_seen);
    if end < start {
        return missing;
    }
    // Cap scan span defensively so untrusted seq numbers cannot DoS CPU.
    let span = end.saturating_sub(start).min(4_096);
    for seq in start..=start.saturating_add(span) {
        if !verified_seqs.contains(&seq) && !control_seqs.contains(&seq) {
            missing.push(seq);
        }
    }
    missing
}

// ═══════════════════════════════════════════════════════════════════════════
// Deterministic `CommitEraFactors` Extraction (ZERO wall-clock inputs!)
// ═══════════════════════════════════════════════════════════════════════════

/// Deterministically extract [`CommitEraFactors`] strictly from a signed, sequenced Commit body
/// and verified revoked-device leaf status (`Spec §7.1`).
///
/// **NEVER takes any wall-clock or server-supplied timestamp argument.**
#[cfg(feature = "labyrinth")]
pub fn extract_commit_era_factors(
    kind: crate::chat_v2::transcript::SignedMutationKind,
    body: &Value,
    removed_revoked_device_leaf: bool,
) -> CommitEraFactors {
    use crate::chat_v2::transcript::SignedMutationKind;

    let explicit_era_roll = body.get("eraRoll").and_then(Value::as_bool) == Some(true);
    let mut factors = CommitEraFactors {
        explicit_era_roll,
        has_revoked_device_leaf_removal: removed_revoked_device_leaf,
        ..CommitEraFactors::default()
    };

    let has_participant_removal = body
        .pointer("/manifest/participantChanges")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|p| {
                p.get("$type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.ends_with("#removeParticipant"))
            })
        });
    let leaf_changes = body
        .pointer("/manifest/leafChanges")
        .and_then(Value::as_array);
    let has_leaf_removal = leaf_changes.is_some_and(|arr| {
        arr.iter().any(|l| {
            l.get("$type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.ends_with("#removeLeaf"))
        })
    });
    let has_leaf_add = leaf_changes.is_some_and(|arr| {
        arr.iter().any(|l| {
            l.get("$type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.ends_with("#addLeafByRecovery") || t.ends_with("#addLeaf"))
        })
    });

    match kind {
        SignedMutationKind::LeaveCommitFulfillment => {
            factors.has_leave_fulfillment = true;
        }
        SignedMutationKind::CommitTransition => {
            factors.has_remove_participant = has_participant_removal;
            if has_leaf_removal && !has_participant_removal && !removed_revoked_device_leaf {
                factors.has_dormant_still_registered_cleanup = true;
            }
            if !has_leaf_removal && !has_leaf_add && !has_participant_removal {
                factors.is_self_update = true;
            }
        }
        SignedMutationKind::LeafRecoveryFulfillment => {
            let rec_kind = body
                .pointer("/manifest/recoveryKind")
                .or_else(|| body.get("recoveryKind"))
                .and_then(Value::as_str);
            match rec_kind {
                Some("joinAdd") => factors.has_join_add = true,
                Some("add") => factors.has_sibling_add = true,
                Some("replace") => factors.has_replace = true,
                _ => {
                    if has_leaf_removal {
                        factors.has_replace = true;
                    } else {
                        factors.has_sibling_add = true;
                    }
                }
            }
        }
        SignedMutationKind::BatchMembershipFulfillment => {
            let has_leave_ids = body
                .pointer("/manifest/leaveRequestIds")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            factors.has_leave_fulfillment = has_leave_ids;
            factors.has_remove_participant = has_participant_removal;
            if has_leaf_removal
                && !has_leave_ids
                && !has_participant_removal
                && !removed_revoked_device_leaf
            {
                factors.has_dormant_still_registered_cleanup = true;
            }
            if has_leaf_add {
                factors.has_join_add = true;
            }
        }
        SignedMutationKind::MetadataTransition => {
            factors.is_metadata_transition = true;
        }
        _ => {}
    }

    factors
}

// ═══════════════════════════════════════════════════════════════════════════
// Native SQLCipher Persistence & `CatbirdMlsClient` Runtime Integration
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(all(not(target_arch = "wasm32"), feature = "labyrinth"))]
mod native {
    use super::*;
    use crate::client::native_client::CatbirdMlsClient;
    use crate::client::traits::PlatformHttpRequest;
    use crate::client::QueuedLabyrinthArchivePayload;
    use crate::push::AuthorizedPeerDeviceKey;
    use crate::storage::{SqlReadTx, SqlTx};
    use openmls::prelude::MlsGroup;
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_traits::signatures::Signer as _;
    use openmls_traits::OpenMlsProvider;
    use std::collections::BTreeMap;
    use zeroize::Zeroizing;

    pub(crate) fn era_state_meta_key(cid: &str, generation: u64) -> String {
        format!("channel_archive.era_state:{cid}:{generation}")
    }

    pub(crate) fn keyring_state_key(cid: &str, generation: u64) -> String {
        format!("channel_archive.keyring:{cid}:{generation}")
    }

    pub(crate) fn witness_lookback_meta_key(cid: &str, generation: u64) -> String {
        format!("channel_archive.witness_lookback:{cid}:{generation}")
    }

    pub(crate) fn indexer_config_meta_key(cid: &str) -> String {
        format!("channel_archive.indexer_config:{cid}")
    }

    pub(crate) fn archive_token_state_key(cid: &str, generation: u64, audience: &str) -> String {
        format!("channel_archive.token:{cid}:{generation}:{audience}")
    }

    pub(crate) fn known_writers_meta_key(cid: &str, generation: u64, era_id: u64) -> String {
        format!("channel_archive.known_writers:{cid}:{generation}:{era_id}")
    }

    pub(crate) fn writer_space_endpoint_meta_key(writer_did: &str) -> String {
        format!("channel_archive.writer_space_endpoint:{writer_did}")
    }

    pub(crate) fn channel_visibility_meta_key(cid: &str) -> String {
        format!("channel_archive.visibility:{cid}")
    }

    /// Durable per-`(cid, generation)` era state persisted in SQLCipher `account_meta`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PersistedChannelEraState {
        pub era_id: u64,
        pub opening_epoch: u64,
        /// Advisory-ONLY local timestamp when this device observed the era open;
        /// NEVER consumed by receivers to advance `EraState`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub opened_local_ms: Option<u64>,
        pub history_visibility: ChannelHistoryVisibilityDto,
        #[serde(default)]
        pub era_archive_unavailable: bool,
    }

    impl PersistedChannelEraState {
        pub fn era_state(&self) -> EraState {
            EraState {
                era_id: self.era_id,
                opening_epoch: self.opening_epoch,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PersistedEraKeyRecord {
        pub era_id: u64,
        pub opening_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub era_root_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chain_start_step: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chain_key_hex: Option<String>,
        pub era_read_secret_hex: String,
        pub opened_at: String,
        #[serde(default)]
        pub last_activity_local_ms: u64,
    }

    impl PersistedEraKeyRecord {
        pub fn era_state(&self) -> EraState {
            EraState {
                era_id: self.era_id,
                opening_epoch: self.opening_epoch,
            }
        }

        pub fn era_read_secret(&self) -> Result<EraReadSecret, MLSError> {
            Ok(EraReadSecret::from_bytes(decode_hex_32(
                &self.era_read_secret_hex,
                "eraReadSecret",
            )?))
        }

        pub fn era_root(&self) -> Result<Option<EraRoot>, MLSError> {
            self.era_root_hex
                .as_deref()
                .map(|h| Ok(EraRoot::from_bytes(decode_hex_32(h, "eraRoot")?)))
                .transpose()
        }

        pub fn chain_cursor(&self) -> Result<Option<EraChainCursor>, MLSError> {
            if let Some(root) = self.era_root()? {
                let secrets = EraSecrets::from_era_root(self.era_state(), root);
                return Ok(Some(secrets.chain_cursor()));
            }
            if let (Some(step), Some(ck_hex)) =
                (self.chain_start_step, self.chain_key_hex.as_deref())
            {
                let ck = EraChainKey::from_bytes(decode_hex_32(ck_hex, "chainKey")?);
                let cursor = EraChainCursor::new(self.era_state(), step, ck)
                    .map_err(|e| MLSError::Cryptography(format!("EraChainCursor: {e}")))?;
                return Ok(Some(cursor));
            }
            Ok(None)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PersistedModeAEpochKey {
        pub era_id: u64,
        pub opening_epoch: u64,
        pub epoch: u64,
        pub epoch_archive_key_hex: String,
        pub era_read_secret_hex: String,
        pub opened_at: String,
    }

    impl PersistedModeAEpochKey {
        pub fn epoch_archive_key(&self) -> Result<EpochArchiveKey, MLSError> {
            Ok(EpochArchiveKey::from_bytes(decode_hex_32(
                &self.epoch_archive_key_hex,
                "modeA.epochArchiveKey",
            )?))
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PersistedEraLink {
        pub era_id: u64,
        pub opening_epoch: u64,
        pub ciphertext_b64: String,
        #[serde(default)]
        pub published_to_shard: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PersistedPendingKeyringItem {
        pub is_mode_a: bool,
        pub generation: u64,
        pub era_id: u64,
        pub opening_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub era_root_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chain_start_step: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chain_key_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub epoch: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub epoch_archive_key_hex: Option<String>,
        pub era_read_secret_hex: String,
        pub opened_at: String,
    }

    impl PersistedPendingKeyringItem {
        pub fn from_entry(entry: &ChannelKeyringEntry) -> Self {
            match entry {
                ChannelKeyringEntry::Era {
                    generation,
                    era_id,
                    opening_epoch,
                    key_material,
                    era_read_secret,
                    opened_at,
                } => {
                    let (era_root_hex, chain_start_step, chain_key_hex) = match key_material {
                        EraKeyMaterial::EraRoot { era_root } => {
                            (Some(hex::encode(era_root.as_bytes())), None, None)
                        }
                        EraKeyMaterial::ChainKey {
                            start_step,
                            chain_key,
                        } => (
                            None,
                            Some(*start_step),
                            Some(hex::encode(chain_key.as_bytes())),
                        ),
                    };
                    Self {
                        is_mode_a: false,
                        generation: *generation,
                        era_id: *era_id,
                        opening_epoch: *opening_epoch,
                        era_root_hex,
                        chain_start_step,
                        chain_key_hex,
                        epoch: None,
                        epoch_archive_key_hex: None,
                        era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                        opened_at: opened_at.clone(),
                    }
                }
                ChannelKeyringEntry::Epoch {
                    generation,
                    era_id,
                    opening_epoch,
                    epoch,
                    epoch_archive_key,
                    era_read_secret,
                    opened_at,
                } => Self {
                    is_mode_a: true,
                    generation: *generation,
                    era_id: *era_id,
                    opening_epoch: *opening_epoch,
                    era_root_hex: None,
                    chain_start_step: None,
                    chain_key_hex: None,
                    epoch: Some(*epoch),
                    epoch_archive_key_hex: Some(hex::encode(epoch_archive_key.as_bytes())),
                    era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                    opened_at: opened_at.clone(),
                },
            }
        }

        pub fn to_entry(&self) -> Result<ChannelKeyringEntry, MLSError> {
            let era_read_secret = EraReadSecret::from_bytes(decode_hex_32(
                &self.era_read_secret_hex,
                "pending.eraReadSecret",
            )?);
            if self.is_mode_a {
                let epoch = self
                    .epoch
                    .ok_or_else(|| MLSError::Cryptography("pending Mode A missing epoch".into()))?;
                let epoch_archive_key = EpochArchiveKey::from_bytes(decode_hex_32(
                    self.epoch_archive_key_hex.as_deref().unwrap_or_default(),
                    "pending.epochArchiveKey",
                )?);
                Ok(ChannelKeyringEntry::Epoch {
                    generation: self.generation,
                    era_id: self.era_id,
                    opening_epoch: self.opening_epoch,
                    epoch,
                    epoch_archive_key,
                    era_read_secret,
                    opened_at: self.opened_at.clone(),
                })
            } else {
                let key_material = if let Some(ref root_hex) = self.era_root_hex {
                    EraKeyMaterial::EraRoot {
                        era_root: EraRoot::from_bytes(decode_hex_32(root_hex, "pending.eraRoot")?),
                    }
                } else if let (Some(step), Some(ref ck_hex)) =
                    (self.chain_start_step, &self.chain_key_hex)
                {
                    EraKeyMaterial::ChainKey {
                        start_step: step,
                        chain_key: EraChainKey::from_bytes(decode_hex_32(
                            ck_hex,
                            "pending.chainKey",
                        )?),
                    }
                } else {
                    return Err(MLSError::Cryptography(
                        "pending Mode B missing key material".into(),
                    ));
                };
                Ok(ChannelKeyringEntry::Era {
                    generation: self.generation,
                    era_id: self.era_id,
                    opening_epoch: self.opening_epoch,
                    key_material,
                    era_read_secret,
                    opened_at: self.opened_at.clone(),
                })
            }
        }
    }

    /// Encrypted-at-rest (`labyrinth_state` inside SQLCipher) channel keyring + flush buffer.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PersistedChannelKeyring {
        #[serde(default)]
        pub eras: BTreeMap<u64, PersistedEraKeyRecord>,
        #[serde(default)]
        pub mode_a_epochs: BTreeMap<u64, PersistedModeAEpochKey>,
        #[serde(default)]
        pub era_links: BTreeMap<u64, PersistedEraLink>,
        #[serde(default)]
        pub registered_cap_eras: BTreeSet<u64>,
        #[serde(default)]
        pub pending_keyring_entries: Vec<PersistedPendingKeyringItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub first_pending_keyring_at_ms: Option<u64>,
        #[serde(default)]
        pub epoch_to_era: BTreeMap<u64, u64>,
    }

    impl PersistedChannelKeyring {
        pub fn record_era_root(
            &mut self,
            generation: u64,
            era: EraState,
            era_root: &EraRoot,
            opened_at: String,
            local_now_ms: u64,
            queue_for_mailbox: bool,
        ) {
            let secrets = EraSecrets::from_era_root(era, era_root.clone());
            let record = PersistedEraKeyRecord {
                era_id: era.era_id,
                opening_epoch: era.opening_epoch,
                era_root_hex: Some(hex::encode(era_root.as_bytes())),
                chain_start_step: None,
                chain_key_hex: None,
                era_read_secret_hex: hex::encode(secrets.era_read_secret().as_bytes()),
                opened_at: opened_at.clone(),
                last_activity_local_ms: local_now_ms,
            };
            self.eras.insert(era.era_id, record);
            self.epoch_to_era.insert(era.opening_epoch, era.era_id);
            if queue_for_mailbox {
                let entry = ChannelKeyringEntry::Era {
                    generation,
                    era_id: era.era_id,
                    opening_epoch: era.opening_epoch,
                    key_material: EraKeyMaterial::EraRoot {
                        era_root: era_root.clone(),
                    },
                    era_read_secret: secrets.era_read_secret().clone(),
                    opened_at,
                };
                self.push_pending_entry(&entry, local_now_ms);
            }
        }

        pub fn record_mode_a_epoch(
            &mut self,
            generation: u64,
            era: EraState,
            epoch: u64,
            epoch_archive_key: &EpochArchiveKey,
            era_read_secret: &EraReadSecret,
            opened_at: String,
            local_now_ms: u64,
            queue_for_mailbox: bool,
        ) {
            self.mode_a_epochs.insert(
                epoch,
                PersistedModeAEpochKey {
                    era_id: era.era_id,
                    opening_epoch: era.opening_epoch,
                    epoch,
                    epoch_archive_key_hex: hex::encode(epoch_archive_key.as_bytes()),
                    era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                    opened_at: opened_at.clone(),
                },
            );
            self.epoch_to_era.insert(epoch, era.era_id);
            if let Some(era_rec) = self.eras.get_mut(&era.era_id) {
                era_rec.last_activity_local_ms = era_rec.last_activity_local_ms.max(local_now_ms);
            } else {
                self.eras.insert(
                    era.era_id,
                    PersistedEraKeyRecord {
                        era_id: era.era_id,
                        opening_epoch: era.opening_epoch,
                        era_root_hex: None,
                        chain_start_step: None,
                        chain_key_hex: None,
                        era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                        opened_at: opened_at.clone(),
                        last_activity_local_ms: local_now_ms,
                    },
                );
            }
            if queue_for_mailbox {
                let entry = ChannelKeyringEntry::Epoch {
                    generation,
                    era_id: era.era_id,
                    opening_epoch: era.opening_epoch,
                    epoch,
                    epoch_archive_key: epoch_archive_key.clone(),
                    era_read_secret: era_read_secret.clone(),
                    opened_at,
                };
                self.push_pending_entry(&entry, local_now_ms);
            }
        }

        pub fn push_pending_entry(&mut self, entry: &ChannelKeyringEntry, now_ms: u64) {
            if self.first_pending_keyring_at_ms.is_none() {
                self.first_pending_keyring_at_ms = Some(now_ms);
            }
            self.pending_keyring_entries
                .push(PersistedPendingKeyringItem::from_entry(entry));
        }

        pub fn to_flush_buffer(&self) -> Result<ChannelKeyringFlushBuffer, MLSError> {
            let mut buf = ChannelKeyringFlushBuffer::new();
            let ts = self.first_pending_keyring_at_ms.unwrap_or(0);
            for item in &self.pending_keyring_entries {
                buf.push(item.to_entry()?, ts);
            }
            Ok(buf)
        }

        pub fn overwrite_flush_buffer(&mut self, buf: &ChannelKeyringFlushBuffer, now_ms: u64) {
            if buf.is_empty() {
                self.pending_keyring_entries.clear();
                self.first_pending_keyring_at_ms = None;
            } else {
                self.pending_keyring_entries = buf
                    .pending_entries()
                    .iter()
                    .map(PersistedPendingKeyringItem::from_entry)
                    .collect();
                if self.first_pending_keyring_at_ms.is_none() {
                    self.first_pending_keyring_at_ms = Some(now_ms);
                }
            }
        }

        pub fn resolve_era_for_epoch(&self, epoch: u64) -> Option<u64> {
            if let Some(&era_id) = self.epoch_to_era.get(&epoch) {
                return Some(era_id);
            }
            // Fall back to the highest era with `opening_epoch <= epoch`.
            self.eras
                .values()
                .filter(|e| e.opening_epoch <= epoch)
                .max_by_key(|e| (e.opening_epoch, e.era_id))
                .map(|e| e.era_id)
        }

        pub fn epoch_archive_key(
            &self,
            mode: ChannelArchiveMode,
            era_id_hint: Option<u64>,
            epoch: u64,
        ) -> Result<(u64, EpochArchiveKey), MLSError> {
            match mode {
                ChannelArchiveMode::FromJoin => {
                    let rec = self.mode_a_epochs.get(&epoch).ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "Mode A channel keyring missing epochArchiveKey for epoch {epoch}"
                        ))
                    })?;
                    if let Some(hint) = era_id_hint {
                        if rec.era_id != hint {
                            return Err(MLSError::Cryptography(format!(
                                "Mode A epoch {epoch} belongs to era {} != requested era {hint}",
                                rec.era_id
                            )));
                        }
                    }
                    Ok((rec.era_id, rec.epoch_archive_key()?))
                }
                ChannelArchiveMode::Shared => {
                    let era_id = era_id_hint
                        .or_else(|| self.resolve_era_for_epoch(epoch))
                        .ok_or_else(|| {
                            MLSError::Cryptography(format!(
                                "Mode B channel keyring has no era covering epoch {epoch}"
                            ))
                        })?;
                    let rec = self.eras.get(&era_id).ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "Mode B channel keyring missing era {era_id}"
                        ))
                    })?;
                    let cursor = rec.chain_cursor()?.ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "Mode B era {era_id} holds no eraRoot or chainKey cursor"
                        ))
                    })?;
                    let key = cursor.epoch_archive_key_for_epoch(epoch).map_err(|e| {
                        MLSError::Cryptography(format!(
                            "derive Mode B epochArchiveKey(era={era_id}, epoch={epoch}): {e}"
                        ))
                    })?;
                    Ok((era_id, key))
                }
            }
        }

        pub fn era_read_secret(&self, era_id: u64) -> Result<Option<EraReadSecret>, MLSError> {
            self.eras
                .get(&era_id)
                .map(PersistedEraKeyRecord::era_read_secret)
                .transpose()
        }

        pub fn build_0xff01_attestation(
            &self,
            era: EraState,
            mode: ChannelArchiveMode,
            join_epoch: u64,
        ) -> Result<ChannelEraAttestation, MLSError> {
            let rec = self.eras.get(&era.era_id).ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "cannot build 0xFF01 attestation: missing era {} secrets",
                    era.era_id
                ))
            })?;
            let era_read_secret = rec.era_read_secret()?;
            let chain_key_at_join_epoch = match mode {
                ChannelArchiveMode::FromJoin => None,
                ChannelArchiveMode::Shared => {
                    let cursor = rec.chain_cursor()?.ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "cannot build Mode B 0xFF01 attestation: era {} has no chain cursor",
                            era.era_id
                        ))
                    })?;
                    Some(cursor.chain_key_for_epoch(join_epoch).map_err(|e| {
                        MLSError::Cryptography(format!("0xFF01 chainKey({join_epoch}): {e}"))
                    })?)
                }
            };
            let att = ChannelEraAttestation {
                era_id: era.era_id,
                opening_epoch: era.opening_epoch,
                era_read_secret,
                chain_key_at_join_epoch,
            };
            att.validate_for_join(mode, join_epoch)
                .map_err(|e| MLSError::Cryptography(format!("validate 0xFF01: {e}")))?;
            Ok(att)
        }

        pub fn build_0xff03_transfer(
            &self,
            visibility: ChannelHistoryVisibility,
            generation: u64,
            current_era: EraState,
            local_now_ms: u64,
        ) -> Result<Option<HistoryKeyringTransfer>, MLSError> {
            match visibility {
                ChannelHistoryVisibility::FromJoin => Ok(None),
                ChannelHistoryVisibility::SharedUnlimited => {
                    let mut entries = Vec::new();
                    for rec in self.eras.values() {
                        if let Some(root) = rec.era_root()? {
                            entries.push(TransferredEraEntry {
                                generation,
                                era_id: rec.era_id,
                                opening_epoch: rec.opening_epoch,
                                era_root: root,
                            });
                        }
                    }
                    if entries.is_empty() {
                        return Ok(None);
                    }
                    let transfer =
                        HistoryKeyringTransfer::from_eras_bounded(entries, generation, current_era)
                            .map_err(|e| MLSError::Cryptography(format!("0xFF03 bounded: {e}")))?;
                    Ok(Some(transfer))
                }
                ChannelHistoryVisibility::SharedRollingDays { rolling_days } => {
                    let window_ms = u64::from(rolling_days.max(1)).saturating_mul(86_400_000);
                    let cutoff_ms = local_now_ms.saturating_sub(window_ms);
                    let mut entries = Vec::new();
                    for rec in self.eras.values() {
                        if let Some(root) = rec.era_root()? {
                            entries.push((
                                TransferredEraEntry {
                                    generation,
                                    era_id: rec.era_id,
                                    opening_epoch: rec.opening_epoch,
                                    era_root: root,
                                },
                                rec.last_activity_local_ms,
                            ));
                        }
                    }
                    if entries.is_empty() {
                        return Ok(None);
                    }
                    let transfer = HistoryKeyringTransfer::from_rolling_window(
                        entries,
                        cutoff_ms,
                        generation,
                        current_era,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("0xFF03 rolling: {e}")))?;
                    Ok(Some(transfer))
                }
            }
        }

        /// Walk deterministic `eraLink` ciphertexts (`era_links` map or fetched links) from every
        /// known `eraRoot` and ingest all recovered historical `eraRoot`s.
        pub fn walk_and_ingest_era_links(
            &mut self,
            cid: &str,
            generation: u64,
            links: &BTreeMap<(u64, u64), Vec<u8>>,
            opened_at: &str,
            local_now_ms: u64,
        ) -> Result<u32, MLSError> {
            let mut recovered = 0u32;
            let seeds: Vec<(EraState, EraRoot)> = self
                .eras
                .values()
                .filter_map(|rec| {
                    rec.era_root()
                        .ok()
                        .flatten()
                        .map(|root| (rec.era_state(), root))
                })
                .collect();
            for (start_era, start_root) in seeds {
                let walked = walk_era_links(
                    cid,
                    generation,
                    start_era,
                    &start_root,
                    |g, e| links.get(&(g, e)).cloned(),
                    CHANNEL_ARCHIVE_MAX_ERA_LINK_HOPS,
                )
                .map_err(|e| MLSError::Cryptography(format!("walk_era_links: {e}")))?;
                for entry in walked {
                    if entry.generation != generation {
                        continue;
                    }
                    let already_has_root = self
                        .eras
                        .get(&entry.era_id)
                        .and_then(|r| r.era_root_hex.as_ref())
                        .is_some();
                    if !already_has_root {
                        self.record_era_root(
                            generation,
                            entry.era_state(),
                            &entry.era_root,
                            opened_at.to_owned(),
                            local_now_ms,
                            true,
                        );
                        recovered = recovered.saturating_add(1);
                    }
                }
            }
            Ok(recovered)
        }

        pub fn merge_from_mailbox_entries(
            &mut self,
            generation: u64,
            entries: &[ChannelKeyringEntry],
            local_now_ms: u64,
        ) -> Result<u32, MLSError> {
            let mut merged_count = 0u32;
            for entry in entries {
                if entry.generation() != generation {
                    continue;
                }
                match entry {
                    ChannelKeyringEntry::Era {
                        era_id,
                        opening_epoch,
                        key_material,
                        era_read_secret,
                        opened_at,
                        ..
                    } => {
                        let existing_has_root = self
                            .eras
                            .get(era_id)
                            .and_then(|r| r.era_root_hex.as_ref())
                            .is_some();
                        match key_material {
                            EraKeyMaterial::EraRoot { era_root } => {
                                if !existing_has_root {
                                    self.record_era_root(
                                        generation,
                                        EraState {
                                            era_id: *era_id,
                                            opening_epoch: *opening_epoch,
                                        },
                                        era_root,
                                        opened_at.clone(),
                                        local_now_ms,
                                        false,
                                    );
                                    merged_count = merged_count.saturating_add(1);
                                }
                            }
                            EraKeyMaterial::ChainKey {
                                start_step,
                                chain_key,
                            } => {
                                if !existing_has_root {
                                    let replace = match self.eras.get(era_id) {
                                        None => true,
                                        Some(prev) => prev
                                            .chain_start_step
                                            .is_none_or(|prev_s| *start_step < prev_s),
                                    };
                                    if replace {
                                        self.eras.insert(
                                            *era_id,
                                            PersistedEraKeyRecord {
                                                era_id: *era_id,
                                                opening_epoch: *opening_epoch,
                                                era_root_hex: None,
                                                chain_start_step: Some(*start_step),
                                                chain_key_hex: Some(hex::encode(
                                                    chain_key.as_bytes(),
                                                )),
                                                era_read_secret_hex: hex::encode(
                                                    era_read_secret.as_bytes(),
                                                ),
                                                opened_at: opened_at.clone(),
                                                last_activity_local_ms: local_now_ms,
                                            },
                                        );
                                        self.epoch_to_era
                                            .insert(opening_epoch + start_step, *era_id);
                                        merged_count = merged_count.saturating_add(1);
                                    }
                                }
                            }
                        }
                    }
                    ChannelKeyringEntry::Epoch {
                        era_id,
                        opening_epoch,
                        epoch,
                        epoch_archive_key,
                        era_read_secret,
                        opened_at,
                        ..
                    } => {
                        if !self.mode_a_epochs.contains_key(epoch) {
                            self.record_mode_a_epoch(
                                generation,
                                EraState {
                                    era_id: *era_id,
                                    opening_epoch: *opening_epoch,
                                },
                                *epoch,
                                epoch_archive_key,
                                era_read_secret,
                                opened_at.clone(),
                                local_now_ms,
                                false,
                            );
                            merged_count = merged_count.saturating_add(1);
                        }
                    }
                }
            }
            Ok(merged_count)
        }
    }

    /// Durable 64-entry lookback window for deterministic `k=2` channel witnessing (`Spec §7.3`).
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct PersistedWitnessLookback {
        pub observed_from_channel_start: bool,
        /// Trailing distinct-seq `(seq, sender_did)` entries sorted ascending by `seq`, capped at 64.
        #[serde(default)]
        pub entries: Vec<(u64, String)>,
    }

    impl PersistedWitnessLookback {
        /// Evaluate whether `local_did` is selected to witness the application entry at `seq`
        /// sent by `sender_did` using ONLY entries strictly preceding `seq`.
        pub fn should_witness(
            &self,
            local_did: &str,
            cid: &str,
            seq: u64,
            sender_did: &str,
        ) -> Result<bool, MLSError> {
            let preceding: Vec<&str> = self
                .entries
                .iter()
                .filter(|(s, _)| *s < seq)
                .map(|(_, d)| d.as_str())
                .collect();
            should_device_witness(
                local_did,
                cid,
                seq,
                sender_did,
                &WitnessLookbackWindow {
                    preceding_app_senders: &preceding,
                    observed_from_channel_start: self.observed_from_channel_start,
                },
            )
            .map_err(|e| MLSError::Cryptography(format!("should_device_witness: {e}")))
        }

        /// Append `(seq, sender_did)` idempotently and retain the trailing 64 entries.
        pub fn record_entry(&mut self, seq: u64, sender_did: &str) {
            if seq == 0 {
                return;
            }
            if let Some(pos) = self.entries.iter().position(|(s, _)| *s == seq) {
                self.entries[pos].1 = sender_did.to_owned();
                return;
            }
            self.entries.push((seq, sender_did.to_owned()));
            self.entries.sort_by_key(|(s, _)| *s);
            if self.entries.len() > CHANNEL_WITNESS_LOOKBACK_ENTRIES {
                let excess = self.entries.len() - CHANNEL_WITNESS_LOOKBACK_ENTRIES;
                self.entries.drain(0..excess);
            }
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PersistedWriterSpaceEndpoint {
        endpoint: String,
        host_did: String,
    }

    pub(crate) fn load_era_state_read(
        tx: &SqlReadTx<'_>,
        cid: &str,
        generation: u64,
    ) -> Result<Option<PersistedChannelEraState>, MLSError> {
        let Some(raw) = tx.get_account_meta(&era_state_meta_key(cid, generation))? else {
            return Ok(None);
        };
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| MLSError::Internal(format!("decode channel era state: {e}")))
    }

    pub(crate) fn load_era_state_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        generation: u64,
    ) -> Result<Option<PersistedChannelEraState>, MLSError> {
        let Some(raw) = tx.get_account_meta(&era_state_meta_key(cid, generation))? else {
            return Ok(None);
        };
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| MLSError::Internal(format!("decode channel era state: {e}")))
    }

    pub(crate) fn save_era_state_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        generation: u64,
        state: &PersistedChannelEraState,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let encoded = serde_json::to_string(state)?;
        tx.put_account_meta(&era_state_meta_key(cid, generation), &encoded, now_ms)
    }

    pub(crate) fn load_keyring_read(
        tx: &SqlReadTx<'_>,
        cid: &str,
        generation: u64,
    ) -> Result<PersistedChannelKeyring, MLSError> {
        let Some(raw) = tx.get_labyrinth_state(&keyring_state_key(cid, generation))? else {
            return Ok(PersistedChannelKeyring::default());
        };
        serde_json::from_slice(&raw)
            .map_err(|e| MLSError::Internal(format!("decode channel keyring: {e}")))
    }

    pub(crate) fn load_keyring_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        generation: u64,
    ) -> Result<PersistedChannelKeyring, MLSError> {
        let Some(raw) = tx.get_labyrinth_state(&keyring_state_key(cid, generation))? else {
            return Ok(PersistedChannelKeyring::default());
        };
        serde_json::from_slice(&raw)
            .map_err(|e| MLSError::Internal(format!("decode channel keyring: {e}")))
    }

    pub(crate) fn save_keyring_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        generation: u64,
        keyring: &PersistedChannelKeyring,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let encoded = serde_json::to_vec(keyring)?;
        tx.put_labyrinth_state(&keyring_state_key(cid, generation), &encoded, now_ms)
    }

    pub(crate) fn load_witness_lookback_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        generation: u64,
    ) -> Result<PersistedWitnessLookback, MLSError> {
        let Some(raw) = tx.get_account_meta(&witness_lookback_meta_key(cid, generation))? else {
            return Ok(PersistedWitnessLookback::default());
        };
        serde_json::from_str(&raw)
            .map_err(|e| MLSError::Internal(format!("decode witness lookback: {e}")))
    }

    pub(crate) fn save_witness_lookback_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        generation: u64,
        lookback: &PersistedWitnessLookback,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let encoded = serde_json::to_string(lookback)?;
        tx.put_account_meta(
            &witness_lookback_meta_key(cid, generation),
            &encoded,
            now_ms,
        )
    }

    pub(crate) fn record_known_writer_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        generation: u64,
        era_id: u64,
        writer_did: &str,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let key = known_writers_meta_key(cid, generation, era_id);
        let mut set: BTreeSet<String> = tx
            .get_account_meta(&key)?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        if set.insert(writer_did.to_owned()) {
            tx.put_account_meta(&key, &serde_json::to_string(&set)?, now_ms)?;
        }
        Ok(())
    }

    pub(crate) fn export_era_root_from_group<P: OpenMlsProvider>(
        group: &MlsGroup,
        provider: &P,
        cid: &str,
        generation: u64,
        era: EraState,
    ) -> Result<EraRoot, MLSError> {
        let ctx = era_root_exporter_context(cid, generation, era)
            .map_err(|e| MLSError::Cryptography(format!("eraRoot exporter context: {e}")))?;
        let exported = group
            .export_secret(
                provider.crypto(),
                MLS_EXPORTER_LABEL_ERA_ROOT_V2,
                &ctx,
                MLS_EXPORTER_SECRET_LEN,
            )
            .map_err(|e| MLSError::Cryptography(format!("MLS-Exporter eraRoot: {e:?}")))?;
        let arr: [u8; 32] = exported
            .as_slice()
            .try_into()
            .map_err(|_| MLSError::Cryptography("MLS-Exporter eraRoot not 32 bytes".into()))?;
        Ok(EraRoot::from_bytes(arr))
    }

    pub(crate) fn export_mode_a_epoch_key_from_group<P: OpenMlsProvider>(
        group: &MlsGroup,
        provider: &P,
        cid: &str,
        generation: u64,
        epoch: u64,
    ) -> Result<EpochArchiveKey, MLSError> {
        let ctx = channel_epoch_exporter_context(cid, generation, epoch)
            .map_err(|e| MLSError::Cryptography(format!("modeA exporter context: {e}")))?;
        let exported = group
            .export_secret(
                provider.crypto(),
                MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2,
                &ctx,
                MLS_EXPORTER_SECRET_LEN,
            )
            .map_err(|e| MLSError::Cryptography(format!("MLS-Exporter channelEpoch: {e:?}")))?;
        let arr: [u8; 32] = exported
            .as_slice()
            .try_into()
            .map_err(|_| MLSError::Cryptography("MLS-Exporter channelEpoch not 32 bytes".into()))?;
        Ok(EpochArchiveKey::from_bytes(arr))
    }

    fn resolve_visibility_for_channel_tx(
        tx: &SqlTx<'_>,
        cid: &str,
        fallback_policy: Option<ChannelHistoryPolicy>,
    ) -> Result<ChannelHistoryVisibilityDto, MLSError> {
        if let Some(raw) = tx.get_account_meta(&channel_visibility_meta_key(cid))? {
            if let Ok(vis) = serde_json::from_str::<ChannelHistoryVisibilityDto>(&raw) {
                return Ok(vis);
            }
        }
        Ok(fallback_policy
            .map(|p| ChannelHistoryVisibilityDto::from_history_policy(p, None))
            .unwrap_or(ChannelHistoryVisibilityDto::Shared))
    }

    /// Initialize genesis `EraState { era_id: 0, opening_epoch: 0 }` and derive genesis `eraRoot(0)`
    /// (plus Mode A epoch 0 key if `fromJoin`) on channel creation or generation reset.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn init_channel_genesis_era_tx<P: OpenMlsProvider>(
        tx: &SqlTx<'_>,
        group: &MlsGroup,
        provider: &P,
        cid: &str,
        generation: u64,
        fallback_policy: Option<ChannelHistoryPolicy>,
        own_did: &str,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let visibility = resolve_visibility_for_channel_tx(tx, cid, fallback_policy)?;
        let era = EraState::genesis();
        let now_u64 = now_ms.max(0) as u64;
        let opened_at = labyrinth::records::datetime_from_ms(now_u64);
        let state = PersistedChannelEraState {
            era_id: era.era_id,
            opening_epoch: era.opening_epoch,
            opened_local_ms: Some(now_u64),
            history_visibility: visibility,
            era_archive_unavailable: false,
        };
        save_era_state_tx(tx, cid, generation, &state, now_ms)?;

        let era_root = export_era_root_from_group(group, provider, cid, generation, era)?;
        let era_read_secret = derive_era_read_secret(&era_root);
        let mut keyring = load_keyring_tx(tx, cid, generation)?;
        let mode = visibility.to_labyrinth().archive_mode();
        keyring.record_era_root(
            generation,
            era,
            &era_root,
            opened_at.clone(),
            now_u64,
            mode == ChannelArchiveMode::Shared,
        );
        if mode == ChannelArchiveMode::FromJoin {
            let epoch_key =
                export_mode_a_epoch_key_from_group(group, provider, cid, generation, 0)?;
            keyring.record_mode_a_epoch(
                generation,
                era,
                0,
                &epoch_key,
                &era_read_secret,
                opened_at,
                now_u64,
                true,
            );
        }
        save_keyring_tx(tx, cid, generation, &keyring, now_ms)?;

        let lookback = PersistedWitnessLookback {
            observed_from_channel_start: true,
            entries: Vec::new(),
        };
        save_witness_lookback_tx(tx, cid, generation, &lookback, now_ms)?;
        record_known_writer_tx(tx, cid, generation, 0, own_did, now_ms)?;
        Ok(())
    }

    /// Deterministically advance `EraState` on a merged MLS Commit in a `channel`, exporting
    /// `eraRoot` (and sealing deterministic `eraLink` for `SharedUnlimited`) on roll, or Mode A
    /// `epochArchiveKey` on non-roll. Takes ZERO server/wall-clock inputs for `EraState`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_channel_commit_era_tx<P: OpenMlsProvider>(
        tx: &SqlTx<'_>,
        group: &MlsGroup,
        provider: &P,
        cid: &str,
        generation: u64,
        factors: &CommitEraFactors,
        own_did: &str,
        now_ms: i64,
    ) -> Result<(EraState, bool), MLSError> {
        let next_epoch = group.epoch().as_u64();
        let now_u64 = now_ms.max(0) as u64;
        let opened_at = labyrinth::records::datetime_from_ms(now_u64);
        let mut state = match load_era_state_tx(tx, cid, generation)? {
            Some(existing) => existing,
            None => PersistedChannelEraState {
                era_id: 0,
                opening_epoch: 0,
                opened_local_ms: Some(now_u64),
                history_visibility: resolve_visibility_for_channel_tx(tx, cid, None)?,
                era_archive_unavailable: false,
            },
        };
        let prev_era = state.era_state();
        let (next_era, did_roll) = prev_era
            .apply_commit_factors(factors, next_epoch)
            .map_err(|e| MLSError::Cryptography(format!("EraState::apply_commit_factors: {e}")))?;

        let mut keyring = load_keyring_tx(tx, cid, generation)?;
        let visibility = state.history_visibility.to_labyrinth();
        let mode = visibility.archive_mode();

        if did_roll {
            let prev_root = keyring
                .eras
                .get(&prev_era.era_id)
                .and_then(|r| r.era_root().ok().flatten());
            let new_root = export_era_root_from_group(group, provider, cid, generation, next_era)?;
            let new_read_secret = derive_era_read_secret(&new_root);

            state.era_id = next_era.era_id;
            state.opening_epoch = next_era.opening_epoch;
            state.opened_local_ms = Some(now_u64);
            // Explicit or membership-triggered era roll self-heals any prior faulty fulfiller era!
            state.era_archive_unavailable = false;

            keyring.record_era_root(
                generation,
                next_era,
                &new_root,
                opened_at.clone(),
                now_u64,
                mode == ChannelArchiveMode::Shared,
            );
            if mode == ChannelArchiveMode::FromJoin {
                let epoch_key = export_mode_a_epoch_key_from_group(
                    group, provider, cid, generation, next_epoch,
                )?;
                keyring.record_mode_a_epoch(
                    generation,
                    next_era,
                    next_epoch,
                    &epoch_key,
                    &new_read_secret,
                    opened_at,
                    now_u64,
                    true,
                );
            } else if should_publish_era_link(visibility) {
                if let Some(prev_era_root) = prev_root {
                    let ct = seal_era_link(
                        cid,
                        generation,
                        next_era.era_id,
                        &new_root,
                        &EraLinkTarget {
                            prev_generation: generation,
                            prev_era_id: prev_era.era_id,
                            prev_opening_epoch: prev_era.opening_epoch,
                            prev_era_root,
                        },
                    )
                    .map_err(|e| MLSError::Cryptography(format!("seal_era_link: {e}")))?;
                    keyring.era_links.insert(
                        next_era.era_id,
                        PersistedEraLink {
                            era_id: next_era.era_id,
                            opening_epoch: next_era.opening_epoch,
                            ciphertext_b64: STANDARD.encode(&ct),
                            published_to_shard: false,
                        },
                    );
                }
            }
            record_known_writer_tx(tx, cid, generation, next_era.era_id, own_did, now_ms)?;
        } else {
            keyring.epoch_to_era.insert(next_epoch, next_era.era_id);
            if let Some(era_rec) = keyring.eras.get_mut(&next_era.era_id) {
                era_rec.last_activity_local_ms = era_rec.last_activity_local_ms.max(now_u64);
            }
            if mode == ChannelArchiveMode::FromJoin {
                let era_read_secret =
                    keyring.era_read_secret(next_era.era_id)?.ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "Mode A missing eraReadSecret for era {}",
                            next_era.era_id
                        ))
                    })?;
                let epoch_key = export_mode_a_epoch_key_from_group(
                    group, provider, cid, generation, next_epoch,
                )?;
                keyring.record_mode_a_epoch(
                    generation,
                    next_era,
                    next_epoch,
                    &epoch_key,
                    &era_read_secret,
                    opened_at,
                    now_u64,
                    true,
                );
            }
        }

        save_era_state_tx(tx, cid, generation, &state, now_ms)?;
        save_keyring_tx(tx, cid, generation, &keyring, now_ms)?;
        Ok((next_era, did_roll))
    }

    /// Build `0xFF01` `ChannelEraAttestation` and optional `0xFF03` `HistoryKeyringTransfer` for a
    /// `channel` recovery Welcome landing at `next_epoch` (checking `D-2`/`O13` strictly!).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_channel_welcome_extensions_read(
        tx: &SqlReadTx<'_>,
        cid: &str,
        generation: u64,
        next_epoch: u64,
        has_join_add: bool,
        has_sibling_add_or_replace: bool,
        local_now_ms: u64,
    ) -> Result<(Option<ChannelEraAttestation>, Option<Vec<u8>>), MLSError> {
        let Some(state) = load_era_state_read(tx, cid, generation)? else {
            return Ok((None, None));
        };
        let keyring = load_keyring_read(tx, cid, generation)?;
        let era = state.era_state();
        let visibility = state.history_visibility.to_labyrinth();
        let mode = visibility.archive_mode();
        let ff01 = keyring.build_0xff01_attestation(era, mode, next_epoch).ok();

        let ff03_bytes = if has_join_add && !has_sibling_add_or_replace {
            HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(
                has_join_add,
                has_sibling_add_or_replace,
            )
            .map_err(|e| MLSError::Cryptography(format!("D-2/O13 0xFF03 guard: {e}")))?;
            if let Some(transfer) =
                keyring.build_0xff03_transfer(visibility, generation, era, local_now_ms)?
            {
                Some(
                    transfer
                        .encode_cbor()
                        .map_err(|e| MLSError::Cryptography(format!("0xFF03 encode_cbor: {e}")))?,
                )
            } else {
                None
            }
        } else {
            None
        };
        Ok((ff01, ff03_bytes))
    }

    /// Ingest `0xFF01` `ChannelEraAttestation` and optional `0xFF03` `HistoryKeyringTransfer`
    /// from a verified `channel` Welcome into SQLCipher, strictly enforcing `D-2`/`O13` (rejecting
    /// `0xFF03` on sibling `add`/`replace` Welcomes!).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ingest_channel_welcome_archive_state_tx<P: OpenMlsProvider>(
        tx: &SqlTx<'_>,
        group: &MlsGroup,
        provider: &P,
        cid: &str,
        generation: u64,
        transition_seq: i64,
        fallback_policy: Option<ChannelHistoryPolicy>,
        has_join_add: bool,
        has_sibling_add_or_replace: bool,
        ff01_era: Option<&ChannelEraAttestation>,
        ff03_bytes: Option<&[u8]>,
        own_did: &str,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        // D-2 / O13 hard guard: 0xFF03 MUST NEVER ride a sibling `add` or `replace` Welcome!
        if ff03_bytes.is_some() {
            HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(
                has_join_add,
                has_sibling_add_or_replace,
            )
            .map_err(|_| {
                MLSError::Cryptography(
                    "O13/D-2: 0xFF03 history_keyring_transfer forbidden on non-joinAdd or mixed sibling Welcome"
                        .into(),
                )
            })?;
        }

        let join_epoch = group.epoch().as_u64();
        let now_u64 = now_ms.max(0) as u64;
        let opened_at = labyrinth::records::datetime_from_ms(now_u64);
        let visibility_dto = resolve_visibility_for_channel_tx(tx, cid, fallback_policy)?;
        let visibility = visibility_dto.to_labyrinth();
        let mode = visibility.archive_mode();

        if mode == ChannelArchiveMode::FromJoin && ff03_bytes.is_some() {
            return Err(MLSError::Cryptography(
                "O13: 0xFF03 history_keyring_transfer forbidden on fromJoin channel".into(),
            ));
        }

        let era = if let Some(att) = ff01_era {
            att.validate_for_join(mode, join_epoch)
                .map_err(|e| MLSError::Cryptography(format!("0xFF01 channelEra invalid: {e}")))?;
            att.era_state()
        } else {
            EraState {
                era_id: 0,
                opening_epoch: 0,
            }
        };

        let mut keyring = load_keyring_tx(tx, cid, generation)?;

        if let Some(raw_ff03) = ff03_bytes {
            let transfer = HistoryKeyringTransfer::decode_cbor(raw_ff03)
                .map_err(|e| MLSError::Cryptography(format!("0xFF03 decode_cbor: {e}")))?;
            let newest = transfer
                .eras
                .first()
                .ok_or_else(|| MLSError::Cryptography("0xFF03 transfer empty".into()))?;
            if newest.generation != generation || newest.era_state() != era {
                return Err(MLSError::Cryptography(
                    "0xFF03 newest era does not match 0xFF01 current era".into(),
                ));
            }
            // Cross-check 0xFF03 current eraRoot against 0xFF01 eraReadSecret if present!
            if let Some(att) = ff01_era {
                let derived_read_secret = derive_era_read_secret(&newest.era_root);
                if derived_read_secret != att.era_read_secret {
                    return Err(MLSError::Cryptography(
                        "0xFF03 current eraRoot disagrees with 0xFF01 eraReadSecret".into(),
                    ));
                }
            }
            for entry in &transfer.eras {
                if entry.generation == generation {
                    keyring.record_era_root(
                        generation,
                        entry.era_state(),
                        &entry.era_root,
                        opened_at.clone(),
                        now_u64,
                        true,
                    );
                }
            }
        } else if join_epoch == era.opening_epoch {
            // Joining at opening_epoch: derive eraRoot directly from MLS-Exporter!
            let root = export_era_root_from_group(group, provider, cid, generation, era)?;
            keyring.record_era_root(
                generation,
                era,
                &root,
                opened_at.clone(),
                now_u64,
                mode == ChannelArchiveMode::Shared,
            );
        } else if let Some(att) = ff01_era {
            // Mid-era join without 0xFF03 (e.g., Mode A, or Mode B sibling add/replace before
            // OwnerMailbox restore): install forward-only EraChainCursor (Mode B) or eraReadSecret (Mode A).
            let step = era
                .step_for_epoch(join_epoch)
                .map_err(|e| MLSError::Cryptography(format!("join step: {e}")))?;
            if let std::collections::btree_map::Entry::Vacant(e) = keyring.eras.entry(era.era_id) {
                e.insert(PersistedEraKeyRecord {
                    era_id: era.era_id,
                    opening_epoch: era.opening_epoch,
                    era_root_hex: None,
                    chain_start_step: att.chain_key_at_join_epoch.as_ref().map(|_| step),
                    chain_key_hex: att
                        .chain_key_at_join_epoch
                        .as_ref()
                        .map(|ck| hex::encode(ck.as_bytes())),
                    era_read_secret_hex: hex::encode(att.era_read_secret.as_bytes()),
                    opened_at: opened_at.clone(),
                    last_activity_local_ms: now_u64,
                });
                if let Some(ref ck) = att.chain_key_at_join_epoch {
                    let entry = ChannelKeyringEntry::Era {
                        generation,
                        era_id: era.era_id,
                        opening_epoch: era.opening_epoch,
                        key_material: EraKeyMaterial::ChainKey {
                            start_step: step,
                            chain_key: ck.clone(),
                        },
                        era_read_secret: att.era_read_secret.clone(),
                        opened_at: opened_at.clone(),
                    };
                    keyring.push_pending_entry(&entry, now_u64);
                }
            }
        }

        keyring.epoch_to_era.insert(join_epoch, era.era_id);
        if mode == ChannelArchiveMode::FromJoin {
            let era_read_secret = ff01_era
                .map(|a| a.era_read_secret.clone())
                .or_else(|| keyring.era_read_secret(era.era_id).ok().flatten())
                .unwrap_or_else(|| {
                    let r = export_era_root_from_group(group, provider, cid, generation, era)
                        .unwrap_or_else(|_| EraRoot::from_bytes([0u8; 32]));
                    derive_era_read_secret(&r)
                });
            let epoch_key =
                export_mode_a_epoch_key_from_group(group, provider, cid, generation, join_epoch)?;
            keyring.record_mode_a_epoch(
                generation,
                era,
                join_epoch,
                &epoch_key,
                &era_read_secret,
                opened_at,
                now_u64,
                true,
            );
        }

        let state = PersistedChannelEraState {
            era_id: era.era_id,
            opening_epoch: era.opening_epoch,
            opened_local_ms: Some(now_u64),
            history_visibility: visibility_dto,
            era_archive_unavailable: false,
        };
        save_era_state_tx(tx, cid, generation, &state, now_ms)?;
        save_keyring_tx(tx, cid, generation, &keyring, now_ms)?;

        // Witness lookback window: recent joiner (`transition_seq > 1`) starts with
        // `observed_from_channel_start = false` so it abstains until it has observed 64 entries!
        let lookback = PersistedWitnessLookback {
            observed_from_channel_start: transition_seq <= 1,
            entries: Vec::new(),
        };
        save_witness_lookback_tx(tx, cid, generation, &lookback, now_ms)?;

        // Seed known writers from active group leaves for shard fallback.
        record_known_writer_tx(tx, cid, generation, era.era_id, own_did, now_ms)?;
        for member in group.members() {
            if let Ok((did, _)) =
                crate::push::root_did_from_credential_bytes(member.credential.serialized_content())
            {
                record_known_writer_tx(tx, cid, generation, era.era_id, &did, now_ms)?;
            }
        }
        Ok(())
    }

    /// Evaluate deterministic `k=2` witness sampling for a received `channel` application message
    /// strictly against the preceding 64-entry lookback window, then append `(seq, sender_did)`.
    pub(crate) fn evaluate_and_record_channel_witness_tx(
        tx: &SqlTx<'_>,
        local_did: &str,
        cid: &str,
        generation: u64,
        seq: u64,
        sender_did: &str,
        now_ms: i64,
    ) -> Result<bool, MLSError> {
        let mut lookback = load_witness_lookback_tx(tx, cid, generation)?;
        let selected = lookback.should_witness(local_did, cid, seq, sender_did)?;
        lookback.record_entry(seq, sender_did);
        save_witness_lookback_tx(tx, cid, generation, &lookback, now_ms)?;
        if let Some(state) = load_era_state_tx(tx, cid, generation)? {
            record_known_writer_tx(tx, cid, generation, state.era_id, sender_did, now_ms)?;
        }
        Ok(selected)
    }

    /// Check committer advisory threshold (`30d` or `4,096 epochs`) for setting explicit
    /// `eraRoll: true` on a new `channel` Commit authored by this device (`Spec §7.1`).
    pub(crate) fn committer_advisory_era_roll_read(
        tx: &SqlReadTx<'_>,
        cid: &str,
        generation: u64,
        current_epoch: u64,
        local_now_ms: i64,
    ) -> Result<bool, MLSError> {
        let Some(state) = load_era_state_read(tx, cid, generation)? else {
            return Ok(false);
        };
        Ok(should_committer_request_era_roll(
            state.era_state(),
            current_epoch,
            state.opened_local_ms,
            local_now_ms.max(0) as u64,
        ))
    }

    struct ClientTransportSigner<'a> {
        signer: &'a SignatureKeyPair,
        pk: [u8; 32],
    }

    impl<'a> ClientTransportSigner<'a> {
        fn new(signer: &'a SignatureKeyPair) -> Result<Self, MLSError> {
            let pk: [u8; 32] = signer.public().try_into().map_err(|_| {
                MLSError::Cryptography("enrolled signer public key is not 32 bytes".into())
            })?;
            Ok(Self { signer, pk })
        }
    }

    impl labyrinth::sign::TransportSigner for ClientTransportSigner<'_> {
        fn transport_public_key(&self) -> [u8; 32] {
            self.pk
        }

        fn sign_transport(&self, message: &[u8]) -> [u8; 64] {
            self.signer
                .sign(message)
                .expect("Ed25519 signing cannot fail")
                .try_into()
                .expect("Ed25519 signature is 64 bytes")
        }
    }

    fn derive_https_endpoint_from_did_web(did: &str) -> Option<String> {
        let bare = did.split('#').next().unwrap_or(did);
        let rest = bare.strip_prefix("did:web:")?;
        if rest.is_empty() || rest.contains('/') {
            return None;
        }
        let decoded = rest.replace("%3A", ":").replace("%3a", ":");
        Some(format!("https://{decoded}"))
    }

    fn parse_archived_receipt_from_payload(
        payload: &QueuedLabyrinthArchivePayload,
        expected_generation: u64,
    ) -> Result<([u8; 32], Vec<u8>, labyrinth::message::ArchivedReceipt), MLSError> {
        let nonce_b64 = payload.frame_nonce_b64.as_deref().ok_or_else(|| {
            MLSError::Cryptography("channel archive item missing frame_nonce".into())
        })?;
        let nonce_bytes = STANDARD
            .decode(nonce_b64)
            .map_err(|e| MLSError::Cryptography(format!("invalid frame_nonce b64: {e}")))?;
        let frame_nonce: [u8; 32] = nonce_bytes
            .try_into()
            .map_err(|_| MLSError::Cryptography("frame_nonce must be 32 bytes".into()))?;
        let receipt_raw = payload.sequencer_receipt_json.as_deref().ok_or_else(|| {
            MLSError::Cryptography("channel archive item missing sequencer_receipt".into())
        })?;
        let mut stored: crate::client::chat_wire::StoredArchivedReceipt =
            serde_json::from_str(receipt_raw).map_err(|e| {
                MLSError::Cryptography(format!("invalid StoredArchivedReceipt JSON: {e}"))
            })?;
        if stored.original_sender_attestation.is_none() {
            if let Some(osa_raw) = payload.original_sender_attestation_json.as_deref() {
                stored.original_sender_attestation = serde_json::from_str(osa_raw).ok();
            }
        }
        let mut archived = stored.to_labyrinth_archived()?;
        if archived.generation != expected_generation {
            return Err(MLSError::Cryptography(format!(
                "channel archive receipt generation {} != expected {expected_generation}",
                archived.generation
            )));
        }
        // Ensure `frame_bytes` matches the exact committed Labyrinth frame JSON.
        let frame_bytes = payload.labyrinth_frame_json.as_bytes().to_vec();
        archived.generation = expected_generation;
        Ok((frame_nonce, frame_bytes, archived))
    }

    impl CatbirdMlsClient {
        /// Configure test/calibration fault injection for per-era shard read capabilities.
        pub fn set_channel_era_shard_fault_config(&self, config: ChannelEraShardFaultConfig) {
            if let Ok(mut guard) = self.channel_era_shard_fault.lock() {
                *guard = config;
            }
        }

        pub fn channel_era_shard_fault_config(&self) -> ChannelEraShardFaultConfig {
            self.channel_era_shard_fault
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default()
        }

        pub(crate) fn is_reuse_pre_kick_read_cap_fault_active(&self) -> bool {
            self.channel_era_shard_fault_config()
                .reuse_pre_kick_space_read_cap_on_post_kick_era_shard
                || crate::planted::is_planted_bug_active(
                    crate::planted::PlantedBug::ReusePreKickSpaceReadCapOnPostKickEraShard,
                )
        }

        /// Return the current Partridge v2 archive era state for a `channel` conversation.
        pub fn get_channel_era_state(
            &self,
            conversation_id: &str,
        ) -> Result<ChannelEraStateDto, MLSError> {
            let cid = conversation_id.trim();
            self.db.read_tx(|tx| {
                let convo = tx
                    .get_conversation(cid)?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                let gen = convo.generation.max(0) as u64;
                let state =
                    load_era_state_read(tx, cid, gen)?.unwrap_or(PersistedChannelEraState {
                        era_id: 0,
                        opening_epoch: 0,
                        opened_local_ms: None,
                        history_visibility: tx
                            .get_account_meta(&channel_visibility_meta_key(cid))?
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or(ChannelHistoryVisibilityDto::Shared),
                        era_archive_unavailable: false,
                    });
                let keyring = load_keyring_read(tx, cid, gen)?;
                Ok(ChannelEraStateDto {
                    conversation_id: cid.to_owned(),
                    generation: gen,
                    era_id: state.era_id,
                    opening_epoch: state.opening_epoch,
                    history_visibility: state.history_visibility,
                    known_era_count: keyring.eras.len() as u32,
                    known_mode_a_epoch_count: keyring.mode_a_epochs.len() as u32,
                    era_archive_unavailable: state.era_archive_unavailable,
                })
            })
        }

        /// Persist the channel's `historyVisibility` (`shared` / `rollingDays` / `fromJoin`).
        pub fn set_channel_history_visibility(
            &self,
            conversation_id: &str,
            visibility: ChannelHistoryVisibilityDto,
        ) -> Result<ChannelEraStateDto, MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &channel_visibility_meta_key(cid),
                    &serde_json::to_string(&visibility)?,
                    now_ms,
                )?;
                if let Some(convo) = tx.get_conversation(cid)? {
                    let gen = convo.generation.max(0) as u64;
                    let mut state =
                        load_era_state_tx(tx, cid, gen)?.unwrap_or(PersistedChannelEraState {
                            era_id: 0,
                            opening_epoch: 0,
                            opened_local_ms: Some(now_ms.max(0) as u64),
                            history_visibility: visibility,
                            era_archive_unavailable: false,
                        });
                    state.history_visibility = visibility;
                    save_era_state_tx(tx, cid, gen, &state, now_ms)?;
                }
                Ok(())
            })?;
            match self.get_channel_era_state(cid) {
                Ok(dto) => Ok(dto),
                Err(MLSError::GroupNotFound { .. }) => Ok(ChannelEraStateDto {
                    conversation_id: cid.to_owned(),
                    generation: 0,
                    era_id: 0,
                    opening_epoch: 0,
                    history_visibility: visibility,
                    known_era_count: 0,
                    known_mode_a_epoch_count: 0,
                    era_archive_unavailable: false,
                }),
                Err(err) => Err(err),
            }
        }

        /// Return this device's persisted `EraReadSecret` for `(conversation_id, generation, era_id)`
        /// if present in the local SQLCipher `channelKeyring`.
        pub fn channel_era_read_secret(
            &self,
            conversation_id: &str,
            generation: u64,
            era_id: u64,
        ) -> Result<Option<EraReadSecret>, MLSError> {
            let cid = conversation_id.trim();
            self.db.read_tx(|tx| {
                let keyring = load_keyring_read(tx, cid, generation)?;
                keyring.era_read_secret(era_id)
            })
        }

        /// Derive the `EpochArchiveKey` for `(conversation_id, generation, era_id, epoch)` from
        /// the local SQLCipher `channelKeyring` under the channel's configured visibility mode.
        pub fn channel_era_epoch_archive_key(
            &self,
            conversation_id: &str,
            generation: u64,
            era_id: u64,
            epoch: u64,
        ) -> Result<EpochArchiveKey, MLSError> {
            let cid = conversation_id.trim();
            self.db.read_tx(|tx| {
                let state = load_era_state_read(tx, cid, generation)?;
                let mode = state
                    .map(|s| s.history_visibility.to_labyrinth().archive_mode())
                    .unwrap_or(ChannelArchiveMode::Shared);
                let keyring = load_keyring_read(tx, cid, generation)?;
                let (_, key) = keyring.epoch_archive_key(mode, Some(era_id), epoch)?;
                Ok(key)
            })
        }

        /// Return the deterministic `eraLink` ciphertext bytes persisted for `(generation, era_id)`,
        /// if this device published or persisted one on era opening.
        pub fn channel_persisted_era_link_ciphertext(
            &self,
            conversation_id: &str,
            generation: u64,
            era_id: u64,
        ) -> Result<Option<Vec<u8>>, MLSError> {
            let cid = conversation_id.trim();
            self.db.read_tx(|tx| {
                let keyring = load_keyring_read(tx, cid, generation)?;
                let Some(link) = keyring.era_links.get(&era_id) else {
                    return Ok(None);
                };
                let bytes = STANDARD
                    .decode(&link.ciphertext_b64)
                    .map_err(|e| MLSError::Cryptography(format!("decode eraLink b64: {e}")))?;
                Ok(Some(bytes))
            })
        }

        /// Read the configured `historyVisibility` for a channel.
        pub fn get_channel_history_visibility(
            &self,
            conversation_id: &str,
        ) -> Result<ChannelHistoryVisibilityDto, MLSError> {
            let cid = conversation_id.trim();
            self.db.read_tx(|tx| {
                if let Some(convo) = tx.get_conversation(cid)? {
                    let gen = convo.generation.max(0) as u64;
                    if let Some(state) = load_era_state_read(tx, cid, gen)? {
                        return Ok(state.history_visibility);
                    }
                }
                Ok(tx
                    .get_account_meta(&channel_visibility_meta_key(cid))?
                    .and_then(|raw| serde_json::from_str(&raw).ok())
                    .unwrap_or(ChannelHistoryVisibilityDto::Shared))
            })
        }

        /// Configure the standalone Archive Indexer DID (from `workspaceConfig.archiveIndexerDid`)
        /// and optional HTTPS endpoint override for a channel.
        pub fn set_channel_archive_indexer_config(
            &self,
            conversation_id: &str,
            archive_indexer_did: Option<String>,
            archive_indexer_endpoint: Option<String>,
        ) -> Result<(), MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            let cfg = ChannelArchiveIndexerConfig {
                archive_indexer_did: archive_indexer_did
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                archive_indexer_endpoint: archive_indexer_endpoint
                    .map(|s| s.trim().trim_end_matches('/').to_owned())
                    .filter(|s| !s.is_empty()),
            };
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &indexer_config_meta_key(cid),
                    &serde_json::to_string(&cfg)?,
                    now_ms,
                )
            })
        }

        /// Read the configured Archive Indexer target for a channel.
        pub fn get_channel_archive_indexer_config(
            &self,
            conversation_id: &str,
        ) -> Result<ChannelArchiveIndexerConfig, MLSError> {
            let cid = conversation_id.trim();
            self.db.read_tx(|tx| {
                Ok(tx
                    .get_account_meta(&indexer_config_meta_key(cid))?
                    .and_then(|raw| serde_json::from_str(&raw).ok())
                    .unwrap_or_default())
            })
        }

        /// Cache a writer DID's `#atproto_spaces` endpoint + host DID for per-era owner shard reads/writes.
        pub fn set_channel_writer_space_endpoint(
            &self,
            writer_did: &str,
            endpoint: &str,
            host_did: &str,
        ) -> Result<(), MLSError> {
            let now_ms = self.hooks.now_ms();
            let entry = PersistedWriterSpaceEndpoint {
                endpoint: endpoint.trim().trim_end_matches('/').to_owned(),
                host_did: host_did.trim().to_owned(),
            };
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &writer_space_endpoint_meta_key(writer_did.trim()),
                    &serde_json::to_string(&entry)?,
                    now_ms,
                )
            })
        }

        /// Record a writer DID as participating in `(conversation_id, generation, era_id)` for
        /// per-era owner shard discovery during scrollback fallback.
        pub fn record_channel_known_writer(
            &self,
            conversation_id: &str,
            generation: u64,
            era_id: u64,
            writer_did: &str,
        ) -> Result<(), MLSError> {
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                record_known_writer_tx(
                    tx,
                    conversation_id.trim(),
                    generation,
                    era_id,
                    writer_did.trim(),
                    now_ms,
                )
            })
        }

        /// List writer DIDs tracked for `(conversation_id, generation, era_id)`.
        pub fn list_channel_known_writers(
            &self,
            conversation_id: &str,
            generation: u64,
            era_id: u64,
        ) -> Result<Vec<String>, MLSError> {
            self.db.read_tx(|tx| {
                let mut set: BTreeSet<String> = tx
                    .get_account_meta(&known_writers_meta_key(
                        conversation_id.trim(),
                        generation,
                        era_id,
                    ))?
                    .and_then(|raw| serde_json::from_str(&raw).ok())
                    .unwrap_or_default();
                if let Some(convo) = tx.get_conversation(conversation_id.trim())? {
                    if let Ok(Some(roster)) =
                        self.load_cached_group_roster(tx, &convo.group_id, convo.epoch)
                    {
                        for did in roster.active_dids {
                            set.insert(did);
                        }
                    }
                }
                set.insert(self.normalized_did.clone());
                Ok(set.into_iter().collect())
            })
        }

        /// Cross-check the `0xFF01`-attested `chainKeyAtJoinEpoch` against an observed batch's
        /// `mekId` (`Spec §7.1`). On mismatch from a faulty fulfiller, marks the current era's
        /// archive unavailable until self-healed by an explicit `eraRoll: true` Commit.
        pub fn verify_channel_era_cross_check_mek_id(
            &self,
            conversation_id: &str,
            epoch: u64,
            observed_mek_id: &[u8; 12],
        ) -> Result<bool, MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                let convo = tx
                    .get_conversation(cid)?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                let gen = convo.generation.max(0) as u64;
                let mut state = load_era_state_tx(tx, cid, gen)?.ok_or_else(|| {
                    MLSError::InvalidState("channel era state missing for cross-check".into())
                })?;
                let keyring = load_keyring_tx(tx, cid, gen)?;
                let mode = state.history_visibility.to_labyrinth().archive_mode();
                let (_, key) = keyring.epoch_archive_key(mode, Some(state.era_id), epoch)?;
                let expected_mek_id = derive_channel_epoch_mek_id(&key, cid, gen, epoch)
                    .map_err(|e| MLSError::Cryptography(format!("derive mekId: {e}")))?;
                let matches = expected_mek_id.ct_eq(observed_mek_id).unwrap_u8() == 1;
                if !matches {
                    state.era_archive_unavailable = true;
                    save_era_state_tx(tx, cid, gen, &state, now_ms)?;
                }
                Ok(matches)
            })
        }

        /// Author an explicit signed `eraRoll: true` `self_update` Commit on a `channel`
        /// (`Spec §7.1`), advancing `eraId` by 1 across every member in lockstep and self-healing
        /// any `era_archive_unavailable` state.
        pub fn request_channel_era_roll(
            &self,
            conversation_id: &str,
        ) -> Result<ChannelEraStateDto, MLSError> {
            self.require_personal_session_for_mls_ops()?;
            let cid = conversation_id.trim();
            let committed = self.commit_channel_explicit_era_roll(cid)?;
            if !committed {
                return Err(MLSError::InvalidState(
                    "channel explicit eraRoll commit did not advance".into(),
                ));
            }
            self.get_channel_era_state(cid)
        }

        /// Fetch and cache (`<300s`, refreshed 30s before expiry) a sequencer-signed channel
        /// membership JWT from `GET /xrpc/blue.catbird.chat.getChannelArchiveToken` (`Spec §7.2`).
        pub fn get_channel_archive_token(
            &self,
            conversation_id: &str,
            generation: u64,
            archive_indexer_did: Option<&str>,
        ) -> Result<CachedChannelArchiveToken, MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            let configured = self.get_channel_archive_indexer_config(cid)?;
            let audience_did = archive_indexer_did
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or(configured.archive_indexer_did)
                .unwrap_or_default();
            let cache_key = archive_token_state_key(cid, generation, &audience_did);

            if let Some(cached) = self.db.read_tx(|tx| {
                let Some(raw) = tx.get_labyrinth_state(&cache_key)? else {
                    return Ok(None);
                };
                let parsed: CachedChannelArchiveToken = serde_json::from_slice(&raw)
                    .map_err(|e| MLSError::Internal(format!("decode cached archive token: {e}")))?;
                Ok(Some(parsed))
            })? {
                if cached
                    .expires_at_ms
                    .saturating_sub(CHANNEL_ARCHIVE_TOKEN_REFRESH_MARGIN_MS)
                    > now_ms
                {
                    return Ok(cached);
                }
            }

            let canonical_dev_id = self.live_device_id()?;
            let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
            let gen_str = generation.to_string();
            let mut params = vec![
                ("actorDeviceId", canonical_dev_id.as_str()),
                ("conversationId", cid),
                ("generation", gen_str.as_str()),
            ];
            if !audience_did.is_empty() {
                params.push(("archiveIndexerDid", audience_did.as_str()));
            }
            let resp = self.query_signed_chat_ds(
                GET_CHANNEL_ARCHIVE_TOKEN_NSID,
                &params,
                &canonical_dev_id,
                &signer,
            )?;
            let token = resp["token"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    MLSError::Cryptography("getChannelArchiveToken missing token".into())
                })?
                .to_owned();
            let sequencer_did = resp["sequencerDid"]
                .as_str()
                .ok_or_else(|| {
                    MLSError::Cryptography("getChannelArchiveToken missing sequencerDid".into())
                })?
                .to_owned();
            let kid = resp["kid"]
                .as_str()
                .ok_or_else(|| MLSError::Cryptography("getChannelArchiveToken missing kid".into()))?
                .to_owned();
            let audience = resp["audience"]
                .as_str()
                .unwrap_or(&audience_did)
                .to_owned();
            let expires_at_str = resp["expiresAt"].as_str().ok_or_else(|| {
                MLSError::Cryptography("getChannelArchiveToken missing expiresAt".into())
            })?;
            let parsed_exp_ms = chrono::DateTime::parse_from_rfc3339(expires_at_str)
                .map_err(|e| {
                    MLSError::Cryptography(format!("getChannelArchiveToken invalid expiresAt: {e}"))
                })?
                .timestamp_millis();
            // Cap cached lifetime strictly at 300s from now regardless of server claim.
            let max_exp_ms = now_ms.saturating_add(CHANNEL_ARCHIVE_TOKEN_MAX_TTL_SECS * 1_000);
            let expires_at_ms = parsed_exp_ms.min(max_exp_ms);
            let cached = CachedChannelArchiveToken {
                token,
                sequencer_did,
                kid,
                audience,
                expires_at_ms,
            };
            self.db.write_tx(|tx| {
                tx.put_labyrinth_state(&cache_key, &serde_json::to_vec(&cached)?, now_ms)
            })?;
            Ok(cached)
        }

        fn resolve_writer_space_endpoint(
            &self,
            writer_did: &str,
        ) -> Result<(String, String), MLSError> {
            if let Some(raw) = self
                .db
                .read_tx(|tx| tx.get_account_meta(&writer_space_endpoint_meta_key(writer_did)))?
            {
                if let Ok(parsed) = serde_json::from_str::<PersistedWriterSpaceEndpoint>(&raw) {
                    return Ok((parsed.endpoint, parsed.host_did));
                }
            }
            if writer_did == self.normalized_did {
                let ep = self.config.pds_endpoint.trim_end_matches('/').to_owned();
                let host_did = url::Url::parse(&ep)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| format!("did:web:{h}")))
                    .unwrap_or_else(|| self.normalized_did.clone());
                return Ok((ep, host_did));
            }
            let ep = self.config.pds_endpoint.trim_end_matches('/').to_owned();
            let host_did = url::Url::parse(&ep)
                .ok()
                .and_then(|u| u.host_str().map(|h| format!("did:web:{h}")))
                .unwrap_or_else(|| writer_did.to_owned());
            Ok((ep, host_did))
        }

        fn resolve_indexer_endpoint_and_did(
            &self,
            cid: &str,
        ) -> Result<Option<(String, String)>, MLSError> {
            let cfg = self.get_channel_archive_indexer_config(cid)?;
            let Some(did) = cfg.archive_indexer_did else {
                return Ok(None);
            };
            let endpoint = match cfg.archive_indexer_endpoint {
                Some(ep) => ep,
                None => derive_https_endpoint_from_did_web(&did).ok_or_else(|| {
                    MLSError::InvalidState(format!(
                        "cannot derive Archive Indexer endpoint for non-did:web `{did}`"
                    ))
                })?,
            };
            Ok(Some((did, endpoint)))
        }

        fn next_channel_batch_tid(&self, first_seq: u64) -> String {
            let rand_bytes = self.hooks.random_array::<8>();
            let suffix = hex::encode(&rand_bytes[..4]);
            format!("{first_seq:016x}-{suffix}")
        }

        /// Lazily register our Ed25519 read capability on our own per-era owner shard
        /// `at:space/{self_did}/blue.catbird.partridge.conversation/{cid}-{gen}-{era_id}`
        /// (`Spec §7.2`, zero member DIDs sent to PDS/sidecar).
        fn ensure_own_era_shard_capability_registered(
            &self,
            cid: &str,
            generation: u64,
            era_id: u64,
            keyring: &mut PersistedChannelKeyring,
        ) -> Result<bool, MLSError> {
            if keyring.registered_cap_eras.contains(&era_id) {
                return Ok(false);
            }
            let space_uri = channel_era_space_uri(&self.normalized_did, cid, generation, era_id);
            let effective_read_secret =
                if self.is_reuse_pre_kick_read_cap_fault_active() && era_id > 0 {
                    // PLANTED FAULT (`ReusePreKickSpaceReadCapOnPostKickEraShard`):
                    // mistakenly register era 0's pre-kick read capability on a post-kick era shard!
                    keyring
                        .era_read_secret(0)?
                        .or(keyring.era_read_secret(era_id)?)
                        .ok_or_else(|| {
                            MLSError::Cryptography(format!(
                                "missing eraReadSecret for era {era_id} capability registration"
                            ))
                        })?
                } else {
                    keyring.era_read_secret(era_id)?.ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "missing eraReadSecret for era {era_id} capability registration"
                        ))
                    })?
                };
            let cap_era_for_derivation =
                if self.is_reuse_pre_kick_read_cap_fault_active() && era_id > 0 {
                    0
                } else {
                    era_id
                };
            let (_, cap_pk) = derive_channel_era_read_capability(
                &effective_read_secret,
                cid,
                generation,
                cap_era_for_derivation,
            );
            let (own_ep, _) = self.resolve_writer_space_endpoint(&self.normalized_did)?;
            let body = serde_json::to_vec(&json!({
                "space": space_uri,
                "capPubkeyHex": hex::encode(cap_pk),
            }))?;
            let resp = self.transport.execute_http(PlatformHttpRequest {
                method: "POST".into(),
                url: format!("{own_ep}/xrpc/{REGISTER_CAPABILITY_NSID}"),
                headers: vec![crate::client::PlatformHttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                }],
                body: Some(body),
            })?;
            if !(200..300).contains(&resp.status) {
                return Err(MLSError::Transport {
                    status: Some(resp.status),
                    retryable: resp.status >= 500 || resp.status == 429,
                    message: format!(
                        "registerCapability failed with HTTP {} for {space_uri}",
                        resp.status
                    ),
                });
            }
            keyring.registered_cap_eras.insert(era_id);
            Ok(true)
        }

        /// Flush queued Partridge v2 channel messages (original sends + selected `k=2` witness
        /// copies) to our per-era owner Space shard(s) and, if configured, push-on-flush to the
        /// standalone Archive Indexer (`putChannelArchiveBatch`).
        ///
        /// - Single-epoch v6 batches (batches NEVER span epochs).
        /// - Writes **ZERO** `blue.catbird.partridge.mek` records.
        /// - Lazily registers the per-era Ed25519 read capability on first flush in an era.
        /// - Publishes deterministic `eraLink` on era opening for `SharedUnlimited` channels.
        /// - Coalesces `OwnerMailbox` `channelKeyring` writes (Mode B immediate, Mode A 15m / 32 epochs).
        pub fn flush_channel_archive_v2(
            &self,
            conversation_id: &str,
        ) -> Result<ChannelArchiveFlushReport, MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            let now_u64 = now_ms.max(0) as u64;
            let canonical_dev_id = self.live_device_id()?;
            let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
            let transport_signer = ClientTransportSigner::new(&signer)?;

            let (convo, state, mut keyring, queued_rows) = self.db.read_tx(|tx| {
                let convo = tx
                    .get_conversation(cid)?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                let gen = convo.generation.max(0) as u64;
                let state =
                    load_era_state_read(tx, cid, gen)?.unwrap_or(PersistedChannelEraState {
                        era_id: 0,
                        opening_epoch: 0,
                        opened_local_ms: Some(now_u64),
                        history_visibility: tx
                            .get_account_meta(&channel_visibility_meta_key(cid))?
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or(ChannelHistoryVisibilityDto::Shared),
                        era_archive_unavailable: false,
                    });
                let keyring = load_keyring_read(tx, cid, gen)?;
                let queued = tx.list_labyrinth_queue_after(cid, None, 256)?;
                Ok((convo, state, keyring, queued))
            })?;

            let generation = convo.generation.max(0) as u64;
            let visibility = state.history_visibility.to_labyrinth();
            let mode = visibility.archive_mode();

            // Group queued payloads strictly by `(era_id, epoch, is_witness)` so no batch ever
            // spans epochs or mixes original vs witness items!
            let mut grouped: BTreeMap<
                (u64, u64, bool),
                Vec<(String /* item_id */, labyrinth::message::SealedMessage)>,
            > = BTreeMap::new();
            let mut dequeued_ids: Vec<String> = Vec::new();

            for row in &queued_rows {
                let payload: QueuedLabyrinthArchivePayload =
                    serde_json::from_slice(&row.payload_bytes).map_err(|e| {
                        MLSError::Cryptography(format!("decode queued channel payload: {e}"))
                    })?;
                let (frame_nonce, frame_bytes, receipt) =
                    parse_archived_receipt_from_payload(&payload, generation)?;
                let epoch = receipt.signed.payload.epoch;
                let (era_id, epoch_key) = keyring.epoch_archive_key(mode, None, epoch)?;
                let is_witness = payload.sender_did != self.normalized_did;
                let sealed = seal_channel_message(
                    &epoch_key,
                    cid,
                    generation,
                    era_id,
                    epoch,
                    &self.normalized_did,
                    &payload.message_id,
                    payload.created_at_ms.max(0) as u64,
                    &frame_nonce,
                    &frame_bytes,
                    &receipt,
                    &transport_signer,
                )
                .map_err(|e| MLSError::Cryptography(format!("seal_channel_message: {e}")))?;
                grouped
                    .entry((era_id, epoch, is_witness))
                    .or_default()
                    .push((row.item_id.clone(), sealed));
            }

            let mut batches_written_to_shard = 0u32;
            let mut batches_pushed_to_indexer = 0u32;
            let mut items_archived = 0u32;
            let mut witness_items_archived = 0u32;
            let mut era_link_published = false;
            let mut capability_registered = false;

            let (own_ep, _) = self.resolve_writer_space_endpoint(&self.normalized_did)?;
            let indexer_target = self.resolve_indexer_endpoint_and_did(cid)?;
            let created_at = labyrinth::records::datetime_from_ms(now_u64);

            for ((era_id, epoch, is_witness), batch_items) in grouped {
                let (_, epoch_key) = keyring.epoch_archive_key(mode, Some(era_id), epoch)?;
                let mut builder = ChannelBatchBuilder::new(
                    cid, generation, era_id, epoch, &epoch_key,
                )
                .map_err(|e| MLSError::Cryptography(format!("ChannelBatchBuilder::new: {e}")))?;
                let mut sealed_for_indexer = Vec::with_capacity(batch_items.len());
                let mut item_ids = Vec::with_capacity(batch_items.len());
                for (item_id, sealed) in batch_items {
                    builder.push(sealed.clone()).map_err(|e| {
                        MLSError::Cryptography(format!("ChannelBatchBuilder::push: {e}"))
                    })?;
                    sealed_for_indexer.push(sealed);
                    item_ids.push(item_id);
                }
                let (batch_record, first_seq) =
                    builder.finish(created_at.clone()).map_err(|e| {
                        MLSError::Cryptography(format!("ChannelBatchBuilder::finish: {e}"))
                    })?;

                if self.ensure_own_era_shard_capability_registered(
                    cid,
                    generation,
                    era_id,
                    &mut keyring,
                )? {
                    capability_registered = true;
                }

                // Prepare optional deterministic eraLink for unlimited `shared` channels.
                let mut inline_era_link: Option<IndexedEraLinkWire> = None;
                let mut writes = vec![json!({
                    "$type": "com.atproto.repo.applyWrites#create",
                    "collection": labyrinth::records::nsid::BATCH,
                    "rkey": self.next_channel_batch_tid(first_seq),
                    "value": serde_json::to_value(&batch_record)?,
                })];
                if should_publish_era_link(visibility) {
                    if let Some(link) = keyring.era_links.get_mut(&era_id) {
                        let ct = STANDARD.decode(&link.ciphertext_b64).map_err(|e| {
                            MLSError::Internal(format!("decode cached eraLink b64: {e}"))
                        })?;
                        inline_era_link = Some(IndexedEraLinkWire {
                            era_id: link.era_id,
                            opening_epoch: link.opening_epoch,
                            ciphertext: ct.clone(),
                        });
                        if !link.published_to_shard {
                            let era_link_rec = labyrinth::records::EraLinkRecord::new(
                                cid,
                                generation,
                                link.era_id,
                                link.opening_epoch,
                                ct,
                                created_at.clone(),
                            )
                            .map_err(|e| MLSError::Cryptography(format!("EraLinkRecord: {e}")))?;
                            writes.push(json!({
                                "$type": "com.atproto.repo.applyWrites#create",
                                "collection": labyrinth::records::nsid::ERA_LINK,
                                "rkey": era_link_rec.rkey(),
                                "value": serde_json::to_value(&era_link_rec)?,
                            }));
                            link.published_to_shard = true;
                            era_link_published = true;
                        }
                    }
                }

                // Write single-epoch v6 batch (+ optional eraLink, ZERO MEK records!) to per-era owner shard.
                let space_uri =
                    channel_era_space_uri(&self.normalized_did, cid, generation, era_id);
                let apply_body = serde_json::to_vec(&json!({
                    "space": space_uri,
                    "repo": self.normalized_did,
                    "writes": writes,
                }))?;
                let shard_resp = self.transport.execute_http(PlatformHttpRequest {
                    method: "POST".into(),
                    url: format!("{own_ep}/xrpc/{APPLY_WRITES_SPACE_NSID}"),
                    headers: vec![crate::client::PlatformHttpHeader {
                        name: "content-type".into(),
                        value: "application/json".into(),
                    }],
                    body: Some(apply_body),
                })?;
                if !(200..300).contains(&shard_resp.status) {
                    return Err(MLSError::Transport {
                        status: Some(shard_resp.status),
                        retryable: shard_resp.status >= 500 || shard_resp.status == 429,
                        message: format!(
                            "per-era shard applyWrites failed with HTTP {} for {space_uri}",
                            shard_resp.status
                        ),
                    });
                }
                batches_written_to_shard = batches_written_to_shard.saturating_add(1);
                let count_u32 = item_ids.len() as u32;
                items_archived = items_archived.saturating_add(count_u32);
                if is_witness {
                    witness_items_archived = witness_items_archived.saturating_add(count_u32);
                }
                dequeued_ids.extend(item_ids);

                // Push-on-flush to standalone Archive Indexer (best-effort: shard is durable authority).
                if let Some((ref indexer_did, ref indexer_ep)) = indexer_target {
                    if let Ok(token) =
                        self.get_channel_archive_token(cid, generation, Some(indexer_did))
                    {
                        let put_body_val = build_put_channel_archive_batch_json(
                            cid,
                            generation,
                            era_id,
                            epoch,
                            first_seq,
                            &self.normalized_did,
                            &canonical_dev_id,
                            &transport_signer.pk,
                            is_witness,
                            &sealed_for_indexer,
                            inline_era_link.as_ref(),
                            |transcript| {
                                let sig = signer.sign(transcript).map_err(|e| {
                                    MLSError::Cryptography(format!("sign archive batch: {e:?}"))
                                })?;
                                sig.try_into().map_err(|_| {
                                    MLSError::Cryptography("writerSignature not 64 bytes".into())
                                })
                            },
                        )?;
                        let put_resp = self.transport.execute_http(PlatformHttpRequest {
                            method: "POST".into(),
                            url: format!("{indexer_ep}/xrpc/{PUT_CHANNEL_ARCHIVE_BATCH_NSID}"),
                            headers: vec![
                                crate::client::PlatformHttpHeader {
                                    name: "content-type".into(),
                                    value: "application/json".into(),
                                },
                                crate::client::PlatformHttpHeader {
                                    name: "authorization".into(),
                                    value: format!("Bearer {}", token.token),
                                },
                            ],
                            body: Some(serde_json::to_vec(&put_body_val)?),
                        });
                        if let Ok(r) = put_resp {
                            if (200..300).contains(&r.status) {
                                batches_pushed_to_indexer =
                                    batches_pushed_to_indexer.saturating_add(1);
                            }
                        }
                    }
                }
            }

            // Persist updated capability registration + eraLink publication + dequeue archived items.
            self.db.write_tx(|tx| {
                for id in &dequeued_ids {
                    tx.dequeue_conversation_item(cid, id)?;
                }
                save_keyring_tx(tx, cid, generation, &keyring, now_ms)?;
                Ok(())
            })?;

            // Coalesced `channelKeyring` flush to `OwnerMailbox` (non-fatal if mailbox not enabled).
            let keyring_entries_flushed = self
                .flush_channel_keyring_to_mailbox(cid, false)
                .unwrap_or(0);

            Ok(ChannelArchiveFlushReport {
                conversation_id: cid.to_owned(),
                generation,
                era_id: state.era_id,
                batches_written_to_shard,
                batches_pushed_to_indexer,
                items_archived,
                witness_items_archived,
                era_link_published,
                capability_registered,
                keyring_entries_flushed,
                mek_records_written: 0,
            })
        }

        /// Flush pending `channelKeyring` entries for `conversation_id` to `OwnerMailbox`
        /// via `LabyrinthSession::upsert_channel_keyring_entries`, honoring
        /// [`ChannelKeyringFlushBuffer`] (Mode B immediate; Mode A coalesced 15m / 32 epochs
        /// + sibling reconcile unless `force == true`).
        pub fn flush_channel_keyring_to_mailbox(
            &self,
            conversation_id: &str,
            force: bool,
        ) -> Result<u32, MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            let now_u64 = now_ms.max(0) as u64;
            let (generation, mut keyring) = self.db.read_tx(|tx| {
                let convo = tx
                    .get_conversation(cid)?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                let gen = convo.generation.max(0) as u64;
                let keyring = load_keyring_read(tx, cid, gen)?;
                Ok((gen, keyring))
            })?;
            let mut buf = keyring.to_flush_buffer()?;
            if buf.is_empty() || (!force && !buf.should_flush(now_u64)) {
                return Ok(0);
            }
            let flushed_count = self.native_archive_run(async {
                let deps = self.native_archive_session_deps()?;
                let mut session = deps
                    .enable()
                    .await
                    .map_err(|e| MLSError::Internal(format!("enable labyrinth session: {e}")))?;
                // Reconcile against any entries already flushed by a sibling device.
                if let Ok(Ok(remote)) = session.get_channel_keyring(cid, generation).await {
                    buf.reconcile_sibling_entries(&remote);
                }
                if buf.is_empty() {
                    return Ok::<u32, MLSError>(0u32);
                }
                let pending = buf.take_pending();
                let count = pending.len() as u32;
                session
                    .upsert_channel_keyring_entries(cid, generation, pending)
                    .await
                    .map_err(|e| MLSError::Internal(format!("upsert channelKeyring: {e}")))?
                    .map_err(|e| {
                        MLSError::Cryptography(format!("labyrinth channelKeyring: {e}"))
                    })?;
                Ok::<u32, MLSError>(count)
            })?;

            keyring.overwrite_flush_buffer(&buf, now_u64);
            self.db
                .write_tx(|tx| save_keyring_tx(tx, cid, generation, &keyring, now_ms))?;
            Ok(flushed_count)
        }

        /// Restore all `blue.catbird.partridge.channelKeyring` shards for `conversation_id` from
        /// this account's `OwnerMailbox` Space and merge them into the local SQLCipher keyring.
        pub fn restore_channel_keyring_from_mailbox(
            &self,
            conversation_id: &str,
        ) -> Result<u32, MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            let now_u64 = now_ms.max(0) as u64;
            let (generation, mut keyring) = self.db.read_tx(|tx| {
                let convo = tx
                    .get_conversation(cid)?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                let gen = convo.generation.max(0) as u64;
                let keyring = load_keyring_read(tx, cid, gen)?;
                Ok((gen, keyring))
            })?;

            let remote_entries = self.native_archive_run(async {
                let deps = self.native_archive_session_deps()?;
                let mut session = deps
                    .enable()
                    .await
                    .map_err(|e| MLSError::Internal(format!("enable labyrinth session: {e}")))?;
                session
                    .get_channel_keyring(cid, generation)
                    .await
                    .map_err(|e| MLSError::Internal(format!("get channelKeyring: {e}")))?
                    .map_err(|e| MLSError::Cryptography(format!("labyrinth channelKeyring: {e}")))
            })?;

            let merged =
                keyring.merge_from_mailbox_entries(generation, &remote_entries, now_u64)?;
            let mut buf = keyring.to_flush_buffer()?;
            buf.reconcile_sibling_entries(&remote_entries);
            keyring.overwrite_flush_buffer(&buf, now_u64);
            self.db
                .write_tx(|tx| save_keyring_tx(tx, cid, generation, &keyring, now_ms))?;
            Ok(merged)
        }

        /// Mint a Space read-capability proof and read `blue.catbird.partridge.batch` and
        /// `blue.catbird.partridge.eraLink` records from a writer's per-era owner shard
        /// `at:space/{writer_did}/blue.catbird.partridge.conversation/{cid}-{gen}-{era_id}`.
        #[allow(clippy::type_complexity)]
        pub fn read_channel_era_owner_shard(
            &self,
            writer_did: &str,
            conversation_id: &str,
            generation: u64,
            era_id: u64,
            override_read_secret: Option<&EraReadSecret>,
            override_cap_era_id: Option<u64>,
        ) -> Result<
            (
                Vec<labyrinth::message::SealedMessage>,
                Vec<ParsedIndexedEraLink>,
            ),
            MLSError,
        > {
            let cid = conversation_id.trim();
            let space_uri = channel_era_space_uri(writer_did, cid, generation, era_id);
            let (endpoint, host_did) = self.resolve_writer_space_endpoint(writer_did)?;
            let read_secret = match override_read_secret {
                Some(rs) => rs.clone(),
                None => self
                    .db
                    .read_tx(|tx| {
                        let keyring = load_keyring_read(tx, cid, generation)?;
                        keyring.era_read_secret(era_id)
                    })?
                    .ok_or_else(|| MLSError::NotAuthorized {
                        reason: format!(
                            "missing eraReadSecret for channel {cid} gen {generation} era {era_id}"
                        ),
                    })?,
            };
            let cap_era = override_cap_era_id.unwrap_or(era_id);
            let (sk_seed, _) =
                derive_channel_era_read_capability(&read_secret, cid, generation, cap_era);
            let sk_seed = Zeroizing::new(sk_seed);
            let now_secs = self.hooks.now_secs();
            let cred_key_bytes = Zeroizing::new(self.hooks.random_array::<32>());
            let cred_sk = p256_spaces::SecretKey::from_slice(&*cred_key_bytes)
                .or_else(|_| p256_spaces::SecretKey::from_slice(&[7u8; 32]))
                .map_err(|e| MLSError::Internal(format!("ephemeral P-256 key: {e}")))?;
            let cred_kid = atproto_spaces::kem::encode_p256_did_key(&cred_sk.public_key());
            let claims = atproto_spaces::capability::SpaceReadCapClaims {
                iss: self.normalized_did.clone(),
                aud: host_did,
                sub: space_uri.clone(),
                jti: self.hooks.uuid_v4().to_string(),
                iat: now_secs as i64,
                exp: (now_secs
                    + atproto_spaces::capability::SPACE_READ_CAP_MAX_LIFETIME_SECS as u64)
                    as i64,
            };
            let cap_jwt = atproto_spaces::capability::mint_space_read_cap_jwt(&sk_seed, &claims)
                .map_err(|e| MLSError::Cryptography(format!("mint era read cap JWT: {e}")))?;
            let auth_body = serde_json::to_vec(&json!({
                "space": space_uri,
                "credentialKey": cred_kid,
                "capabilityProof": cap_jwt,
            }))?;
            let auth_resp = self.transport.execute_http(PlatformHttpRequest {
                method: "POST".into(),
                url: format!("{endpoint}/xrpc/{AUTHORIZE_SPACE_SYNC_NSID}"),
                headers: vec![crate::client::PlatformHttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                }],
                body: Some(auth_body),
            })?;
            if auth_resp.status == 403 || auth_resp.status == 401 {
                return Err(MLSError::NotAuthorized {
                    reason: format!(
                        "per-era shard authorizeSpaceSync denied (HTTP {}) for {space_uri}",
                        auth_resp.status
                    ),
                });
            }
            if !(200..300).contains(&auth_resp.status) {
                return Err(MLSError::Transport {
                    status: Some(auth_resp.status),
                    retryable: auth_resp.status >= 500 || auth_resp.status == 429,
                    message: format!(
                        "per-era shard authorizeSpaceSync HTTP {} for {space_uri}",
                        auth_resp.status
                    ),
                });
            }
            let auth_json: Value = serde_json::from_slice(&auth_resp.body)?;
            let cred_jwt = auth_json["credential"].as_str().ok_or_else(|| {
                MLSError::Cryptography("authorizeSpaceSync missing credential".into())
            })?;

            // List batches in this writer's per-era shard.
            let encoded_space =
                url::form_urlencoded::byte_serialize(space_uri.as_bytes()).collect::<String>();
            let encoded_repo =
                url::form_urlencoded::byte_serialize(writer_did.as_bytes()).collect::<String>();
            let list_url = format!(
                "{endpoint}/xrpc/{LIST_RECORDS_SPACE_NSID}?space={encoded_space}&repo={encoded_repo}&collection={}&limit=100",
                labyrinth::records::nsid::BATCH
            );
            let list_resp = self.transport.execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: list_url,
                headers: vec![crate::client::PlatformHttpHeader {
                    name: "authorization".into(),
                    value: format!("Bearer {cred_jwt}"),
                }],
                body: None,
            })?;
            if !(200..300).contains(&list_resp.status) {
                return Err(MLSError::Transport {
                    status: Some(list_resp.status),
                    retryable: list_resp.status >= 500 || list_resp.status == 429,
                    message: format!(
                        "per-era shard listRecords(batch) HTTP {} for {space_uri}",
                        list_resp.status
                    ),
                });
            }
            let list_json: Value = serde_json::from_slice(&list_resp.body)?;
            let mut sealed_items = Vec::new();
            if let Some(records) = list_json["records"].as_array() {
                for rec in records {
                    let val = &rec["value"];
                    if let Ok(batch) =
                        serde_json::from_value::<labyrinth::records::Batch>(val.clone())
                    {
                        if let Ok(msgs) = batch.to_messages() {
                            sealed_items.extend(msgs);
                        }
                    }
                }
            }

            // Also list deterministic eraLink records in this per-era shard.
            let link_url = format!(
                "{endpoint}/xrpc/{LIST_RECORDS_SPACE_NSID}?space={encoded_space}&repo={encoded_repo}&collection={}&limit=100",
                labyrinth::records::nsid::ERA_LINK
            );
            let mut era_links = Vec::new();
            if let Ok(link_resp) = self.transport.execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: link_url,
                headers: vec![crate::client::PlatformHttpHeader {
                    name: "authorization".into(),
                    value: format!("Bearer {cred_jwt}"),
                }],
                body: None,
            }) {
                if (200..300).contains(&link_resp.status) {
                    if let Ok(link_json) = serde_json::from_slice::<Value>(&link_resp.body) {
                        if let Some(records) = link_json["records"].as_array() {
                            for rec in records {
                                if let Ok(link_rec) =
                                    serde_json::from_value::<labyrinth::records::EraLinkRecord>(
                                        rec["value"].clone(),
                                    )
                                {
                                    era_links.push(ParsedIndexedEraLink {
                                        generation: link_rec.generation,
                                        era_id: link_rec.era_id,
                                        opening_epoch: link_rec.opening_epoch,
                                        ciphertext: link_rec.ciphertext.0,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            Ok((sealed_items, era_links))
        }

        /// 1-request channel scrollback via `blue.catbird.partridge.getChannelArchivePage` with
        /// full local cryptographic verification (`AEAD` + `I13` ES256 + `originalSenderAttestation`
        /// Ed25519 + `D-1` device keys — `O11`/`O12`), deterministic `eraLink` walking, witness
        /// failover per `seq`, and transparent fallback to per-era owner Space shards on any `seq`
        /// gap, tampered item, or Indexer outage (`Spec §7.2`, Task W3-3).
        pub fn fetch_channel_scrollback_page(
            &self,
            conversation_id: &str,
            before_seq: Option<u64>,
            after_seq: Option<u64>,
            era_id_filter: Option<u64>,
            limit: Option<u32>,
        ) -> Result<ChannelScrollbackPage, MLSError> {
            let cid = conversation_id.trim();
            let now_ms = self.hooks.now_ms();
            let now_u64 = now_ms.max(0) as u64;
            let opened_at = labyrinth::records::datetime_from_ms(now_u64);
            let clamped_limit = limit
                .unwrap_or(CHANNEL_ARCHIVE_DEFAULT_PAGE_LIMIT)
                .clamp(1, CHANNEL_ARCHIVE_MAX_PAGE_LIMIT);

            let (convo, state, mut keyring) = self.db.read_tx(|tx| {
                let convo = tx
                    .get_conversation(cid)?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                let gen = convo.generation.max(0) as u64;
                let state =
                    load_era_state_read(tx, cid, gen)?.unwrap_or(PersistedChannelEraState {
                        era_id: 0,
                        opening_epoch: 0,
                        opened_local_ms: Some(now_u64),
                        history_visibility: tx
                            .get_account_meta(&channel_visibility_meta_key(cid))?
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or(ChannelHistoryVisibilityDto::Shared),
                        era_archive_unavailable: false,
                    });
                let keyring = load_keyring_read(tx, cid, gen)?;
                Ok((convo, state, keyring))
            })?;
            let generation = convo.generation.max(0) as u64;
            let sequencer_did = convo.sequencer_did.clone();
            let mode = state.history_visibility.to_labyrinth().archive_mode();

            // Key resolver caches for this scrollback pass (no network inside SQLite tx!).
            let mut receipt_key_cache: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
            let mut d1_key_cache: BTreeMap<String, Vec<AuthorizedPeerDeviceKey>> = BTreeMap::new();

            let mut resolve_receipt_key = |seq_did: &str, kid: &str| -> Result<Vec<u8>, MLSError> {
                let key = (seq_did.to_owned(), kid.to_owned());
                if let Some(found) = receipt_key_cache.get(&key) {
                    return Ok(found.clone());
                }
                let sec1 = self.resolve_sequencer_receipt_key_sec1(seq_did, kid)?;
                receipt_key_cache.insert(key, sec1.clone());
                Ok(sec1)
            };

            let mut verify_d1_key = |did: &str,
                                     device_id: Option<&str>,
                                     pubkey: &[u8; 32],
                                     issued_at_ms: i64|
             -> Result<(), MLSError> {
                let keys = if let Some(cached) = d1_key_cache.get(did) {
                    cached
                } else {
                    let fetched = self.fetch_or_cached_pds_device_keys_for_archive(did)?;
                    d1_key_cache.insert(did.to_owned(), fetched);
                    d1_key_cache.get(did).expect("just inserted")
                };
                let active_match = keys.iter().any(|k| {
                    k.did == did
                        && device_id.is_none_or(|d| k.device_id == d)
                        && k.signature_public_key.as_slice() == pubkey.as_slice()
                });
                if active_match {
                    return Ok(());
                }
                let retired = self.retired_device_keys([did])?;
                let retired_match = if let Some(dev) = device_id {
                    retired.holds_leaf_before_or_unbounded(did, dev, pubkey, issued_at_ms)
                } else {
                    retired.holds_key_for_did(did, pubkey)
                };
                if retired_match {
                    return Ok(());
                }
                Err(MLSError::Cryptography(format!(
                    "O12: D-1 device key rejected for {did}#{:?}",
                    device_id
                )))
            };

            let mut verified_by_seq: BTreeMap<u64, VerifiedChannelArchiveMessage> = BTreeMap::new();
            let mut rejected_item_count = 0u32;
            let mut recovered_era_links = 0u32;
            let mut witness_recovered_count = 0u32;
            let mut fallback_reason: Option<String> = None;
            let mut indexer_succeeded = false;
            let mut next_before_seq = None;
            let mut next_after_seq = None;
            let mut has_more = false;
            let mut need_shard_fallback = false;
            let mut missing_seqs_from_indexer: BTreeSet<u64> = BTreeSet::new();

            // Phase 1: 1-request `getChannelArchivePage` from Archive Indexer (if configured).
            if let Some((indexer_did, indexer_ep)) = self.resolve_indexer_endpoint_and_did(cid)? {
                match self.get_channel_archive_token(cid, generation, Some(&indexer_did)) {
                    Ok(token) => {
                        let query = build_get_channel_archive_page_query(
                            cid,
                            generation,
                            before_seq,
                            after_seq,
                            era_id_filter,
                            Some(clamped_limit),
                        );
                        let resp_res = self.transport.execute_http(PlatformHttpRequest {
                            method: "GET".into(),
                            url: format!(
                                "{indexer_ep}/xrpc/{GET_CHANNEL_ARCHIVE_PAGE_NSID}?{query}"
                            ),
                            headers: vec![crate::client::PlatformHttpHeader {
                                name: "authorization".into(),
                                value: format!("Bearer {}", token.token),
                            }],
                            body: None,
                        });
                        match resp_res {
                            Ok(resp) if (200..300).contains(&resp.status) => {
                                match parse_get_channel_archive_page_response(&resp.body) {
                                    Ok(page) => {
                                        indexer_succeeded = true;
                                        next_before_seq = page.next_before_seq;
                                        next_after_seq = page.next_after_seq;
                                        has_more = page.has_more;
                                        rejected_item_count = rejected_item_count
                                            .saturating_add(page.malformed_entry_count);
                                        if page.malformed_entry_count > 0 {
                                            need_shard_fallback = true;
                                            fallback_reason = Some(format!(
                                                "malformed {} indexed entries",
                                                page.malformed_entry_count
                                            ));
                                        }

                                        // Walk any returned deterministic `eraLinks` BEFORE decrypting items!
                                        if !page.era_links.is_empty() {
                                            let link_map: BTreeMap<(u64, u64), Vec<u8>> = page
                                                .era_links
                                                .iter()
                                                .map(|l| {
                                                    ((l.generation, l.era_id), l.ciphertext.clone())
                                                })
                                                .collect();
                                            if let Ok(n) = keyring.walk_and_ingest_era_links(
                                                cid, generation, &link_map, &opened_at, now_u64,
                                            ) {
                                                recovered_era_links =
                                                    recovered_era_links.saturating_add(n);
                                            }
                                        }

                                        let mut observed_candidate_seqs = BTreeSet::new();
                                        for entry in &page.entries {
                                            if let Some(s) = entry.item.seq.or_else(|| {
                                                entry
                                                    .item
                                                    .sequencer_receipt
                                                    .as_ref()
                                                    .map(|r| r.signed.payload.seq)
                                            }) {
                                                observed_candidate_seqs.insert(s);
                                            }
                                            if entry.conversation_id != cid
                                                || entry.generation != generation
                                            {
                                                rejected_item_count =
                                                    rejected_item_count.saturating_add(1);
                                                need_shard_fallback = true;
                                                continue;
                                            }
                                            let key_res = keyring.epoch_archive_key(
                                                mode,
                                                Some(entry.era_id),
                                                entry.epoch,
                                            );
                                            let Ok((_, epoch_key)) = key_res else {
                                                rejected_item_count =
                                                    rejected_item_count.saturating_add(1);
                                                continue;
                                            };
                                            // Verify batch-level writerSignature only for 1-item batches
                                            // here (multi-item batches share batchSha256 across items).
                                            let batch_meta = match (
                                                entry.batch_sha256,
                                                entry.writer_signature,
                                            ) {
                                                (Some(sha), Some(sig)) => {
                                                    Some((entry.first_seq, sha, sig))
                                                }
                                                _ => None,
                                            };
                                            match verify_and_open_channel_archive_item(
                                                cid,
                                                generation,
                                                &sequencer_did,
                                                entry.era_id,
                                                entry.epoch,
                                                &entry.writer_did,
                                                Some(&entry.writer_device_id),
                                                entry.is_witness,
                                                batch_meta,
                                                &entry.item,
                                                &epoch_key,
                                                &mut resolve_receipt_key,
                                                &mut verify_d1_key,
                                            ) {
                                                Ok(verified) => {
                                                    let replace =
                                                        match verified_by_seq.get(&verified.seq) {
                                                            None => true,
                                                            Some(existing) => {
                                                                existing.is_witness
                                                                    && !verified.is_witness
                                                            }
                                                        };
                                                    if replace {
                                                        verified_by_seq
                                                            .insert(verified.seq, verified);
                                                    }
                                                }
                                                Err(_) => {
                                                    rejected_item_count =
                                                        rejected_item_count.saturating_add(1);
                                                    need_shard_fallback = true;
                                                    if fallback_reason.is_none() {
                                                        fallback_reason = Some(
                                                            "tampered or unverified indexed archive item"
                                                                .into(),
                                                        );
                                                    }
                                                }
                                            }
                                        }

                                        // Any seq returned by Indexer where ALL copies failed verification
                                        // OR any contiguous seq gap triggers transparent per-era shard fallback!
                                        for s in &observed_candidate_seqs {
                                            if !verified_by_seq.contains_key(s) {
                                                missing_seqs_from_indexer.insert(*s);
                                            }
                                        }
                                        let verified_seqs: BTreeSet<u64> =
                                            verified_by_seq.keys().copied().collect();
                                        // Account for exact MLS Commit seqs between consecutive epoch transitions
                                        // (`s2 - s1 - 1 == ep2 - ep1` proves every intermediate seq is a Commit,
                                        // leaving zero room for a dropped application message) PLUS any locally
                                        // recorded control-entry markers in SQLCipher.
                                        let mut known_control_seqs: BTreeSet<u64> = self
                                            .load_known_channel_control_seqs(cid)
                                            .unwrap_or_default();
                                        let ordered_items: Vec<(u64, u64)> = verified_by_seq
                                            .values()
                                            .map(|m| (m.seq, m.epoch))
                                            .collect();
                                        for win in ordered_items.windows(2) {
                                            let (s1, ep1) = win[0];
                                            let (s2, ep2) = win[1];
                                            let seq_gap = s2.saturating_sub(s1).saturating_sub(1);
                                            let ep_delta = ep2.saturating_sub(ep1);
                                            if seq_gap > 0 && seq_gap == ep_delta {
                                                for ctrl_seq in (s1 + 1)..s2 {
                                                    known_control_seqs.insert(ctrl_seq);
                                                }
                                            }
                                        }
                                        let gaps = detect_scrollback_seq_gaps(
                                            &verified_seqs,
                                            &known_control_seqs,
                                            before_seq,
                                            after_seq,
                                        );
                                        if !gaps.is_empty() {
                                            for g in gaps {
                                                missing_seqs_from_indexer.insert(g);
                                            }
                                            need_shard_fallback = true;
                                            if fallback_reason.is_none() {
                                                fallback_reason = Some(
                                                    "seq gap detected in Archive Indexer page"
                                                        .into(),
                                                );
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        need_shard_fallback = true;
                                        fallback_reason = Some(format!(
                                            "Archive Indexer malformed response: {err}"
                                        ));
                                    }
                                }
                            }
                            Ok(resp) => {
                                need_shard_fallback = true;
                                fallback_reason = Some(format!(
                                    "Archive Indexer unavailable (HTTP {})",
                                    resp.status
                                ));
                            }
                            Err(err) => {
                                need_shard_fallback = true;
                                fallback_reason = Some(format!("Archive Indexer error: {err}"));
                            }
                        }
                    }
                    Err(err) => {
                        need_shard_fallback = true;
                        fallback_reason = Some(format!("getChannelArchiveToken failed: {err}"));
                    }
                }
            } else {
                need_shard_fallback = true;
                fallback_reason = Some("Archive Indexer not configured".into());
            }

            // Phase 2: Transparent per-era owner Space shard fallback (Indexer outage, seq gap,
            // tampered item, or Indexer unconfigured).
            if need_shard_fallback {
                let mut target_eras: Vec<u64> = if let Some(filter_era) = era_id_filter {
                    vec![filter_era]
                } else {
                    let mut eras: Vec<u64> = keyring.eras.keys().copied().collect();
                    if eras.is_empty() {
                        eras.push(state.era_id);
                    }
                    // Sort ascending so `.pop()` visits newest eras first (enabling eraLink walk backward).
                    eras.sort_unstable();
                    eras
                };

                let mut visited_eras: BTreeSet<u64> = BTreeSet::new();
                while let Some(era_id) = target_eras.pop() {
                    if !visited_eras.insert(era_id) {
                        continue;
                    }
                    let writers = self.list_channel_known_writers(cid, generation, era_id)?;
                    let mut collected_links: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
                    for writer_did in &writers {
                        let Ok((sealed_items, shard_links)) = self.read_channel_era_owner_shard(
                            writer_did, cid, generation, era_id, None, None,
                        ) else {
                            // Offline/unavailable original sender shard is expected — k=2 witness
                            // shards for this era will cover missing messages!
                            continue;
                        };
                        for link in shard_links {
                            collected_links.insert((link.generation, link.era_id), link.ciphertext);
                        }
                        for item in &sealed_items {
                            let Some(receipt) = item.sequencer_receipt.as_ref() else {
                                rejected_item_count = rejected_item_count.saturating_add(1);
                                continue;
                            };
                            let seq = receipt.signed.payload.seq;
                            if let Some(before) = before_seq {
                                if seq >= before {
                                    continue;
                                }
                            }
                            if let Some(after) = after_seq {
                                if seq <= after {
                                    continue;
                                }
                            }
                            let epoch = receipt.signed.payload.epoch;
                            let is_witness =
                                receipt.original_sender_attestation.sender_did != *writer_did;
                            // Skip if we already have a verified non-witness copy for this seq.
                            if verified_by_seq
                                .get(&seq)
                                .is_some_and(|existing| !existing.is_witness || is_witness)
                            {
                                continue;
                            }
                            let Ok((_, epoch_key)) =
                                keyring.epoch_archive_key(mode, Some(era_id), epoch)
                            else {
                                continue;
                            };
                            match verify_and_open_channel_archive_item(
                                cid,
                                generation,
                                &sequencer_did,
                                era_id,
                                epoch,
                                writer_did,
                                None,
                                is_witness,
                                None,
                                item,
                                &epoch_key,
                                &mut resolve_receipt_key,
                                &mut verify_d1_key,
                            ) {
                                Ok(verified) => {
                                    verified_by_seq.insert(verified.seq, verified);
                                }
                                Err(_) => {
                                    rejected_item_count = rejected_item_count.saturating_add(1);
                                }
                            }
                        }
                    }

                    // Walk any deterministic `eraLink`s discovered on shards to recover older eras!
                    if !collected_links.is_empty() && era_id_filter.is_none() {
                        let before_eras: BTreeSet<u64> = keyring.eras.keys().copied().collect();
                        if let Ok(n) = keyring.walk_and_ingest_era_links(
                            cid,
                            generation,
                            &collected_links,
                            &opened_at,
                            now_u64,
                        ) {
                            recovered_era_links = recovered_era_links.saturating_add(n);
                            for new_era in keyring.eras.keys() {
                                if !before_eras.contains(new_era) && !visited_eras.contains(new_era)
                                {
                                    target_eras.push(*new_era);
                                }
                            }
                        }
                    }
                }
            }

            // Persist any newly walked `eraLink` roots into SQLCipher!
            if recovered_era_links > 0 {
                self.db
                    .write_tx(|tx| save_keyring_tx(tx, cid, generation, &keyring, now_ms))?;
            }

            let mut messages: Vec<VerifiedChannelArchiveMessage> =
                verified_by_seq.into_values().collect();
            // Sort newest-first for backward scrollback (`before_seq` or default), oldest-first for `after_seq`.
            if after_seq.is_some() && before_seq.is_none() {
                messages.sort_by_key(|m| m.seq);
            } else {
                messages.sort_by_key(|m| std::cmp::Reverse(m.seq));
            }
            if messages.len() > clamped_limit as usize {
                messages.truncate(clamped_limit as usize);
                has_more = true;
            }
            for msg in &messages {
                if msg.is_witness {
                    witness_recovered_count = witness_recovered_count.saturating_add(1);
                }
            }
            if next_before_seq.is_none() {
                next_before_seq = messages.iter().map(|m| m.seq).min();
            }
            if next_after_seq.is_none() {
                next_after_seq = messages.iter().map(|m| m.seq).max();
            }

            let source = match (indexer_succeeded, need_shard_fallback) {
                (true, false) => ChannelScrollbackSource::ArchiveIndexer,
                (true, true) => ChannelScrollbackSource::IndexerWithShardFallback,
                (false, _) => ChannelScrollbackSource::PerEraOwnerShards,
            };

            Ok(ChannelScrollbackPage {
                conversation_id: cid.to_owned(),
                generation,
                messages,
                source,
                next_before_seq,
                next_after_seq,
                has_more,
                rejected_item_count,
                fallback_reason,
                recovered_era_links,
                witness_recovered_count,
            })
        }

        fn resolve_sequencer_receipt_key_sec1(
            &self,
            sequencer_did: &str,
            kid: &str,
        ) -> Result<Vec<u8>, MLSError> {
            let full_kid = if kid.starts_with('#') {
                format!("{sequencer_did}{kid}")
            } else {
                kid.to_owned()
            };
            let frag = full_kid
                .split_once('#')
                .map(|(_, f)| f)
                .unwrap_or("mls-receipt-1");
            let doc_bytes = super::super::did_resolution::resolve_did_document_strict(
                &self.db,
                self.transport.as_ref(),
                self.hooks.now_ms(),
                sequencer_did,
            )?
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "missing DID document for sequencer {sequencer_did}"
                ))
            })?;
            let doc: Value = serde_json::from_slice(&doc_bytes)?;
            let methods = doc["verificationMethod"].as_array().ok_or_else(|| {
                MLSError::Cryptography("DID doc missing verificationMethod".into())
            })?;
            for vm in methods {
                let id = vm["id"].as_str().unwrap_or_default();
                if id == full_kid || id == format!("#{frag}") {
                    if let Some(mb) = vm["publicKeyMultibase"].as_str() {
                        let (_, raw) = multibase::decode(mb).map_err(|e| {
                            MLSError::Cryptography(format!("decode receipt key multibase: {e}"))
                        })?;
                        // Strip 2-byte multicodec prefix `[0x80, 0x24]` (P-256 compressed pubkey)
                        if raw.len() == 35 && raw[0] == 0x80 && raw[1] == 0x24 {
                            return Ok(raw[2..].to_vec());
                        }
                        return Ok(raw);
                    }
                }
            }
            Err(MLSError::Cryptography(format!(
                "sequencer DID document {sequencer_did} missing receipt key {full_kid}"
            )))
        }

        fn load_known_channel_control_seqs(&self, cid: &str) -> Result<BTreeSet<u64>, MLSError> {
            self.db.read_tx(|tx| {
                let mut seqs = BTreeSet::new();
                // Read pending control markers queued during live sync.
                if let Ok(ops) = tx.list_pending_ops_by_kind("labyrinth_control_marker") {
                    for (_id, payload_json) in ops {
                        if let Ok(val) = serde_json::from_str::<Value>(&payload_json) {
                            if val["conversation_id"].as_str() == Some(cid)
                                || val["conversationId"].as_str() == Some(cid)
                            {
                                if let Some(s) = val["seq"].as_u64() {
                                    seqs.insert(s);
                                }
                            }
                        }
                    }
                }
                Ok(seqs)
            })
        }

        fn fetch_or_cached_pds_device_keys_for_archive(
            &self,
            did: &str,
        ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
            match self.authorized_pds_device_keys_for_admission(did, &[]) {
                Ok(keys) if !keys.is_empty() => Ok(keys),
                _ => self.fetch_and_cache_authorized_pds_device_keys(did),
            }
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "labyrinth"))]
pub(crate) use native::{
    apply_channel_commit_era_tx, build_channel_welcome_extensions_read,
    committer_advisory_era_roll_read, evaluate_and_record_channel_witness_tx,
    ingest_channel_welcome_archive_state_tx, init_channel_genesis_era_tx,
};

#[cfg(all(test, not(target_arch = "wasm32"), feature = "labyrinth"))]
mod unit_tests {
    use super::*;
    use crate::chat_v2::transcript::SignedMutationKind;
    use crate::client::chat_wire;
    use crate::metadata::ChannelHistoryPolicy;
    use crate::sim_hooks::SimClientHooks;
    use crate::storage::{MlsAccountDb, OpenMlsKvStorage, OpenMode, RusqliteKvBackend};
    use openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;

    fn create_test_group_and_db() -> (
        tempfile::TempDir,
        MlsAccountDb,
        MlsGroup,
        String,
        SignatureKeyPair,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let db =
            MlsAccountDb::open_native(tmp.path().join("unit.db"), &[0x42u8; 32], OpenMode::App)
                .unwrap();
        let cid = uuid::Uuid::new_v4().hyphenated().to_string();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let cred = BasicCredential::new(b"did:plc:aliceunit#dev1".to_vec());
        let cwk = CredentialWithKey {
            credential: cred.into(),
            signature_key: signer.public().into(),
        };
        let hooks = SimClientHooks::system_default();
        let group = db
            .write_tx(|tx| {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = hooks.openmls_provider(storage);
                let cfg = MlsGroupCreateConfig::builder()
                    .ciphersuite(crate::CLEAN_CHAT_CIPHERSUITE)
                    .use_ratchet_tree_extension(false)
                    .build();
                let group = MlsGroup::new(&provider, &signer, &cfg, cwk)
                    .map_err(|e| MLSError::Internal(format!("new group: {e:?}")))?;
                Ok(group)
            })
            .unwrap();
        (tmp, db, group, cid, signer)
    }

    #[test]
    fn unit_d2_o13_guard_forbids_ff03_on_sibling_welcome_and_from_join() {
        let (_tmp, db, group, cid, _signer) = create_test_group_and_db();
        let hooks = SimClientHooks::system_default();
        let now_ms = 1_766_880_000_000i64;

        // 1. Initialize Mode B Shared genesis era 0.
        db.write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = hooks.openmls_provider(storage);
            init_channel_genesis_era_tx(
                tx,
                &group,
                &provider,
                &cid,
                0,
                Some(ChannelHistoryPolicy::Shared),
                "did:plc:aliceunit",
                now_ms,
            )?;
            Ok(())
        })
        .unwrap();

        // 2. Fulfiller Welcome extensions:
        //    - `has_join_add == true, has_sibling_add_or_replace == false` -> emits BOTH 0xFF01 AND 0xFF03!
        //    - `has_join_add == false, has_sibling_add_or_replace == true` -> emits 0xFF01 ONLY, NEVER 0xFF03!
        let (att_join, ff03_join, att_sib, ff03_sib) = db
            .read_tx(|tx| {
                let (a1, f1) = build_channel_welcome_extensions_read(
                    tx,
                    &cid,
                    0,
                    0,
                    true,
                    false,
                    now_ms as u64,
                )?;
                let (a2, f2) = build_channel_welcome_extensions_read(
                    tx,
                    &cid,
                    0,
                    0,
                    false,
                    true,
                    now_ms as u64,
                )?;
                Ok((a1, f1, a2, f2))
            })
            .unwrap();
        assert!(att_join.is_some());
        assert!(att_join.as_ref().unwrap().chain_key_at_join_epoch.is_some());
        assert!(ff03_join.is_some(), "Shared joinAdd must emit 0xFF03");
        assert!(att_sib.is_some());
        assert!(
            ff03_sib.is_none(),
            "D-2/O13: sibling add/replace Welcome MUST NEVER emit 0xFF03"
        );

        // 3. Recipient D-2/O13 guard: injecting 0xFF03 into a sibling Welcome MUST fail closed!
        let injected_ff03 = ff03_join.clone().unwrap();
        let err = db
            .write_tx(|tx| {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = hooks.openmls_provider(storage);
                ingest_channel_welcome_archive_state_tx(
                    tx,
                    &group,
                    &provider,
                    &cid,
                    0,
                    1,
                    Some(ChannelHistoryPolicy::Shared),
                    false, // NOT joinAdd
                    true,  // sibling add/replace!
                    att_join.as_ref(),
                    Some(&injected_ff03),
                    "did:plc:aliceunit",
                    now_ms,
                )
            })
            .unwrap_err();
        assert!(
            err.to_string().contains("O13"),
            "expected D-2/O13 rejection, got: {err}"
        );

        // 4. Recipient FromJoin guard: injecting 0xFF03 on a FromJoin channel MUST fail closed!
        let err_from_join = db
            .write_tx(|tx| {
                let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
                let provider = hooks.openmls_provider(storage);
                ingest_channel_welcome_archive_state_tx(
                    tx,
                    &group,
                    &provider,
                    &cid,
                    0,
                    1,
                    Some(ChannelHistoryPolicy::FromJoin),
                    true,
                    false,
                    att_join.as_ref(),
                    Some(&injected_ff03),
                    "did:plc:bobunit",
                    now_ms,
                )
            })
            .unwrap_err();
        assert!(
            err_from_join.to_string().contains("0xFF03")
                || err_from_join.to_string().contains("fromJoin"),
            "expected FromJoin 0xFF03 rejection, got: {err_from_join}"
        );

        // 5. Verify 0xFF01 compact attestation roundtrip via `chat_wire`.
        let ext = chat_wire::recovery_attestation_extension_compact_with_channel_era(
            &cid,
            0,
            &[0xAAu8; 32],
            true,
            None,
            att_join.as_ref().map(|a| serde_json::to_value(a).unwrap()),
        )
        .unwrap();
        let Extension::Unknown(0xff01, unknown) = ext else {
            panic!("expected 0xFF01 unknown extension");
        };
        let parsed = chat_wire::attested_channel_era(&unknown.0, &cid, 0)
            .unwrap()
            .expect("channelEra present");
        assert_eq!(parsed, att_join.unwrap());
    }

    #[test]
    fn unit_extract_commit_era_factors_uses_zero_wall_clock_inputs() {
        let self_update = serde_json::json!({
            "signedAt": "2099-01-01T00:00:00.000Z",
            "eraRoll": false,
            "manifest": { "leafChanges": [], "participantChanges": [] }
        });
        let f0 =
            extract_commit_era_factors(SignedMutationKind::CommitTransition, &self_update, false);
        assert!(!f0.has_remove_participant && !f0.explicit_era_roll);

        let explicit = serde_json::json!({
            "signedAt": "1970-01-01T00:00:00.000Z",
            "eraRoll": true,
            "manifest": { "leafChanges": [], "participantChanges": [] }
        });
        let f1 = extract_commit_era_factors(SignedMutationKind::CommitTransition, &explicit, false);
        assert!(f1.explicit_era_roll);

        let leave = serde_json::json!({
            "manifest": { "leafChanges": [{ "$type": "blue.catbird.chat.defs#removeLeaf" }] }
        });
        let f2 =
            extract_commit_era_factors(SignedMutationKind::LeaveCommitFulfillment, &leave, false);
        assert!(f2.has_leave_fulfillment);

        let revoked_leaf = serde_json::json!({
            "manifest": { "leafChanges": [{ "$type": "blue.catbird.chat.defs#removeLeaf", "reason": "revoked" }] }
        });
        let f3 =
            extract_commit_era_factors(SignedMutationKind::CommitTransition, &revoked_leaf, true);
        assert!(f3.has_revoked_device_leaf_removal);
    }

    #[test]
    fn unit_voluntary_leave_helper_preserves_channel_and_clears_group_direct() {
        assert!(!should_clear_shard_records_on_voluntary_leave("channel"));
        assert!(!should_clear_shard_records_on_voluntary_leave("CHANNEL"));
        assert!(should_clear_shard_records_on_voluntary_leave("group"));
        assert!(should_clear_shard_records_on_voluntary_leave("direct"));
    }

    #[test]
    fn unit_ff02_leaf_refresh_marker_skips_channel_and_marks_group() {
        let (_tmp, db, _group, chan_cid, _signer) = create_test_group_and_db();
        let group_cid = uuid::Uuid::new_v4().hyphenated().to_string();
        let now_ms = 1_766_900_000_000i64;
        db.write_tx(|tx| {
            tx.upsert_conversation(&crate::storage::ConversationRow {
                conversation_id: chan_cid.clone(),
                group_id: vec![1u8; 32],
                generation: 0,
                epoch: 0,
                last_seq: 1,
                space_uri: None,
                sequencer_did: "did:web:ds.catbird.blue".into(),
                title: Some("Channel".into()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.put_account_meta(&format!("conversation_kind:{chan_cid}"), "channel", now_ms)?;
            tx.upsert_conversation(&crate::storage::ConversationRow {
                conversation_id: group_cid.clone(),
                group_id: vec![2u8; 32],
                generation: 0,
                epoch: 0,
                last_seq: 1,
                space_uri: None,
                sequencer_did: "did:web:ds.catbird.blue".into(),
                title: Some("Group".into()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.put_account_meta(&format!("conversation_kind:{group_cid}"), "group", now_ms)?;

            let marked =
                crate::client::partridge_leaf_ext::mark_active_conversations_for_leaf_refresh_tx(
                    tx, 7, now_ms,
                )?;
            assert_eq!(marked, 1, "only group should be marked for 0xFF02 refresh");
            assert!(
                tx.get_account_meta(
                    &crate::client::partridge_leaf_ext::partridge_leaf_refresh_needed_key(
                        &group_cid
                    )
                )?
                .is_some(),
                "Partridge v1 group MUST be marked for 0xFF02 leaf refresh"
            );
            assert!(
                tx.get_account_meta(
                    &crate::client::partridge_leaf_ext::partridge_leaf_refresh_needed_key(
                        &chan_cid
                    )
                )?
                .is_none(),
                "Partridge v2 channel MUST NOT be marked for 0xFF02 leaf refresh"
            );
            Ok(())
        })
        .unwrap();
    }
}
