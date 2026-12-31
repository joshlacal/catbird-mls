//! Workstream D §1a & §1b helpers:
//! - `0xFF02` MLS `LeafNode` `partridge_epoch_floor` extension builder, parser, and
//!   multi-leaf conflict detector;
//! - Stale `mailboxKeys` rollback defense computing
//!   `effective_floor = max(witness_epoch_floor, mls_tree_floor.epoch_floor, local_anchor.seq)`;
//! - Monotonic persistence helpers in SQLCipher `account_meta` (`partridge_genesis_id:{did}`,
//!   `partridge_leaf_ext_snapshot:{did}`, `partridge_leaf_refresh_needed:{cid}`,
//!   `partridge_witness_epoch_floor:{did}`);
//! - Restore-time verification of v6 MLS-transcript-bound `LoadedMessage.mls_binding`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use openmls::extensions::{Extension, ExtensionType, Extensions, UnknownExtension};
use openmls::group::{MlsGroup, MlsGroupCreateConfigBuilder};
use openmls::key_packages::KeyPackageBuilder;
use openmls::prelude::{
    Capabilities, CredentialType, LeafNode, LeafNodeParameters, ProtocolVersion,
};
use subtle::ConstantTimeEq as _;

use crate::error::MLSError;
use crate::orchestrator::credential_binding::credential_root_did;

pub use labyrinth_protocol::leaf_extension::{
    derive_partridge_epoch_pk_hash, derive_partridge_genesis_id, PartridgeEpochFloorExt,
    MAX_EPOCH_FLOOR, PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN, PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
    PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION,
};

/// `account_meta` key storing the deterministic 16-byte `partridge_genesis_id` (lowercase hex)
/// for `did`.
pub fn partridge_genesis_id_key(did: &str) -> String {
    format!("partridge_genesis_id:{did}")
}

/// `account_meta` key storing the latest canonical 58-byte `0xFF02` `PartridgeEpochFloorExt`
/// snapshot (lowercase hex) for `did`.
pub fn partridge_leaf_ext_snapshot_key(did: &str) -> String {
    format!("partridge_leaf_ext_snapshot:{did}")
}

/// `account_meta` key marking an active MLS conversation as needing a lightweight `self_update`
/// Commit to publish an updated `0xFF02` `partridge_epoch_floor` LeafNode extension.
/// Value stores the target decimal `epoch_floor`.
pub fn partridge_leaf_refresh_needed_key(conversation_id: &str) -> String {
    format!("partridge_leaf_refresh_needed:{conversation_id}")
}

/// `account_meta` key storing the highest chain-verified Partridge epoch floor reported by the
/// firehose witness for `did`.
pub fn partridge_witness_epoch_floor_key(did: &str) -> String {
    format!("partridge_witness_epoch_floor:{did}")
}

/// Encode a 16-byte `partridge_genesis_id` as 32 lowercase hex chars for `account_meta`.
pub fn encode_partridge_genesis_id(genesis_id: &[u8; 16]) -> String {
    hex::encode(genesis_id)
}

/// Decode a 16-byte `partridge_genesis_id` from `account_meta`.
pub fn decode_partridge_genesis_id(raw: &str) -> Option<[u8; 16]> {
    let bytes = hex::decode(raw.trim()).ok()?;
    bytes.try_into().ok()
}

/// Encode a [`PartridgeEpochFloorExt`] as 116 lowercase hex chars (its exact 58-byte wire payload).
pub fn encode_partridge_leaf_ext_snapshot(
    ext: &PartridgeEpochFloorExt,
) -> Result<String, MLSError> {
    let wire = ext
        .encode()
        .map_err(|e| MLSError::Cryptography(format!("encode 0xFF02 leaf ext: {e}")))?;
    Ok(hex::encode(wire))
}

/// Decode and strictly validate a [`PartridgeEpochFloorExt`] from `account_meta`.
pub fn decode_partridge_leaf_ext_snapshot(raw: &str) -> Option<PartridgeEpochFloorExt> {
    let bytes = hex::decode(raw.trim()).ok()?;
    PartridgeEpochFloorExt::decode(&bytes).ok()
}

/// OpenMLS `ExtensionType::Unknown(0xFF02)` for capability declaration.
pub fn partridge_epoch_floor_extension_type() -> ExtensionType {
    ExtensionType::Unknown(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE)
}

/// Build `Extension::Unknown(0xFF02, UnknownExtension(bytes58))` from `ext`.
pub fn partridge_epoch_floor_extension(
    ext: &PartridgeEpochFloorExt,
) -> Result<Extension, MLSError> {
    let bytes = ext
        .encode()
        .map_err(|e| MLSError::Cryptography(format!("encode 0xFF02 leaf extension: {e}")))?;
    Ok(Extension::Unknown(
        PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
        UnknownExtension(bytes.to_vec()),
    ))
}

/// Build `Extensions<LeafNode>` carrying the single bounded 58-byte `0xFF02` extension.
pub fn partridge_leaf_extensions(
    ext: &PartridgeEpochFloorExt,
) -> Result<Extensions<LeafNode>, MLSError> {
    Extensions::single(partridge_epoch_floor_extension(ext)?).map_err(|e| {
        MLSError::Cryptography(format!("construct LeafNode extensions with 0xFF02: {e:?}"))
    })
}

/// Build clean-chat OpenMLS `Capabilities` (`MLS 1.0`, ciphersuite `0x0010`, `BasicCredential`,
/// no proposals, and `extensions = [0xFF02]` iff `include_partridge_ext` else `[]`).
///
/// Matches `mls-ds/server/src/chat_protocol/wire.rs::validate_clean_leaf_extensions` verbatim:
/// `capabilities.extensions` must include `0xFF02` whenever `leaf.payload.extensions` carries
/// `0xFF02`, and only `0xFF02` is permitted.
pub fn clean_chat_capabilities(include_partridge_ext: bool) -> Capabilities {
    if include_partridge_ext {
        let exts = [partridge_epoch_floor_extension_type()];
        Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[crate::CLEAN_CHAT_CIPHERSUITE]),
            Some(&exts),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        )
    } else {
        Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[crate::CLEAN_CHAT_CIPHERSUITE]),
            Some(&[]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        )
    }
}

/// Build OpenMLS [`LeafNodeParameters`] for `self_update` / `propose_self_update`:
/// attaches `capabilities=[0xFF02]` and `extensions=[0xFF02(ext)]` when `Some(ext)`,
/// or returns default empty parameters when `None` (legacy/pre-Partridge compatibility).
pub fn leaf_node_parameters_for_partridge(
    ext: Option<&PartridgeEpochFloorExt>,
) -> Result<LeafNodeParameters, MLSError> {
    match ext {
        Some(ext) => Ok(LeafNodeParameters::builder()
            .with_capabilities(clean_chat_capabilities(true))
            .with_extensions(partridge_leaf_extensions(ext)?)
            .build()),
        None => Ok(LeafNodeParameters::builder().build()),
    }
}

/// Configure `leaf_node_capabilities` (and `leaf_node_extensions` when `ext` is `Some`) on a
/// clean-chat [`KeyPackageBuilder`].
pub fn apply_partridge_leaf_ext_to_kp_builder(
    builder: KeyPackageBuilder,
    ext: Option<&PartridgeEpochFloorExt>,
) -> Result<KeyPackageBuilder, MLSError> {
    match ext {
        Some(ext) => Ok(builder
            .leaf_node_capabilities(clean_chat_capabilities(true))
            .leaf_node_extensions(partridge_leaf_extensions(ext)?)),
        None => Ok(builder.leaf_node_capabilities(clean_chat_capabilities(false))),
    }
}

/// Configure `capabilities` (and `with_leaf_node_extensions` when `ext` is `Some`) on a
/// clean-chat [`MlsGroupCreateConfigBuilder`].
pub fn apply_partridge_leaf_ext_to_group_config_builder(
    builder: MlsGroupCreateConfigBuilder,
    ext: Option<&PartridgeEpochFloorExt>,
) -> Result<MlsGroupCreateConfigBuilder, MLSError> {
    match ext {
        Some(ext) => builder
            .capabilities(clean_chat_capabilities(true))
            .with_leaf_node_extensions(partridge_leaf_extensions(ext)?)
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "attach 0xFF02 leaf extension to group create config: {e:?}"
                ))
            }),
        None => Ok(builder.capabilities(clean_chat_capabilities(false))),
    }
}

/// Extract and strictly validate an optional `0xFF02` [`PartridgeEpochFloorExt`] from a single
/// MLS [`LeafNode`].
///
/// Fails closed if the leaf carries a malformed `0xFF02` payload, duplicate `0xFF02` entries, or
/// omits `0xFF02` from `leaf.capabilities().extensions()`. Returns `Ok(None)` for legacy leaves
/// without `0xFF02`.
pub fn extract_leaf_partridge_epoch_floor(
    leaf: &LeafNode,
) -> Result<Option<PartridgeEpochFloorExt>, MLSError> {
    let declares_cap = leaf
        .capabilities()
        .extensions()
        .contains(&partridge_epoch_floor_extension_type());
    let mut found: Option<PartridgeEpochFloorExt> = None;
    for ext in leaf.extensions().iter() {
        if let Extension::Unknown(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE, payload) = ext {
            if !declares_cap {
                return Err(MLSError::InvalidState(
                    "MLS LeafNode carries 0xFF02 partridge_epoch_floor without declaring capability"
                        .into(),
                ));
            }
            if found.is_some() {
                return Err(MLSError::InvalidState(
                    "MLS LeafNode carries duplicate 0xFF02 partridge_epoch_floor extensions".into(),
                ));
            }
            let parsed = PartridgeEpochFloorExt::decode(payload.0.as_slice()).map_err(|e| {
                MLSError::InvalidState(format!(
                    "malformed 0xFF02 partridge_epoch_floor extension on MLS LeafNode: {e}"
                ))
            })?;
            found = Some(parsed);
        }
    }
    Ok(found)
}

/// Merge all parsed `0xFF02` entries belonging to `peer_did` across one or more active MLS leaves.
///
/// - Returns `Ok(None)` when `entries` is empty (legacy peer with no `0xFF02` leaves).
/// - Fails closed (`MLSError::InvalidState`) if any two leaves disagree on `genesis_id` or carry
///   different `epoch_pk_hash` digests for the same `epoch_floor`.
/// - Otherwise returns the entry with the highest `epoch_floor`.
pub fn merge_peer_partridge_epoch_floors(
    peer_did: &str,
    entries: impl IntoIterator<Item = PartridgeEpochFloorExt>,
) -> Result<Option<PartridgeEpochFloorExt>, MLSError> {
    let mut expected_genesis: Option<[u8; 16]> = None;
    let mut pk_hash_by_floor: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for ext in entries {
        if ext.epoch_floor > MAX_EPOCH_FLOOR {
            return Err(MLSError::InvalidState(format!(
                "0xFF02 epoch_floor out of range for {peer_did}"
            )));
        }
        match expected_genesis {
            None => expected_genesis = Some(ext.genesis_id),
            Some(ref gid) => {
                if !bool::from(gid.ct_eq(&ext.genesis_id)) {
                    return Err(MLSError::InvalidState(format!(
                        "conflicting 0xFF02 partridge_genesis_id across active MLS leaves for {peer_did}"
                    )));
                }
            }
        }
        match pk_hash_by_floor.get(&ext.epoch_floor) {
            None => {
                pk_hash_by_floor.insert(ext.epoch_floor, ext.epoch_pk_hash);
            }
            Some(existing_hash) => {
                if !bool::from(existing_hash.ct_eq(&ext.epoch_pk_hash)) {
                    return Err(MLSError::InvalidState(format!(
                        "conflicting 0xFF02 epoch_pk_hash at epoch_floor {} across active MLS leaves for {peer_did}",
                        ext.epoch_floor
                    )));
                }
            }
        }
    }
    let Some(genesis_id) = expected_genesis else {
        return Ok(None);
    };
    let (&epoch_floor, &epoch_pk_hash) = pk_hash_by_floor
        .iter()
        .next_back()
        .expect("non-empty map when expected_genesis is Some");
    Ok(Some(PartridgeEpochFloorExt {
        genesis_id,
        epoch_floor,
        epoch_pk_hash,
    }))
}

/// Scan every active leaf of `peer_did` in `group.members()` and return the highest verified
/// `0xFF02` [`PartridgeEpochFloorExt`] (or `Ok(None)` for legacy peers without `0xFF02`).
///
/// Fails closed if any active leaf of `peer_did` carries a malformed `0xFF02` payload or if two
/// active leaves of `peer_did` conflict on `genesis_id` or `epoch_pk_hash` at the same
/// `epoch_floor`.
pub fn extract_peer_mls_tree_epoch_floor(
    group: &MlsGroup,
    peer_did: &str,
) -> Result<Option<PartridgeEpochFloorExt>, MLSError> {
    extract_peer_mls_tree_epoch_floor_across_groups(std::iter::once(group), peer_did)
}

/// Scan every active leaf of `peer_did` across multiple [`MlsGroup`]s and return the highest
/// verified `0xFF02` [`PartridgeEpochFloorExt`], failing closed on malformed payloads or
/// cross-leaf/cross-group conflicts.
pub fn extract_peer_mls_tree_epoch_floor_across_groups<'a>(
    groups: impl IntoIterator<Item = &'a MlsGroup>,
    peer_did: &str,
) -> Result<Option<PartridgeEpochFloorExt>, MLSError> {
    let target_root = credential_root_did(peer_did);
    let mut entries = Vec::new();
    for group in groups {
        for member in group.members() {
            let Ok(cred_str) = std::str::from_utf8(member.credential.serialized_content()) else {
                continue;
            };
            if credential_root_did(cred_str) != target_root {
                continue;
            }
            let Some(leaf) = group.public_group().leaf(member.index) else {
                continue;
            };
            if let Some(ext) = extract_leaf_partridge_epoch_floor(leaf)? {
                entries.push(ext);
            }
        }
    }
    merge_peer_partridge_epoch_floors(target_root, entries)
}

/// Locally persisted monotonic Partridge epoch anchor for a DID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartridgeLocalAnchor {
    pub seq: u64,
    pub head: [u8; 32],
    pub genesis_id: Option<[u8; 16]>,
}

/// Explicit fail-closed error when a fetched `mailboxKeys` `EpochPublic` violates the
/// Workstream D §1a rollback floor `max(witness, mls_tree_0xFF02, local_anchor)`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PartridgeFloorRollbackError {
    #[error(
        "partridge mailboxKeys rollback for {peer_did}: fetched epoch {fetched_seq} < effective floor {effective_floor}"
    )]
    EpochRollback {
        peer_did: String,
        fetched_seq: u64,
        effective_floor: u64,
    },
    #[error(
        "partridge mailboxKeys fork for {peer_did}: fetched epoch {seq} head differs from pinned local anchor"
    )]
    AnchorHeadMismatch { peer_did: String, seq: u64 },
    #[error(
        "partridge mailboxKeys key substitution for {peer_did}: epoch_pk_hash at epoch_floor {epoch_floor} does not match MLS 0xFF02 leaf extension"
    )]
    EpochPkHashMismatch { peer_did: String, epoch_floor: u64 },
    #[error(
        "partridge mailboxKeys genesis_id mismatch for {peer_did}: fetched mailbox genesis differs from MLS 0xFF02 leaf extension"
    )]
    GenesisIdMismatch { peer_did: String },
}

impl From<PartridgeFloorRollbackError> for MLSError {
    fn from(err: PartridgeFloorRollbackError) -> Self {
        MLSError::Cryptography(err.to_string())
    }
}

#[cfg(feature = "labyrinth")]
impl PartridgeFloorRollbackError {
    /// Convert into a `labyrinth::Error` recognized as a trust / rollback failure so callers
    /// refuse to Hawk-HPKE wrap a MEK for the offending peer.
    pub fn to_labyrinth_error(&self) -> labyrinth::Error {
        match self {
            Self::EpochRollback {
                fetched_seq,
                effective_floor,
                ..
            } => labyrinth::Error::EpochRollback {
                pinned: *effective_floor,
                offered: *fetched_seq,
            },
            Self::AnchorHeadMismatch { seq, .. } => labyrinth::Error::EpochRollback {
                pinned: *seq,
                offered: *seq,
            },
            Self::EpochPkHashMismatch { epoch_floor, .. } => labyrinth::Error::EpochRollback {
                pinned: *epoch_floor,
                offered: *epoch_floor,
            },
            Self::GenesisIdMismatch { .. } => labyrinth::Error::EpochRollback {
                pinned: 0,
                offered: 0,
            },
        }
    }
}

/// Core field-level rollback defense check (`Workstream D §1a`), usable in both `labyrinth` and
/// non-`labyrinth` builds.
///
/// Computes `effective_floor = max(witness_epoch_floor, mls_tree_floor.epoch_floor, local_anchor.seq)`
/// and fails closed if:
/// 1. `fetched_seq < effective_floor`, OR
/// 2. `local_anchor` matches `fetched_seq` with a different `head`, OR
/// 3. `mls_tree_floor` is `Some(ext)` and `fetched_seq == ext.epoch_floor` and
///    `derive_partridge_epoch_pk_hash(fetched_hawk_enc_public_bytes) != ext.epoch_pk_hash`, OR
/// 4. `mls_tree_floor` is `Some(ext)` and `fetched_genesis_id` (when known) mismatches
///    `ext.genesis_id`.
#[allow(clippy::too_many_arguments)]
pub fn enforce_partridge_mailbox_key_floor_fields(
    peer_did: &str,
    fetched_seq: u64,
    fetched_head: &[u8; 32],
    fetched_hawk_enc_public_bytes: &[u8],
    fetched_genesis_id: Option<&[u8; 16]>,
    mls_tree_floor: Option<&PartridgeEpochFloorExt>,
    witness_epoch_floor: Option<u64>,
    local_anchor: Option<&PartridgeLocalAnchor>,
) -> Result<(), PartridgeFloorRollbackError> {
    let mut effective_floor = witness_epoch_floor.unwrap_or(0);
    if let Some(ext) = mls_tree_floor {
        effective_floor = effective_floor.max(ext.epoch_floor);
    }
    if let Some(anchor) = local_anchor {
        effective_floor = effective_floor.max(anchor.seq);
    }
    if fetched_seq < effective_floor {
        return Err(PartridgeFloorRollbackError::EpochRollback {
            peer_did: peer_did.to_owned(),
            fetched_seq,
            effective_floor,
        });
    }
    if let Some(anchor) = local_anchor {
        if fetched_seq == anchor.seq && !bool::from(fetched_head.ct_eq(&anchor.head)) {
            return Err(PartridgeFloorRollbackError::AnchorHeadMismatch {
                peer_did: peer_did.to_owned(),
                seq: anchor.seq,
            });
        }
    }
    if let Some(ext) = mls_tree_floor {
        if fetched_seq == ext.epoch_floor {
            let actual_pk_hash = derive_partridge_epoch_pk_hash(fetched_hawk_enc_public_bytes);
            if !bool::from(actual_pk_hash.ct_eq(&ext.epoch_pk_hash)) {
                return Err(PartridgeFloorRollbackError::EpochPkHashMismatch {
                    peer_did: peer_did.to_owned(),
                    epoch_floor: ext.epoch_floor,
                });
            }
        }
        if let Some(gid) = fetched_genesis_id {
            if !bool::from(gid.ct_eq(&ext.genesis_id)) {
                return Err(PartridgeFloorRollbackError::GenesisIdMismatch {
                    peer_did: peer_did.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Enforce the Workstream D §1a Partridge epoch floor against a fetched
/// [`labyrinth::mailbox::EpochPublic`] (with optional explicitly supplied `fetched_genesis_id`
/// for non-genesis epochs whose epoch-0 head was resolved out of band).
#[cfg(feature = "labyrinth")]
pub fn enforce_partridge_mailbox_key_floor_with_genesis(
    peer_did: &str,
    fetched_epoch_pub: &labyrinth::mailbox::EpochPublic,
    fetched_genesis_id: Option<&[u8; 16]>,
    mls_tree_floor: Option<&PartridgeEpochFloorExt>,
    witness_epoch_floor: Option<u64>,
    local_anchor: Option<&PartridgeLocalAnchor>,
) -> Result<(), PartridgeFloorRollbackError> {
    let derived_genesis = fetched_epoch_pub
        .is_genesis()
        .then(|| derive_partridge_genesis_id(&fetched_epoch_pub.head));
    let effective_genesis = fetched_genesis_id.or(derived_genesis.as_ref());
    enforce_partridge_mailbox_key_floor_fields(
        peer_did,
        fetched_epoch_pub.seq,
        &fetched_epoch_pub.head,
        &fetched_epoch_pub.keys.enc.to_bytes(),
        effective_genesis,
        mls_tree_floor,
        witness_epoch_floor,
        local_anchor,
    )
}

/// Enforce the Workstream D §1a Partridge epoch floor (`max(witness_epoch_floor,
/// mls_tree_floor.epoch_floor, local_anchor.seq)`) before Hawk-HPKE wrapping a MEK for `peer_did`.
///
/// Fails closed with an explicit rollback error (`MLSError::Cryptography`) if the fetched
/// `EpochPublic` regresses below `effective_floor`, substitutes `epoch_pk_hash` at
/// `mls_tree_floor.epoch_floor`, or contradicts a known `genesis_id`.
#[cfg(feature = "labyrinth")]
pub fn enforce_partridge_mailbox_key_floor(
    peer_did: &str,
    fetched_epoch_pub: &labyrinth::mailbox::EpochPublic,
    mls_tree_floor: Option<&PartridgeEpochFloorExt>,
    witness_epoch_floor: Option<u64>,
    local_anchor: Option<&PartridgeLocalAnchor>,
) -> Result<(), MLSError> {
    enforce_partridge_mailbox_key_floor_with_genesis(
        peer_did,
        fetched_epoch_pub,
        None,
        mls_tree_floor,
        witness_epoch_floor,
        local_anchor,
    )
    .map_err(MLSError::from)
}

/// Extract the highest chain-verified Partridge epoch floor from a firehose witness snapshot.
pub fn max_witness_epoch_floor(snapshot: &super::witness::WitnessActorSnapshot) -> Option<u64> {
    snapshot
        .mailbox_heads
        .iter()
        .filter(|h| h.chain_verified && h.current_epoch_number >= 0)
        .filter_map(|h| u64::try_from(h.current_epoch_number).ok())
        .filter(|&seq| seq <= MAX_EPOCH_FLOOR)
        .max()
}

/// Verify a v6 [`labyrinth::message::MlsTranscriptBinding`] on a restored [`LoadedMessage`]
/// against the message's verified `I13` receipt, sender attribution, optional conversation
/// `mls_group_id`, optional canonical `space_uri`, and optional authorized sender leaf keys.
///
/// Legacy v4/v5 messages (`msg.mls_binding.is_none()`) always pass (`Ok(())`).
#[cfg(feature = "labyrinth")]
pub fn verify_loaded_message_mls_binding(
    msg: &labyrinth::client::LoadedMessage,
    expected_group_id: Option<&[u8]>,
    expected_space_uri: Option<&str>,
    expected_sender_leaf_keys: Option<&[[u8; 32]]>,
) -> Result<(), MLSError> {
    let Some(ref binding) = msg.mls_binding else {
        return Ok(());
    };
    binding
        .validate()
        .map_err(|e| MLSError::Cryptography(format!("v6 mls_binding structurally invalid: {e}")))?;
    let receipt = msg.archived_receipt.as_ref().ok_or_else(|| {
        MLSError::Cryptography("v6 mls_binding message missing archived sequencer receipt".into())
    })?;
    binding
        .verify_against_receipt(receipt, expected_space_uri)
        .map_err(|e| {
            MLSError::Cryptography(format!("v6 mls_binding receipt verification failed: {e}"))
        })?;
    if msg.sender.as_deref() != Some(binding.sender_did.as_str()) {
        return Err(MLSError::Cryptography(
            "v6 mls_binding sender_did conflicts with loaded message sender".into(),
        ));
    }
    if let Some(expected_gid) = expected_group_id {
        if binding.mls_group_id.as_slice() != expected_gid {
            return Err(MLSError::Cryptography(
                "v6 mls_binding mls_group_id conflicts with conversation group_id".into(),
            ));
        }
    }
    if let Some(allowed_leaves) = expected_sender_leaf_keys {
        if !allowed_leaves.is_empty() && !allowed_leaves.contains(&binding.sender_leaf_ed25519) {
            return Err(MLSError::Cryptography(
                "v6 mls_binding sender_leaf_ed25519 is not an authorized sender leaf key".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) fn load_partridge_genesis_id(
    tx: &crate::storage::SqlReadTx<'_>,
    did: &str,
) -> Result<Option<[u8; 16]>, MLSError> {
    Ok(tx
        .get_account_meta(&partridge_genesis_id_key(did))?
        .and_then(|raw| decode_partridge_genesis_id(&raw)))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn load_partridge_leaf_ext_snapshot(
    tx: &crate::storage::SqlReadTx<'_>,
    did: &str,
) -> Result<Option<PartridgeEpochFloorExt>, MLSError> {
    Ok(tx
        .get_account_meta(&partridge_leaf_ext_snapshot_key(did))?
        .and_then(|raw| decode_partridge_leaf_ext_snapshot(&raw)))
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) fn load_partridge_witness_epoch_floor(
    tx: &crate::storage::SqlReadTx<'_>,
    did: &str,
) -> Result<Option<u64>, MLSError> {
    Ok(tx
        .get_account_meta(&partridge_witness_epoch_floor_key(did))?
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&seq| seq <= MAX_EPOCH_FLOOR))
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) fn load_partridge_local_anchor(
    tx: &crate::storage::SqlReadTx<'_>,
    did: &str,
) -> Result<Option<PartridgeLocalAnchor>, MLSError> {
    let anchor_key = super::chat_wire::partridge_epoch_anchor_key(did);
    let Some((seq, head)) = tx
        .get_account_meta(&anchor_key)?
        .and_then(|raw| super::chat_wire::decode_partridge_epoch_anchor(&raw))
    else {
        return Ok(None);
    };
    let genesis_id = load_partridge_genesis_id(tx, did)?;
    Ok(Some(PartridgeLocalAnchor {
        seq,
        head,
        genesis_id,
    }))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn persist_partridge_witness_epoch_floor_monotonic(
    tx: &crate::storage::SqlTx<'_>,
    did: &str,
    floor_seq: u64,
    now_ms: i64,
) -> Result<bool, MLSError> {
    if floor_seq > MAX_EPOCH_FLOOR {
        return Err(MLSError::invalid_input(
            "witness epoch floor exceeds MAX_EPOCH_FLOOR",
        ));
    }
    let key = partridge_witness_epoch_floor_key(did);
    let existing = tx
        .get_account_meta(&key)?
        .and_then(|raw| raw.trim().parse::<u64>().ok());
    if existing.is_none_or(|prev| floor_seq > prev) {
        tx.put_account_meta(&key, &floor_seq.to_string(), now_ms)?;
        return Ok(true);
    }
    Ok(false)
}

/// Persist own `partridge_genesis_id:{own_did}` and `partridge_leaf_ext_snapshot:{own_did}`
/// monotonically.
///
/// Returns `Ok(true)` iff `ext.epoch_floor` strictly advanced over a previously persisted
/// snapshot (or replaced a prior genesis after a fresh restart), signalling callers to mark active
/// MLS conversations for a lightweight `self_update` LeafNode refresh.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn persist_own_partridge_epoch_floor_ext_tx(
    tx: &crate::storage::SqlTx<'_>,
    own_did: &str,
    ext: &PartridgeEpochFloorExt,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let encoded_snap = encode_partridge_leaf_ext_snapshot(ext)?;
    let snap_key = partridge_leaf_ext_snapshot_key(own_did);
    let genesis_key = partridge_genesis_id_key(own_did);
    let prev = tx
        .get_account_meta(&snap_key)?
        .and_then(|raw| decode_partridge_leaf_ext_snapshot(&raw));
    if let Some(prev_ext) = prev {
        if ext.epoch_floor < prev_ext.epoch_floor {
            return Err(MLSError::InvalidState(format!(
                "refusing to regress local 0xFF02 epoch_floor from {} to {}",
                prev_ext.epoch_floor, ext.epoch_floor
            )));
        }
        if ext == &prev_ext {
            if tx.get_account_meta(&genesis_key)?.is_none() {
                tx.put_account_meta(
                    &genesis_key,
                    &encode_partridge_genesis_id(&ext.genesis_id),
                    now_ms,
                )?;
            }
            return Ok(false);
        }
        tx.put_account_meta(
            &genesis_key,
            &encode_partridge_genesis_id(&ext.genesis_id),
            now_ms,
        )?;
        tx.put_account_meta(&snap_key, &encoded_snap, now_ms)?;
        return Ok(ext.epoch_floor > prev_ext.epoch_floor || ext.genesis_id != prev_ext.genesis_id);
    }
    tx.put_account_meta(
        &genesis_key,
        &encode_partridge_genesis_id(&ext.genesis_id),
        now_ms,
    )?;
    tx.put_account_meta(&snap_key, &encoded_snap, now_ms)?;
    Ok(false)
}

/// Mark every active (non-retired, non-closed) local MLS conversation as needing a lightweight
/// `self_update` Commit to publish `epoch_floor` on its `0xFF02` LeafNode extension.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn mark_active_conversations_for_leaf_refresh_tx(
    tx: &crate::storage::SqlTx<'_>,
    epoch_floor: u64,
    now_ms: i64,
) -> Result<usize, MLSError> {
    let convos = tx.list_conversations(None, 10_000)?;
    let mut marked = 0usize;
    for convo in convos {
        let cid = &convo.conversation_id;
        // Partridge v2 `channel` conversations never use `0xFF02` leaf refresh waves (`Spec §7.2`).
        if tx
            .get_account_meta(&format!("conversation_kind:{cid}"))?
            .as_deref()
            == Some("channel")
        {
            continue;
        }
        let retired = tx
            .get_account_meta(&format!("retired_conversation:{cid}"))?
            .is_some();
        let closed = tx
            .get_account_meta(&format!("conversation_closed:{cid}"))?
            .is_some();
        if retired || closed {
            continue;
        }
        let key = partridge_leaf_refresh_needed_key(cid);
        let prev = tx
            .get_account_meta(&key)?
            .and_then(|raw| raw.trim().parse::<u64>().ok());
        if prev.is_none_or(|p| epoch_floor > p) {
            tx.put_account_meta(&key, &epoch_floor.to_string(), now_ms)?;
            marked += 1;
        }
    }
    Ok(marked)
}

/// Clear own `partridge_genesis_id` and `partridge_leaf_ext_snapshot` when destructively
/// restarting a fresh mailbox ("Start fresh") so the new chain's genesis ID can be adopted cleanly.
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) fn clear_own_partridge_leaf_ext_for_start_fresh_tx(
    tx: &crate::storage::SqlTx<'_>,
    own_did: &str,
) -> Result<(), MLSError> {
    tx.delete_account_meta(&partridge_genesis_id_key(own_did))?;
    tx.delete_account_meta(&partridge_leaf_ext_snapshot_key(own_did))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls::prelude::{
        BasicCredential, CredentialWithKey, GroupId, KeyPackage, Lifetime, MlsGroupCreateConfig,
        MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, StagedWelcome,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_traits::OpenMlsProvider as _;
    use tls_codec::Deserialize as _;
    use tls_codec::Serialize as _;

    const CS: openmls::prelude::Ciphersuite = crate::CLEAN_CHAT_CIPHERSUITE;

    fn make_provider_and_signer() -> (openmls_libcrux_crypto::Provider, SignatureKeyPair) {
        let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
        let signer = SignatureKeyPair::new(CS.signature_algorithm()).expect("Ed25519 signer");
        signer.store(provider.storage()).expect("store signer");
        (provider, signer)
    }

    #[test]
    fn openmls_0x0010_group_with_0xff02_creator_joiner_self_update_and_legacy_interop() {
        let lifetime = Lifetime::new(86_400);

        let alice_gen_head = [0x11u8; 32];
        let alice_pk0 = [0x21u8; 1216];
        let alice_pk1 = [0x22u8; 1216];
        let alice_ext0 =
            PartridgeEpochFloorExt::from_epoch_material(&alice_gen_head, 0, &alice_pk0).unwrap();
        let alice_ext1 =
            PartridgeEpochFloorExt::from_epoch_material(&alice_gen_head, 1, &alice_pk1).unwrap();

        let carol_gen_head = [0x33u8; 32];
        let carol_pk5 = [0x45u8; 1216];
        let carol_ext5 =
            PartridgeEpochFloorExt::from_epoch_material(&carol_gen_head, 5, &carol_pk5).unwrap();

        let (alice_p, alice_s) = make_provider_and_signer();
        let (bob_p, bob_s) = make_provider_and_signer();
        let (carol_p, carol_s) = make_provider_and_signer();

        // Upgraded Alice creates a 0x0010 group carrying 0xFF02(epoch_floor = 0).
        let alice_cfg = apply_partridge_leaf_ext_to_group_config_builder(
            MlsGroupCreateConfig::builder()
                .ciphersuite(CS)
                .lifetime(lifetime)
                .use_ratchet_tree_extension(true)
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY),
            Some(&alice_ext0),
        )
        .unwrap()
        .build();
        let mut alice_group = MlsGroup::new_with_group_id(
            &alice_p,
            &alice_s,
            &alice_cfg,
            GroupId::from_slice(&[0xAB; 32]),
            CredentialWithKey {
                credential: BasicCredential::new(
                    b"did:plc:alice#11111111-1111-4111-8111-111111111111".to_vec(),
                )
                .into(),
                signature_key: alice_s.public().into(),
            },
        )
        .expect("create upgraded group");
        assert_eq!(
            extract_peer_mls_tree_epoch_floor(&alice_group, "did:plc:alice").unwrap(),
            Some(alice_ext0)
        );

        // Legacy Bob (no 0xFF02) + Upgraded Carol (0xFF02 at epoch 5) both join.
        let bob_kp = apply_partridge_leaf_ext_to_kp_builder(
            KeyPackage::builder().key_package_lifetime(lifetime),
            None,
        )
        .unwrap()
        .build(
            CS,
            &bob_p,
            &bob_s,
            CredentialWithKey {
                credential: BasicCredential::new(
                    b"did:plc:bob#22222222-2222-4222-8222-222222222222".to_vec(),
                )
                .into(),
                signature_key: bob_s.public().into(),
            },
        )
        .expect("build legacy Bob KP");
        let carol_kp = apply_partridge_leaf_ext_to_kp_builder(
            KeyPackage::builder().key_package_lifetime(lifetime),
            Some(&carol_ext5),
        )
        .unwrap()
        .build(
            CS,
            &carol_p,
            &carol_s,
            CredentialWithKey {
                credential: BasicCredential::new(
                    b"did:plc:carol#33333333-3333-4333-8333-333333333333".to_vec(),
                )
                .into(),
                signature_key: carol_s.public().into(),
            },
        )
        .expect("build upgraded Carol KP");

        let (_commit, welcome, _) = alice_group
            .add_members(
                &alice_p,
                &alice_s,
                &[bob_kp.key_package().clone(), carol_kp.key_package().clone()],
            )
            .expect("add Bob & Carol");
        alice_group.merge_pending_commit(&alice_p).unwrap();

        let welcome_bytes = welcome.tls_serialize_detached().unwrap();
        let ratchet_tree = alice_group.export_ratchet_tree();
        let join_cfg = alice_cfg.join_config().clone();
        let join_from_welcome = |p: &openmls_libcrux_crypto::Provider| {
            let msg_in = MlsMessageIn::tls_deserialize(&mut welcome_bytes.as_slice()).unwrap();
            let MlsMessageBodyIn::Welcome(w) = msg_in.extract() else {
                panic!("expected welcome");
            };
            StagedWelcome::new_from_welcome(p, &join_cfg, w, Some(ratchet_tree.clone().into()))
                .unwrap()
                .into_group(p)
                .unwrap()
        };
        let mut bob_group = join_from_welcome(&bob_p);
        let mut carol_group = join_from_welcome(&carol_p);

        assert_eq!(
            extract_peer_mls_tree_epoch_floor(&bob_group, "did:plc:alice").unwrap(),
            Some(alice_ext0)
        );
        assert_eq!(
            extract_peer_mls_tree_epoch_floor(&bob_group, "did:plc:bob").unwrap(),
            None
        );
        assert_eq!(
            extract_peer_mls_tree_epoch_floor(&bob_group, "did:plc:carol").unwrap(),
            Some(carol_ext5)
        );

        // Alice rotates Partridge to Epoch 1 and pushes a self_update with updated 0xFF02.
        let update_bundle = alice_group
            .self_update(
                &alice_p,
                &alice_s,
                leaf_node_parameters_for_partridge(Some(&alice_ext1)).unwrap(),
            )
            .expect("Alice self_update with 0xFF02");
        let update_bytes = update_bundle.commit().tls_serialize_detached().unwrap();
        alice_group.merge_pending_commit(&alice_p).unwrap();

        for (peer_group, peer_p) in [(&mut bob_group, &bob_p), (&mut carol_group, &carol_p)] {
            let msg_in = MlsMessageIn::tls_deserialize(&mut update_bytes.as_slice()).unwrap();
            let proto = msg_in.try_into_protocol_message().unwrap();
            let proc = peer_group.process_message(peer_p, proto).unwrap();
            let ProcessedMessageContent::StagedCommitMessage(staged) = proc.into_content() else {
                panic!("expected commit");
            };
            peer_group.merge_staged_commit(peer_p, *staged).unwrap();
            assert_eq!(
                extract_peer_mls_tree_epoch_floor(peer_group, "did:plc:alice").unwrap(),
                Some(alice_ext1)
            );
        }
    }

    #[test]
    fn merge_peer_floors_selects_max_and_rejects_conflicts_fail_closed() {
        let g1 = derive_partridge_genesis_id(&[0x10; 32]);
        let g2 = derive_partridge_genesis_id(&[0x20; 32]);
        let h1 = derive_partridge_epoch_pk_hash(&[0xaa; 1216]);
        let h2 = derive_partridge_epoch_pk_hash(&[0xbb; 1216]);
        let h3 = derive_partridge_epoch_pk_hash(&[0xcc; 1216]);

        // Multi-device normal case: dev1 at floor 2, dev2 at floor 4 -> returns floor 4.
        let e2 = PartridgeEpochFloorExt {
            genesis_id: g1,
            epoch_floor: 2,
            epoch_pk_hash: h1,
        };
        let e4 = PartridgeEpochFloorExt {
            genesis_id: g1,
            epoch_floor: 4,
            epoch_pk_hash: h2,
        };
        assert_eq!(
            merge_peer_partridge_epoch_floors("did:plc:bob", [e2, e4]).unwrap(),
            Some(e4)
        );

        // Conflicting genesis_id across leaves -> fail closed.
        let bad_gen = PartridgeEpochFloorExt {
            genesis_id: g2,
            epoch_floor: 4,
            epoch_pk_hash: h2,
        };
        assert!(merge_peer_partridge_epoch_floors("did:plc:bob", [e2, bad_gen]).is_err());

        // Conflicting epoch_pk_hash at the same epoch_floor -> fail closed (even at lower floor!).
        let bad_pk_same_floor = PartridgeEpochFloorExt {
            genesis_id: g1,
            epoch_floor: 2,
            epoch_pk_hash: h3,
        };
        assert!(
            merge_peer_partridge_epoch_floors("did:plc:bob", [e2, e4, bad_pk_same_floor]).is_err()
        );
    }

    #[test]
    fn rollback_defense_enforces_max_of_witness_mls_and_anchor_plus_pk_hash_and_genesis() {
        let gen_head = [0x44u8; 32];
        let gen_id = derive_partridge_genesis_id(&gen_head);
        let pk5 = [0x55u8; 1216];
        let pk5_evil = [0x66u8; 1216];
        let mls_ext = PartridgeEpochFloorExt::from_epoch_material(&gen_head, 5, &pk5).unwrap();
        let anchor = PartridgeLocalAnchor {
            seq: 3,
            head: [0x33; 32],
            genesis_id: Some(gen_id),
        };

        // Matching floor 5, matching pk_hash, matching genesis_id -> OK.
        enforce_partridge_mailbox_key_floor_fields(
            "did:plc:bob",
            5,
            &[0x50; 32],
            &pk5,
            Some(&gen_id),
            Some(&mls_ext),
            Some(4),
            Some(&anchor),
        )
        .expect("matching epoch 5 accepted");

        // Ahead at epoch 6 (rotated since leaf update) -> OK.
        enforce_partridge_mailbox_key_floor_fields(
            "did:plc:bob",
            6,
            &[0x60; 32],
            &pk5_evil,
            Some(&gen_id),
            Some(&mls_ext),
            Some(4),
            Some(&anchor),
        )
        .expect("newer epoch 6 accepted");

        // Stale epoch 4 (< mls_tree_floor 5) -> REJECTED.
        assert!(matches!(
            enforce_partridge_mailbox_key_floor_fields(
                "did:plc:bob",
                4,
                &[0x40; 32],
                &pk5,
                Some(&gen_id),
                Some(&mls_ext),
                Some(4),
                Some(&anchor),
            ),
            Err(PartridgeFloorRollbackError::EpochRollback {
                fetched_seq: 4,
                effective_floor: 5,
                ..
            })
        ));

        // Stale epoch 5 (< witness_epoch_floor 7) -> REJECTED.
        assert!(matches!(
            enforce_partridge_mailbox_key_floor_fields(
                "did:plc:bob",
                5,
                &[0x50; 32],
                &pk5,
                Some(&gen_id),
                Some(&mls_ext),
                Some(7),
                Some(&anchor),
            ),
            Err(PartridgeFloorRollbackError::EpochRollback {
                fetched_seq: 5,
                effective_floor: 7,
                ..
            })
        ));

        // Same floor 5 with substituted Hawk pk_hash -> REJECTED.
        assert!(matches!(
            enforce_partridge_mailbox_key_floor_fields(
                "did:plc:bob",
                5,
                &[0x50; 32],
                &pk5_evil,
                Some(&gen_id),
                Some(&mls_ext),
                None,
                Some(&anchor),
            ),
            Err(PartridgeFloorRollbackError::EpochPkHashMismatch { epoch_floor: 5, .. })
        ));

        // Mismatched genesis_id -> REJECTED.
        let wrong_gen = derive_partridge_genesis_id(&[0x99; 32]);
        assert!(matches!(
            enforce_partridge_mailbox_key_floor_fields(
                "did:plc:bob",
                5,
                &[0x50; 32],
                &pk5,
                Some(&wrong_gen),
                Some(&mls_ext),
                None,
                Some(&anchor),
            ),
            Err(PartridgeFloorRollbackError::GenesisIdMismatch { .. })
        ));
    }
}
