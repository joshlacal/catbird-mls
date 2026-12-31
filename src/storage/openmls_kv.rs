//! Single-table `openmls_kv` `StorageProvider<CURRENT_VERSION>` (`Spec §6.1`).
//!
//! Executes inside the active SQLite transaction (`&SqlTx` on native SQLCipher
//! and `&WasmSqlTx` on WASM `sqlite3mc`) so OpenMLS state transitions and
//! application rows commit or roll back atomically.

use openmls_libcrux_crypto::CryptoProvider as LibcruxCrypto;
use openmls_traits::storage::{traits, Entity, StorageProvider, CURRENT_VERSION};
use openmls_traits::OpenMlsProvider;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use super::packed_bytes_reader::PackedByteArrayExpander;
use super::packed_bytes_writer::ByteArrayPacker;
#[cfg(not(target_arch = "wasm32"))]
use crate::keychain::KeychainAccess;
use crate::MLSError;

pub const SCOPE_KEY_PACKAGE: &str = "KeyPackage";
pub const SCOPE_PSK: &str = "Psk";
pub const SCOPE_ENCRYPTION_KEY_PAIR: &str = "EncryptionKeyPair";
pub const SCOPE_SIGNATURE_KEY_PAIR: &str = "SignatureKeyPair";
pub const SCOPE_EPOCH_KEY_PAIRS: &str = "EpochKeyPairs";
pub const SCOPE_TREE: &str = "Tree";
pub const SCOPE_GROUP_CONTEXT: &str = "GroupContext";
pub const SCOPE_INTERIM_TRANSCRIPT_HASH: &str = "InterimTranscriptHash";
pub const SCOPE_CONFIRMATION_TAG: &str = "ConfirmationTag";
pub const SCOPE_JOIN_CONFIG: &str = "MlsGroupJoinConfig";
pub const SCOPE_OWN_LEAF_NODES: &str = "OwnLeafNodes";
pub const SCOPE_GROUP_STATE: &str = "GroupState";
pub const SCOPE_QUEUED_PROPOSAL: &str = "QueuedProposal";
pub const SCOPE_PROPOSAL_QUEUE_REFS: &str = "ProposalQueueRefs";
pub const SCOPE_OWN_LEAF_NODE_INDEX: &str = "OwnLeafNodeIndex";
pub const SCOPE_EPOCH_SECRETS: &str = "EpochSecrets";
pub const SCOPE_RESUMPTION_PSK_STORE: &str = "ResumptionPsk";
pub const SCOPE_MESSAGE_SECRETS: &str = "MessageSecrets";
pub const SCOPE_APPLICATION_EXPORT_TREE: &str = "ApplicationExportTree";

/// Group-keyed scopes whose `key_bytes` equal `serde_json::to_vec(group_id)`.
pub const DIRECT_GROUP_SCOPES: &[&str] = &[
    SCOPE_TREE,
    SCOPE_GROUP_CONTEXT,
    SCOPE_INTERIM_TRANSCRIPT_HASH,
    SCOPE_CONFIRMATION_TAG,
    SCOPE_JOIN_CONFIG,
    SCOPE_OWN_LEAF_NODES,
    SCOPE_GROUP_STATE,
    SCOPE_PROPOSAL_QUEUE_REFS,
    SCOPE_OWN_LEAF_NODE_INDEX,
    SCOPE_EPOCH_SECRETS,
    SCOPE_RESUMPTION_PSK_STORE,
    SCOPE_MESSAGE_SECRETS,
    SCOPE_APPLICATION_EXPORT_TREE,
];

/// Error returned by [`OpenMlsKvStorage`].
#[derive(Debug, thiserror::Error)]
pub enum OpenMlsKvError {
    #[error("openmls_kv SQLite error: {0}")]
    Sql(String),
    #[error("openmls_kv serialization error: {0}")]
    Serialization(String),
    #[error("openmls_kv keychain error: {0}")]
    Keychain(#[from] MLSError),
}

impl From<serde_json::Error> for OpenMlsKvError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

impl From<OpenMlsKvError> for MLSError {
    fn from(err: OpenMlsKvError) -> Self {
        match err {
            OpenMlsKvError::Sql(msg) => MLSError::Internal(format!("openmls_kv sql: {msg}")),
            OpenMlsKvError::Serialization(msg) => {
                MLSError::Internal(format!("openmls_kv serialization: {msg}"))
            }
            OpenMlsKvError::Keychain(err) => err,
        }
    }
}

/// Leading byte of a codec-2 (binary) `openmls_kv` value: CBOR (RFC 8949) of the entity follows.
///
/// Codec 1 is the legacy `serde_json` encoding, whose first byte is always `{`, `[`, `"`, a digit,
/// `-`, `t`, `f`, `n` or JSON whitespace, never `0x02`. That makes the prefix unambiguous and makes
/// a build that only knows codec 1 fail with a `serde_json` error on a codec-2 row instead of
/// misreading it. Keys are unchanged (`serde_json` of the key), so lookups are codec-independent.
pub const KV_CODEC_BINARY_V2: u8 = 0x02;

/// CBOR tag marking a byte string that encodes a serde integer sequence (one-byte header `0xC6`;
/// unassigned in the IANA registry and never produced by serde itself).
pub(crate) const PACKED_BYTE_ARRAY_TAG: u64 = 6;

/// Encode an entity value for `openmls_kv` with the current codec (2: prefix + CBOR).
///
/// CBOR rather than a non-self-describing format because OpenMLS entities use serde features
/// (`#[serde(untagged)]` in `MlsGroupJoinConfig`) that need `deserialize_any`. Serde emits
/// `Vec<u8>` as an integer sequence (~3.6 bytes per byte in JSON, ~1.9 as CBOR integers), so
/// every non-empty array whose items are all integers in `0..=255` is stored as a byte string
/// under CBOR tag [`PACKED_BYTE_ARRAY_TAG`] (1 byte per byte). [`decode_kv_value`] reads each
/// tagged byte string back as exactly that integer array; untagged byte strings
/// (`serialize_bytes`) pass through unchanged, so the transform is lossless.
///
/// The value is serialized straight into the row. Arrays are packed as the serializer writes them
/// ([`ByteArrayPacker`]), so the heap holds the row and not a CBOR tree with one node per byte.
pub fn encode_kv_value<T: serde::Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, OpenMlsKvError> {
    let mut out = Vec::with_capacity(256);
    out.push(KV_CODEC_BINARY_V2);
    let mut packer = ByteArrayPacker::new(&mut out);
    ciborium::into_writer(value, &mut packer)
        .map_err(|e| OpenMlsKvError::Serialization(format!("cbor encode: {e}")))?;
    packer
        .finish()
        .map_err(|e| OpenMlsKvError::Serialization(format!("cbor encode: {e}")))?;
    #[cfg(test)]
    kv_codec_tests::assert_same_bytes_as_tree_encoding(value, &out);
    Ok(out)
}

/// The tree-based encode step that [`encode_kv_value`] replaced: one tree node per byte, so it is
/// kept only as the reference the streaming encoder is tested against.
#[cfg(test)]
pub(crate) fn encode_kv_value_via_tree<T: serde::Serialize + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, OpenMlsKvError> {
    let mut tree = ciborium::Value::serialized(value)
        .map_err(|e| OpenMlsKvError::Serialization(format!("cbor encode: {e}")))?;
    pack_byte_arrays(&mut tree);
    let mut out = Vec::with_capacity(256);
    out.push(KV_CODEC_BINARY_V2);
    ciborium::into_writer(&tree, &mut out)
        .map_err(|e| OpenMlsKvError::Serialization(format!("cbor encode: {e}")))?;
    Ok(out)
}

/// Split a codec-2 (`0x02`-prefixed) `openmls_kv` frame into its CBOR payload, or return
/// `None` when `bytes` is empty or encoded in legacy codec-1 JSON.
#[inline]
pub(crate) const fn split_kv_codec2_payload(bytes: &[u8]) -> Option<&[u8]> {
    match bytes.split_first() {
        Some((&KV_CODEC_BINARY_V2, body)) => Some(body),
        _ => None,
    }
}

/// Classify whether a CBOR integer fits losslessly inside a packed `Tag(6, Bytes)` byte slice.
#[inline]
pub(crate) const fn cbor_int_to_packed_byte(val: i128) -> Option<u8> {
    if val >= 0 && val <= 255 {
        Some(val as u8)
    } else {
        None
    }
}

/// Decode an `openmls_kv` entity value in either codec: codec 2 (prefix + CBOR) or legacy JSON.
/// Legacy rows are rewritten in codec 2 the next time OpenMLS writes them (lazy migration).
///
/// A codec-2 value is deserialized straight from the row. Packed byte arrays are expanded as the
/// decoder reads them ([`PackedByteArrayExpander`]), so the heap holds the result and not a CBOR
/// tree with one node per stored byte.
pub fn decode_kv_value<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, OpenMlsKvError> {
    match split_kv_codec2_payload(bytes) {
        Some(body) => ciborium::from_reader(PackedByteArrayExpander::new(body))
            .map_err(|e| OpenMlsKvError::Serialization(format!("cbor decode: {e}"))),
        None => Ok(serde_json::from_slice(bytes)?),
    }
}

/// Streaming pure packing kernel called directly by [`pack_byte_arrays`] and [`try_pack_cbor_bytes`]:
/// short-circuits on the first non-byte element before allocating any output buffer.
#[allow(dead_code)] // referenced only by tests and by `cfg(kani)` proofs
fn try_pack_cbor_bytes_iter(
    len_hint: usize,
    mut items: impl Iterator<Item = Option<i128>>,
) -> Option<Vec<u8>> {
    let first = items.next()?.and_then(cbor_int_to_packed_byte)?;
    let mut out = Vec::with_capacity(len_hint);
    out.push(first);
    for opt in items {
        out.push(opt.and_then(cbor_int_to_packed_byte)?);
    }
    Some(out)
}

/// Pure packing kernel called directly by Kani proofs (delegating to [`try_pack_cbor_bytes_iter`]):
/// packs a non-empty sequence of optional CBOR integer values into raw bytes iff every element is
/// an integer in `0..=255`.
#[allow(dead_code)] // referenced only by tests and by `cfg(kani)` proofs
pub(crate) fn try_pack_cbor_bytes(ints: &[Option<i128>]) -> Option<Vec<u8>> {
    try_pack_cbor_bytes_iter(ints.len(), ints.iter().copied())
}

/// Pure zero-allocation unpacking iterator: the exact CBOR integer sequence that packed `Tag(6)`
/// bytes stand for. It is the reference for the Kani proof and for [`unpack_byte_arrays`];
/// production decoding expands the same integers as a stream ([`PackedByteArrayExpander`]).
#[allow(dead_code)] // referenced only by tests and by `cfg(kani)` proofs
pub(crate) fn unpack_cbor_bytes_iter(bytes: &[u8]) -> impl ExactSizeIterator<Item = i128> + '_ {
    bytes.iter().map(|&b| i128::from(b))
}

#[cfg(test)]
fn cbor_int_of(item: &ciborium::Value) -> Option<i128> {
    match item {
        ciborium::Value::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

/// Tree form of the packing that [`ByteArrayPacker`] performs on the byte stream; the reference
/// the packer is tested against.
#[cfg(test)]
pub(crate) fn pack_byte_arrays(value: &mut ciborium::Value) {
    match value {
        ciborium::Value::Array(items) => {
            if let Some(bytes) =
                try_pack_cbor_bytes_iter(items.len(), items.iter().map(cbor_int_of))
            {
                *value = ciborium::Value::Tag(
                    PACKED_BYTE_ARRAY_TAG,
                    Box::new(ciborium::Value::Bytes(bytes)),
                );
            } else {
                items.iter_mut().for_each(pack_byte_arrays);
            }
        }
        ciborium::Value::Map(entries) => entries.iter_mut().for_each(|(k, v)| {
            pack_byte_arrays(k);
            pack_byte_arrays(v);
        }),
        ciborium::Value::Tag(_, inner) => pack_byte_arrays(inner),
        _ => {}
    }
}

/// Tree form of the unpacking that [`PackedByteArrayExpander`] performs on the byte stream. It
/// costs one tree node per byte, so it is kept only as the reference the expander is tested
/// against.
#[cfg(test)]
pub(crate) fn unpack_byte_arrays(value: &mut ciborium::Value) {
    match value {
        ciborium::Value::Tag(PACKED_BYTE_ARRAY_TAG, inner)
            if matches!(**inner, ciborium::Value::Bytes(_)) =>
        {
            if let ciborium::Value::Bytes(bytes) = &**inner {
                let items = unpack_cbor_bytes_iter(bytes)
                    .map(|n| ciborium::Value::Integer((n as u8).into()))
                    .collect();
                *value = ciborium::Value::Array(items);
            }
        }
        ciborium::Value::Array(items) => items.iter_mut().for_each(unpack_byte_arrays),
        ciborium::Value::Map(entries) => entries.iter_mut().for_each(|(k, v)| {
            unpack_byte_arrays(k);
            unpack_byte_arrays(v);
        }),
        ciborium::Value::Tag(_, inner) => unpack_byte_arrays(inner),
        _ => {}
    }
}

/// Low-level synchronous key-value backend over `openmls_kv`.
pub trait KvBackend {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError>;

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError>;

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError>;

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError>;

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError>;

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError>;
}

impl<T: KvBackend + ?Sized> KvBackend for &T {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        (**self).kv_get(version, scope, key)
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        (**self).kv_put(version, scope, key, value)
    }

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        (**self).kv_delete(version, scope, key)
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        (**self).kv_list_keys_in_scope(version, scope)
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        (**self).kv_list_entries_in_scope(version, scope)
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        (**self).kv_count_all()
    }
}

impl<T: KvBackend + ?Sized> KvBackend for std::rc::Rc<T> {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        (**self).kv_get(version, scope, key)
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        (**self).kv_put(version, scope, key, value)
    }

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        (**self).kv_delete(version, scope, key)
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        (**self).kv_list_keys_in_scope(version, scope)
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        (**self).kv_list_entries_in_scope(version, scope)
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        (**self).kv_count_all()
    }
}

impl<T: KvBackend + ?Sized> KvBackend for std::sync::Arc<T> {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        (**self).kv_get(version, scope, key)
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        (**self).kv_put(version, scope, key, value)
    }

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        (**self).kv_delete(version, scope, key)
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        (**self).kv_list_keys_in_scope(version, scope)
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        (**self).kv_list_entries_in_scope(version, scope)
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        (**self).kv_count_all()
    }
}

/// Recorded `openmls_kv` write/delete batch (`Spec §6.1` / `I6`).
///
/// Commit transitions journal the serialized batch before HTTP and apply it only
/// after acceptance, including recovery from an own sequenced Commit after restart.
/// Application sends instead reserve their sender generation before dispatch:
/// a timeout cannot prove the ciphertext was not published.
#[derive(Clone, Default)]
pub struct KvWriteBatch {
    /// Sorted unique `((version, scope, key), Option<value>)` sequence — preserves deterministic
    /// serialization order identical to `BTreeMap` while avoiding per-lookup `String`/`Vec`
    /// allocations on `KvWriteOverlay::kv_get`.
    entries: Vec<((u16, String, Vec<u8>), Option<Vec<u8>>)>,
}

impl Zeroize for KvWriteBatch {
    fn zeroize(&mut self) {
        for ((_, _, key), value) in &mut self.entries {
            key.zeroize();
            if let Some(val) = value.as_mut() {
                val.zeroize();
            }
        }
        self.entries.clear();
    }
}

impl Drop for KvWriteBatch {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for KvWriteBatch {}

impl std::fmt::Debug for KvWriteBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvWriteBatch")
            .field("entries", &self.entries.len())
            .finish()
    }
}

// JSON object keys cannot represent the composite KV key; encode ordered entries as a sequence.
impl serde::Serialize for KvWriteBatch {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.entries.iter().map(|(k, v)| (k, v)))
    }
}

impl<'de> serde::Deserialize<'de> for KvWriteBatch {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BatchVisitor;

        impl<'de> serde::de::Visitor<'de> for BatchVisitor {
            type Value = KvWriteBatch;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an OpenMLS KV write/delete entry sequence")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut batch = KvWriteBatch::new();
                while let Some((key, value)) = seq.next_element()? {
                    batch.upsert(key, value);
                }
                Ok(batch)
            }
        }

        deserializer.deserialize_seq(BatchVisitor)
    }
}

impl KvWriteBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn get_staged(&self, version: u16, scope: &str, key: &[u8]) -> Option<&Option<Vec<u8>>> {
        self.entries
            .binary_search_by(|((v, s, k), _)| {
                v.cmp(&version)
                    .then_with(|| s.as_str().cmp(scope))
                    .then_with(|| k.as_slice().cmp(key))
            })
            .ok()
            .map(|idx| &self.entries[idx].1)
    }

    fn upsert(&mut self, key: (u16, String, Vec<u8>), value: Option<Vec<u8>>) {
        match self
            .entries
            .binary_search_by(|(existing, _)| existing.cmp(&key))
        {
            Ok(idx) => {
                if let Some(old) = self.entries[idx].1.as_mut() {
                    old.zeroize();
                }
                self.entries[idx].1 = value;
            }
            Err(idx) => self.entries.insert(idx, (key, value)),
        }
    }

    pub fn apply<B: KvBackend>(&self, backend: &B) -> Result<(), OpenMlsKvError> {
        for ((version, scope, key), value_opt) in &self.entries {
            match value_opt {
                Some(val) => backend.kv_put(*version, scope, key, val)?,
                None => backend.kv_delete(*version, scope, key)?,
            }
        }
        Ok(())
    }
}

/// Read-only empty [`KvBackend`] base for in-memory staging with [`KvWriteOverlay`].
///
/// All reads report an empty store; writes are expected to be intercepted by a wrapping
/// [`KvWriteOverlay`] and later applied atomically to a persistent backend via [`KvWriteBatch::apply`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyKvBackend;

impl KvBackend for EmptyKvBackend {
    fn kv_get(
        &self,
        _version: u16,
        _scope: &str,
        _key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        Ok(None)
    }

    fn kv_put(
        &self,
        _version: u16,
        _scope: &str,
        _key: &[u8],
        _value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        Err(OpenMlsKvError::Sql(
            "EmptyKvBackend does not accept direct writes; wrap in KvWriteOverlay".to_string(),
        ))
    }

    fn kv_delete(&self, _version: u16, _scope: &str, _key: &[u8]) -> Result<(), OpenMlsKvError> {
        Err(OpenMlsKvError::Sql(
            "EmptyKvBackend does not accept direct deletes; wrap in KvWriteOverlay".to_string(),
        ))
    }

    fn kv_list_keys_in_scope(
        &self,
        _version: u16,
        _scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        Ok(Vec::new())
    }

    fn kv_list_entries_in_scope(
        &self,
        _version: u16,
        _scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        Ok(Vec::new())
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        Ok(0)
    }
}

/// Copy-on-write `KvBackend` overlay reading unmodified keys from `base` and
/// buffering all `kv_put`/`kv_delete` calls in memory.
pub struct KvWriteOverlay<B> {
    base: B,
    batch: std::cell::RefCell<KvWriteBatch>,
}

impl<B> KvWriteOverlay<B> {
    pub fn new(base: B) -> Self {
        Self {
            base,
            batch: std::cell::RefCell::new(KvWriteBatch::new()),
        }
    }

    pub fn into_batch(self) -> KvWriteBatch {
        self.batch.into_inner()
    }

    pub fn clone_batch(&self) -> KvWriteBatch {
        self.batch.borrow().clone()
    }
}

impl<B: KvBackend> KvBackend for KvWriteOverlay<B> {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        if let Some(staged) = self.batch.borrow().get_staged(version, scope, key) {
            return Ok(staged.clone());
        }
        self.base.kv_get(version, scope, key)
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        self.batch.borrow_mut().upsert(
            (version, scope.to_string(), key.to_vec()),
            Some(value.to_vec()),
        );
        Ok(())
    }

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        self.batch
            .borrow_mut()
            .upsert((version, scope.to_string(), key.to_vec()), None);
        Ok(())
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        Ok(self
            .kv_list_entries_in_scope(version, scope)?
            .into_iter()
            .map(|(k, _)| k)
            .collect())
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        let mut merged: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = self
            .base
            .kv_list_entries_in_scope(version, scope)?
            .into_iter()
            .collect();
        for ((v, s, k), val_opt) in &self.batch.borrow().entries {
            if *v == version && s == scope {
                match val_opt {
                    Some(val) => {
                        merged.insert(k.clone(), val.clone());
                    }
                    None => {
                        merged.remove(k);
                    }
                }
            }
        }
        Ok(merged.into_iter().collect())
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        let base_count = self.base.kv_count_all()? as isize;
        let mut delta: isize = 0;
        for ((v, s, k), val_opt) in &self.batch.borrow().entries {
            let existed = self.base.kv_get(*v, s, k)?.is_some();
            delta += overlay_entry_count_delta(existed, val_opt.is_some());
        }
        Ok((base_count + delta).max(0) as usize)
    }
}

/// Pure signed count delta contributed by one staged [`KvWriteBatch`] entry against `base`.
#[inline]
pub(crate) const fn overlay_entry_count_delta(
    existed_in_base: bool,
    staged_is_some: bool,
) -> isize {
    if !existed_in_base && staged_is_some {
        1
    } else if existed_in_base && !staged_is_some {
        -1
    } else {
        0
    }
}

/// Unified single-table `StorageProvider<CURRENT_VERSION>` over `openmls_kv`.
pub struct OpenMlsKvStorage<B> {
    backend: B,
    /// Test-only: write codec-1 (legacy JSON) values, to build pre-migration fixtures.
    #[cfg(test)]
    legacy_json_writes: bool,
    #[cfg(not(target_arch = "wasm32"))]
    keychain: Option<Arc<dyn KeychainAccess>>,
    #[cfg(not(target_arch = "wasm32"))]
    sync_keychain: Option<Arc<dyn crate::keychain::SyncKeychainAccess>>,
}

impl<B: KvBackend> OpenMlsKvStorage<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            #[cfg(test)]
            legacy_json_writes: false,
            #[cfg(not(target_arch = "wasm32"))]
            keychain: None,
            #[cfg(not(target_arch = "wasm32"))]
            sync_keychain: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_keychain(backend: B, keychain: Arc<dyn KeychainAccess>) -> Self {
        Self {
            backend,
            #[cfg(test)]
            legacy_json_writes: false,
            keychain: Some(keychain),
            sync_keychain: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_sync_keychain(
        backend: B,
        sync_keychain: Arc<dyn crate::keychain::SyncKeychainAccess>,
    ) -> Self {
        let async_kc: Arc<dyn KeychainAccess> = sync_keychain.clone();
        Self {
            backend,
            #[cfg(test)]
            legacy_json_writes: false,
            keychain: Some(async_kc),
            sync_keychain: Some(sync_keychain),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Create a temporary copy-on-write staging storage backed by a [`KvWriteOverlay`] over a
    /// clone of `self.backend`, preserving any platform Keychain hooks (`Workstream C C-Q1`).
    ///
    /// Dropping the returned storage without calling [`KvWriteBatch::apply`] discards every
    /// write/delete (including OpenMLS's premature one-time KeyPackage consumption in
    /// `StagedWelcome::new_from_welcome`, `openmls#2316`).
    pub fn staging_overlay(&self) -> OpenMlsKvStorage<KvWriteOverlay<B>>
    where
        B: Clone,
    {
        OpenMlsKvStorage {
            backend: KvWriteOverlay::new(self.backend.clone()),
            #[cfg(test)]
            legacy_json_writes: self.legacy_json_writes,
            #[cfg(not(target_arch = "wasm32"))]
            keychain: self.keychain.clone(),
            #[cfg(not(target_arch = "wasm32"))]
            sync_keychain: self.sync_keychain.clone(),
        }
    }

    /// Consume this storage and return its underlying backend.
    pub fn into_backend(self) -> B {
        self.backend
    }

    #[cfg(test)]
    fn new_legacy_json_for_test(backend: B) -> Self {
        let mut storage = Self::new(backend);
        storage.legacy_json_writes = true;
        storage
    }

    fn encode<T: serde::Serialize + ?Sized>(&self, value: &T) -> Result<Vec<u8>, OpenMlsKvError> {
        #[cfg(test)]
        if self.legacy_json_writes {
            return Ok(serde_json::to_vec(value)?);
        }
        encode_kv_value(value)
    }

    fn write_entity<E: Entity<CURRENT_VERSION>>(
        &self,
        scope: &str,
        key: &[u8],
        value: &E,
    ) -> Result<(), OpenMlsKvError> {
        let bytes = self.encode(value)?;
        self.backend.kv_put(CURRENT_VERSION, scope, key, &bytes)
    }

    fn read_entity<E: Entity<CURRENT_VERSION>>(
        &self,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<E>, OpenMlsKvError> {
        match self.backend.kv_get(CURRENT_VERSION, scope, key)? {
            Some(bytes) => Ok(Some(decode_kv_value(&bytes)?)),
            None => Ok(None),
        }
    }

    fn delete_key(&self, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        self.backend.kv_delete(CURRENT_VERSION, scope, key)
    }

    fn read_list<E: Entity<CURRENT_VERSION>>(
        &self,
        scope: &str,
        key: &[u8],
    ) -> Result<Vec<E>, OpenMlsKvError> {
        let raw_items: Vec<Vec<u8>> = match self.backend.kv_get(CURRENT_VERSION, scope, key)? {
            Some(bytes) => decode_kv_value(&bytes)?,
            None => return Ok(Vec::new()),
        };
        raw_items
            .into_iter()
            .map(|b| serde_json::from_slice(&b).map_err(OpenMlsKvError::from))
            .collect()
    }

    fn append_to_list(
        &self,
        scope: &str,
        key: &[u8],
        item_bytes: Vec<u8>,
    ) -> Result<(), OpenMlsKvError> {
        let mut raw_items: Vec<Vec<u8>> = match self.backend.kv_get(CURRENT_VERSION, scope, key)? {
            Some(bytes) => decode_kv_value(&bytes)?,
            None => Vec::new(),
        };
        raw_items.push(item_bytes);
        let encoded = self.encode(&raw_items)?;
        self.backend.kv_put(CURRENT_VERSION, scope, key, &encoded)
    }

    fn remove_from_list(
        &self,
        scope: &str,
        key: &[u8],
        item_bytes: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        let mut raw_items: Vec<Vec<u8>> = match self.backend.kv_get(CURRENT_VERSION, scope, key)? {
            Some(bytes) => decode_kv_value(&bytes)?,
            None => Vec::new(),
        };
        if let Some(pos) = raw_items.iter().position(|x| x.as_slice() == item_bytes) {
            raw_items.remove(pos);
        }
        let encoded = self.encode(&raw_items)?;
        self.backend.kv_put(CURRENT_VERSION, scope, key, &encoded)
    }
}

fn epoch_key_pairs_id(
    group_id: &impl traits::GroupId<CURRENT_VERSION>,
    epoch: &impl traits::EpochKey<CURRENT_VERSION>,
    leaf_index: u32,
) -> Result<Vec<u8>, OpenMlsKvError> {
    let mut key = serde_json::to_vec(group_id)?;
    key.extend_from_slice(&serde_json::to_vec(epoch)?);
    key.extend_from_slice(&serde_json::to_vec(&leaf_index)?);
    Ok(key)
}

impl<B: KvBackend> StorageProvider<CURRENT_VERSION> for OpenMlsKvStorage<B> {
    type Error = OpenMlsKvError;

    fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        let pair_key = serde_json::to_vec(&(group_id, proposal_ref))?;
        self.write_entity(SCOPE_QUEUED_PROPOSAL, &pair_key, proposal)?;
        let gid_key = serde_json::to_vec(group_id)?;
        let ref_bytes = serde_json::to_vec(proposal_ref)?;
        self.append_to_list(SCOPE_PROPOSAL_QUEUE_REFS, &gid_key, ref_bytes)
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.read_list(SCOPE_PROPOSAL_QUEUE_REFS, &serde_json::to_vec(group_id)?)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        let refs: Vec<ProposalRef> =
            self.read_list(SCOPE_PROPOSAL_QUEUE_REFS, &serde_json::to_vec(group_id)?)?;
        refs.into_iter()
            .map(|proposal_ref| {
                let pair_key = serde_json::to_vec(&(group_id, &proposal_ref))?;
                let proposal: QueuedProposal = self
                    .read_entity(SCOPE_QUEUED_PROPOSAL, &pair_key)?
                    .ok_or_else(|| {
                        OpenMlsKvError::Serialization("missing queued proposal".into())
                    })?;
                Ok((proposal_ref, proposal))
            })
            .collect()
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let gid_key = serde_json::to_vec(group_id)?;
        let refs: Vec<ProposalRef> = self.read_list(SCOPE_PROPOSAL_QUEUE_REFS, &gid_key)?;
        for proposal_ref in &refs {
            let pair_key = serde_json::to_vec(&(group_id, proposal_ref))?;
            self.delete_key(SCOPE_QUEUED_PROPOSAL, &pair_key)?;
        }
        self.delete_key(SCOPE_PROPOSAL_QUEUE_REFS, &gid_key)
    }

    fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        let gid_key = serde_json::to_vec(group_id)?;
        let ref_bytes = serde_json::to_vec(proposal_ref)?;
        self.remove_from_list(SCOPE_PROPOSAL_QUEUE_REFS, &gid_key, &ref_bytes)?;
        let pair_key = serde_json::to_vec(&(group_id, proposal_ref))?;
        self.delete_key(SCOPE_QUEUED_PROPOSAL, &pair_key)
    }

    fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.write_entity(SCOPE_TREE, &serde_json::to_vec(group_id)?, tree)
    }

    fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.read_entity(SCOPE_TREE, &serde_json::to_vec(group_id)?)
    }

    fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_TREE, &serde_json::to_vec(group_id)?)
    }

    fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_GROUP_CONTEXT,
            &serde_json::to_vec(group_id)?,
            group_context,
        )
    }

    fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.read_entity(SCOPE_GROUP_CONTEXT, &serde_json::to_vec(group_id)?)
    }

    fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_GROUP_CONTEXT, &serde_json::to_vec(group_id)?)
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_INTERIM_TRANSCRIPT_HASH,
            &serde_json::to_vec(group_id)?,
            interim_transcript_hash,
        )
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.read_entity(
            SCOPE_INTERIM_TRANSCRIPT_HASH,
            &serde_json::to_vec(group_id)?,
        )
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(
            SCOPE_INTERIM_TRANSCRIPT_HASH,
            &serde_json::to_vec(group_id)?,
        )
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_CONFIRMATION_TAG,
            &serde_json::to_vec(group_id)?,
            confirmation_tag,
        )
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.read_entity(SCOPE_CONFIRMATION_TAG, &serde_json::to_vec(group_id)?)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_CONFIRMATION_TAG, &serde_json::to_vec(group_id)?)
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        let pk_bytes = serde_json::to_vec(public_key)?;
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(sync_kc) = &self.sync_keychain {
            let key = format!("sig_key_{}", hex::encode(&pk_bytes));
            let value = serde_json::to_vec(signature_key_pair)?;
            sync_kc.write_sync(key, value)?;
            return Ok(());
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(keychain) = &self.keychain {
            let key = format!("sig_key_{}", hex::encode(&pk_bytes));
            let value = serde_json::to_vec(signature_key_pair)?;
            crate::async_runtime::block_on(async { keychain.write(key, value).await })?;
            return Ok(());
        }
        self.write_entity(SCOPE_SIGNATURE_KEY_PAIR, &pk_bytes, signature_key_pair)
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        let pk_bytes = serde_json::to_vec(public_key)?;
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(sync_kc) = &self.sync_keychain {
            let key = format!("sig_key_{}", hex::encode(&pk_bytes));
            return match sync_kc.read_sync(key)? {
                Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
                None => Ok(None),
            };
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(keychain) = &self.keychain {
            let key = format!("sig_key_{}", hex::encode(&pk_bytes));
            return match crate::async_runtime::block_on(async { keychain.read(key).await })? {
                Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
                None => Ok(None),
            };
        }
        self.read_entity(SCOPE_SIGNATURE_KEY_PAIR, &pk_bytes)
    }

    fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        let pk_bytes = serde_json::to_vec(public_key)?;
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(sync_kc) = &self.sync_keychain {
            let key = format!("sig_key_{}", hex::encode(&pk_bytes));
            sync_kc.delete_sync(key)?;
            return Ok(());
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(keychain) = &self.keychain {
            let key = format!("sig_key_{}", hex::encode(&pk_bytes));
            crate::async_runtime::block_on(async { keychain.delete(key).await })?;
            return Ok(());
        }
        self.delete_key(SCOPE_SIGNATURE_KEY_PAIR, &pk_bytes)
    }

    fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_KEY_PACKAGE,
            &serde_json::to_vec(hash_ref)?,
            key_package,
        )
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.read_entity(SCOPE_KEY_PACKAGE, &serde_json::to_vec(hash_ref)?)
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_KEY_PACKAGE, &serde_json::to_vec(hash_ref)?)
    }

    fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.write_entity(SCOPE_PSK, &serde_json::to_vec(psk_id)?, psk)
    }

    fn psk<PskBundle: traits::PskBundle<CURRENT_VERSION>, PskId: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.read_entity(SCOPE_PSK, &serde_json::to_vec(psk_id)?)
    }

    fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_PSK, &serde_json::to_vec(psk_id)?)
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_ENCRYPTION_KEY_PAIR,
            &serde_json::to_vec(public_key)?,
            key_pair,
        )
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.read_entity(SCOPE_ENCRYPTION_KEY_PAIR, &serde_json::to_vec(public_key)?)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_ENCRYPTION_KEY_PAIR, &serde_json::to_vec(public_key)?)
    }

    fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_GROUP_STATE,
            &serde_json::to_vec(group_id)?,
            group_state,
        )
    }

    fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.read_entity(SCOPE_GROUP_STATE, &serde_json::to_vec(group_id)?)
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_GROUP_STATE, &serde_json::to_vec(group_id)?)
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_MESSAGE_SECRETS,
            &serde_json::to_vec(group_id)?,
            message_secrets,
        )
    }

    fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.read_entity(SCOPE_MESSAGE_SECRETS, &serde_json::to_vec(group_id)?)
    }

    fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_MESSAGE_SECRETS, &serde_json::to_vec(group_id)?)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_RESUMPTION_PSK_STORE,
            &serde_json::to_vec(group_id)?,
            resumption_psk_store,
        )
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.read_entity(SCOPE_RESUMPTION_PSK_STORE, &serde_json::to_vec(group_id)?)
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_RESUMPTION_PSK_STORE, &serde_json::to_vec(group_id)?)
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_OWN_LEAF_NODE_INDEX,
            &serde_json::to_vec(group_id)?,
            own_leaf_index,
        )
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.read_entity(SCOPE_OWN_LEAF_NODE_INDEX, &serde_json::to_vec(group_id)?)
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_OWN_LEAF_NODE_INDEX, &serde_json::to_vec(group_id)?)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_EPOCH_SECRETS,
            &serde_json::to_vec(group_id)?,
            group_epoch_secrets,
        )
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.read_entity(SCOPE_EPOCH_SECRETS, &serde_json::to_vec(group_id)?)
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_EPOCH_SECRETS, &serde_json::to_vec(group_id)?)
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        let bytes = self.encode(key_pairs)?;
        self.backend
            .kv_put(CURRENT_VERSION, SCOPE_EPOCH_KEY_PAIRS, &key, &bytes)
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        match self
            .backend
            .kv_get(CURRENT_VERSION, SCOPE_EPOCH_KEY_PAIRS, &key)?
        {
            Some(bytes) => Ok(decode_kv_value(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        self.delete_key(SCOPE_EPOCH_KEY_PAIRS, &key)
    }

    fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.write_entity(SCOPE_JOIN_CONFIG, &serde_json::to_vec(group_id)?, config)
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.read_entity(SCOPE_JOIN_CONFIG, &serde_json::to_vec(group_id)?)
    }

    fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_JOIN_CONFIG, &serde_json::to_vec(group_id)?)
    }

    fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        let gid_key = serde_json::to_vec(group_id)?;
        let leaf_bytes = serde_json::to_vec(leaf_node)?;
        self.append_to_list(SCOPE_OWN_LEAF_NODES, &gid_key, leaf_bytes)
    }

    fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.read_list(SCOPE_OWN_LEAF_NODES, &serde_json::to_vec(group_id)?)
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(SCOPE_OWN_LEAF_NODES, &serde_json::to_vec(group_id)?)
    }

    fn write_application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        application_export_tree: &ApplicationExportTree,
    ) -> Result<(), Self::Error> {
        self.write_entity(
            SCOPE_APPLICATION_EXPORT_TREE,
            &serde_json::to_vec(group_id)?,
            application_export_tree,
        )
    }

    fn application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ApplicationExportTree>, Self::Error> {
        self.read_entity(
            SCOPE_APPLICATION_EXPORT_TREE,
            &serde_json::to_vec(group_id)?,
        )
    }

    fn delete_application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_key(
            SCOPE_APPLICATION_EXPORT_TREE,
            &serde_json::to_vec(group_id)?,
        )
    }
}

/// `OpenMlsProvider` combining `LibcruxCrypto` (X-Wing PQ) with [`OpenMlsKvStorage`].
pub struct OpenMlsKvProvider<B> {
    crypto: LibcruxCrypto,
    storage: OpenMlsKvStorage<B>,
}

impl<B: KvBackend> OpenMlsKvProvider<B> {
    pub fn new(storage: OpenMlsKvStorage<B>) -> Result<Self, MLSError> {
        let crypto = LibcruxCrypto::new()
            .map_err(|e| MLSError::Internal(format!("LibcruxCrypto init failed: {e:?}")))?;
        Ok(Self { crypto, storage })
    }

    pub fn storage_ref(&self) -> &OpenMlsKvStorage<B> {
        &self.storage
    }
}

impl<B: KvBackend> OpenMlsProvider for OpenMlsKvProvider<B> {
    type CryptoProvider = LibcruxCrypto;
    type RandProvider = LibcruxCrypto;
    type StorageProvider = OpenMlsKvStorage<B>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod kv_codec_tests {
    use super::*;
    use crate::storage::MlsAccountDb;
    use openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// Runs inside every `encode_kv_value` call of a test build, so each value the unit tests
    /// store is also checked, byte for byte, against the tree-based encoding it replaced.
    pub(super) fn assert_same_bytes_as_tree_encoding<T: serde::Serialize + ?Sized>(
        value: &T,
        row: &[u8],
    ) {
        let reference = encode_kv_value_via_tree(value).unwrap();
        assert!(
            row == reference,
            "streaming and tree encodings differ: {} and {} bytes",
            row.len(),
            reference.len()
        );
    }

    /// In-memory `KvBackend` that records every stored value.
    #[derive(Default)]
    struct MapKv(RefCell<BTreeMap<(u16, String, Vec<u8>), Vec<u8>>>);

    impl KvBackend for MapKv {
        fn kv_get(&self, v: u16, s: &str, k: &[u8]) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
            Ok(self
                .0
                .borrow()
                .get(&(v, s.to_string(), k.to_vec()))
                .cloned())
        }
        fn kv_put(&self, v: u16, s: &str, k: &[u8], val: &[u8]) -> Result<(), OpenMlsKvError> {
            self.0
                .borrow_mut()
                .insert((v, s.to_string(), k.to_vec()), val.to_vec());
            Ok(())
        }
        fn kv_delete(&self, v: u16, s: &str, k: &[u8]) -> Result<(), OpenMlsKvError> {
            self.0.borrow_mut().remove(&(v, s.to_string(), k.to_vec()));
            Ok(())
        }
        fn kv_list_keys_in_scope(&self, v: u16, s: &str) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
            Ok(self
                .0
                .borrow()
                .keys()
                .filter(|(kv, ks, _)| *kv == v && ks == s)
                .map(|(_, _, k)| k.clone())
                .collect())
        }
        fn kv_list_entries_in_scope(
            &self,
            v: u16,
            s: &str,
        ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
            Ok(self
                .0
                .borrow()
                .iter()
                .filter(|((kv, ks, _), _)| *kv == v && ks == s)
                .map(|((_, _, k), val)| (k.clone(), val.clone()))
                .collect())
        }
        fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
            Ok(self.0.borrow().len())
        }
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct Sample {
        bytes: Vec<u8>,
        nested: Vec<Vec<u8>>,
        label: String,
        n: u64,
        opt: Option<i32>,
    }

    fn sample() -> Sample {
        Sample {
            bytes: (0..=255u8).collect(),
            nested: vec![vec![0, 1, 2], vec![200; 32]],
            label: "x".into(),
            n: u64::MAX,
            opt: None,
        }
    }

    #[test]
    fn codec2_round_trips_and_reads_legacy_json() {
        let v = sample();
        let new = encode_kv_value(&v).unwrap();
        assert_eq!(new[0], KV_CODEC_BINARY_V2);
        assert_eq!(new, encode_kv_value_via_tree(&v).unwrap());
        assert_eq!(decode_kv_value::<Sample>(&new).unwrap(), v);
        let legacy = serde_json::to_vec(&v).unwrap();
        assert_eq!(decode_kv_value::<Sample>(&legacy).unwrap(), v);
        // A build that only knows codec 1 must refuse a codec-2 row loudly, never misread it.
        assert!(serde_json::from_slice::<Sample>(&new).is_err());
        assert!(
            new.len() * 2 < legacy.len(),
            "{} vs {}",
            new.len(),
            legacy.len()
        );
    }

    #[test]
    fn untagged_join_config_round_trips_in_codec2() {
        // `MlsGroupJoinConfig` deserializes `PastEpochDeletionPolicy` through `serde(untagged)`.
        let cfg = MlsGroupJoinConfig::builder()
            .max_past_epochs(5)
            .use_ratchet_tree_extension(true)
            .build();
        let bytes = encode_kv_value(&cfg).unwrap();
        let back: MlsGroupJoinConfig = decode_kv_value(&bytes).unwrap();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&cfg).unwrap()
        );
    }

    /// An array of small integers is stored packed whatever its element type, so each element
    /// type has to read back through its own serde path, not only as a plain `u8`.
    #[test]
    fn packed_arrays_read_back_as_every_integer_shaped_element_type() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Index(u32);
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Shapes {
            newtypes: Vec<Index>,
            options: Vec<Option<u8>>,
            wide: Vec<u16>,
            signed: Vec<i64>,
            pair: (u8, u32),
            fixed: [u8; 32],
            keyed: BTreeMap<Vec<u8>, Vec<u8>>,
            nested: Vec<Vec<Index>>,
            empty: Vec<u8>,
        }
        let v = Shapes {
            newtypes: vec![Index(0), Index(23), Index(24), Index(255)],
            options: vec![Some(1), Some(200)],
            wide: vec![7, 255],
            signed: vec![0, 99],
            pair: (5, 250),
            fixed: [0xC6; 32],
            keyed: BTreeMap::from([(vec![1, 2], vec![3; 40]), (vec![9], vec![])]),
            nested: vec![vec![Index(1)], vec![], vec![Index(2), Index(3)]],
            empty: vec![],
        };
        let row = encode_kv_value(&v).unwrap();
        assert_eq!(decode_kv_value::<Shapes>(&row).unwrap(), v);
    }

    /// `serde(untagged)` buffers the value and replays it, which is a different decoder path
    /// from a typed field.
    #[test]
    fn packed_arrays_read_back_inside_an_untagged_enum() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        #[serde(untagged)]
        enum Either {
            Key { key: Vec<u8> },
            Many(Vec<Vec<u8>>),
        }
        for v in [
            Either::Key {
                key: vec![0xC6; 48],
            },
            Either::Many(vec![vec![1, 2, 3], vec![], vec![255; 30]]),
        ] {
            let row = encode_kv_value(&v).unwrap();
            assert_eq!(decode_kv_value::<Either>(&row).unwrap(), v);
        }
    }

    /// Every row of a real group reads back as the same CBOR value the tree-based decode step
    /// this replaced produced from it.
    #[test]
    fn real_group_rows_decode_to_what_the_tree_decode_produced() {
        let kv = MapKv::default();
        create_group_state(OpenMlsKvStorage::new(&kv));
        let rows = kv.0.borrow();
        assert!(
            rows.len() > 5,
            "expected a full group state, got {} rows",
            rows.len()
        );
        for ((_, scope, _), row) in rows.iter() {
            let body = split_kv_codec2_payload(row).expect("codec-2 row");
            let mut tree: ciborium::Value = ciborium::from_reader(body).unwrap();
            unpack_byte_arrays(&mut tree);
            let decoded: ciborium::Value = decode_kv_value(row).unwrap();
            assert_eq!(decoded, tree, "scope {scope}");
        }
    }

    fn create_group_state(storage: OpenMlsKvStorage<&MapKv>) -> GroupId {
        let provider = OpenMlsKvProvider::new(storage).unwrap();
        let cs = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let signer = SignatureKeyPair::new(cs.signature_algorithm()).unwrap();
        let credential = BasicCredential::new(b"alice".to_vec());
        let cwk = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };
        let group = MlsGroup::builder()
            .with_group_id(GroupId::from_slice(&[7u8; 32]))
            .ciphersuite(cs)
            .use_ratchet_tree_extension(true)
            .build(&provider, &signer, cwk)
            .unwrap();
        group.group_id().clone()
    }

    fn total(kv: &MapKv) -> usize {
        kv.0.borrow().values().map(Vec::len).sum()
    }

    /// Size of a real OpenMLS group state under both codecs, and lazy migration of legacy rows.
    #[test]
    fn real_group_state_shrinks_and_legacy_rows_migrate_lazily() {
        let codec2 = MapKv::default();
        create_group_state(OpenMlsKvStorage::new(&codec2));
        let legacy = MapKv::default();
        let gid = create_group_state(OpenMlsKvStorage::new_legacy_json_for_test(&legacy));
        let (legacy_total, codec2_total) = (total(&legacy), total(&codec2));
        let mut per_scope = BTreeMap::<String, (usize, usize)>::new();
        for ((_, scope, _), v) in legacy.0.borrow().iter() {
            per_scope.entry(scope.clone()).or_default().0 += v.len();
        }
        for ((_, scope, _), v) in codec2.0.borrow().iter() {
            per_scope.entry(scope.clone()).or_default().1 += v.len();
        }
        eprintln!(
            "PERF openmls_kv 1-member group: json={legacy_total}B codec2={codec2_total}B ({:.1}% smaller) per-scope(json,codec2)={per_scope:?}",
            100.0 * (1.0 - codec2_total as f64 / legacy_total as f64)
        );
        assert!(
            codec2_total * 5 < legacy_total * 3,
            "codec 2 must save at least 40%"
        );
        assert!(legacy
            .0
            .borrow()
            .values()
            .all(|v| v.first() != Some(&KV_CODEC_BINARY_V2)));

        // The new reader loads the all-JSON store; a rewrite moves the touched rows to codec 2.
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&legacy)).unwrap();
        let mut group = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
        let epoch = group.epoch();
        group
            .set_configuration(
                provider.storage(),
                &MlsGroupJoinConfig::builder().max_past_epochs(3).build(),
            )
            .unwrap();
        let migrated = legacy
            .0
            .borrow()
            .values()
            .filter(|v| v.first() == Some(&KV_CODEC_BINARY_V2))
            .count();
        assert!(migrated >= 1);
        let reloaded = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
        assert_eq!(reloaded.epoch(), epoch);
        assert_eq!(
            reloaded.epoch_authenticator().as_slice(),
            group.epoch_authenticator().as_slice()
        );
    }

    #[test]
    fn native_open_records_kv_codec_2() {
        let db = MlsAccountDb::open_in_memory_for_test().unwrap();
        let codec = db
            .read_tx(|tx| tx.get_account_meta(crate::storage::KV_CODEC_KEY))
            .unwrap();
        assert_eq!(codec.as_deref(), Some(crate::storage::KV_CODEC_VERSION));
    }

    #[test]
    fn kv_write_batch_zeroizes_and_redacts_debug() {
        let mut batch = KvWriteBatch::new();
        let secret_val = b"pq-key-package-private-material-sentinel".to_vec();
        batch.upsert(
            (
                CURRENT_VERSION,
                SCOPE_KEY_PACKAGE.to_string(),
                b"kp-ref".to_vec(),
            ),
            Some(secret_val),
        );
        let debug_str = format!("{batch:?}");
        assert!(
            !debug_str.contains("pq-key-package-private-material-sentinel"),
            "KvWriteBatch Debug must redact staged secret material"
        );
        assert!(debug_str.contains("entries: 1"));

        batch.zeroize();
        assert!(batch.is_empty());
    }
}
