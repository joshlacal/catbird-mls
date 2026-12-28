//! Strict DID document resolution and its local cache (native).
//!
//! Every native resolver in this crate (the live plane, the Labyrinth transport gateway and the
//! archive gateway) calls [`resolve_did_document_strict`]:
//!
//! * The URL comes from [`super::did_url::did_document_url`]: the PLC directory for `did:plc`, the
//!   host's own `did.json` for `did:web`. No account PDS is asked about any DID, the account's own
//!   included, and no request carries credentials.
//! * A redirect is refused, the body is bounded, and the document's `id` must equal the DID.
//! * A fetched document replaces the cached `did_doc:<did>` row and its `did_doc_meta:<did>`
//!   provenance row in one transaction, so the row is never absent between the old and new
//!   document. Background receipt verification checks both rows in its write transaction.
//! * When the network fails, a cached document is served only if this resolver wrote it within
//!   [`DID_DOC_CACHE_TTL_MS`]. A row with no provenance (written by an earlier build, possibly from
//!   an account PDS) or an older one is not served; the caller fails closed instead.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::chat_wire;
use super::did_url::{bare_did, did_document_url};
use super::traits::PlatformTransport;
use crate::error::MLSError;
use crate::storage::{MlsAccountDb, SqlReadTx};

/// Largest DID document accepted from a resolver (64 KiB).
pub(crate) const MAX_DID_DOCUMENT_BYTES: usize = 64 * 1024;
/// How long a cached document may stand in for an unreachable resolver (7 days).
pub(crate) const DID_DOC_CACHE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Online cache freshness window for sequencer receipt keys before re-checking DID document rotation (60s).
pub(crate) const ONLINE_SEQUENCER_DID_CACHE_TTL_MS: i64 = 60_000;
/// Provenance tag for cache rows written by [`resolve_did_document_strict`].
pub(crate) const DID_DOC_CACHE_SOURCE: &str = "strict-v1";

pub(crate) fn did_doc_cache_key(did: &str) -> String {
    format!("did_doc:{did}")
}

pub(crate) fn did_doc_meta_key(did: &str) -> String {
    format!("did_doc_meta:{did}")
}

/// Sticky until the account explicitly reviews a repository signing-key change.
pub(crate) fn did_identity_changed_key(did: &str) -> String {
    format!("did_identity_changed:{}", bare_did(did))
}

/// Provenance stored beside a cached DID document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DidDocCacheMeta {
    pub source: String,
    pub fetched_at_ms: i64,
    /// `publicKeyMultibase` of the document's `#atproto` verification method, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atproto_key: Option<String>,
}

/// What one resolution observed, for callers that track identity changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DidDocObservation {
    pub did: String,
    pub previous_atproto_key: Option<String>,
    pub current_atproto_key: Option<String>,
}

impl DidDocObservation {
    /// The `#atproto` key differs from the one this resolver last fetched for the DID.
    #[cfg(test)]
    pub fn atproto_key_changed(&self) -> bool {
        self.previous_atproto_key.is_some() && self.previous_atproto_key != self.current_atproto_key
    }
}

/// `publicKeyMultibase` of the `#atproto` verification method in `doc`.
pub(crate) fn atproto_key_multibase(doc: &Value, did: &str) -> Option<String> {
    let methods = doc.get("verificationMethod")?.as_array()?;
    let full_id = format!("{did}#atproto");
    methods
        .iter()
        .find(|method| {
            matches!(
                method.get("id").and_then(Value::as_str),
                Some(id) if id == "#atproto" || id == full_id
            )
        })
        .and_then(|method| method.get("publicKeyMultibase"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn parse_fetched_document(body: &[u8], did: &str) -> Result<(Vec<u8>, Value), MLSError> {
    if body.len() > MAX_DID_DOCUMENT_BYTES {
        return Err(MLSError::Cryptography(format!(
            "DID document for `{did}` exceeds {MAX_DID_DOCUMENT_BYTES} bytes"
        )));
    }
    let doc_bytes = chat_wire::extract_did_doc_from_resolve_response(body)?;
    let doc: Value = serde_json::from_slice(&doc_bytes)
        .map_err(|e| MLSError::Cryptography(format!("invalid DID document JSON: {e}")))?;
    if doc.get("id").and_then(Value::as_str) != Some(did) {
        return Err(MLSError::Cryptography(format!(
            "resolved DID document id {:?} does not match expected `{did}`",
            doc.get("id")
        )));
    }
    Ok((doc_bytes, doc))
}

/// Validate that `did` is a supported `did:web:` / `did:plc:` target before consulting caches.
pub(crate) fn validate_did_target(did: &str) -> Result<(), MLSError> {
    did_document_url(bare_did(did))
        .map(drop)
        .map_err(MLSError::invalid_input)
}

/// Cached document for `did` if this resolver wrote it no more than
/// [`DID_DOC_CACHE_TTL_MS`] before `now_ms`.
pub(crate) fn fresh_cached_did_document(
    db: &MlsAccountDb,
    did: &str,
    now_ms: i64,
) -> Result<Option<Vec<u8>>, MLSError> {
    fresh_cached_did_document_within(db, did, now_ms, DID_DOC_CACHE_TTL_MS)
}

pub(crate) fn fresh_cached_did_document_within(
    db: &MlsAccountDb,
    did: &str,
    now_ms: i64,
    max_age_ms: i64,
) -> Result<Option<Vec<u8>>, MLSError> {
    db.read_tx(|tx| fresh_cached_did_document_in_tx_within(tx, did, now_ms, max_age_ms))
}

pub(crate) fn fresh_cached_did_document_in_tx(
    tx: &SqlReadTx<'_>,
    did: &str,
    now_ms: i64,
) -> Result<Option<Vec<u8>>, MLSError> {
    fresh_cached_did_document_in_tx_within(tx, did, now_ms, DID_DOC_CACHE_TTL_MS)
}

pub(crate) fn fresh_cached_did_document_in_tx_within(
    tx: &SqlReadTx<'_>,
    did: &str,
    now_ms: i64,
    max_age_ms: i64,
) -> Result<Option<Vec<u8>>, MLSError> {
    let did = bare_did(did);
    let doc = tx.get_account_meta(&did_doc_cache_key(did))?;
    let meta = tx.get_account_meta(&did_doc_meta_key(did))?;
    let (Some(doc), Some(meta)) = (doc, meta) else {
        return Ok(None);
    };
    let Ok(meta) = serde_json::from_str::<DidDocCacheMeta>(&meta) else {
        return Ok(None);
    };
    let age = now_ms.saturating_sub(meta.fetched_at_ms);
    if meta.source != DID_DOC_CACHE_SOURCE || !(0..=max_age_ms).contains(&age) {
        return Ok(None);
    }
    Ok(Some(doc.into_bytes()))
}

/// Resolve `did`'s DID document strictly (see the module documentation).
///
/// Only a 200 is a document. Any other answer (a 404 included) or transport failure falls back
/// to a fresh cached document written by this resolver, and otherwise is an error: a missing
/// document is never reported as "no keys".
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) fn resolve_did_document_strict(
    db: &MlsAccountDb,
    transport: &dyn PlatformTransport,
    now_ms: i64,
    did: &str,
) -> Result<Option<Vec<u8>>, MLSError> {
    resolve_did_document_observed(db, transport, now_ms, did).map(|(doc, _)| doc)
}

/// [`resolve_did_document_strict`], also reporting the `#atproto` key transition when a
/// document was fetched.
pub(crate) fn resolve_did_document_observed(
    db: &MlsAccountDb,
    transport: &dyn PlatformTransport,
    now_ms: i64,
    did: &str,
) -> Result<(Option<Vec<u8>>, Option<DidDocObservation>), MLSError> {
    let did = bare_did(did);
    let url = did_document_url(did).map_err(MLSError::invalid_input)?;
    let failure = match transport.get_public(&url, MAX_DID_DOCUMENT_BYTES) {
        Ok(resp) if resp.status == 200 => {
            // An answer from the resolver that is malformed or belongs to another DID is an
            // identity failure. A cached document must not turn that answer into success.
            let (doc_bytes, doc) = parse_fetched_document(&resp.body, did)?;
            let observation = store_fetched_document(db, did, &doc_bytes, &doc, now_ms)?;
            return Ok((Some(doc_bytes), Some(observation)));
        }
        Ok(resp) if (300..400).contains(&resp.status) => {
            return Err(MLSError::Cryptography(format!(
                "DID document fetch for `{did}` was redirected (HTTP {}); redirects are refused",
                resp.status
            )));
        }
        Ok(resp) => MLSError::Internal(format!(
            "DID document fetch for `{did}` failed with HTTP {}",
            resp.status
        )),
        Err(error @ MLSError::Cryptography(_)) => return Err(error),
        Err(error) => error,
    };
    match fresh_cached_did_document(db, did, now_ms)? {
        Some(cached) => Ok((Some(cached), None)),
        None => Err(failure),
    }
}

fn store_fetched_document(
    db: &MlsAccountDb,
    did: &str,
    doc_bytes: &[u8],
    doc: &Value,
    now_ms: i64,
) -> Result<DidDocObservation, MLSError> {
    let current_atproto_key = atproto_key_multibase(doc, did);
    let doc_text = std::str::from_utf8(doc_bytes)
        .map_err(|_| MLSError::Cryptography("DID document is not UTF-8".into()))?;

    // Fast read path: if this exact document was already persisted within the last 2s
    // with the same `#atproto` key, skip a redundant FULL-synchronous `write_tx`.
    let already_fresh = db.read_tx(|tx| {
        let Some(raw_meta) = tx.get_account_meta(&did_doc_meta_key(did))? else {
            return Ok(None);
        };
        let Some(meta) = serde_json::from_str::<DidDocCacheMeta>(&raw_meta)
            .ok()
            .filter(|m| m.source == DID_DOC_CACHE_SOURCE)
        else {
            return Ok(None);
        };
        let age = now_ms.saturating_sub(meta.fetched_at_ms);
        if !(0..2_000).contains(&age) || meta.atproto_key != current_atproto_key {
            return Ok(None);
        }
        let cached_doc = tx.get_account_meta(&did_doc_cache_key(did))?;
        if cached_doc.as_deref() == Some(doc_text) {
            Ok(Some(meta.atproto_key))
        } else {
            Ok(None)
        }
    })?;
    if let Some(previous_atproto_key) = already_fresh {
        return Ok(DidDocObservation {
            did: did.to_owned(),
            previous_atproto_key,
            current_atproto_key,
        });
    }

    let meta = DidDocCacheMeta {
        source: DID_DOC_CACHE_SOURCE.to_owned(),
        fetched_at_ms: now_ms,
        atproto_key: current_atproto_key.clone(),
    };
    let meta_json = serde_json::to_string(&meta)
        .map_err(|e| MLSError::Internal(format!("serialize DID document cache meta: {e}")))?;
    let previous_atproto_key = db.write_tx(|tx| {
        let previous = tx
            .get_account_meta(&did_doc_meta_key(did))?
            .and_then(|raw| serde_json::from_str::<DidDocCacheMeta>(&raw).ok())
            .filter(|meta| meta.source == DID_DOC_CACHE_SOURCE)
            .and_then(|meta| meta.atproto_key);
        if previous.is_some() && previous != current_atproto_key {
            tx.put_account_meta(&did_identity_changed_key(did), "1", now_ms)?;
        }
        tx.put_account_meta(&did_doc_cache_key(did), doc_text, now_ms)?;
        tx.put_account_meta(&did_doc_meta_key(did), &meta_json, now_ms)?;
        Ok(previous)
    })?;
    Ok(DidDocObservation {
        did: did.to_owned(),
        previous_atproto_key,
        current_atproto_key,
    })
}

#[cfg(test)]
#[path = "identity_unit_tests.rs"]
pub(crate) mod identity_unit_tests;
