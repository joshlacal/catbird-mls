//! Decoupled Labyrinth 1.1 primitives (`CB-44` – `CB-48`).
//!
//! Completely severs `mls-ds` from Labyrinth history, epoch directory
//! witnessing, and v3 recovery-share custody:
//! - [`ShardedCapabilityThreadStore`]: owner-authority conversation shards
//!   (`at:space/{writerDid}/blue.catbird.partridge.conversation/{convId}-{gen}`)
//!   with domain-separated Ed25519 capability grants (`catbird-space-read-cap+jwt`)
//!   and resilient partial-shard reads.
//! - [`WitnessDirectoryClient`]: `#labyrinth_witness` HTTP client implementing
//!   [`MailboxDirectory`] + [`KeyPublisher`] for `CompositeDirectory` (with
//!   offline own-chain fallback).
//! - [`HttpRecoveryShareStore`] + [`rotate_recovery_custodian`]: `#labyrinth_recovery`
//!   HTTP client implementing [`ShareStore`] with verified
//!   [`RecoveryCustodianBinding`] enforcement and hybrid-PQ unsealing (`Rule I16`).
//! - [`SpacesdOwnerSpaceRpc`] + [`PdsPublicRepoClient`]: direct HTTP clients for
//!   personal mailbox Spaces on `atproto-spacesd` and public `mailboxKeys` on PDS.
//! - Offline `I13` receipt & multi-DS migration persistence helpers storing
//!   [`SequencerReceiptKeyBinding`] & [`MemberDeviceKeyBinding`] inside
//!   personal mailbox metadata (`blue.catbird.partridge.threadMeta`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use http::{HeaderMap, HeaderName, HeaderValue};
use labyrinth::client::{Labyrinth, ShardReadStatus, ThreadBindings, ThreadHistory};
use labyrinth::device::DeviceSecrets;
use labyrinth::epoch::{add_device_mac, EpochSecret};
use labyrinth::mailbox::EpochPublic;
use labyrinth::protocol::bindings::{
    MemberDeviceKeyBinding, RecoveryCustodianBinding, SequencerReceiptKeyBinding,
};
use labyrinth::protocol::{EpochPublicHeader, ProtocolError};
use labyrinth::records::{
    datetime_from_ms, ms_from_datetime, nsid, AuthorRedaction, Batch, Device, EpochMember,
    EpochPublicDef, MailboxKeysRecord, MekDistribution, VirtualDevice,
};
use labyrinth::recovery_code::{CodeVersion, RecoveryCode, ENTROPY_LEN};
use labyrinth::recovery_share::{RecoveryShare, ShareStore};
use labyrinth::store::pds::PublicRepoBackend;
use labyrinth::store::space::{
    endpoint, map_space_error, SpaceError, SpaceRef, SpaceRpc, WriterRevFloors,
    MAX_SPACE_SMALL_RESPONSE_BYTES,
};
use labyrinth::store::{
    push_quarantine, AuthorQuarantine, ChatDeviceKey, KeyPublisher, MailboxDirectory, MailboxStore,
    MaybeSend, MaybeSync, MemberDeviceKey, QuarantineReason, SequencerReceiptKey, Stored,
    ThreadListing, ThreadStore, TimeRange,
};
use labyrinth::virtual_device::OtcPayload;
use labyrinth::virtual_device::{seal_virtual_device_with_share, Mechanism};
use labyrinth::{Error, Result};
use labyrinth_protocol::capability::{
    derive_space_read_capability_keypair, mint_space_read_cap_jwt, SpaceReadCapClaims,
    SPACE_READ_CAP_MAX_LIFETIME_SECS,
};
pub use labyrinth_protocol::{witness_epoch_signing_bytes, WITNESS_EPOCH_DOMAIN_V1};
use petrel_crypto::{ATProtoJWTVerificationKey, PublicKey as SpaceVerifyingKey};
use petrel_spaces::http_signature::sign_credential_request_minimal;
use petrel_spaces::kem::encapsulate_p256;
use petrel_spaces::mac_header::{
    format_accept_signature, verify_commit_mac, verify_record_mac, MacProfile,
};
use petrel_spaces::{
    extract_kem_key, extract_signing_key, mint_delegation_token, CredentialClaims, Did, JwtHeader,
    SigningKeyPair as SpaceSigningKey, SpaceDidDocument, SpaceRef as PetrelSpaceRef,
    CLOCK_SKEW_SECS, CREDENTIAL_JWT_TYP, DELEGATION_JWT_TYP,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const ACCEPT_SIGNATURE_HEADER: &str = "accept-signature";
const SIGNATURE_HEADER: &str = "signature";
const SIGNATURE_INPUT_HEADER: &str = "signature-input";
const MAX_COMPACT_JWT_BYTES: usize = 8 * 1024;

use super::recovery_shares::{
    load_pinned_custodian_binding, open_hpke_sealed_share, prepare_hpke_ephemeral,
    validate_and_cache_capability, verify_and_pin_custodian_binding, WitnessedCustodianBinding,
};
use super::service_auth::PdsServiceAuth;
use super::state::StateVault;
use crate::orchestrator::canonical_transport::encode_query;

pub const THREAD_META_COLLECTION: &str = "blue.catbird.partridge.threadMeta";
pub const CUSTODIAN_META_COLLECTION: &str = "blue.catbird.partridge.custodianMeta";
const SPACE_CREDENTIAL_EXPIRY_MARGIN_SECS: u64 = 30;
const REGISTER_CAPABILITY_NSID: &str = "com.atproto.space.registerCapability";
const PUT_RECORD_NSID: &str = "com.atproto.space.putRecord";
const DELETE_RECORD_NSID: &str = "com.atproto.space.deleteRecord";
const AUTHORIZE_SPACE_SYNC_NSID: &str = "com.atproto.space.authorizeSpaceSync";
const GET_RECOVERY_CAP_NSID: &str = "blue.catbird.partridge.getRecoveryShareCapabilities";
const PUT_RECOVERY_SHARE_NSID: &str = "blue.catbird.partridge.putRecoveryShare";
const GET_RECOVERY_SHARE_NSID: &str = "blue.catbird.partridge.getRecoveryShare";
const DELETE_RECOVERY_SHARE_NSID: &str = "blue.catbird.partridge.deleteRecoveryShare";
const LIST_RECOVERY_SHARES_NSID: &str = "blue.catbird.partridge.listRecoveryShares";
const PUBLISH_EPOCH_HEAD_NSID: &str = "blue.catbird.partridge.publishEpochHead";
const GET_EPOCH_HEAD_NSID: &str = "blue.catbird.partridge.getEpochHead";
const PURGE_MAILBOX_NSID: &str = "blue.catbird.partridge.purgeMailbox";
const PUBLISH_CUSTODIAN_NSID: &str = "blue.catbird.partridge.publishCustodianBinding";
const GET_CUSTODIAN_NSID: &str = "blue.catbird.partridge.getCustodianBinding";

fn now_unix_secs() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Transport abstraction (WASM-safe + reqwest on native)
// ---------------------------------------------------------------------------

/// Marks the witness `StaleEpoch` refusal inside [`Error::Backend`], so callers
/// can tell it apart without a new variant in the labyrinth crate.
const STALE_EPOCH_PREFIX: &str = "witness StaleEpoch";

/// Whether the witness refused a custodian binding because a newer epoch is recorded.
pub fn is_stale_epoch(err: &Error) -> bool {
    matches!(err, Error::Backend(msg) if msg.starts_with(STALE_EPOCH_PREFIX))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait HttpTransport: MaybeSend + MaybeSync {
    async fn send(&self, req: HttpRequest) -> std::result::Result<HttpResponse, String>;
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub struct ReqwestHttpTransport {
    client: reqwest::Client,
    validate_public_url: bool,
    max_response_bytes: usize,
    request_timeout: std::time::Duration,
}

#[cfg(not(target_arch = "wasm32"))]
impl ReqwestHttpTransport {
    /// Construct a transport backed by a caller-configured [`reqwest::Client`].
    ///
    /// Preserves test/harness loopback support while still enforcing end-to-end request
    /// timeouts and bounded chunked response reads.
    pub fn with_client(client: reqwest::Client) -> Self {
        Self {
            client,
            validate_public_url: false,
            max_response_bytes: crate::client::hardened_http::DEFAULT_MAX_RESPONSE_BYTES,
            request_timeout: crate::client::hardened_http::DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Override the maximum response body size read by [`HttpTransport::send`].
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Override the end-to-end request timeout enforced by [`HttpTransport::send`].
    pub fn with_timeout(mut self, request_timeout: std::time::Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for ReqwestHttpTransport {
    fn default() -> Self {
        Self {
            client: crate::client::hardened_http::hardened_client()
                .expect("hardened reqwest client")
                .clone(),
            validate_public_url: true,
            max_response_bytes: crate::client::hardened_http::DEFAULT_MAX_RESPONSE_BYTES,
            request_timeout: crate::client::hardened_http::DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl HttpTransport for ReqwestHttpTransport {
    async fn send(&self, req: HttpRequest) -> std::result::Result<HttpResponse, String> {
        let method = reqwest::Method::from_bytes(req.method.as_bytes())
            .map_err(|e| format!("invalid HTTP method: {e}"))?;
        let url = if self.validate_public_url {
            crate::client::hardened_http::validate_decoupled_request_url(&req.url)?
        } else {
            reqwest::Url::parse(&req.url).map_err(|e| format!("invalid request URL: {e}"))?
        };
        let mut builder = self.client.request(method, url);
        let mut has_content_type = false;
        for (name, value) in &req.headers {
            if name.eq_ignore_ascii_case("content-type") {
                has_content_type = true;
            }
            builder = builder.header(name, value);
        }
        if let Some(body) = req.body {
            if !has_content_type {
                builder = builder.header("content-type", "application/json");
            }
            builder = builder.body(body);
        }
        let max_bytes = self.max_response_bytes;
        let send_and_read = async {
            let mut resp = builder
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|val| (k.as_str().to_owned(), val.to_owned()))
                })
                .collect();
            let body = crate::client::hardened_http::read_bounded_body(&mut resp, max_bytes, false)
                .await
                .map_err(|e| e.to_string())?;
            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        };
        tokio::time::timeout(self.request_timeout, send_and_read)
            .await
            .map_err(|_| format!("HTTP request timed out after {:?}", self.request_timeout))?
    }
}

// ---------------------------------------------------------------------------
// Owner auth JWT signer (`atproto-spacesd` owner endpoints)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub enum OwnerJwtSigner {
    Ed25519(EdSigningKey),
    Space(SpaceSigningKey),
}

impl OwnerJwtSigner {
    pub fn mint_bearer_jwt(
        &self,
        iss: &str,
        aud: &str,
        lxm: &str,
        now_secs: u64,
    ) -> Result<String> {
        let jti = Uuid::new_v4().to_string();
        match self {
            Self::Ed25519(sk) => {
                let hdr = json!({
                    "alg": "EdDSA",
                    "typ": "at+jwt",
                });
                let claims = json!({
                    "iss": iss,
                    "aud": aud,
                    "lxm": lxm,
                    "iat": now_secs,
                    "exp": now_secs.saturating_add(60),
                    "jti": jti,
                });
                let hdr_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&hdr)
                        .map_err(|e| Error::Backend(format!("jwt header: {e}")))?,
                );
                let claims_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&claims)
                        .map_err(|e| Error::Backend(format!("jwt claims: {e}")))?,
                );
                let signing_input = format!("{hdr_b64}.{claims_b64}");
                let sig = sk.sign(signing_input.as_bytes()).to_bytes();
                Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
            }
            Self::Space(sk) => {
                let hdr = json!({
                    "alg": sk.algorithm().as_str(),
                    "typ": "at+jwt",
                    "kid": "#atproto",
                });
                let claims = json!({
                    "iss": iss,
                    "aud": aud,
                    "lxm": lxm,
                    "iat": now_secs,
                    "exp": now_secs.saturating_add(60),
                    "jti": jti,
                });
                let hdr_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&hdr)
                        .map_err(|e| Error::Backend(format!("jwt header: {e}")))?,
                );
                let claims_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&claims)
                        .map_err(|e| Error::Backend(format!("jwt claims: {e}")))?,
                );
                let signing_input = format!("{hdr_b64}.{claims_b64}");
                let sig_bytes = sk
                    .sign(signing_input.as_bytes())
                    .map_err(|e| Error::Backend(format!("owner JWT sign: {e}")))?;
                Ok(format!(
                    "{signing_input}.{}",
                    URL_SAFE_NO_PAD.encode(sig_bytes)
                ))
            }
        }
    }

    pub fn mint_delegation_jwt(
        &self,
        iss: &str,
        space_uri: &str,
        aud: &str,
        now_secs: u64,
    ) -> Result<String> {
        let jti = Uuid::new_v4().to_string();
        match self {
            Self::Space(sk) => {
                let iss_did =
                    Did::parse(iss).map_err(|e| Error::Backend(format!("delegation iss: {e}")))?;
                let aud_did =
                    Did::parse(aud).map_err(|e| Error::Backend(format!("delegation aud: {e}")))?;
                let sub_ref = PetrelSpaceRef::parse(space_uri)
                    .map_err(|e| Error::Backend(format!("delegation sub: {e}")))?;
                mint_delegation_token(
                    sk,
                    &iss_did,
                    &aud_did,
                    &sub_ref,
                    now_secs as i64,
                    now_secs.saturating_add(60) as i64,
                    Some(&jti),
                    Some("#atproto"),
                )
                .map_err(|e| Error::Backend(format!("mint delegation token: {e}")))
            }
            Self::Ed25519(sk) => {
                let hdr = json!({
                    "alg": "EdDSA",
                    "typ": DELEGATION_JWT_TYP,
                });
                let claims = json!({
                    "iss": iss,
                    "sub": space_uri,
                    "aud": aud,
                    "lxm": AUTHORIZE_SPACE_SYNC_NSID,
                    "iat": now_secs,
                    "exp": now_secs.saturating_add(60),
                    "jti": jti,
                });
                let hdr_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&hdr)
                        .map_err(|e| Error::Backend(format!("jwt header: {e}")))?,
                );
                let claims_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&claims)
                        .map_err(|e| Error::Backend(format!("jwt claims: {e}")))?,
                );
                let signing_input = format!("{hdr_b64}.{claims_b64}");
                let sig = sk.sign(signing_input.as_bytes()).to_bytes();
                Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Host discovery helpers (`/.well-known/did.json`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct SpaceHostInfo {
    pub service_did: String,
    pub endpoint: String,
    pub atproto_key: Option<SpaceVerifyingKey>,
    pub atproto_kem_did_key: Option<String>,
}

impl SpaceHostInfo {
    pub fn from_did_document(doc: &SpaceDidDocument, fallback_endpoint: &str) -> Self {
        let endpoint = did_doc_service_endpoint(doc, "#atproto_spaces")
            .or_else(|| did_doc_service_endpoint(doc, "#atproto_space_host"))
            .or_else(|| did_doc_service_endpoint(doc, "#atproto_pds"))
            .unwrap_or(fallback_endpoint)
            .trim_end_matches('/')
            .to_owned();
        Self {
            service_did: doc.id.as_str().to_owned(),
            endpoint,
            atproto_key: extract_atproto_public_key(doc),
            atproto_kem_did_key: extract_kem_key(doc).ok().map(|(_, k)| k),
        }
    }
}

pub(crate) fn parse_did_document(
    expected_did: &str,
    bytes: &[u8],
) -> std::result::Result<SpaceDidDocument, String> {
    let doc = SpaceDidDocument::from_json_bytes(bytes).map_err(|e| e.to_string())?;
    if doc.id.as_str() != expected_did {
        return Err(format!(
            "DID document id {} does not match expected {expected_did}",
            doc.id.as_str()
        ));
    }
    Ok(doc)
}

pub(crate) fn extract_atproto_public_key(doc: &SpaceDidDocument) -> Option<SpaceVerifyingKey> {
    extract_signing_key(doc, "#atproto")
        .ok()
        .and_then(|k| k.public_key().ok())
}

pub(crate) fn did_doc_service_endpoint<'a>(
    doc: &'a SpaceDidDocument,
    fragment: &str,
) -> Option<&'a str> {
    doc.service(fragment, None)
        .and_then(|s| s.service_endpoint.as_deref())
}

pub(crate) fn verify_delegated_space_credential_with_key(
    cred_jwt: &str,
    expected_issuer: &str,
    verifying_key: &SpaceVerifyingKey,
    now_secs: u64,
) -> std::result::Result<CredentialClaims, String> {
    if cred_jwt.is_empty() || cred_jwt.len() > MAX_COMPACT_JWT_BYTES {
        return Err("credential JWT size out of bounds".into());
    }
    let (signing_input, sig_b64) = cred_jwt
        .rsplit_once('.')
        .ok_or_else(|| "malformed credential JWT".to_owned())?;
    let (hdr_b64, claims_b64) = signing_input
        .split_once('.')
        .ok_or_else(|| "malformed credential JWT".to_owned())?;
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|_| "malformed credential JWT header".to_owned())?;
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| "malformed credential JWT claims".to_owned())?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "malformed credential JWT signature".to_owned())?;
    let header: JwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| "invalid credential JWT header JSON".to_owned())?;
    if header.typ != CREDENTIAL_JWT_TYP {
        return Err(format!("unexpected credential typ {}", header.typ));
    }
    let claims: CredentialClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| "invalid credential JWT claims JSON".to_owned())?;
    if claims.iss != expected_issuer {
        return Err("credential issuer mismatch".into());
    }
    PetrelSpaceRef::parse(&claims.sub).map_err(|e| format!("invalid credential sub: {e}"))?;
    if claims.cnf.kid.is_empty() {
        return Err("credential missing cnf.kid".into());
    }
    let now_i64 = now_secs as i64;
    if claims.exp <= claims.iat
        || claims.iat > now_i64.saturating_add(CLOCK_SKEW_SECS)
        || claims.exp < now_i64.saturating_sub(CLOCK_SKEW_SECS)
    {
        return Err("credential outside valid time window".into());
    }
    let verifier = ATProtoJWTVerificationKey::from_public_key(verifying_key);
    let valid = verifier
        .verify(&sig_bytes, signing_input.as_bytes(), &header.alg)
        .map_err(|e| format!("credential signature verification failed: {e}"))?;
    if !valid {
        return Err("credential signature verification failed".into());
    }
    Ok(claims)
}

/// Fetch and parse a `SpaceHostInfo` directly from `{base_url}/.well-known/did.json`.
pub async fn fetch_space_host_info(
    http: &dyn HttpTransport,
    base_url: &str,
    expected_did: Option<&str>,
) -> Result<SpaceHostInfo> {
    let base = base_url.trim_end_matches('/');
    let resp = http
        .send(HttpRequest {
            method: "GET".into(),
            url: format!("{base}/.well-known/did.json"),
            headers: Vec::new(),
            body: None,
        })
        .await
        .map_err(Error::Backend)?;
    if !(200..300).contains(&resp.status) {
        return Err(Error::Backend(format!(
            "fetch space DID document HTTP {}",
            resp.status
        )));
    }
    let raw_val: Value =
        serde_json::from_slice(&resp.body).map_err(|_| Error::Malformed("DID document JSON"))?;
    let id = raw_val["id"]
        .as_str()
        .ok_or(Error::Malformed("DID document missing id"))?;
    if let Some(expected) = expected_did {
        if id != expected {
            return Err(Error::Malformed("DID document id mismatch"));
        }
    }
    let doc = parse_did_document(id, &resp.body)
        .map_err(|e| Error::Backend(format!("parse DID document: {e}")))?;
    Ok(SpaceHostInfo::from_did_document(&doc, base))
}

/// Parse an Ed25519 multikey (`[0xed, 0x01] || 32-byte key`) from a DID document's
/// `verificationMethod` matching `expected_fragment` (e.g. `#labyrinth-witness-1`).
pub fn parse_did_doc_ed25519_key(
    doc_bytes: &[u8],
    expected_did: Option<&str>,
    fragment: Option<&str>,
) -> Result<[u8; 32]> {
    let doc: Value =
        serde_json::from_slice(doc_bytes).map_err(|_| Error::Malformed("DID document JSON"))?;
    labyrinth_protocol::did_multikey::extract_ed25519_multikey(&doc, expected_did, fragment)
        .map_err(|err| match err {
            labyrinth_protocol::did_multikey::DidMultikeyError::MissingDocumentId => {
                Error::Malformed("DID document missing id")
            }
            labyrinth_protocol::did_multikey::DidMultikeyError::DocumentOwnerMismatch => {
                Error::Malformed("DID document id mismatch")
            }
            labyrinth_protocol::did_multikey::DidMultikeyError::MissingVerificationMethods => {
                Error::Malformed("DID document missing verificationMethod")
            }
            labyrinth_protocol::did_multikey::DidMultikeyError::MethodNotFound => {
                Error::NotFound("Ed25519 verification method")
            }
            labyrinth_protocol::did_multikey::DidMultikeyError::InvalidPublicKey => {
                Error::BadPublicKey
            }
            _ => Error::Malformed("invalid Ed25519 verification method"),
        })
}

// ---------------------------------------------------------------------------
// Shared Space HTTP helpers (credential cache + PoP + Export MAC)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CachedDelegatedCredential {
    jwt: Zeroizing<String>,
    key: SpaceSigningKey,
    expires_at: u64,
    host_service_did: String,
    host_endpoint: String,
    host_kem_did_key: Option<String>,
}

fn parse_error_response(status: u16, body: &[u8]) -> SpaceError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let error = parsed
        .as_ref()
        .and_then(|v| v["error"].as_str())
        .map(str::to_owned);
    let message = parsed
        .as_ref()
        .and_then(|v| v["message"].as_str())
        .map(str::to_owned);
    SpaceError {
        status,
        error,
        message,
    }
}

fn build_mac_header_map(headers: &[(String, String)], expected_header: &str) -> Result<HeaderMap> {
    let mut map = HeaderMap::new();
    for name in [expected_header, SIGNATURE_INPUT_HEADER, SIGNATURE_HEADER] {
        let mut iter = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
        let (_, val) = iter.next().ok_or(Error::BadSignature)?;
        if iter.next().is_some() {
            return Err(Error::BadSignature);
        }
        let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::BadSignature)?;
        let hdr_val = HeaderValue::from_str(val).map_err(|_| Error::BadSignature)?;
        map.insert(hdr_name, hdr_val);
    }
    Ok(map)
}

fn verify_credential_sync(
    cred_jwt: &str,
    host: &SpaceHostInfo,
    now_secs: u64,
) -> Result<CredentialClaims> {
    let key = host.atproto_key.as_ref().ok_or(Error::BadSignature)?;
    verify_delegated_space_credential_with_key(cred_jwt, &host.service_did, key, now_secs)
        .map_err(|_| Error::BadSignature)
}

async fn exchange_capability_credential(
    http: &dyn HttpTransport,
    reader_did: &str,
    space_uri: &str,
    conversation_id: &str,
    generation: u64,
    gen_secret: &[u8],
    host: &SpaceHostInfo,
    now_secs: u64,
) -> Result<CachedDelegatedCredential> {
    let (sk_seed, _) =
        derive_space_read_capability_keypair(gen_secret, conversation_id, generation);
    let sk_seed = Zeroizing::new(sk_seed);
    let cred_key = SpaceSigningKey::generate_p256()
        .map_err(|e| Error::Backend(format!("generate credential key: {e}")))?;
    let cred_kid = cred_key
        .did_key()
        .map_err(|e| Error::Backend(format!("encode credential key: {e}")))?;
    let claims = SpaceReadCapClaims {
        iss: reader_did.to_owned(),
        aud: host.service_did.clone(),
        sub: space_uri.to_owned(),
        jti: Uuid::new_v4().to_string(),
        iat: now_secs as i64,
        exp: (now_secs + SPACE_READ_CAP_MAX_LIFETIME_SECS as u64) as i64,
    };
    let cap_jwt = mint_space_read_cap_jwt(&sk_seed, &claims)
        .map_err(|e| Error::Backend(format!("mint space capability JWT: {e}")))?;
    let payload = serde_json::to_vec(&json!({
        "space": space_uri,
        "credentialKey": cred_kid,
        "capabilityProof": cap_jwt,
    }))
    .map_err(|e| Error::Backend(format!("encode authorizeSpaceSync: {e}")))?;

    let resp = http
        .send(HttpRequest {
            method: "POST".into(),
            url: format!(
                "{}/xrpc/{AUTHORIZE_SPACE_SYNC_NSID}",
                host.endpoint.trim_end_matches('/')
            ),
            headers: Vec::new(),
            body: Some(payload),
        })
        .await
        .map_err(Error::Backend)?;
    if !(200..300).contains(&resp.status) {
        return Err(map_space_error(parse_error_response(
            resp.status,
            &resp.body,
        )));
    }
    let parsed: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| Error::Malformed("authorizeSpaceSync JSON"))?;
    let cred_jwt = Zeroizing::new(
        parsed["credential"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(Error::Malformed("authorizeSpaceSync missing credential"))?
            .to_owned(),
    );

    let verified = verify_credential_sync(&cred_jwt, host, now_secs)?;
    if verified.sub != space_uri || verified.cnf.kid != cred_kid || verified.exp <= now_secs as i64
    {
        return Err(Error::BadSignature);
    }

    Ok(CachedDelegatedCredential {
        jwt: cred_jwt,
        key: cred_key,
        expires_at: verified.exp as u64,
        host_service_did: host.service_did.clone(),
        host_endpoint: host.endpoint.clone(),
        host_kem_did_key: host.atproto_kem_did_key.clone(),
    })
}

async fn exchange_owner_credential(
    http: &dyn HttpTransport,
    owner_did: &str,
    owner_signer: &OwnerJwtSigner,
    space_uri: &str,
    host: &SpaceHostInfo,
    now_secs: u64,
) -> Result<CachedDelegatedCredential> {
    let cred_key = SpaceSigningKey::generate_p256()
        .map_err(|e| Error::Backend(format!("generate credential key: {e}")))?;
    let cred_kid = cred_key
        .did_key()
        .map_err(|e| Error::Backend(format!("encode credential key: {e}")))?;
    let delegation_jwt =
        owner_signer.mint_delegation_jwt(owner_did, space_uri, &host.service_did, now_secs)?;
    let payload = serde_json::to_vec(&json!({
        "space": space_uri,
        "credentialKey": cred_kid,
        "delegationToken": delegation_jwt,
    }))
    .map_err(|e| Error::Backend(format!("encode authorizeSpaceSync: {e}")))?;

    let resp = http
        .send(HttpRequest {
            method: "POST".into(),
            url: format!(
                "{}/xrpc/{AUTHORIZE_SPACE_SYNC_NSID}",
                host.endpoint.trim_end_matches('/')
            ),
            headers: vec![("x-space-owner-did".into(), owner_did.to_owned())],
            body: Some(payload),
        })
        .await
        .map_err(Error::Backend)?;
    if !(200..300).contains(&resp.status) {
        return Err(map_space_error(parse_error_response(
            resp.status,
            &resp.body,
        )));
    }
    let parsed: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| Error::Malformed("authorizeSpaceSync JSON"))?;
    let cred_jwt = Zeroizing::new(
        parsed["credential"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(Error::Malformed("authorizeSpaceSync missing credential"))?
            .to_owned(),
    );

    let verified = verify_credential_sync(&cred_jwt, host, now_secs)?;
    if verified.sub != space_uri || verified.cnf.kid != cred_kid || verified.exp <= now_secs as i64
    {
        return Err(Error::BadSignature);
    }

    Ok(CachedDelegatedCredential {
        jwt: cred_jwt,
        key: cred_key,
        expires_at: verified.exp as u64,
        host_service_did: host.service_did.clone(),
        host_endpoint: host.endpoint.clone(),
        host_kem_did_key: host.atproto_kem_did_key.clone(),
    })
}

async fn authenticated_space_get(
    http: &dyn HttpTransport,
    cred: &CachedDelegatedCredential,
    nsid: &str,
    params: &[(&str, String)],
    extra_headers: &[(String, String)],
    mac_profile: Option<MacProfile>,
) -> std::result::Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
    let signed = sign_credential_request_minimal(&cred.jwt, &cred.key, &cred.host_service_did)
        .map_err(|e| SpaceError::named(401, "InvalidSpaceSignature", e.to_string()))?;

    let mut headers = extra_headers.to_vec();
    headers.push(("authorization".into(), signed.authorization.clone()));
    headers.push((
        "atproto-space-audience".into(),
        signed.atproto_space_audience.clone(),
    ));
    headers.push(("signature-input".into(), signed.signature_input.clone()));
    headers.push(("signature".into(), signed.signature.clone()));

    let negotiated = if let Some(profile) = mac_profile {
        if let Some(ref kem) = cred.host_kem_did_key {
            let enc = encapsulate_p256(kem)
                .map_err(|e| SpaceError::named(400, "InvalidSpaceMac", e.to_string()))?;
            let accept = format_accept_signature(profile, &enc.key_share)
                .map_err(|e| SpaceError::named(400, "InvalidSpaceMac", e.to_string()))?;
            headers.push((ACCEPT_SIGNATURE_HEADER.into(), accept));
            Some((profile, enc.key_share, enc.shared_secret))
        } else {
            None
        }
    } else {
        None
    };

    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", encode_query(k), encode_query(v)))
        .collect();
    let url = if query.is_empty() {
        format!("{}/xrpc/{nsid}", cred.host_endpoint.trim_end_matches('/'))
    } else {
        format!(
            "{}/xrpc/{nsid}?{}",
            cred.host_endpoint.trim_end_matches('/'),
            query.join("&")
        )
    };

    let resp = http
        .send(HttpRequest {
            method: "GET".into(),
            url,
            headers,
            body: None,
        })
        .await
        .map_err(|msg| SpaceError {
            status: 0,
            error: None,
            message: Some(msg),
        })?;
    if !(200..300).contains(&resp.status) {
        return Err(parse_error_response(resp.status, &resp.body));
    }

    if let Some((profile, key_share, shared_secret)) = negotiated {
        let header_map = build_mac_header_map(&resp.headers, profile.response_header())
            .map_err(|_| SpaceError::named(400, "InvalidSpaceMac", "missing response MAC"))?;
        let parsed: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| SpaceError::named(502, "InvalidResponse", e.to_string()))?;
        match profile {
            MacProfile::Record => {
                let uri = parsed["uri"]
                    .as_str()
                    .ok_or_else(|| SpaceError::named(400, "InvalidSpaceMac", "missing uri"))?;
                let cid = parsed["cid"]
                    .as_str()
                    .ok_or_else(|| SpaceError::named(400, "InvalidSpaceMac", "missing cid"))?;
                let covered = header_map
                    .get(profile.response_header())
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        SpaceError::named(400, "InvalidSpaceMac", "missing record MAC header")
                    })?;
                let sig_input = header_map
                    .get(SIGNATURE_INPUT_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        SpaceError::named(400, "InvalidSpaceMac", "missing Signature-Input")
                    })?;
                let sig = header_map
                    .get(SIGNATURE_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        SpaceError::named(400, "InvalidSpaceMac", "missing Signature")
                    })?;
                let verified = verify_record_mac(&shared_secret, covered, sig_input, sig)
                    .map_err(|e| SpaceError::named(400, "InvalidSpaceMac", e.to_string()))?;
                if verified.keyid != key_share
                    || verified.uri.as_str() != uri
                    || verified.cid.to_string() != cid
                {
                    return Err(SpaceError::named(
                        400,
                        "InvalidSpaceMac",
                        "record MAC binding mismatch",
                    ));
                }
            }
            MacProfile::Commit => {
                if let Some(commit) = parsed.get("commit").filter(|c| !c.is_null()) {
                    let space = commit["space"].as_str().ok_or_else(|| {
                        SpaceError::named(400, "InvalidSpaceMac", "missing commit.space")
                    })?;
                    let repo = commit["repo"].as_str().ok_or_else(|| {
                        SpaceError::named(400, "InvalidSpaceMac", "missing commit.repo")
                    })?;
                    let rev = commit["rev"].as_str().ok_or_else(|| {
                        SpaceError::named(400, "InvalidSpaceMac", "missing commit.rev")
                    })?;
                    let data_b64 = commit["data"]["$bytes"].as_str().ok_or_else(|| {
                        SpaceError::named(400, "InvalidSpaceMac", "missing commit.data")
                    })?;
                    let data_vec = STANDARD_NO_PAD
                        .decode(data_b64)
                        .or_else(|_| STANDARD.decode(data_b64))
                        .map_err(|_| {
                            SpaceError::named(400, "InvalidSpaceMac", "invalid commit.data base64")
                        })?;
                    let data_32: [u8; 32] = data_vec.try_into().map_err(|_| {
                        SpaceError::named(400, "InvalidSpaceMac", "commit.data not 32 bytes")
                    })?;
                    let covered = header_map
                        .get(profile.response_header())
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            SpaceError::named(400, "InvalidSpaceMac", "missing commit MAC header")
                        })?;
                    let sig_input = header_map
                        .get(SIGNATURE_INPUT_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            SpaceError::named(400, "InvalidSpaceMac", "missing Signature-Input")
                        })?;
                    let sig = header_map
                        .get(SIGNATURE_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            SpaceError::named(400, "InvalidSpaceMac", "missing Signature")
                        })?;
                    let verified = verify_commit_mac(&shared_secret, covered, sig_input, sig)
                        .map_err(|e| SpaceError::named(400, "InvalidSpaceMac", e.to_string()))?;
                    if verified.keyid != key_share
                        || verified.space.as_str() != space
                        || verified.repo.as_str() != repo
                        || verified.rev.as_str() != rev
                        || verified.data != data_32
                    {
                        return Err(SpaceError::named(
                            400,
                            "InvalidSpaceMac",
                            "commit MAC binding mismatch",
                        ));
                    }
                }
            }
        }
    }

    Ok((resp.headers, resp.body))
}

async fn authenticated_owner_post(
    http: &dyn HttpTransport,
    owner_did: &str,
    owner_signer: &OwnerJwtSigner,
    host: &SpaceHostInfo,
    nsid: &str,
    body: Vec<u8>,
    now_secs: u64,
) -> std::result::Result<Vec<u8>, SpaceError> {
    let jwt = owner_signer
        .mint_bearer_jwt(owner_did, &host.service_did, nsid, now_secs)
        .map_err(|e| SpaceError::named(500, "SigningError", e.to_string()))?;
    let resp = http
        .send(HttpRequest {
            method: "POST".into(),
            url: format!("{}/xrpc/{nsid}", host.endpoint.trim_end_matches('/')),
            headers: vec![
                ("authorization".into(), format!("Bearer {jwt}")),
                ("x-space-owner-did".into(), owner_did.to_owned()),
            ],
            body: Some(body),
        })
        .await
        .map_err(|msg| SpaceError {
            status: 0,
            error: None,
            message: Some(msg),
        })?;
    if !(200..300).contains(&resp.status) {
        return Err(parse_error_response(resp.status, &resp.body));
    }
    Ok(resp.body)
}

// ---------------------------------------------------------------------------
// SpacesdOwnerSpaceRpc (`SpaceRpc` for personal mailbox on `atproto-spacesd`)
// ---------------------------------------------------------------------------

/// Direct [`SpaceRpc`] adapter talking to an owner's `atproto-spacesd` sidecar
/// (`#atproto_spaces`), translating `applyWrites` to `putRecord`/`deleteRecord`
/// and authenticating reads with owner-delegated credentials + RFC 9421 PoP +
/// HPKE `0xFFFF` Export MAC. Zero `mls-ds` involvement (`CB-46`).
pub struct SpacesdOwnerSpaceRpc {
    owner_did: String,
    owner_signer: OwnerJwtSigner,
    host: SpaceHostInfo,
    http: Arc<dyn HttpTransport>,
    cred_cache: Mutex<BTreeMap<String, CachedDelegatedCredential>>,
    tid_counter: std::sync::atomic::AtomicU64,
}

impl SpacesdOwnerSpaceRpc {
    pub fn with_transport(
        owner_did: impl Into<String>,
        owner_signer: OwnerJwtSigner,
        host: SpaceHostInfo,
        http: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            owner_did: owner_did.into(),
            owner_signer,
            host,
            http,
            cred_cache: Mutex::new(BTreeMap::new()),
            tid_counter: std::sync::atomic::AtomicU64::new(1),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(
        owner_did: impl Into<String>,
        owner_signer: OwnerJwtSigner,
        host: SpaceHostInfo,
    ) -> Self {
        Self::with_transport(
            owner_did,
            owner_signer,
            host,
            Arc::new(ReqwestHttpTransport::default()),
        )
    }

    pub fn host(&self) -> &SpaceHostInfo {
        &self.host
    }

    fn next_tid(&self) -> String {
        const S32: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
        let c = self
            .tid_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let us = now_unix_ms().saturating_mul(1_000).wrapping_add(c);
        let v = ((us & ((1u64 << 53) - 1)) << 10) | (c & 0x3ff);
        (0..13)
            .rev()
            .map(|i| S32[((v >> (5 * i)) & 31) as usize] as char)
            .collect()
    }

    async fn credential_for(
        &self,
        space_uri: &str,
        force_refresh: bool,
    ) -> std::result::Result<CachedDelegatedCredential, SpaceError> {
        let now = now_unix_secs();
        if !force_refresh {
            let guard = self.cred_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = guard.get(space_uri) {
                if c.expires_at
                    .saturating_sub(SPACE_CREDENTIAL_EXPIRY_MARGIN_SECS)
                    > now
                {
                    return Ok(c.clone());
                }
            }
        }
        let cred = exchange_owner_credential(
            self.http.as_ref(),
            &self.owner_did,
            &self.owner_signer,
            space_uri,
            &self.host,
            now,
        )
        .await
        .map_err(|e| match e {
            Error::Forbidden => SpaceError::named(403, "AccountNotAuthorized", "forbidden"),
            Error::NotFound(_) => SpaceError::named(404, "SpaceNotFound", "space not found"),
            other => SpaceError {
                status: 0,
                error: None,
                message: Some(other.to_string()),
            },
        })?;
        self.cred_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(space_uri.to_owned(), cred.clone());
        Ok(cred)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SpaceRpc for SpacesdOwnerSpaceRpc {
    fn authenticates_responses(&self) -> bool {
        true
    }

    async fn host_kem_did_key(
        &self,
        _space: &str,
    ) -> core::result::Result<Option<String>, SpaceError> {
        // `atproto-spacesd` does not expose `com.atproto.space.getRepo` STAR snapshots;
        // `SpacesdOwnerSpaceRpc` still verifies `Atproto-Space-Record` HPKE Export MACs
        // internally on every `getRecord` via `self.host.atproto_kem_did_key`.
        Ok(None)
    }

    async fn query(
        &self,
        nsid: &str,
        params: &[(&str, String)],
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        self.query_with_headers(nsid, params, &[])
            .await
            .map(|(_, body)| body)
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> core::result::Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        if nsid == endpoint::LIST_SPACES {
            return Ok((
                Vec::new(),
                serde_json::to_vec(&json!({
                    "spaces": [{ "space": SpaceRef::mailbox(&self.owner_did).to_string() }]
                }))
                .unwrap_or_else(|_| b"{}".to_vec()),
            ));
        }
        let space = params
            .iter()
            .find(|(k, _)| *k == "space")
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| SpaceError::named(400, "InvalidRequest", "missing space param"))?;
        let caller_negotiates_mac = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(ACCEPT_SIGNATURE_HEADER));
        let profile = if caller_negotiates_mac {
            None
        } else {
            match nsid {
                endpoint::GET_RECORD => Some(MacProfile::Record),
                endpoint::LIST_WRITERS => Some(MacProfile::Commit),
                _ => None,
            }
        };
        let cred = self.credential_for(space, false).await?;
        match authenticated_space_get(self.http.as_ref(), &cred, nsid, params, headers, profile)
            .await
        {
            Ok(res) => Ok(res),
            Err(err) if err.status == 401 => {
                let fresh = self.credential_for(space, true).await?;
                authenticated_space_get(self.http.as_ref(), &fresh, nsid, params, headers, profile)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn procedure(
        &self,
        nsid: &str,
        payload: &[u8],
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        let now = now_unix_secs();
        if nsid == endpoint::CREATE_SPACE {
            let space_uri = SpaceRef::mailbox(&self.owner_did).to_string();
            return Ok(serde_json::to_vec(&json!({ "space": space_uri })).unwrap());
        }
        if nsid == endpoint::APPLY_WRITES {
            let input: Value = serde_json::from_slice(payload)
                .map_err(|e| SpaceError::named(400, "InvalidRequest", e.to_string()))?;
            let space = input["space"]
                .as_str()
                .ok_or_else(|| SpaceError::named(400, "InvalidRequest", "missing space"))?;
            let repo = input["repo"].as_str().unwrap_or(&self.owner_did);
            let writes = input["writes"]
                .as_array()
                .ok_or_else(|| SpaceError::named(400, "InvalidRequest", "missing writes"))?;
            let mut results = Vec::with_capacity(writes.len());
            for w in writes {
                let wtype = w["$type"].as_str().unwrap_or_default();
                let collection = w["collection"].as_str().ok_or_else(|| {
                    SpaceError::named(400, "InvalidRequest", "missing collection")
                })?;
                match wtype {
                    "com.atproto.space.applyWrites#create"
                    | "com.atproto.space.applyWrites#update" => {
                        let rkey = w["rkey"]
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| self.next_tid());
                        let record = &w["value"];
                        let put_body = serde_json::to_vec(&json!({
                            "space": space,
                            "repo": repo,
                            "collection": collection,
                            "rkey": rkey,
                            "record": record,
                        }))
                        .map_err(|e| SpaceError::named(400, "InvalidRequest", e.to_string()))?;
                        let out_raw = authenticated_owner_post(
                            self.http.as_ref(),
                            &self.owner_did,
                            &self.owner_signer,
                            &self.host,
                            PUT_RECORD_NSID,
                            put_body,
                            now,
                        )
                        .await?;
                        let out_val: Value = serde_json::from_slice(&out_raw).map_err(|e| {
                            SpaceError::named(502, "InvalidResponse", e.to_string())
                        })?;
                        results.push(json!({
                            "uri": out_val["uri"],
                            "cid": out_val["cid"],
                        }));
                    }
                    "com.atproto.space.applyWrites#delete" => {
                        let rkey = w["rkey"].as_str().ok_or_else(|| {
                            SpaceError::named(400, "InvalidRequest", "missing rkey")
                        })?;
                        let del_body = serde_json::to_vec(&json!({
                            "space": space,
                            "repo": repo,
                            "collection": collection,
                            "rkey": rkey,
                        }))
                        .map_err(|e| SpaceError::named(400, "InvalidRequest", e.to_string()))?;
                        let _ = authenticated_owner_post(
                            self.http.as_ref(),
                            &self.owner_did,
                            &self.owner_signer,
                            &self.host,
                            DELETE_RECORD_NSID,
                            del_body,
                            now,
                        )
                        .await?;
                        results.push(json!({}));
                    }
                    _ => {
                        return Err(SpaceError::named(
                            400,
                            "InvalidRequest",
                            format!("unsupported applyWrites op: {wtype}"),
                        ));
                    }
                }
            }
            return serde_json::to_vec(&json!({ "results": results }))
                .map_err(|e| SpaceError::named(500, "EncodeError", e.to_string()));
        }
        authenticated_owner_post(
            self.http.as_ref(),
            &self.owner_did,
            &self.owner_signer,
            &self.host,
            nsid,
            payload.to_vec(),
            now,
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// Primitive 1: `ShardedCapabilityThreadStore` (`CB-45`)
// ---------------------------------------------------------------------------

/// Default maximum number of writer shards polled concurrently during history
/// restore or MEK probing.
const SHARD_FANOUT_CONCURRENCY: usize = 8;

/// Default maximum number of MAC-authenticated `getRecord` or `deleteRecord`
/// requests in flight per shard.
const RECORD_FETCH_CONCURRENCY: usize = 8;

/// Store-wide ceiling on concurrent in-flight HTTP requests so large
/// conversations do not exhaust sockets or trigger Space host rate limits.
const MAX_IN_FLIGHT_HTTP_REQUESTS: usize = 32;

/// Runs `make_future` over `items` with at most `concurrency` futures polled in flight,
/// returning outputs in the exact input order. Works on both native and `wasm32` without
/// requiring an async runtime dependency.
async fn map_bounded<'a, I, O, F, Fut>(
    items: Vec<I>,
    concurrency: usize,
    mut make_future: F,
) -> Result<Vec<O>>
where
    F: FnMut(I) -> Fut,
    Fut: core::future::Future<Output = Result<O>> + 'a,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let limit = concurrency.max(1);
    let len = items.len();
    let mut results: Vec<Option<O>> = (0..len).map(|_| None).collect();
    let mut iter = items.into_iter().enumerate();
    let mut in_flight = Vec::with_capacity(len.min(limit));

    while in_flight.len() < limit {
        let Some((idx, item)) = iter.next() else {
            break;
        };
        in_flight.push((idx, Box::pin(make_future(item))));
    }

    while !in_flight.is_empty() {
        let (done_pos, outcome) = core::future::poll_fn(|cx| {
            for (pos, (_, fut)) in in_flight.iter_mut().enumerate() {
                if let core::task::Poll::Ready(res) = fut.as_mut().poll(cx) {
                    return core::task::Poll::Ready((pos, res));
                }
            }
            core::task::Poll::Pending
        })
        .await;
        let (idx, _) = in_flight.swap_remove(done_pos);
        results[idx] = Some(outcome?);
        if let Some((new_idx, item)) = iter.next() {
            in_flight.push((new_idx, Box::pin(make_future(item))));
        }
    }

    Ok(results
        .into_iter()
        .map(|slot| slot.expect("every bounded fan-out slot completes"))
        .collect())
}

#[derive(Default)]
struct ShardIndex {
    max_rev: Option<String>,
    entries: Vec<(String, String)>,
}

#[derive(Clone)]
struct ThreadShardEntry {
    generation: u64,
    gen_secret: Zeroizing<Vec<u8>>,
    writer_dids: BTreeSet<String>,
}

/// Owner-authority sharded [`ThreadStore`] (`CB-45`):
///
/// - Each writer stores outbound batches, MEKs, redactions, and attachment
///   manifests in `at:space/{writer_did}/blue.catbird.partridge.conversation/{conversation_id}-{generation}`
///   on its own `#atproto_spaces` sidecar / PDS (`atproto-spacesd`).
/// - Capability registration uploads ONLY `pk_space_read` (derived from `gen_secret`) —
///   ZERO member DID lists ever reach any Space ACL.
/// - Restoring/reading members derive `sk_space_read`, mint a 60s audience-bound
///   `catbird-space-read-cap+jwt`, exchange it directly at `{writer_did}`'s
///   `#atproto_spaces` endpoint (`authorizeSpaceSync` with `capabilityProof`), verify the
///   delegated `atproto-space-credential+jwt` via `verify_delegated_space_credential`,
///   and read shards with **ZERO** calls to `mls-ds`.
/// - If any writer's `#atproto_spaces` host is unreachable/offline, records
///   [`ShardReadStatus`] and quarantines only that shard instead of aborting
///   the conversation restore.
pub struct ShardedCapabilityThreadStore {
    self_did: String,
    owner_signer: OwnerJwtSigner,
    http: Arc<dyn HttpTransport>,
    writer_hosts: RwLock<BTreeMap<String, SpaceHostInfo>>,
    threads: RwLock<BTreeMap<String, ThreadShardEntry>>,
    registered_caps: Mutex<BTreeSet<(String, u64)>>,
    cred_cache: Mutex<BTreeMap<(String, String), CachedDelegatedCredential>>,
    last_statuses: Mutex<BTreeMap<String, Vec<ShardReadStatus>>>,
    floors: WriterRevFloors,
    device_tag: [u8; 4],
    tid_counter: std::sync::atomic::AtomicU64,
    request_semaphore: tokio::sync::Semaphore,
}

impl ShardedCapabilityThreadStore {
    pub fn with_transport(
        self_did: impl Into<String>,
        owner_signer: OwnerJwtSigner,
        own_host: SpaceHostInfo,
        http: Arc<dyn HttpTransport>,
    ) -> Self {
        let self_did = self_did.into();
        let digest = sha2::Sha256::digest(self_did.as_bytes());
        let mut device_tag = [0u8; 4];
        device_tag.copy_from_slice(&digest[..4]);
        let mut hosts = BTreeMap::new();
        hosts.insert(self_did.clone(), own_host);
        Self {
            self_did,
            owner_signer,
            http,
            writer_hosts: RwLock::new(hosts),
            threads: RwLock::new(BTreeMap::new()),
            registered_caps: Mutex::new(BTreeSet::new()),
            cred_cache: Mutex::new(BTreeMap::new()),
            last_statuses: Mutex::new(BTreeMap::new()),
            floors: WriterRevFloors::new(),
            device_tag,
            tid_counter: std::sync::atomic::AtomicU64::new(1),
            request_semaphore: tokio::sync::Semaphore::new(MAX_IN_FLIGHT_HTTP_REQUESTS),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(
        self_did: impl Into<String>,
        owner_signer: OwnerJwtSigner,
        own_host: SpaceHostInfo,
    ) -> Self {
        Self::with_transport(
            self_did,
            owner_signer,
            own_host,
            Arc::new(ReqwestHttpTransport::default()),
        )
    }

    pub fn with_device_pubkey(mut self, pubkey: &[u8]) -> Self {
        let digest = sha2::Sha256::digest(pubkey);
        self.device_tag.copy_from_slice(&digest[..4]);
        self
    }

    pub fn register_writer_host(&self, writer_did: impl Into<String>, host: SpaceHostInfo) {
        self.writer_hosts
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(writer_did.into(), host);
    }

    pub fn register_thread_shard(
        &self,
        thread_id: impl Into<String>,
        generation: u64,
        gen_secret: &[u8],
        writer_dids: impl IntoIterator<Item = String>,
    ) {
        let thread_id = thread_id.into();
        let mut writers: BTreeSet<String> = writer_dids.into_iter().collect();
        writers.insert(self.self_did.clone());
        let mut guard = self.threads.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            thread_id,
            ThreadShardEntry {
                generation,
                gen_secret: Zeroizing::new(gen_secret.to_vec()),
                writer_dids: writers,
            },
        );
    }

    pub fn add_thread_writer(&self, thread_id: &str, writer_did: impl Into<String>) {
        if let Some(entry) = self
            .threads
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(thread_id)
        {
            entry.writer_dids.insert(writer_did.into());
        }
    }

    pub fn last_shard_statuses(&self, thread_id: &str) -> Vec<ShardReadStatus> {
        self.last_statuses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(thread_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn shard_space_uri(writer_did: &str, thread_id: &str, generation: u64) -> String {
        SpaceRef::conversation(writer_did, &format!("{thread_id}-{generation}")).to_string()
    }

    fn thread_entry(&self, thread_id: &str) -> Result<ThreadShardEntry> {
        self.threads
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(thread_id)
            .cloned()
            .ok_or(Error::NotFound("thread space"))
    }

    fn writer_host(&self, writer_did: &str) -> Result<SpaceHostInfo> {
        self.writer_hosts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(writer_did)
            .cloned()
            .ok_or_else(|| Error::Backend(format!("missing #atproto_spaces host for {writer_did}")))
    }

    fn next_tid(&self) -> String {
        const S32: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
        let c = self
            .tid_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let us = now_unix_ms().saturating_mul(1_000).wrapping_add(c);
        let v = ((us & ((1u64 << 53) - 1)) << 10) | (c & 0x3ff);
        (0..13)
            .rev()
            .map(|i| S32[((v >> (5 * i)) & 31) as usize] as char)
            .collect()
    }

    /// Register `pk_space_read` on this writer's own `atproto-spacesd` (zero member DIDs!).
    pub async fn register_own_read_capability(&self, thread_id: &str) -> Result<()> {
        let entry = self.thread_entry(thread_id)?;
        let cap_key = (thread_id.to_owned(), entry.generation);
        if self
            .registered_caps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&cap_key)
        {
            return Ok(());
        }
        let own_host = self.writer_host(&self.self_did)?;
        let space_uri = Self::shard_space_uri(&self.self_did, thread_id, entry.generation);
        let (_, pk_bytes) =
            derive_space_read_capability_keypair(&entry.gen_secret, thread_id, entry.generation);
        let payload = serde_json::to_vec(&json!({
            "space": space_uri,
            "capPubkeyHex": hex::encode(pk_bytes),
        }))
        .map_err(|e| Error::Backend(format!("encode registerCapability: {e}")))?;

        authenticated_owner_post(
            self.http.as_ref(),
            &self.self_did,
            &self.owner_signer,
            &own_host,
            REGISTER_CAPABILITY_NSID,
            payload,
            now_unix_secs(),
        )
        .await
        .map_err(map_space_error)?;

        self.registered_caps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cap_key);
        Ok(())
    }

    async fn read_credential_for(
        &self,
        writer_did: &str,
        thread_id: &str,
        entry: &ThreadShardEntry,
        force_refresh: bool,
    ) -> Result<CachedDelegatedCredential> {
        let space_uri = Self::shard_space_uri(writer_did, thread_id, entry.generation);
        let cache_key = (writer_did.to_owned(), space_uri.clone());
        let now = now_unix_secs();
        if !force_refresh {
            let guard = self.cred_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = guard.get(&cache_key) {
                if c.expires_at
                    .saturating_sub(SPACE_CREDENTIAL_EXPIRY_MARGIN_SECS)
                    > now
                {
                    return Ok(c.clone());
                }
            }
        }
        let host = self.writer_host(writer_did)?;
        let cred = {
            let _permit = self
                .request_semaphore
                .acquire()
                .await
                .map_err(|_| Error::Backend("request semaphore closed".into()))?;
            exchange_capability_credential(
                self.http.as_ref(),
                &self.self_did,
                &space_uri,
                thread_id,
                entry.generation,
                &entry.gen_secret,
                &host,
                now,
            )
            .await?
        };
        self.cred_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cache_key, cred.clone());
        Ok(cred)
    }

    async fn shard_get(
        &self,
        writer_did: &str,
        thread_id: &str,
        entry: &ThreadShardEntry,
        nsid: &str,
        params: &[(&str, String)],
        profile: Option<MacProfile>,
    ) -> Result<Vec<u8>> {
        let cred = self
            .read_credential_for(writer_did, thread_id, entry, false)
            .await?;
        let first = {
            let _permit = self
                .request_semaphore
                .acquire()
                .await
                .map_err(|_| Error::Backend("request semaphore closed".into()))?;
            authenticated_space_get(self.http.as_ref(), &cred, nsid, params, &[], profile).await
        };
        match first {
            Ok((_, body)) => Ok(body),
            Err(err) if err.status == 401 => {
                let fresh = self
                    .read_credential_for(writer_did, thread_id, entry, true)
                    .await?;
                let _permit = self
                    .request_semaphore
                    .acquire()
                    .await
                    .map_err(|_| Error::Backend("request semaphore closed".into()))?;
                authenticated_space_get(self.http.as_ref(), &fresh, nsid, params, &[], profile)
                    .await
                    .map(|(_, body)| body)
                    .map_err(map_space_error)
            }
            Err(err) => Err(map_space_error(err)),
        }
    }

    async fn put_own_record(
        &self,
        thread_id: &str,
        collection: &str,
        rkey: &str,
        value: &impl Serialize,
    ) -> Result<String> {
        self.register_own_read_capability(thread_id).await?;
        let entry = self.thread_entry(thread_id)?;
        let own_host = self.writer_host(&self.self_did)?;
        let space_uri = Self::shard_space_uri(&self.self_did, thread_id, entry.generation);
        let record_val =
            serde_json::to_value(value).map_err(|e| Error::Backend(format!("encode: {e}")))?;
        let payload = serde_json::to_vec(&json!({
            "space": space_uri,
            "repo": self.self_did,
            "collection": collection,
            "rkey": rkey,
            "record": record_val,
        }))
        .map_err(|e| Error::Backend(format!("encode putRecord: {e}")))?;
        let out_raw = authenticated_owner_post(
            self.http.as_ref(),
            &self.self_did,
            &self.owner_signer,
            &own_host,
            PUT_RECORD_NSID,
            payload,
            now_unix_secs(),
        )
        .await
        .map_err(map_space_error)?;
        let out_val: Value =
            serde_json::from_slice(&out_raw).map_err(|_| Error::Malformed("putRecord JSON"))?;
        if let Some(rev) = out_val["rev"].as_str() {
            self.floors.observe(&space_uri, &self.self_did, rev)?;
        }
        Ok(rkey.to_owned())
    }

    async fn list_shard_index(
        &self,
        writer_did: &str,
        thread_id: &str,
        entry: &ThreadShardEntry,
        collection: Option<&str>,
    ) -> Result<ShardIndex> {
        let space_uri = Self::shard_space_uri(writer_did, thread_id, entry.generation);
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        let mut index = ShardIndex::default();
        for _ in 0..256 {
            let mut params = vec![
                ("space", space_uri.clone()),
                ("repo", writer_did.to_owned()),
                ("excludeValues", "true".to_owned()),
                ("limit", "100".to_owned()),
            ];
            if let Some(col) = collection {
                params.push(("collection", col.to_owned()));
            }
            if let Some(ref c) = cursor {
                params.push(("cursor", c.clone()));
            }
            let body = self
                .shard_get(
                    writer_did,
                    thread_id,
                    entry,
                    endpoint::LIST_RECORDS,
                    &params,
                    None,
                )
                .await?;
            let page: Value =
                serde_json::from_slice(&body).map_err(|_| Error::Malformed("listRecords JSON"))?;
            let records = page["records"]
                .as_array()
                .ok_or(Error::Malformed("listRecords missing records"))?;
            for rec in records {
                if let Some(rev) = rec["rev"].as_str() {
                    if index.max_rev.as_deref().is_none_or(|cur| rev > cur) {
                        index.max_rev = Some(rev.to_owned());
                    }
                }
                let rec_collection = rec["collection"]
                    .as_str()
                    .or(collection)
                    .ok_or(Error::Malformed("listRecords missing collection"))?;
                let rkey = rec["rkey"]
                    .as_str()
                    .ok_or(Error::Malformed("listRecords missing rkey"))?;
                index
                    .entries
                    .push((rec_collection.to_owned(), rkey.to_owned()));
            }
            match page["cursor"].as_str().filter(|s| !s.is_empty()) {
                Some(next) if seen.insert(next.to_owned()) => cursor = Some(next.to_owned()),
                Some(_) => return Err(Error::Backend("cursor cycle".into())),
                None => return Ok(index),
            }
        }
        Err(Error::Backend("shard listing too long".into()))
    }

    async fn fetch_shard_records<T: serde::de::DeserializeOwned + MaybeSend>(
        &self,
        writer_did: &str,
        thread_id: &str,
        entry: &ThreadShardEntry,
        collection: &str,
        rkeys: Vec<String>,
    ) -> Result<Vec<(String, T)>> {
        if rkeys.is_empty() {
            return Ok(Vec::new());
        }
        // Pre-warm the shard credential once before fanning out concurrent `getRecord`
        // calls so a cold `cred_cache` never triggers duplicate `authorizeSpaceSync`
        // exchanges for the same `(writer_did, space_uri)`.
        let _ = self
            .read_credential_for(writer_did, thread_id, entry, false)
            .await?;
        let space_uri = Self::shard_space_uri(writer_did, thread_id, entry.generation);
        map_bounded(rkeys, RECORD_FETCH_CONCURRENCY, |rkey| {
            let space_uri = space_uri.clone();
            async move {
                // Verify each listed record via MAC-authenticated `getRecord`.
                let get_body = self
                    .shard_get(
                        writer_did,
                        thread_id,
                        entry,
                        endpoint::GET_RECORD,
                        &[
                            ("space", space_uri),
                            ("repo", writer_did.to_owned()),
                            ("collection", collection.to_owned()),
                            ("rkey", rkey.clone()),
                        ],
                        Some(MacProfile::Record),
                    )
                    .await?;
                let get_val: Value = serde_json::from_slice(&get_body)
                    .map_err(|_| Error::Malformed("getRecord JSON"))?;
                let parsed: T = serde_json::from_value(get_val["value"].clone())
                    .map_err(|_| Error::Malformed("space record"))?;
                Ok((rkey, parsed))
            }
        })
        .await
    }

    async fn list_shard_records<T: serde::de::DeserializeOwned + MaybeSend>(
        &self,
        writer_did: &str,
        thread_id: &str,
        entry: &ThreadShardEntry,
        collection: &str,
    ) -> Result<Vec<(String, T)>> {
        let index = self
            .list_shard_index(writer_did, thread_id, entry, Some(collection))
            .await?;
        let rkeys = index.entries.into_iter().map(|(_, rkey)| rkey).collect();
        self.fetch_shard_records(writer_did, thread_id, entry, collection, rkeys)
            .await
    }

    async fn read_shard_batches(
        &self,
        writer_did: &str,
        thread_id: &str,
        entry: &ThreadShardEntry,
        range: TimeRange,
    ) -> Result<Vec<Stored<Batch>>> {
        let space_uri = Self::shard_space_uri(writer_did, thread_id, entry.generation);
        let index = self
            .list_shard_index(writer_did, thread_id, entry, None)
            .await?;
        if let Some(head_rev) = index.max_rev {
            self.floors.observe(&space_uri, writer_did, &head_rev)?;
        }
        let mut batch_rkeys = Vec::new();
        let mut redaction_rkeys = Vec::new();
        for (collection, rkey) in index.entries {
            match collection.as_str() {
                nsid::BATCH => batch_rkeys.push(rkey),
                nsid::AUTHOR_REDACTION => redaction_rkeys.push(rkey),
                _ => {}
            }
        }
        let mut batches: Vec<Stored<Batch>> = self
            .fetch_shard_records::<Batch>(writer_did, thread_id, entry, nsid::BATCH, batch_rkeys)
            .await?
            .into_iter()
            .map(|(rkey, value)| Stored {
                author: writer_did.to_owned(),
                rkey,
                value,
                order: None,
            })
            .collect();
        let redactions: Vec<(String, AuthorRedaction)> = self
            .fetch_shard_records::<AuthorRedaction>(
                writer_did,
                thread_id,
                entry,
                nsid::AUTHOR_REDACTION,
                redaction_rkeys,
            )
            .await?;
        if !redactions.is_empty() {
            let mut item_index: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
            for (batch_idx, batch) in batches.iter().enumerate() {
                for (item_idx, item) in batch.value.items.iter().enumerate() {
                    item_index
                        .entry(item.message_id.clone())
                        .or_default()
                        .push((batch_idx, item_idx));
                }
            }
            for (rkey, record) in redactions {
                if record.thread_id != thread_id || record.rkey() != rkey {
                    return Err(Error::Malformed("authorRedaction coordinates or rkey"));
                }
                let redaction = record.to_redaction()?;
                redaction.verify(writer_did, thread_id, &record.message_id)?;
                if let Some(positions) = item_index.get(&record.message_id) {
                    for &(batch_idx, item_idx) in positions {
                        batches[batch_idx].value.items[item_idx].redaction =
                            Some(record.redaction.clone());
                    }
                }
            }
        }
        Ok(batches
            .into_iter()
            .filter(|batch| {
                batch.value.thread_id == thread_id
                    && batch
                        .value
                        .items
                        .iter()
                        .any(|item| range.contains(item.timestamp))
            })
            .collect())
    }

    async fn probe_writer_mek(
        &self,
        writer_did: &str,
        thread_id: &str,
        entry: &ThreadShardEntry,
        rkey: &str,
    ) -> Result<Option<Stored<MekDistribution>>> {
        let space_uri = Self::shard_space_uri(writer_did, thread_id, entry.generation);
        let res = self
            .shard_get(
                writer_did,
                thread_id,
                entry,
                endpoint::GET_RECORD,
                &[
                    ("space", space_uri),
                    ("repo", writer_did.to_owned()),
                    ("collection", nsid::MEK.to_owned()),
                    ("rkey", rkey.to_owned()),
                ],
                Some(MacProfile::Record),
            )
            .await;
        match res {
            Ok(body) => {
                let parsed: Value = serde_json::from_slice(&body)
                    .map_err(|_| Error::Malformed("getRecord MEK JSON"))?;
                let value: MekDistribution = serde_json::from_value(parsed["value"].clone())
                    .map_err(|_| Error::Malformed("space record"))?;
                Ok(Some(Stored {
                    author: writer_did.to_owned(),
                    rkey: rkey.to_owned(),
                    value,
                    order: None,
                }))
            }
            Err(Error::NotFound("record" | "repo" | "space")) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn probe_writers_mek_bounded(
        &self,
        writer_dids: Vec<String>,
        thread_id: &str,
        entry: &ThreadShardEntry,
        rkey: &str,
    ) -> Result<Vec<Stored<MekDistribution>>> {
        let outcomes = map_bounded(
            writer_dids,
            SHARD_FANOUT_CONCURRENCY,
            |writer_did| async move {
                match self
                    .probe_writer_mek(&writer_did, thread_id, entry, rkey)
                    .await
                {
                    Ok(opt) => Ok(opt),
                    Err(err) if Self::is_shard_reachability_failure(&err) => Ok(None),
                    Err(err) => Err(err),
                }
            },
        )
        .await?;
        Ok(outcomes.into_iter().flatten().collect())
    }

    fn is_shard_reachability_failure(err: &Error) -> bool {
        matches!(err, Error::Backend(_) | Error::NotFound("space"))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ThreadStore for ShardedCapabilityThreadStore {
    fn author(&self) -> &str {
        &self.self_did
    }

    async fn create_mek(&self, mek: &MekDistribution) -> Result<()> {
        self.put_own_record(&mek.thread_id, nsid::MEK, &mek.rkey(), mek)
            .await?;
        Ok(())
    }

    async fn find_meks(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
    ) -> Result<Vec<Stored<MekDistribution>>> {
        self.find_meks_with_hint(thread_id, mek_id, None).await
    }

    fn supports_author_mek_fast_path(&self) -> bool {
        true
    }

    async fn find_mek_from_author(
        &self,
        thread_id: &str,
        author_did: &str,
        mek_id: &[u8; 12],
    ) -> Result<Option<Stored<MekDistribution>>> {
        let entry = self.thread_entry(thread_id)?;
        let rkey = hex::encode(mek_id);
        match self
            .probe_writer_mek(author_did, thread_id, &entry, &rkey)
            .await
        {
            Ok(opt) => Ok(opt),
            Err(err) if Self::is_shard_reachability_failure(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn find_meks_excluding_author(
        &self,
        thread_id: &str,
        excluded_author: &str,
        mek_id: &[u8; 12],
    ) -> Result<Vec<Stored<MekDistribution>>> {
        let entry = self.thread_entry(thread_id)?;
        let rkey = hex::encode(mek_id);
        let candidates: Vec<String> = entry
            .writer_dids
            .iter()
            .filter(|w| w.as_str() != excluded_author)
            .cloned()
            .collect();
        self.probe_writers_mek_bounded(candidates, thread_id, &entry, &rkey)
            .await
    }

    async fn find_meks_with_hint(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
        preferred_author: Option<&str>,
    ) -> Result<Vec<Stored<MekDistribution>>> {
        let entry = self.thread_entry(thread_id)?;
        let rkey = hex::encode(mek_id);
        let mut out = Vec::new();
        if let Some(pref) = preferred_author {
            match self.probe_writer_mek(pref, thread_id, &entry, &rkey).await {
                Ok(Some(hit)) => out.push(hit),
                Ok(None) => {}
                Err(err) if Self::is_shard_reachability_failure(&err) => {}
                Err(err) => return Err(err),
            }
        }
        let remaining: Vec<String> = entry
            .writer_dids
            .iter()
            .filter(|w| preferred_author != Some(w.as_str()))
            .cloned()
            .collect();
        out.extend(
            self.probe_writers_mek_bounded(remaining, thread_id, &entry, &rkey)
                .await?,
        );
        Ok(out)
    }

    async fn append_batch(&self, batch: &Batch) -> Result<String> {
        let dev8 = hex::encode(self.device_tag);
        let first_seq = batch
            .items
            .first()
            .and_then(|i| {
                i.seq
                    .or_else(|| i.sequencer_receipt.as_ref().map(|r| r.seq))
            })
            .unwrap_or(0);
        let rkey = format!("{first_seq:016x}-{dev8}-{}", self.next_tid());
        self.put_own_record(&batch.thread_id, nsid::BATCH, &rkey, batch)
            .await
    }

    async fn list_batches(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> Result<Vec<Stored<Batch>>> {
        let (batches, _) = self
            .list_batches_quarantined(thread_id, sender, range)
            .await?;
        Ok(batches)
    }

    async fn list_batches_quarantined(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> Result<(Vec<Stored<Batch>>, Vec<AuthorQuarantine>)> {
        enum ShardReadOutcome {
            Ok {
                writer_did: String,
                batches: Vec<Stored<Batch>>,
            },
            ReachabilityFailure {
                writer_did: String,
                error: String,
            },
        }

        let entry = self.thread_entry(thread_id)?;
        let writer_dids: Vec<String> = entry
            .writer_dids
            .iter()
            .filter(|w| sender.is_none_or(|s| s == w.as_str()))
            .cloned()
            .collect();
        let outcomes = map_bounded(writer_dids, SHARD_FANOUT_CONCURRENCY, |writer_did| {
            let entry = &entry;
            async move {
                match self
                    .read_shard_batches(&writer_did, thread_id, entry, range)
                    .await
                {
                    Ok(batches) => Ok(ShardReadOutcome::Ok {
                        writer_did,
                        batches,
                    }),
                    Err(err) if Self::is_shard_reachability_failure(&err) => {
                        Ok(ShardReadOutcome::ReachabilityFailure {
                            writer_did,
                            error: err.to_string(),
                        })
                    }
                    Err(err) => Err(err),
                }
            }
        })
        .await?;

        let mut out = Vec::new();
        let mut quarantined = Vec::new();
        let mut statuses = Vec::with_capacity(outcomes.len());
        for outcome in outcomes {
            match outcome {
                ShardReadOutcome::Ok {
                    writer_did,
                    batches,
                } => {
                    statuses.push(ShardReadStatus {
                        writer_did,
                        ok: true,
                        error: None,
                    });
                    out.extend(batches);
                }
                ShardReadOutcome::ReachabilityFailure { writer_did, error } => {
                    statuses.push(ShardReadStatus {
                        writer_did: writer_did.clone(),
                        ok: false,
                        error: Some(error.clone()),
                    });
                    push_quarantine(
                        &mut quarantined,
                        writer_did,
                        QuarantineReason::WithheldRepository,
                        error,
                    );
                }
            }
        }
        self.last_statuses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(thread_id.to_owned(), statuses);
        Ok((out, quarantined))
    }

    async fn list_threads(&self) -> Result<Vec<String>> {
        let mut keys: Vec<String> = self
            .threads
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        keys.sort();
        Ok(keys)
    }

    async fn list_threads_report(&self) -> Result<ThreadListing> {
        Ok(ThreadListing {
            threads: self.list_threads().await?,
            incomplete: Vec::new(),
        })
    }

    async fn redact_item(
        &self,
        thread_id: &str,
        message_id: &str,
        redaction: &labyrinth::deletion::Redaction,
    ) -> Result<usize> {
        redaction.verify(&self.self_did, thread_id, message_id)?;
        let entry = self.thread_entry(thread_id)?;
        let batches = self
            .list_shard_records::<Batch>(&self.self_did, thread_id, &entry, nsid::BATCH)
            .await
            .unwrap_or_default();
        let count = batches
            .iter()
            .flat_map(|(_, b)| &b.items)
            .filter(|i| i.message_id == message_id)
            .count();
        let mut stamped = redaction.clone();
        if stamped.redacted_at.is_none() {
            stamped.redacted_at = Some(datetime_from_ms(now_unix_ms()));
        }
        let record = AuthorRedaction::new(
            thread_id,
            message_id,
            &stamped,
            stamped
                .redacted_at
                .clone()
                .ok_or(Error::Malformed("redaction timestamp"))?,
        );
        self.put_own_record(thread_id, nsid::AUTHOR_REDACTION, &record.rkey(), &record)
            .await?;
        Ok(count)
    }

    /// Delete all `MEK`, `BATCH`, and `ATTACHMENT_MANIFEST` records from this
    /// writer's own shard space for `thread_id`.
    ///
    /// Returns `Ok(())` only when the shard index is empty or when the shard
    /// space/repo is absent (`Error::NotFound("space" | "repo")`). All other
    /// listing errors (transport, auth, HTTP 5xx, malformed responses, or
    /// interrupted multi-page listings) propagate to the caller.
    async fn clear_records(&self, thread_id: &str) -> Result<()> {
        let entry = self.thread_entry(thread_id)?;
        let own_host = self.writer_host(&self.self_did)?;
        let space_uri = Self::shard_space_uri(&self.self_did, thread_id, entry.generation);
        let index = match self
            .list_shard_index(&self.self_did, thread_id, &entry, None)
            .await
        {
            Ok(index) => index,
            Err(Error::NotFound("space" | "repo")) => return Ok(()),
            Err(err) => return Err(err),
        };
        let to_delete: Vec<(String, String)> = index
            .entries
            .into_iter()
            .filter(|(collection, _)| {
                matches!(
                    collection.as_str(),
                    nsid::MEK | nsid::BATCH | nsid::ATTACHMENT_MANIFEST
                )
            })
            .collect();
        map_bounded(to_delete, RECORD_FETCH_CONCURRENCY, |(collection, rkey)| {
            let space_uri = space_uri.clone();
            let own_host = own_host.clone();
            async move {
                let body = serde_json::to_vec(&json!({
                    "space": space_uri,
                    "repo": self.self_did,
                    "collection": collection,
                    "rkey": rkey,
                }))
                .map_err(|e| Error::Backend(format!("encode deleteRecord: {e}")))?;
                let _permit = self
                    .request_semaphore
                    .acquire()
                    .await
                    .map_err(|_| Error::Backend("request semaphore closed".into()))?;
                authenticated_owner_post(
                    self.http.as_ref(),
                    &self.self_did,
                    &self.owner_signer,
                    &own_host,
                    DELETE_RECORD_NSID,
                    body,
                    now_unix_secs(),
                )
                .await
                .map_err(map_space_error)?;
                Ok(())
            }
        })
        .await?;
        Ok(())
    }

    fn seed_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.floors.seed(floors);
    }

    fn replace_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.floors.replace(floors);
    }

    fn export_writer_rev_floors(&self) -> BTreeMap<(String, String), String> {
        self.floors.snapshot()
    }
}

// ---------------------------------------------------------------------------
// Primitive 2: `WitnessDirectoryClient` (`CB-47`)
// ---------------------------------------------------------------------------

/// Independent `#labyrinth_witness` HTTP client implementing [`MailboxDirectory`]
/// and [`KeyPublisher`] (`CB-47`). Talks ONLY to `labyrinth-witness`, never `mls-ds`.
///
/// Calls that change the account's record carry a service token from `auth`, addressed to
/// `witness_did`. That must be the DID the service runs as, or it refuses the token.
///
/// # Trust & Multi-Key Migration
///
/// Every witness response is verified fail-closed with Ed25519 (`verify_strict`):
/// - [`Self::new`] and [`Self::with_transport`] require a non-optional `[u8; 32]`
///   `witness_verifying_key` resolved from the witness's trusted DID document (or pinned
///   out-of-band). Untrusted `witnessVerifyingKey` fields in JSON responses are ignored.
/// - For witnesses that rotate keys or publish multiple verification methods (e.g.
///   `#labyrinth-witness-1` and `#labyrinth-witness-2`), callers **must** chain
///   [`Self::with_witness_did_document`] with the strictly resolved witness DID document bytes
///   so `witnessKeyId` fragments resolve to the matching key. Without it, responses signed by
///   any key other than the constructor's `witness_verifying_key` fail closed.
pub struct WitnessDirectoryClient {
    owner_did: String,
    witness_did: String,
    endpoint: String,
    witness_verifying_key: [u8; 32],
    witness_did_document: Option<Vec<u8>>,
    http: Arc<dyn HttpTransport>,
    auth: Arc<PdsServiceAuth>,
    /// Optional non-witness resolver for chat device / member device keys (e.g.
    /// local/PDS device-key directory). Never required for offline own-chain restore.
    device_directory: Option<Arc<dyn MailboxDirectory>>,
}

fn extract_witness_key_fragment<'a>(
    witness_key_id: &'a str,
    expected_witness_did: &str,
) -> Result<&'a str> {
    let Some((prefix, frag_body)) = witness_key_id.split_once('#') else {
        return Err(Error::BadSignature);
    };
    if frag_body.is_empty() {
        return Err(Error::BadSignature);
    }
    if !prefix.is_empty() && prefix != expected_witness_did {
        return Err(Error::BadSignature);
    }
    let hash_idx = prefix.len();
    Ok(&witness_key_id[hash_idx..])
}

fn resolve_witness_verifying_key(
    expected_witness_did: &str,
    default_vk: [u8; 32],
    witness_did_doc: Option<&[u8]>,
    witness_key_id: Option<&str>,
) -> Result<[u8; 32]> {
    if let Some(kid) = witness_key_id {
        let fragment = extract_witness_key_fragment(kid, expected_witness_did)?;
        if let Some(doc_bytes) = witness_did_doc {
            return parse_did_doc_ed25519_key(
                doc_bytes,
                Some(expected_witness_did),
                Some(fragment),
            );
        }
    }
    Ok(default_vk)
}

impl WitnessDirectoryClient {
    pub fn with_transport(
        owner_did: impl Into<String>,
        witness_did: impl Into<String>,
        endpoint: impl Into<String>,
        witness_verifying_key: [u8; 32],
        http: Arc<dyn HttpTransport>,
        auth: Arc<PdsServiceAuth>,
    ) -> Self {
        Self {
            owner_did: owner_did.into(),
            witness_did: witness_did.into(),
            endpoint: endpoint.into().trim_end_matches('/').to_owned(),
            witness_verifying_key,
            witness_did_document: None,
            http,
            auth,
            device_directory: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(
        owner_did: impl Into<String>,
        witness_did: impl Into<String>,
        endpoint: impl Into<String>,
        witness_verifying_key: [u8; 32],
        auth: Arc<PdsServiceAuth>,
    ) -> Self {
        Self::with_transport(
            owner_did,
            witness_did,
            endpoint,
            witness_verifying_key,
            Arc::new(ReqwestHttpTransport::default()),
            auth,
        )
    }

    /// Attach the strictly resolved witness DID document so multi-key witnesses can be verified
    /// by the exact `witnessKeyId` fragment returned in responses.
    pub fn with_witness_did_document(mut self, did_doc_bytes: Vec<u8>) -> Self {
        self.witness_did_document = Some(did_doc_bytes);
        self
    }

    pub fn with_device_directory(mut self, dir: Arc<dyn MailboxDirectory>) -> Self {
        self.device_directory = Some(dir);
        self
    }

    pub fn witness_did(&self) -> &str {
        &self.witness_did
    }

    fn verify_epoch_witness_sig(
        &self,
        account_did: &str,
        header: &EpochPublicHeader,
        raw_sig: Option<&Value>,
        witness_key_id: Option<&str>,
    ) -> Result<()> {
        let vk_bytes = resolve_witness_verifying_key(
            &self.witness_did,
            self.witness_verifying_key,
            self.witness_did_document.as_deref(),
            witness_key_id,
        )?;
        let b64 = raw_sig
            .and_then(|v| v["$bytes"].as_str().or_else(|| v.as_str()))
            .ok_or(Error::BadSignature)?;
        let sig_bytes = STANDARD_NO_PAD
            .decode(b64.trim())
            .or_else(|_| STANDARD.decode(b64.trim()))
            .map_err(|_| Error::BadSignature)?;
        let arr: [u8; 64] = sig_bytes.try_into().map_err(|_| Error::BadSignature)?;
        let vk = EdVerifyingKey::from_bytes(&vk_bytes).map_err(|_| Error::BadPublicKey)?;
        let sig = EdSignature::from_bytes(&arr);
        let msg = witness_epoch_signing_bytes(&self.witness_did, account_did, header);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| Error::BadSignature)
    }

    fn map_witness_http_error(status: u16, body: &[u8]) -> Error {
        let parsed: Option<Value> = serde_json::from_slice(body).ok();
        let code = parsed.as_ref().and_then(|v| v["error"].as_str());
        let msg = parsed
            .as_ref()
            .and_then(|v| v["message"].as_str())
            .unwrap_or("");
        match code {
            Some("EpochNotFound" | "CustodianBindingNotFound") => Error::NotFound("epoch"),
            Some("EpochHeadConflict" | "EpochRollback" | "InvalidEpochChain") => Error::Conflict,
            Some("InvalidSignature") => Error::BadSignature,
            Some("StaleEpoch") => Error::Backend(format!("{STALE_EPOCH_PREFIX}: {msg}")),
            _ => Error::Backend(format!(
                "witness HTTP {status}: {}: {msg}",
                code.unwrap_or("unknown")
            )),
        }
    }

    async fn fetch_epoch_head_raw(&self, did: &str, seq: Option<u64>) -> Result<Option<Value>> {
        let mut url = format!(
            "{}/xrpc/{GET_EPOCH_HEAD_NSID}?did={}",
            self.endpoint,
            encode_query(did)
        );
        if let Some(n) = seq {
            url.push_str(&format!("&epochNumber={n}"));
        }
        let resp = self
            .http
            .send(HttpRequest {
                method: "GET".into(),
                url,
                headers: Vec::new(),
                body: None,
            })
            .await
            .map_err(Error::Backend)?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_witness_http_error(resp.status, &resp.body));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| Error::Malformed("getEpochHead JSON"))?;
        Ok(Some(val))
    }

    /// Publish and witness a device-signed [`RecoveryCustodianBinding`] (`CB-48`).
    pub async fn publish_custodian_binding(
        &self,
        binding: &RecoveryCustodianBinding,
    ) -> Result<WitnessedCustodianBinding> {
        let payload = serde_json::to_vec(&json!({ "binding": binding }))
            .map_err(|e| Error::Backend(format!("encode publishCustodianBinding: {e}")))?;
        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{}/xrpc/{PUBLISH_CUSTODIAN_NSID}", self.endpoint),
                headers: vec![self
                    .auth
                    .authorization(&self.witness_did, PUBLISH_CUSTODIAN_NSID)?],
                body: Some(payload),
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_witness_http_error(resp.status, &resp.body));
        }
        Self::parse_witnessed_custodian_response(
            &resp.body,
            &self.witness_did,
            self.witness_verifying_key,
            self.witness_did_document.as_deref(),
        )
    }

    /// Fetch the latest witnessed [`RecoveryCustodianBinding`] for `did` from `#labyrinth_witness`.
    pub async fn get_custodian_binding(
        &self,
        did: &str,
    ) -> Result<Option<WitnessedCustodianBinding>> {
        let resp = self
            .http
            .send(HttpRequest {
                method: "GET".into(),
                url: format!(
                    "{}/xrpc/{GET_CUSTODIAN_NSID}?did={}",
                    self.endpoint,
                    encode_query(did)
                ),
                headers: Vec::new(),
                body: None,
            })
            .await
            .map_err(Error::Backend)?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_witness_http_error(resp.status, &resp.body));
        }
        Self::parse_witnessed_custodian_response(
            &resp.body,
            &self.witness_did,
            self.witness_verifying_key,
            self.witness_did_document.as_deref(),
        )
        .map(Some)
    }

    fn parse_witnessed_custodian_response(
        body: &[u8],
        expected_witness_did: &str,
        witness_vk: [u8; 32],
        witness_did_doc: Option<&[u8]>,
    ) -> Result<WitnessedCustodianBinding> {
        let val: Value = serde_json::from_slice(body)
            .map_err(|_| Error::Malformed("custodian binding response JSON"))?;
        let binding: RecoveryCustodianBinding = serde_json::from_value(val["binding"].clone())
            .map_err(|_| Error::Malformed("custodian binding field"))?;
        let witness_did = val["witnessDid"]
            .as_str()
            .unwrap_or(expected_witness_did)
            .to_owned();
        if witness_did != expected_witness_did {
            return Err(Error::BadSignature);
        }
        let witness_key_id = val["witnessKeyId"].as_str().map(str::to_owned);
        // Never trust a verifying key supplied inside the untrusted JSON payload; always resolve
        // against the client's trusted key / strictly resolved witness DID document.
        let resolved_vk = resolve_witness_verifying_key(
            expected_witness_did,
            witness_vk,
            witness_did_doc,
            witness_key_id.as_deref(),
        )?;
        let sig_b64 = val["witnessSignature"]["$bytes"]
            .as_str()
            .or_else(|| val["witnessSignature"].as_str())
            .unwrap_or("");
        let witness_signature = if sig_b64.is_empty() {
            Vec::new()
        } else {
            STANDARD_NO_PAD
                .decode(sig_b64.trim())
                .or_else(|_| STANDARD.decode(sig_b64.trim()))
                .map_err(|_| Error::BadSignature)?
        };
        let witnessed = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did,
            witness_key_id,
            witness_signature,
            witness_verifying_key: Some(resolved_vk),
        };
        super::recovery_shares::verify_witnessed_custodian_binding(&binding, &witnessed)?;
        Ok(witnessed)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for WitnessDirectoryClient {
    async fn latest(&self, did: &str) -> Result<Option<EpochPublic>> {
        let Some(val) = self.fetch_epoch_head_raw(did, None).await? else {
            return Ok(None);
        };
        let epoch_def: EpochPublicDef = serde_json::from_value(val["epoch"].clone())
            .map_err(|_| Error::Malformed("getEpochHead epoch"))?;
        let public = epoch_def.to_public()?;
        self.verify_epoch_witness_sig(
            did,
            &public.to_protocol_header(),
            val.get("witnessSignature"),
            val["witnessKeyId"].as_str(),
        )?;
        Ok(Some(public))
    }

    async fn epoch(&self, did: &str, seq: u64) -> Result<Option<EpochPublic>> {
        let Some(val) = self.fetch_epoch_head_raw(did, Some(seq)).await? else {
            return Ok(None);
        };
        let epoch_def: EpochPublicDef = serde_json::from_value(val["epoch"].clone())
            .map_err(|_| Error::Malformed("getEpochHead epoch"))?;
        let public = epoch_def.to_public()?;
        if public.seq != seq {
            return Err(Error::Malformed("witness returned wrong epochNumber"));
        }
        self.verify_epoch_witness_sig(
            did,
            &public.to_protocol_header(),
            val.get("witnessSignature"),
            val["witnessKeyId"].as_str(),
        )?;
        Ok(Some(public))
    }

    async fn epoch_chain(&self, did: &str) -> Result<Option<(Vec<EpochPublicHeader>, u64)>> {
        let Some(val) = self.fetch_epoch_head_raw(did, None).await? else {
            return Ok(None);
        };
        let floor_seq = val["floorSeq"].as_u64().unwrap_or(0);
        let epoch_def: EpochPublicDef = serde_json::from_value(val["epoch"].clone())
            .map_err(|_| Error::Malformed("getEpochHead epoch"))?;
        let latest = epoch_def.to_public()?;
        self.verify_epoch_witness_sig(
            did,
            &latest.to_protocol_header(),
            val.get("witnessSignature"),
            val["witnessKeyId"].as_str(),
        )?;
        let chain_defs: Vec<EpochPublicDef> = match val["chain"].as_array() {
            Some(arr) if !arr.is_empty() => serde_json::from_value(Value::Array(arr.clone()))
                .map_err(|_| Error::Malformed("getEpochHead chain"))?,
            _ => vec![epoch_def],
        };
        let headers = chain_defs
            .iter()
            .map(|d| Ok(d.to_public()?.to_protocol_header()))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some((headers, floor_seq)))
    }

    async fn device_transport_keys(&self, did: &str) -> Result<Vec<ChatDeviceKey>> {
        if let Some(ref dir) = self.device_directory {
            return dir.device_transport_keys(did).await;
        }
        // Derive active/observed attestation keys from witnessed epoch chain when no
        // external device-key directory is wired, so offline restore still verifies own chain.
        if let Some((headers, _)) = self.epoch_chain(did).await? {
            let mut seen = BTreeSet::new();
            let mut out = Vec::new();
            for h in headers {
                if seen.insert(h.attestation_pubkey) {
                    out.push(ChatDeviceKey {
                        key: h.attestation_pubkey,
                        removed_at: None,
                        device_id: None,
                        status: labyrinth::store::ChatDeviceStatus::Active,
                    });
                }
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> Result<Option<Vec<MemberDeviceKey>>> {
        if let Some(ref dir) = self.device_directory {
            return dir.member_device_keys(thread_id, did).await;
        }
        Ok(None)
    }

    async fn sequencer_receipt_key(&self, thread_id: &str) -> Result<Option<SequencerReceiptKey>> {
        if let Some(ref dir) = self.device_directory {
            return dir.sequencer_receipt_key(thread_id).await;
        }
        Ok(None)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for WitnessDirectoryClient {
    async fn publish(&self, record: &MailboxKeysRecord) -> Result<()> {
        let epoch_def = record.current.clone();
        let public = epoch_def.to_public()?;
        let payload = serde_json::to_vec(&json!({
            "did": self.owner_did,
            "epoch": epoch_def,
        }))
        .map_err(|e| Error::Backend(format!("encode publishEpochHead: {e}")))?;
        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{}/xrpc/{PUBLISH_EPOCH_HEAD_NSID}", self.endpoint),
                headers: vec![self
                    .auth
                    .authorization(&self.witness_did, PUBLISH_EPOCH_HEAD_NSID)?],
                body: Some(payload),
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_witness_http_error(resp.status, &resp.body));
        }
        let out: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| Error::Malformed("publishEpochHead JSON"))?;
        self.verify_epoch_witness_sig(
            &self.owner_did,
            &public.to_protocol_header(),
            out.get("witnessSignature"),
            out["witnessKeyId"].as_str(),
        )?;
        Ok(())
    }

    async fn retract(&self) -> Result<()> {
        let payload = serde_json::to_vec(&json!({ "did": self.owner_did }))
            .map_err(|e| Error::Backend(format!("encode purgeMailbox: {e}")))?;
        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{}/xrpc/{PURGE_MAILBOX_NSID}", self.endpoint),
                headers: vec![self
                    .auth
                    .authorization(&self.witness_did, PURGE_MAILBOX_NSID)?],
                body: Some(payload),
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_witness_http_error(resp.status, &resp.body));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PDS PublicRepoBackend HTTP client (`com.atproto.repo.*` for `mailboxKeys`)
// ---------------------------------------------------------------------------

/// Direct HTTP [`PublicRepoBackend`] for `blue.catbird.partridge.mailboxKeys`
/// against a PDS (`com.atproto.repo.{putRecord,createRecord,getRecord,listRecords,deleteRecord}`).
pub struct PdsPublicRepoClient {
    endpoints_by_did: RwLock<BTreeMap<String, String>>,
    http: Arc<dyn HttpTransport>,
}

impl PdsPublicRepoClient {
    pub fn with_transport(
        did: impl Into<String>,
        pds_endpoint: impl Into<String>,
        http: Arc<dyn HttpTransport>,
    ) -> Self {
        let mut map = BTreeMap::new();
        map.insert(
            did.into(),
            pds_endpoint.into().trim_end_matches('/').to_owned(),
        );
        Self {
            endpoints_by_did: RwLock::new(map),
            http,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(did: impl Into<String>, pds_endpoint: impl Into<String>) -> Self {
        Self::with_transport(did, pds_endpoint, Arc::new(ReqwestHttpTransport::default()))
    }

    pub fn register_pds(&self, did: impl Into<String>, endpoint: impl Into<String>) {
        self.endpoints_by_did
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(did.into(), endpoint.into().trim_end_matches('/').to_owned());
    }

    fn endpoint_for(&self, did: &str) -> Result<String> {
        self.endpoints_by_did
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(did)
            .cloned()
            .ok_or_else(|| Error::Backend(format!("no PDS endpoint registered for {did}")))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl PublicRepoBackend for PdsPublicRepoClient {
    async fn put_mailbox_keys(
        &self,
        did: &str,
        rkey: &str,
        record: &[u8],
        swap_cid: Option<&str>,
    ) -> Result<String> {
        let base = self.endpoint_for(did)?;
        let val: Value =
            serde_json::from_slice(record).map_err(|_| Error::Malformed("mailboxKeys JSON"))?;
        let mut body = json!({
            "repo": did,
            "collection": nsid::MAILBOX_KEYS,
            "rkey": rkey,
            "record": val,
        });
        let method = if rkey == labyrinth::store::pds::SELF_RKEY {
            if let Some(cid) = swap_cid {
                body["swapRecord"] = json!(cid);
            }
            "com.atproto.repo.putRecord"
        } else {
            if swap_cid.is_some() {
                return Err(Error::Malformed(
                    "mailboxKeys epoch snapshots are create-only",
                ));
            }
            "com.atproto.repo.createRecord"
        };
        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{base}/xrpc/{method}"),
                headers: Vec::new(),
                body: Some(
                    serde_json::to_vec(&body)
                        .map_err(|e| Error::Backend(format!("encode put_mailbox_keys: {e}")))?,
                ),
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            let err = parse_error_response(resp.status, &resp.body);
            return Err(match err.error.as_deref() {
                Some("InvalidSwap" | "RecordAlreadyExists") => Error::Conflict,
                _ if resp.status == 409 => Error::Conflict,
                _ => Error::Backend(format!("PDS {method} HTTP {}", resp.status)),
            });
        }
        let out: Value =
            serde_json::from_slice(&resp.body).map_err(|_| Error::Malformed("PDS put JSON"))?;
        out["cid"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or(Error::Malformed("PDS put missing cid"))
    }

    async fn get_mailbox_keys(&self, did: &str, rkey: &str) -> Result<Option<(Vec<u8>, String)>> {
        let base = self.endpoint_for(did)?;
        let url = format!(
            "{base}/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
            encode_query(did),
            encode_query(nsid::MAILBOX_KEYS),
            encode_query(rkey),
        );
        let resp = self
            .http
            .send(HttpRequest {
                method: "GET".into(),
                url,
                headers: Vec::new(),
                body: None,
            })
            .await
            .map_err(Error::Backend)?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Error::Backend(format!(
                "PDS getRecord HTTP {}",
                resp.status
            )));
        }
        let parsed: Value =
            serde_json::from_slice(&resp.body).map_err(|_| Error::Malformed("PDS get JSON"))?;
        let cid = parsed["cid"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(Error::Malformed("PDS getRecord missing cid"))?
            .to_owned();
        let bytes = serde_json::to_vec(&parsed["value"])
            .map_err(|e| Error::Backend(format!("encode mailboxKeys value: {e}")))?;
        Ok(Some((bytes, cid)))
    }

    async fn delete_all_mailbox_keys(&self, did: &str) -> Result<()> {
        let base = self.endpoint_for(did)?;
        let url = format!(
            "{base}/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit=100",
            encode_query(did),
            encode_query(nsid::MAILBOX_KEYS),
        );
        let resp = self
            .http
            .send(HttpRequest {
                method: "GET".into(),
                url,
                headers: Vec::new(),
                body: None,
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            return Ok(());
        }
        let parsed: Value =
            serde_json::from_slice(&resp.body).map_err(|_| Error::Malformed("listRecords JSON"))?;
        if let Some(records) = parsed["records"].as_array() {
            for rec in records {
                let rkey = rec["uri"]
                    .as_str()
                    .and_then(|u| u.rsplit('/').next())
                    .or_else(|| rec["rkey"].as_str());
                let Some(rkey) = rkey else { continue };
                let del_body = serde_json::to_vec(&json!({
                    "repo": did,
                    "collection": nsid::MAILBOX_KEYS,
                    "rkey": rkey,
                }))
                .map_err(|e| Error::Backend(format!("encode deleteRecord: {e}")))?;
                let _ = self
                    .http
                    .send(HttpRequest {
                        method: "POST".into(),
                        url: format!("{base}/xrpc/com.atproto.repo.deleteRecord"),
                        headers: Vec::new(),
                        body: Some(del_body),
                    })
                    .await;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Primitive 3: `HttpRecoveryShareStore` + `rotate_recovery_custodian` (`CB-48`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListedRecoveryShare {
    pub vdevice_id: Vec<u8>,
    pub mechanism: String,
    pub created_at: String,
    pub fetch_count: u64,
    #[serde(default)]
    pub last_fetched_at: Option<String>,
}

/// Independent `#labyrinth_recovery` HTTP client implementing [`ShareStore`] (`CB-48`).
///
/// Enforces a verified [`RecoveryCustodianBinding`] (signed by the account's enrolled
/// device key and optionally witnessed by `#labyrinth_witness`) and explicit HPKE capability
/// checks BEFORE ever transmitting `fetchToken`, with RFC 9180 HPKE unsealing.
///
/// Every share call carries a service token from `auth`, addressed to `custodian_did`. That must
/// be the DID the service runs as, or it refuses the token.
pub struct HttpRecoveryShareStore {
    did: String,
    custodian_did: String,
    endpoint: String,
    placements: Arc<dyn StateVault>,
    http: Arc<dyn HttpTransport>,
    auth: Arc<PdsServiceAuth>,
    verify_vids: Mutex<BTreeSet<[u8; 16]>>,
}

impl HttpRecoveryShareStore {
    pub fn with_transport(
        did: impl Into<String>,
        custodian_did: impl Into<String>,
        endpoint: impl Into<String>,
        placements: Arc<dyn StateVault>,
        http: Arc<dyn HttpTransport>,
        auth: Arc<PdsServiceAuth>,
    ) -> Self {
        Self {
            did: did.into(),
            custodian_did: custodian_did.into(),
            endpoint: endpoint.into().trim_end_matches('/').to_owned(),
            placements,
            http,
            auth,
            verify_vids: Mutex::new(BTreeSet::new()),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(
        did: impl Into<String>,
        custodian_did: impl Into<String>,
        endpoint: impl Into<String>,
        placements: Arc<dyn StateVault>,
        auth: Arc<PdsServiceAuth>,
    ) -> Self {
        Self::with_transport(
            did,
            custodian_did,
            endpoint,
            placements,
            Arc::new(ReqwestHttpTransport::default()),
            auth,
        )
    }

    pub fn custodian_did(&self) -> &str {
        &self.custodian_did
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn check_custodian_pin(&self) -> Result<()> {
        let pinned = load_pinned_custodian_binding(self.placements.as_ref(), &self.did)?
            .ok_or(Error::NotSupported("recovery custodian binding proof"))?;
        if pinned.custodian_did != self.custodian_did {
            return Err(Error::Backend(format!(
                "recovery custodian '{}' differs from verified binding '{}'",
                self.custodian_did, pinned.custodian_did
            )));
        }
        Ok(())
    }

    async fn check_capability(&self) -> Result<()> {
        self.check_custodian_pin()?;
        self.fetch_and_validate_capability().await
    }

    async fn fetch_and_validate_capability(&self) -> Result<()> {
        let resp = self
            .http
            .send(HttpRequest {
                method: "GET".into(),
                url: format!("{}/xrpc/{GET_RECOVERY_CAP_NSID}", self.endpoint),
                headers: Vec::new(),
                body: None,
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_recovery_http_error(resp.status, &resp.body));
        }
        validate_and_cache_capability(&self.did, self.placements.as_ref(), &resp.body)
    }

    fn map_recovery_http_error(status: u16, body: &[u8]) -> Error {
        let parsed: Option<Value> = serde_json::from_slice(body).ok();
        let code = parsed.as_ref().and_then(|v| v["error"].as_str());
        let msg = parsed
            .as_ref()
            .and_then(|v| v["message"].as_str())
            .unwrap_or("");
        match code {
            Some("RecoveryShareUnavailable") => Error::NotFound("recoveryShare"),
            Some("RecoveryShareConflict") => Error::Conflict,
            Some("RateLimited") => Error::Backend(format!("recovery rate limited: {msg}")),
            _ => Error::Backend(format!(
                "recovery HTTP {status}: {}: {msg}",
                code.unwrap_or("unknown")
            )),
        }
    }

    /// List shares stored on this custodian for `self.did`.
    pub async fn list_shares(&self) -> Result<Vec<ListedRecoveryShare>> {
        self.check_custodian_pin()?;
        let resp = self
            .http
            .send(HttpRequest {
                method: "GET".into(),
                url: format!(
                    "{}/xrpc/{LIST_RECOVERY_SHARES_NSID}?did={}",
                    self.endpoint,
                    encode_query(&self.did)
                ),
                headers: vec![self
                    .auth
                    .authorization(&self.custodian_did, LIST_RECOVERY_SHARES_NSID)?],
                body: None,
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_recovery_http_error(resp.status, &resp.body));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| Error::Malformed("listRecoveryShares JSON"))?;
        let arr = val["shares"]
            .as_array()
            .ok_or(Error::Malformed("listRecoveryShares missing shares"))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let vid_b64 = item["vdeviceId"]["$bytes"]
                .as_str()
                .ok_or(Error::Malformed("vdeviceId $bytes"))?;
            let vdevice_id = STANDARD_NO_PAD
                .decode(vid_b64.trim())
                .or_else(|_| STANDARD.decode(vid_b64.trim()))
                .map_err(|_| Error::Malformed("vdeviceId base64"))?;
            out.push(ListedRecoveryShare {
                vdevice_id,
                mechanism: item["mechanism"].as_str().unwrap_or("").to_owned(),
                created_at: item["createdAt"].as_str().unwrap_or("").to_owned(),
                fetch_count: item["fetchCount"].as_u64().unwrap_or(0),
                last_fetched_at: item["lastFetchedAt"].as_str().map(str::to_owned),
            });
        }
        Ok(out)
    }

    /// Tombstone a share on `self` after custodian rotation has already pinned the
    /// successor (`pinned.prev_custodian_did == Some(self.custodian_did)`).
    pub async fn tombstone_retired_share(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        let pinned = load_pinned_custodian_binding(self.placements.as_ref(), &self.did)?
            .ok_or(Error::NotSupported("recovery custodian binding proof"))?;
        let authorized = pinned.custodian_did == self.custodian_did
            || pinned.prev_custodian_did.as_deref() == Some(self.custodian_did.as_str());
        if !authorized {
            return Err(Error::Backend(
                "refusing to tombstone share on non-pinned custodian".into(),
            ));
        }
        self.fetch_and_validate_capability().await?;
        self.send_delete_share(vdevice_id).await
    }

    async fn send_delete_share(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        let payload = serde_json::to_vec(&json!({
            "did": self.did,
            "vdeviceId": { "$bytes": STANDARD_NO_PAD.encode(vdevice_id) },
        }))
        .map_err(|_| Error::Malformed("recovery-share delete request"))?;
        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{}/xrpc/{DELETE_RECOVERY_SHARE_NSID}", self.endpoint),
                headers: vec![self
                    .auth
                    .authorization(&self.custodian_did, DELETE_RECOVERY_SHARE_NSID)?],
                body: Some(payload),
            })
            .await
            .map_err(Error::Backend)?;
        if resp.status == 404 {
            let parsed: Option<Value> = serde_json::from_slice(&resp.body).ok();
            if parsed.as_ref().and_then(|v| v["error"].as_str()) == Some("RecoveryShareNotFound") {
                return Ok(());
            }
        }
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_recovery_http_error(resp.status, &resp.body));
        }
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ShareStore for HttpRecoveryShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        fetch_verifier: &[u8; 32],
        mechanism: Mechanism,
    ) -> Result<()> {
        self.check_capability().await?;
        let mech = match mechanism {
            Mechanism::Code => "code",
            Mechanism::Passkey => "passkey",
            _ => return Err(Error::NotSupported("recovery-share mechanism")),
        };
        let share_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(share.as_bytes()));
        let payload = Zeroizing::new(
            serde_json::to_vec(&json!({
                "did": self.did,
                "vdeviceId": { "$bytes": STANDARD_NO_PAD.encode(vdevice_id) },
                "share": { "$bytes": &*share_b64 },
                "fetchVerifier": { "$bytes": STANDARD_NO_PAD.encode(fetch_verifier) },
                "mechanism": mech,
            }))
            .map_err(|_| Error::Malformed("recovery-share put request"))?,
        );
        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{}/xrpc/{PUT_RECOVERY_SHARE_NSID}", self.endpoint),
                headers: vec![self
                    .auth
                    .authorization(&self.custodian_did, PUT_RECOVERY_SHARE_NSID)?],
                body: Some(payload.to_vec()),
            })
            .await
            .map_err(Error::Backend)?;
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_recovery_http_error(resp.status, &resp.body));
        }
        self.verify_vids
            .lock()
            .map_err(|_| Error::Backend("verify_vids poisoned".into()))?
            .insert(*vdevice_id);
        Ok(())
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> Result<Option<RecoveryShare>> {
        // Verify RecoveryCustodianBinding pin & hybrid-PQ capability BEFORE transmitting fetchToken.
        self.check_capability().await?;
        let (keypair, recipient_key) = prepare_hpke_ephemeral()?;
        let token_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(fetch_token));
        // Before the "verify" marker is spent, so a failed mint leaves it for the retry.
        let authorization = self
            .auth
            .authorization(&self.custodian_did, GET_RECOVERY_SHARE_NSID)?;
        let purpose = if self
            .verify_vids
            .lock()
            .map_err(|_| Error::Backend("verify_vids poisoned".into()))?
            .remove(vdevice_id)
        {
            "verify"
        } else {
            "restore"
        };
        let payload = Zeroizing::new(
            serde_json::to_vec(&json!({
                "did": self.did,
                "vdeviceId": { "$bytes": STANDARD_NO_PAD.encode(vdevice_id) },
                "fetchToken": { "$bytes": &*token_b64 },
                "recipientPublicKey": { "$bytes": STANDARD_NO_PAD.encode(recipient_key) },
                "purpose": purpose,
            }))
            .map_err(|_| Error::Malformed("recovery-share get request"))?,
        );
        let resp = self
            .http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{}/xrpc/{GET_RECOVERY_SHARE_NSID}", self.endpoint),
                headers: vec![authorization],
                body: Some(payload.to_vec()),
            })
            .await
            .map_err(Error::Backend)?;
        if resp.status == 404 {
            let parsed: Option<Value> = serde_json::from_slice(&resp.body).ok();
            if parsed.as_ref().and_then(|v| v["error"].as_str()) == Some("RecoveryShareUnavailable")
            {
                return Ok(None);
            }
        }
        if !(200..300).contains(&resp.status) {
            return Err(Self::map_recovery_http_error(resp.status, &resp.body));
        }
        open_hpke_sealed_share(&keypair, &self.did, vdevice_id, &resp.body).map(Some)
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        self.check_capability().await?;
        self.send_delete_share(vdevice_id).await
    }
}

/// Result of minting a v3 recovery code & sealing its `VirtualDevice` bundle.
#[derive(Clone)]
pub struct CreatedV3Recovery {
    pub code: RecoveryCode,
    pub vdevice_id: [u8; 16],
    pub share: RecoveryShare,
    pub fetch_verifier: [u8; 32],
}

async fn extract_latest_epoch_secret(lab: &mut Labyrinth) -> Result<EpochSecret> {
    let mut responder = lab.otc_offer()?;
    let (initiator, hello) = Labyrinth::otc_start(lab.did(), responder.code().as_str())?;
    let reply = lab.otc_respond(&mut responder, &hello).await?;
    let session_key = initiator.finish(&reply.message)?;
    let payload = OtcPayload::open(&session_key, &reply.sealed_payload)?;
    Ok(payload.epoch)
}

pub fn generate_v3_recovery_code() -> Result<RecoveryCode> {
    let mut raw = Zeroizing::new([0u8; ENTROPY_LEN]);
    labyrinth::encoding::random(raw.as_mut())?;
    let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
    for (dst, src) in entropy.iter_mut().zip(raw.iter()) {
        *dst = src & 0x1f;
    }
    Ok(RecoveryCode::from_entropy_symbols_v3(&entropy))
}

/// Create a fresh version-3 recovery code, upload its server share to `share_store`
/// (bound by `RecoveryCustodianBinding`), and persist the sealed `VirtualDevice` +
/// `EpochMember` into `mailbox` (`CB-48`).
pub async fn create_v3_recovery_code(
    lab: &mut Labyrinth,
    mailbox: &dyn MailboxStore,
    share_store: &dyn ShareStore,
    now_ms: u64,
) -> Result<CreatedV3Recovery> {
    let current = extract_latest_epoch_secret(lab).await?;
    let code = generate_v3_recovery_code()?;
    debug_assert_eq!(code.version(), CodeVersion::V3);
    let share = RecoveryShare::generate()?;
    let derived = code.derive_v3(lab.did())?;
    let fetch_verifier = derived.fetch_verifier(lab.did());

    share_store
        .put_share(
            &derived.vdevice_id,
            &share,
            &fetch_verifier,
            Mechanism::Code,
        )
        .await?;

    let vdev_secrets = DeviceSecrets::generate_virtual()?;
    let created_at = datetime_from_ms(now_ms);
    let record = seal_virtual_device_with_share(
        lab.did(),
        &code,
        Some(&share),
        &vdev_secrets,
        &current,
        Mechanism::Code,
        Some(created_at.as_str()),
    )?;
    let member = add_device_mac(&current, &record.public)?;
    mailbox
        .create_recovery_bundle(
            &Device::from_public(&record.public, created_at.clone()),
            &VirtualDevice::from_bundle(&record, None, created_at.clone()),
            &EpochMember::from_record(&member, created_at),
        )
        .await?;

    Ok(CreatedV3Recovery {
        code,
        vdevice_id: derived.vdevice_id,
        share,
        fetch_verifier,
    })
}

/// Output of [`rotate_recovery_custodian`].
#[derive(Clone)]
pub struct CustodianRotationOutcome {
    pub binding: RecoveryCustodianBinding,
    pub witnessed: WitnessedCustodianBinding,
    pub new_recovery: CreatedV3Recovery,
}

/// Syncs, then makes this device the attester of the newest epoch. The witness
/// verifies a custodian binding against the key that attested its epoch, so a
/// device that another one has moved past rotates first.
///
/// Fails with a typed error when this device cannot do that: it was removed from
/// the account, it has unflushed writes, or `device_signing_key` is not its
/// transport key.
async fn attest_newest_epoch(lab: &mut Labyrinth, device_signing_key: &EdSigningKey) -> Result<()> {
    lab.sync_epochs().await?;
    let mine = device_signing_key.verifying_key().to_bytes();
    if lab.latest_public()?.attestation.transport_public_key == mine {
        return Ok(());
    }
    if lab.transport_public_key() != mine {
        return Err(Error::Unattested);
    }
    lab.rotate_epoch().await?;
    Ok(())
}

/// Authenticated recovery custodian rotation (`recovery_1 -> recovery_2`, `CB-48`):
/// 0. Syncs and, if another device attested the newest epoch, rotates so that this
///    one attests the next (this needs an empty outbox).
/// 1. Signs a new [`RecoveryCustodianBinding`] (`share_generation = prev + 1`,
///    `prev_custodian_did = Some(old_custodian)`).
/// 2. Witnesses it on `#labyrinth_witness`.
/// 3. Verifies and pins it in `placements` via [`verify_and_pin_custodian_binding`].
/// 4. Uploads a fresh v3 recovery share to `recovery_2` (`new_store`) & seals its
///    `VirtualDevice` bundle into `mailbox`.
/// 5. Permanently tombstones the old share (`old_vdevice_id`) on `recovery_1` (`old_store`).
#[allow(clippy::too_many_arguments)]
pub async fn rotate_recovery_custodian(
    lab: &mut Labyrinth,
    mailbox: &dyn MailboxStore,
    old_store: &HttpRecoveryShareStore,
    new_store: &HttpRecoveryShareStore,
    witness: &WitnessDirectoryClient,
    placements: &dyn StateVault,
    device_signing_key: &EdSigningKey,
    signer_device_id: impl Into<String>,
    old_vdevice_id: &[u8; 16],
    now_ms: u64,
) -> Result<CustodianRotationOutcome> {
    let did = lab.did().to_owned();
    let prev = load_pinned_custodian_binding(placements, &did)?
        .ok_or(Error::NotSupported("existing recovery custodian binding"))?;
    if prev.custodian_did != old_store.custodian_did() {
        return Err(Error::Conflict);
    }
    let next_gen = prev
        .share_generation
        .checked_add(1)
        .ok_or(Error::Malformed("custodian share_generation overflow"))?;
    let pinned_epoch = prev.epoch_number;
    attest_newest_epoch(lab, device_signing_key).await?;
    let mut next_binding = RecoveryCustodianBinding {
        account_did: did,
        custodian_did: new_store.custodian_did().to_owned(),
        share_generation: next_gen,
        prev_custodian_did: Some(prev.custodian_did),
        epoch_number: lab.latest_epoch().max(pinned_epoch),
        signer_device_id: signer_device_id.into(),
        signature: Vec::new(),
    };
    next_binding
        .validate_structure()
        .map_err(|_| Error::BadSignature)?;
    let msg = next_binding.canonical_signable_bytes();
    next_binding.signature = device_signing_key.sign(&msg).to_bytes().to_vec();

    let witnessed = match witness.publish_custodian_binding(&next_binding).await {
        Err(stale) if is_stale_epoch(&stale) => {
            // Another device recorded a newer epoch meanwhile. Catch up, sign and
            // try once more. If there is nothing newer, a retry cannot succeed.
            attest_newest_epoch(lab, device_signing_key).await?;
            let epoch = lab.latest_epoch().max(pinned_epoch);
            if epoch <= next_binding.epoch_number {
                return Err(stale);
            }
            next_binding.epoch_number = epoch;
            next_binding
                .validate_structure()
                .map_err(|_| Error::BadSignature)?;
            let retry_msg = next_binding.canonical_signable_bytes();
            next_binding.signature = device_signing_key.sign(&retry_msg).to_bytes().to_vec();
            witness.publish_custodian_binding(&next_binding).await?
        }
        other => other?,
    };

    let verified = verify_and_pin_custodian_binding(
        placements,
        &next_binding,
        &device_signing_key.verifying_key(),
        Some(&witnessed),
    )?;
    let new_recovery = create_v3_recovery_code(lab, mailbox, new_store, now_ms).await?;
    old_store.tombstone_retired_share(old_vdevice_id).await?;

    Ok(CustodianRotationOutcome {
        binding: verified,
        witnessed,
        new_recovery,
    })
}

// ---------------------------------------------------------------------------
// Primitive 4: Offline `I13` receipt & multi-DS migration helpers (`CB-44`)
// ---------------------------------------------------------------------------

/// Encrypted snapshot persisted in `at:space/{self_did}/blue.catbird.partridge.mailbox/self`
/// under collection `blue.catbird.partridge.threadMeta`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadMetadataSnapshot {
    pub bindings: ThreadBindings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gen_secret: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writer_dids: Vec<String>,
}

fn safe_meta_rkey(thread_id: &str) -> String {
    if !thread_id.is_empty()
        && thread_id.len() <= 128
        && thread_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        thread_id.to_owned()
    } else {
        hex::encode(sha2::Sha256::digest(thread_id.as_bytes()))
    }
}

fn thread_meta_aead_key(sig_secret: &[u8; 32], did: &str, epoch_seq: u64) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(64 + did.len() + 8);
    info.extend_from_slice(b"catbird.labyrinth.thread_meta.v1\0");
    info.extend_from_slice(did.as_bytes());
    info.push(0);
    info.extend_from_slice(&epoch_seq.to_be_bytes());
    Zeroizing::new(labyrinth::encoding::kdf32(
        sig_secret,
        Some(&labyrinth::encoding::minos_salt()),
        &info,
    ))
}

fn thread_meta_aad(did: &str, collection: &str, rkey: &str, epoch_seq: u64) -> Vec<u8> {
    const PREFIX: &[u8] = b"catbird.labyrinth.thread_meta_aad.v1\0";
    let mut aad =
        Vec::with_capacity(PREFIX.len() + 12 + did.len() + collection.len() + rkey.len() + 8);
    aad.extend_from_slice(PREFIX);
    for part in [did.as_bytes(), collection.as_bytes(), rkey.as_bytes()] {
        let len = u32::try_from(part.len()).expect("identifier fits in u32");
        aad.extend_from_slice(&len.to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad.extend_from_slice(&epoch_seq.to_be_bytes());
    aad
}

/// Encrypt and persist `ThreadBindings` (plus optional shard metadata) into the account's
/// personal mailbox Space (`at:space/{self_did}/blue.catbird.partridge.mailbox/self`) so a
/// wiped device can restore offline `I13` & `[CB-27]` verification keys before `load_thread`
/// with zero calls to `mls-ds` (`CB-44`).
pub async fn persist_thread_metadata_to_mailbox(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
    snapshot: &ThreadMetadataSnapshot,
    now_ms: u64,
) -> Result<()> {
    let did = lab.did().to_owned();
    let thread_id = &snapshot.bindings.thread_id;
    if thread_id.is_empty() {
        return Err(Error::Malformed("thread_id must be non-empty"));
    }
    let epoch_seq = lab.latest_epoch();
    let keys = lab.mailbox_keys_for(epoch_seq).await?;
    let secret_bytes = Zeroizing::new(keys.sig_secret.to_bytes());
    let aead_key = thread_meta_aead_key(&secret_bytes, &did, epoch_seq);
    let rkey = safe_meta_rkey(thread_id);
    let aad = thread_meta_aad(&did, THREAD_META_COLLECTION, &rkey, epoch_seq);

    let plain = Zeroizing::new(
        serde_json::to_vec(snapshot)
            .map_err(|e| Error::Backend(format!("encode threadMeta: {e}")))?,
    );
    let padded = Zeroizing::new(labyrinth::padding::pad(&plain));
    let ciphertext = labyrinth::aead::seal(&aead_key, &aad, &padded)?;
    let space_uri = SpaceRef::mailbox(&did).to_string();
    let envelope = json!({
        "$type": THREAD_META_COLLECTION,
        "threadId": thread_id,
        "epoch": epoch_seq,
        "ciphertext": { "$bytes": STANDARD_NO_PAD.encode(&ciphertext) },
        "updatedAt": datetime_from_ms(now_ms),
    });
    let payload = serde_json::to_vec(&json!({
        "space": space_uri,
        "repo": did,
        "validate": false,
        "writes": [{
            "$type": "com.atproto.space.applyWrites#update",
            "collection": THREAD_META_COLLECTION,
            "rkey": rkey,
            "value": envelope,
        }],
    }))
    .map_err(|e| Error::Backend(format!("encode applyWrites threadMeta: {e}")))?;

    space
        .procedure_bounded(
            endpoint::APPLY_WRITES,
            &payload,
            MAX_SPACE_SMALL_RESPONSE_BYTES,
        )
        .await
        .map_err(map_space_error)?;
    Ok(())
}

/// Convenience helper encrypting `lab.export_thread_bindings(thread_id)` into the personal mailbox Space.
pub async fn persist_thread_bindings_to_mailbox(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
    thread_id: &str,
    now_ms: u64,
) -> Result<()> {
    let bindings = lab.export_thread_bindings(thread_id);
    persist_thread_metadata_to_mailbox(
        lab,
        space,
        &ThreadMetadataSnapshot {
            bindings,
            generation: None,
            gen_secret: None,
            writer_dids: Vec::new(),
        },
        now_ms,
    )
    .await
}

async fn decrypt_thread_meta_value(
    lab: &mut Labyrinth,
    rkey: &str,
    value: &Value,
) -> Result<ThreadMetadataSnapshot> {
    let did = lab.did().to_owned();
    let epoch_seq = value["epoch"]
        .as_u64()
        .ok_or(Error::Malformed("threadMeta missing epoch"))?;
    let ct_b64 = value["ciphertext"]["$bytes"]
        .as_str()
        .or_else(|| value["ciphertext"].as_str())
        .ok_or(Error::Malformed("threadMeta missing ciphertext"))?;
    let ct = STANDARD_NO_PAD
        .decode(ct_b64.trim())
        .or_else(|_| STANDARD.decode(ct_b64.trim()))
        .map_err(|_| Error::Malformed("threadMeta ciphertext base64"))?;
    let keys = lab.mailbox_keys_for(epoch_seq).await?;
    let secret_bytes = Zeroizing::new(keys.sig_secret.to_bytes());
    let aead_key = thread_meta_aead_key(&secret_bytes, &did, epoch_seq);
    let aad = thread_meta_aad(&did, THREAD_META_COLLECTION, rkey, epoch_seq);
    let padded = Zeroizing::new(labyrinth::aead::decrypt_suite(
        labyrinth::aead::Suite::DndkGcm,
        &aead_key,
        &aad,
        &ct,
    )?);
    let plain = Zeroizing::new(labyrinth::padding::unpad(&padded)?);
    let snapshot: ThreadMetadataSnapshot =
        serde_json::from_slice(&plain).map_err(|_| Error::Malformed("threadMeta JSON"))?;
    if safe_meta_rkey(&snapshot.bindings.thread_id) != rkey {
        return Err(Error::Malformed("threadMeta rkey mismatch"));
    }
    Ok(snapshot)
}

/// Restore encrypted [`ThreadMetadataSnapshot`] for `thread_id` from personal mailbox
/// and import its `SequencerReceiptKeyBinding` + `MemberDeviceKeyBinding` entries into `lab`.
pub async fn restore_thread_metadata_from_mailbox(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
    thread_id: &str,
) -> Result<Option<ThreadMetadataSnapshot>> {
    let did = lab.did().to_owned();
    let rkey = safe_meta_rkey(thread_id);
    let space_uri = SpaceRef::mailbox(&did).to_string();
    let res = space
        .query_bounded(
            endpoint::GET_RECORD,
            &[
                ("space", space_uri),
                ("repo", did),
                ("collection", THREAD_META_COLLECTION.to_owned()),
                ("rkey", rkey.clone()),
            ],
            MAX_SPACE_SMALL_RESPONSE_BYTES,
        )
        .await;
    let body = match res {
        Ok(b) => b,
        Err(err) if err.status == 404 => return Ok(None),
        Err(err) => return Err(map_space_error(err)),
    };
    let parsed: Value =
        serde_json::from_slice(&body).map_err(|_| Error::Malformed("getRecord threadMeta"))?;
    let snapshot = decrypt_thread_meta_value(lab, &rkey, &parsed["value"]).await?;
    lab.import_thread_bindings(snapshot.bindings.clone())?;
    Ok(Some(snapshot))
}

/// Restore `ThreadBindings` for `thread_id` from personal mailbox into `lab`.
pub async fn restore_thread_bindings_from_mailbox(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
    thread_id: &str,
) -> Result<Option<ThreadBindings>> {
    Ok(restore_thread_metadata_from_mailbox(lab, space, thread_id)
        .await?
        .map(|s| s.bindings))
}

/// Restore ALL encrypted `blue.catbird.partridge.threadMeta` entries from personal mailbox into `lab`.
pub async fn restore_all_thread_bindings_from_mailbox(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
) -> Result<Vec<ThreadMetadataSnapshot>> {
    let did = lab.did().to_owned();
    let space_uri = SpaceRef::mailbox(&did).to_string();
    let mut cursor: Option<String> = None;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for _ in 0..64 {
        let mut params = vec![
            ("space", space_uri.clone()),
            ("repo", did.clone()),
            ("collection", THREAD_META_COLLECTION.to_owned()),
            ("limit", "100".to_owned()),
        ];
        if let Some(ref c) = cursor {
            params.push(("cursor", c.clone()));
        }
        let body = match space
            .query_bounded(
                endpoint::LIST_RECORDS,
                &params,
                MAX_SPACE_SMALL_RESPONSE_BYTES,
            )
            .await
        {
            Ok(b) => b,
            Err(err) if err.status == 404 => break,
            Err(err) => return Err(map_space_error(err)),
        };
        let page: Value = serde_json::from_slice(&body)
            .map_err(|_| Error::Malformed("listRecords threadMeta"))?;
        if let Some(records) = page["records"].as_array() {
            for rec in records {
                let Some(rkey) = rec["rkey"].as_str() else {
                    continue;
                };
                if let Some(val) = rec.get("value").filter(|v| v.is_object()) {
                    let snapshot = decrypt_thread_meta_value(lab, rkey, val).await?;
                    lab.import_thread_bindings(snapshot.bindings.clone())?;
                    out.push(snapshot);
                }
            }
        }
        match page["cursor"].as_str().filter(|s| !s.is_empty()) {
            Some(next) if seen.insert(next.to_owned()) => cursor = Some(next.to_owned()),
            Some(_) => return Err(Error::Backend("threadMeta cursor cycle".into())),
            None => break,
        }
    }
    Ok(out)
}

/// Persist the account's active [`RecoveryCustodianBinding`] in personal mailbox metadata.
pub async fn persist_custodian_binding_to_mailbox(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
    binding: &RecoveryCustodianBinding,
    now_ms: u64,
) -> Result<()> {
    let did = lab.did().to_owned();
    if binding.account_did != did {
        return Err(Error::Malformed("custodian binding account mismatch"));
    }
    let epoch_seq = lab.latest_epoch();
    let keys = lab.mailbox_keys_for(epoch_seq).await?;
    let secret_bytes = Zeroizing::new(keys.sig_secret.to_bytes());
    let aead_key = thread_meta_aead_key(&secret_bytes, &did, epoch_seq);
    let rkey = "self";
    let aad = thread_meta_aad(&did, CUSTODIAN_META_COLLECTION, rkey, epoch_seq);
    let plain = Zeroizing::new(
        serde_json::to_vec(binding)
            .map_err(|e| Error::Backend(format!("encode custodianMeta: {e}")))?,
    );
    let padded = Zeroizing::new(labyrinth::padding::pad(&plain));
    let ciphertext = labyrinth::aead::seal(&aead_key, &aad, &padded)?;
    let space_uri = SpaceRef::mailbox(&did).to_string();
    let payload = serde_json::to_vec(&json!({
        "space": space_uri,
        "repo": did,
        "validate": false,
        "writes": [{
            "$type": "com.atproto.space.applyWrites#update",
            "collection": CUSTODIAN_META_COLLECTION,
            "rkey": rkey,
            "value": {
                "$type": CUSTODIAN_META_COLLECTION,
                "epoch": epoch_seq,
                "ciphertext": { "$bytes": STANDARD_NO_PAD.encode(&ciphertext) },
                "updatedAt": datetime_from_ms(now_ms),
            },
        }],
    }))
    .map_err(|e| Error::Backend(format!("encode applyWrites custodianMeta: {e}")))?;
    space
        .procedure_bounded(
            endpoint::APPLY_WRITES,
            &payload,
            MAX_SPACE_SMALL_RESPONSE_BYTES,
        )
        .await
        .map_err(map_space_error)?;
    Ok(())
}

/// Restore the account's [`RecoveryCustodianBinding`] from personal mailbox metadata.
pub async fn restore_custodian_binding_from_mailbox(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
) -> Result<Option<RecoveryCustodianBinding>> {
    let did = lab.did().to_owned();
    let space_uri = SpaceRef::mailbox(&did).to_string();
    let body = match space
        .query_bounded(
            endpoint::GET_RECORD,
            &[
                ("space", space_uri),
                ("repo", did.clone()),
                ("collection", CUSTODIAN_META_COLLECTION.to_owned()),
                ("rkey", "self".to_owned()),
            ],
            MAX_SPACE_SMALL_RESPONSE_BYTES,
        )
        .await
    {
        Ok(b) => b,
        Err(err) if err.status == 404 => return Ok(None),
        Err(err) => return Err(map_space_error(err)),
    };
    let parsed: Value =
        serde_json::from_slice(&body).map_err(|_| Error::Malformed("getRecord custodianMeta"))?;
    let val = &parsed["value"];
    let epoch_seq = val["epoch"]
        .as_u64()
        .ok_or(Error::Malformed("custodianMeta missing epoch"))?;
    let ct_b64 = val["ciphertext"]["$bytes"]
        .as_str()
        .or_else(|| val["ciphertext"].as_str())
        .ok_or(Error::Malformed("custodianMeta missing ciphertext"))?;
    let ct = STANDARD_NO_PAD
        .decode(ct_b64.trim())
        .or_else(|_| STANDARD.decode(ct_b64.trim()))
        .map_err(|_| Error::Malformed("custodianMeta ciphertext base64"))?;
    let keys = lab.mailbox_keys_for(epoch_seq).await?;
    let secret_bytes = Zeroizing::new(keys.sig_secret.to_bytes());
    let aead_key = thread_meta_aead_key(&secret_bytes, &did, epoch_seq);
    let aad = thread_meta_aad(&did, CUSTODIAN_META_COLLECTION, "self", epoch_seq);
    let padded = Zeroizing::new(labyrinth::aead::decrypt_suite(
        labyrinth::aead::Suite::DndkGcm,
        &aead_key,
        &aad,
        &ct,
    )?);
    let plain = Zeroizing::new(labyrinth::padding::unpad(&padded)?);
    let binding: RecoveryCustodianBinding =
        serde_json::from_slice(&plain).map_err(|_| Error::Malformed("custodianMeta JSON"))?;
    Ok(Some(binding))
}

/// Record a `SequencerReceiptKeyBinding` + optional `MemberDeviceKeyBinding`s into `lab`
/// and immediately persist the updated encrypted snapshot into the personal mailbox Space.
pub async fn record_and_persist_sequencer_binding(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
    thread_id: &str,
    receipt_binding: SequencerReceiptKeyBinding,
    member_bindings: &[MemberDeviceKeyBinding],
    shard_meta: Option<(u64, &[u8], Vec<String>)>,
    now_ms: u64,
) -> Result<()> {
    lab.register_sequencer_receipt_key_binding(thread_id, receipt_binding)?;
    for mb in member_bindings {
        lab.register_member_device_binding(thread_id, mb.clone())?;
    }
    let bindings = lab.export_thread_bindings(thread_id);
    let snapshot = match shard_meta {
        Some((gen, secret, writers)) => ThreadMetadataSnapshot {
            bindings,
            generation: Some(gen),
            gen_secret: Some(secret.to_vec()),
            writer_dids: writers,
        },
        None => ThreadMetadataSnapshot {
            bindings,
            generation: None,
            gen_secret: None,
            writer_dids: Vec::new(),
        },
    };
    persist_thread_metadata_to_mailbox(lab, space, &snapshot, now_ms).await
}

/// Execute a live multi-DS migration at `split_epoch` (`ds_1 -> ds_2`, `CB-44`):
/// closes `ds_1`'s binding at `max_epoch = Some(split_epoch - 1)`, appends `ds_2`'s
/// binding at `min_epoch = split_epoch`, and persists the updated encrypted
/// `ThreadBindings` into the personal mailbox Space.
pub async fn migrate_conversation_sequencer(
    lab: &mut Labyrinth,
    space: &dyn SpaceRpc,
    thread_id: &str,
    new_binding: SequencerReceiptKeyBinding,
    split_epoch: u64,
    shard_meta: Option<(u64, &[u8], Vec<String>)>,
    now_ms: u64,
) -> Result<()> {
    lab.record_sequencer_migration(thread_id, new_binding, split_epoch)?;
    let bindings = lab.export_thread_bindings(thread_id);
    let snapshot = match shard_meta {
        Some((gen, secret, writers)) => ThreadMetadataSnapshot {
            bindings,
            generation: Some(gen),
            gen_secret: Some(secret.to_vec()),
            writer_dids: writers,
        },
        None => ThreadMetadataSnapshot {
            bindings,
            generation: None,
            gen_secret: None,
            writer_dids: Vec::new(),
        },
    };
    persist_thread_metadata_to_mailbox(lab, space, &snapshot, now_ms).await
}

/// Load a sharded conversation thread cleanly, populating any missing shard
/// status entries from [`ShardedCapabilityThreadStore`] and reporting exact
/// `missing_receipt_seqs`.
pub async fn load_resilient_sharded_history(
    lab: &mut Labyrinth,
    shards: &ShardedCapabilityThreadStore,
    thread_id: &str,
    range: TimeRange,
) -> Result<ThreadHistory> {
    let mut history = lab.load_thread(thread_id, range).await?;
    let observed = shards.last_shard_statuses(thread_id);
    for status in observed {
        if !history
            .shard_statuses
            .iter()
            .any(|s| s.writer_did == status.writer_did)
        {
            history.shard_statuses.push(status);
        }
    }
    history
        .shard_statuses
        .sort_by(|a, b| a.writer_did.cmp(&b.writer_did));
    Ok(history)
}

/// Unused-import guard check helper for `ms_from_datetime` / `ProtocolError` compatibility.
#[allow(dead_code)]
fn _protocol_compat_marker() -> Option<ProtocolError> {
    let _ = ms_from_datetime("2026-12-13T00:00:00Z");
    None
}

#[cfg(test)]
mod ed25519_did_doc_tests {
    use super::*;

    #[test]
    fn parse_did_doc_ed25519_key_enforces_controller_type_and_base58btc() {
        let did = "did:web:witness.example";
        let sk = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
        let pk = sk.verifying_key().to_bytes();
        let mb = multibase::encode(
            multibase::Base::Base58Btc,
            [&[0xed, 0x01][..], &pk].concat(),
        );
        let valid_doc = serde_json::to_vec(&serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#labyrinth-witness-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": mb,
            }],
        }))
        .unwrap();
        assert_eq!(
            parse_did_doc_ed25519_key(&valid_doc, Some(did), Some("#labyrinth-witness-1")).unwrap(),
            pk
        );
        assert_eq!(
            parse_did_doc_ed25519_key(&valid_doc, Some(did), None).unwrap(),
            pk
        );

        let bad_ctrl = serde_json::to_vec(&serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#labyrinth-witness-1"),
                "type": "Multikey",
                "controller": "did:web:attacker.example",
                "publicKeyMultibase": mb,
            }],
        }))
        .unwrap();
        assert!(
            parse_did_doc_ed25519_key(&bad_ctrl, Some(did), Some("#labyrinth-witness-1")).is_err()
        );
        assert!(parse_did_doc_ed25519_key(&bad_ctrl, Some(did), None).is_err());

        let bad_type = serde_json::to_vec(&serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#labyrinth-witness-1"),
                "type": "Ed25519VerificationKey2020",
                "controller": did,
                "publicKeyMultibase": mb,
            }],
        }))
        .unwrap();
        assert!(
            parse_did_doc_ed25519_key(&bad_type, Some(did), Some("#labyrinth-witness-1")).is_err()
        );

        let non_b58 = serde_json::to_vec(&serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#labyrinth-witness-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multibase::encode(
                    multibase::Base::Base64Url,
                    [&[0xed, 0x01][..], &pk].concat(),
                ),
            }],
        }))
        .unwrap();
        assert!(
            parse_did_doc_ed25519_key(&non_b58, Some(did), Some("#labyrinth-witness-1")).is_err()
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use labyrinth::deletion::Redaction;
    use labyrinth::records::{Bytes, MekSenderDef, SealedMessageDef, TransportSenderDef};
    use labyrinth::sign::TransportSigner;
    use petrel_core::{AtUri, Cid as PetrelCid, Nsid, RecordKey};
    use petrel_spaces::kem::{decapsulate_p256, generate_p256_keypair};
    use petrel_spaces::mac_header::parse_accept_signature_for_profile;
    use petrel_spaces::mint_credential_token;
    use tokio::sync::{Barrier, Notify};

    struct TestSigner(EdSigningKey);

    impl TransportSigner for TestSigner {
        fn transport_public_key(&self) -> [u8; 32] {
            self.0.verifying_key().to_bytes()
        }

        fn sign_transport(&self, message: &[u8]) -> [u8; 64] {
            self.0.sign(message).to_bytes()
        }
    }

    #[derive(Clone)]
    struct MockRecord {
        collection: String,
        rkey: String,
        rev: String,
        cid: String,
        value: Value,
    }

    struct MockHost {
        service_did: String,
        endpoint: String,
        signing_key: SpaceSigningKey,
        kem_secret: Zeroizing<[u8; 32]>,
        kem_did_key: String,
        records: Mutex<Vec<MockRecord>>,
    }

    impl MockHost {
        fn new(name: &str) -> Self {
            let (kem_secret, kem_did_key) =
                generate_p256_keypair().expect("generate mock P-256 KEM keypair");
            Self {
                service_did: format!("did:web:{name}.example.test"),
                endpoint: format!("https://{name}.example.test"),
                signing_key: SpaceSigningKey::generate_p256()
                    .expect("generate mock P-256 signing key"),
                kem_secret,
                kem_did_key,
                records: Mutex::new(Vec::new()),
            }
        }

        fn host_info(&self) -> SpaceHostInfo {
            SpaceHostInfo {
                service_did: self.service_did.clone(),
                endpoint: self.endpoint.clone(),
                atproto_key: Some(self.signing_key.public_key()),
                atproto_kem_did_key: Some(self.kem_did_key.clone()),
            }
        }

        fn insert_record(&self, collection: &str, rkey: &str, rev: &str, value: Value) {
            let cid = PetrelCid::for_dag_cbor(format!("{collection}/{rkey}/{rev}").as_bytes())
                .to_string();
            self.records.lock().unwrap().push(MockRecord {
                collection: collection.to_owned(),
                rkey: rkey.to_owned(),
                rev: rev.to_owned(),
                cid,
                value,
            });
        }
    }

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        host_endpoint: String,
        nsid: String,
        query: BTreeMap<String, String>,
        headers: Vec<(String, String)>,
    }

    fn url_decode_test(s: &str) -> String {
        let mut out = Vec::with_capacity(s.len());
        let mut bytes = s.bytes();
        while let Some(b) = bytes.next() {
            match b {
                b'%' => {
                    let h = bytes
                        .next()
                        .and_then(|c| (c as char).to_digit(16))
                        .unwrap_or(0);
                    let l = bytes
                        .next()
                        .and_then(|c| (c as char).to_digit(16))
                        .unwrap_or(0);
                    out.push(((h << 4) | l) as u8);
                }
                b'+' => out.push(b' '),
                _ => out.push(b),
            }
        }
        String::from_utf8(out).unwrap_or_default()
    }

    fn parse_request_url(url: &str) -> (String, String, BTreeMap<String, String>) {
        let (base_and_path, raw_query) = url.split_once('?').unwrap_or((url, ""));
        let (host_endpoint, nsid) = base_and_path
            .split_once("/xrpc/")
            .expect("xrpc request url");
        let mut query = BTreeMap::new();
        for pair in raw_query.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            query.insert(url_decode_test(k), url_decode_test(v));
        }
        (host_endpoint.to_owned(), nsid.to_owned(), query)
    }

    struct MockSpaceTransport {
        hosts: BTreeMap<String, Arc<MockHost>>,
        requests: Mutex<Vec<RecordedRequest>>,
        list_barrier: Option<Arc<Barrier>>,
        get_barrier: Option<Arc<Barrier>>,
        delete_barrier: Option<Arc<Barrier>>,
        mek_barrier: Option<(BTreeSet<String>, Arc<Barrier>)>,
        stalled_host: Option<(String, Arc<Notify>)>,
        release_stalled_after_healthy: Option<(usize, Arc<AtomicUsize>, Arc<Notify>)>,
        list_page_size: Option<usize>,
        list_call_count: AtomicUsize,
        list_failures: BTreeMap<usize, std::result::Result<HttpResponse, String>>,
        in_flight_gets: AtomicUsize,
        peak_in_flight_gets: AtomicUsize,
    }

    impl MockSpaceTransport {
        fn new(hosts: Vec<Arc<MockHost>>) -> Self {
            let mut map = BTreeMap::new();
            for host in hosts {
                map.insert(host.endpoint.clone(), host);
            }
            Self {
                hosts: map,
                requests: Mutex::new(Vec::new()),
                list_barrier: None,
                get_barrier: None,
                delete_barrier: None,
                mek_barrier: None,
                stalled_host: None,
                release_stalled_after_healthy: None,
                list_page_size: None,
                list_call_count: AtomicUsize::new(0),
                list_failures: BTreeMap::new(),
                in_flight_gets: AtomicUsize::new(0),
                peak_in_flight_gets: AtomicUsize::new(0),
            }
        }

        fn recorded(&self) -> Vec<RecordedRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl HttpTransport for MockSpaceTransport {
        async fn send(&self, req: HttpRequest) -> std::result::Result<HttpResponse, String> {
            let (host_endpoint, nsid, query) = parse_request_url(&req.url);
            self.requests.lock().unwrap().push(RecordedRequest {
                host_endpoint: host_endpoint.clone(),
                nsid: nsid.clone(),
                query: query.clone(),
                headers: req.headers.clone(),
            });

            if let Some((ref stalled_ep, ref notify)) = self.stalled_host {
                if &host_endpoint == stalled_ep {
                    notify.notified().await;
                    return Err("simulated stalled host timeout".to_owned());
                }
            }

            let host = self
                .hosts
                .get(&host_endpoint)
                .ok_or_else(|| format!("unknown mock host {host_endpoint}"))?;

            match nsid.as_str() {
                AUTHORIZE_SPACE_SYNC_NSID => {
                    let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}"))
                        .map_err(|e| e.to_string())?;
                    let space = body["space"].as_str().ok_or("missing space")?.to_owned();
                    let cred_kid = body["credentialKey"]
                        .as_str()
                        .ok_or("missing credentialKey")?
                        .to_owned();
                    let now = now_unix_secs();
                    let iss = Did::parse(&host.service_did).map_err(|e| e.to_string())?;
                    let sub = PetrelSpaceRef::parse(&space).map_err(|e| e.to_string())?;
                    let jti = Uuid::new_v4().to_string();
                    let jwt = mint_credential_token(
                        &host.signing_key,
                        &iss,
                        &sub,
                        &cred_kid,
                        now as i64,
                        (now + 300) as i64,
                        Some(&jti),
                        None,
                    )
                    .map_err(|e| e.to_string())?;
                    Ok(HttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: serde_json::to_vec(&json!({ "credential": jwt })).unwrap(),
                    })
                }
                endpoint::LIST_RECORDS => {
                    if let Some(ref barrier) = self.list_barrier {
                        barrier.wait().await;
                    }
                    let call_idx = self.list_call_count.fetch_add(1, Ordering::SeqCst) + 1;
                    if let Some(failure) = self.list_failures.get(&call_idx) {
                        return failure.clone();
                    }
                    let collection_filter = query.get("collection").map(String::as_str);
                    let exclude_values = matches!(
                        query.get("excludeValues").map(String::as_str),
                        Some("true" | "1")
                    );
                    let all_records: Vec<Value> = host
                        .records
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|r| {
                            collection_filter.is_none_or(|col| r.collection.as_str() == col)
                        })
                        .map(|r| {
                            let mut obj = json!({
                                "cid": r.cid,
                                "collection": r.collection,
                                "rkey": r.rkey,
                                "rev": r.rev,
                            });
                            if !exclude_values {
                                obj["value"] = r.value.clone();
                            }
                            obj
                        })
                        .collect();
                    let (records, next_cursor) = if let Some(page_size) = self.list_page_size {
                        let start = query
                            .get("cursor")
                            .and_then(|c| c.parse::<usize>().ok())
                            .unwrap_or(0);
                        let end = start.saturating_add(page_size).min(all_records.len());
                        let slice = if start < all_records.len() {
                            all_records[start..end].to_vec()
                        } else {
                            Vec::new()
                        };
                        let cursor = (end < all_records.len()).then(|| end.to_string());
                        (slice, cursor)
                    } else {
                        (all_records, None)
                    };
                    let mut resp_body = json!({ "records": records });
                    if let Some(cursor) = next_cursor {
                        resp_body["cursor"] = Value::String(cursor);
                    }
                    Ok(HttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: serde_json::to_vec(&resp_body).unwrap(),
                    })
                }
                endpoint::GET_RECORD => {
                    let cur = self.in_flight_gets.fetch_add(1, Ordering::SeqCst) + 1;
                    self.peak_in_flight_gets.fetch_max(cur, Ordering::SeqCst);

                    let collection = query.get("collection").cloned().unwrap_or_default();
                    let rkey = query.get("rkey").cloned().unwrap_or_default();
                    let repo = query.get("repo").cloned().unwrap_or_default();

                    if collection == nsid::BATCH {
                        if let Some(ref barrier) = self.get_barrier {
                            barrier.wait().await;
                        }
                    }
                    if collection == nsid::MEK {
                        if let Some((ref gated_hosts, ref barrier)) = self.mek_barrier {
                            if gated_hosts.contains(&host_endpoint) {
                                barrier.wait().await;
                            }
                        }
                    }

                    let found = host
                        .records
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|r| r.collection == collection && r.rkey == rkey)
                        .cloned();

                    self.in_flight_gets.fetch_sub(1, Ordering::SeqCst);

                    let Some(rec) = found else {
                        return Ok(HttpResponse {
                            status: 404,
                            headers: Vec::new(),
                            body: serde_json::to_vec(&json!({
                                "error": "RecordNotFound",
                                "message": "not found",
                            }))
                            .unwrap(),
                        });
                    };

                    let uri = if let Some(space) = query.get("space") {
                        let space_ref =
                            PetrelSpaceRef::parse(space).map_err(|e| format!("space ref: {e}"))?;
                        let author = Did::parse(&repo).map_err(|e| format!("repo did: {e}"))?;
                        let nsid = Nsid::parse(&collection)
                            .map_err(|e| format!("collection nsid: {e}"))?;
                        let rkey_parsed =
                            RecordKey::parse(&rkey).map_err(|e| format!("rkey: {e}"))?;
                        space_ref
                            .record_uri(&author, &nsid, &rkey_parsed)
                            .map_err(|e| format!("record_uri: {e}"))?
                            .as_str()
                            .to_owned()
                    } else {
                        format!("at://{repo}/{collection}/{rkey}")
                    };
                    let mut resp_headers = Vec::new();
                    if let Some((_, accept)) = req
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(ACCEPT_SIGNATURE_HEADER))
                    {
                        let mac_req =
                            parse_accept_signature_for_profile(accept, MacProfile::Record)
                                .map_err(|e| format!("parse Accept-Signature: {e}"))?;
                        let shared = decapsulate_p256(&host.kem_secret, mac_req.keyid())
                            .map_err(|e| format!("decapsulate_p256: {e}"))?;
                        let at_uri = AtUri::parse(&uri).map_err(|e| format!("AtUri: {e}"))?;
                        let petrel_cid =
                            PetrelCid::parse(&rec.cid).map_err(|e| format!("Cid: {e}"))?;
                        let mac_hdrs = mac_req
                            .sign_record(&shared, &at_uri, &petrel_cid)
                            .map_err(|e| format!("sign_record_mac: {e}"))?;
                        resp_headers.push((
                            MacProfile::Record.response_header().to_owned(),
                            mac_hdrs.covered_signature,
                        ));
                        resp_headers
                            .push((SIGNATURE_INPUT_HEADER.to_owned(), mac_hdrs.signature_input));
                        resp_headers.push((SIGNATURE_HEADER.to_owned(), mac_hdrs.signature));
                    }

                    if let Some((target, ref completed, ref notify)) =
                        self.release_stalled_after_healthy
                    {
                        if completed.fetch_add(1, Ordering::SeqCst) + 1 >= target {
                            notify.notify_waiters();
                        }
                    }

                    Ok(HttpResponse {
                        status: 200,
                        headers: resp_headers,
                        body: serde_json::to_vec(&json!({
                            "uri": uri,
                            "cid": rec.cid,
                            "value": rec.value,
                        }))
                        .unwrap(),
                    })
                }
                DELETE_RECORD_NSID => {
                    if let Some(ref barrier) = self.delete_barrier {
                        barrier.wait().await;
                    }
                    let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}"))
                        .map_err(|e| e.to_string())?;
                    let col = body["collection"].as_str().unwrap_or_default();
                    let rkey = body["rkey"].as_str().unwrap_or_default();
                    host.records
                        .lock()
                        .unwrap()
                        .retain(|r| !(r.collection == col && r.rkey == rkey));
                    Ok(HttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: b"{}".to_vec(),
                    })
                }
                other => Err(format!("unexpected XRPC endpoint {other}")),
            }
        }
    }

    fn make_batch(thread_id: &str, message_id: &str, seq: u64, timestamp: u64) -> Batch {
        Batch {
            type_: nsid::BATCH.to_owned(),
            thread_id: thread_id.to_owned(),
            items: vec![SealedMessageDef {
                message_id: message_id.to_owned(),
                seq: Some(seq),
                timestamp,
                mek_id: Bytes(vec![1u8; 12]),
                sender_transport_pubkey: Bytes(vec![2u8; 32]),
                signed_enc_message: Bytes(vec![3u8; 48]),
                sequencer_receipt: None,
                redaction: None,
            }],
            created_at: "2026-12-29T00:00:00Z".to_owned(),
        }
    }

    fn make_mek(thread_id: &str, mek_id: [u8; 12]) -> MekDistribution {
        MekDistribution {
            type_: nsid::MEK.to_owned(),
            thread_id: thread_id.to_owned(),
            mek_id: Bytes::from_slice(&mek_id),
            roster_hash: Bytes(vec![7u8; 32]),
            sender: MekSenderDef::Transport(TransportSenderDef {
                transport_pubkey: Bytes(vec![4u8; 32]),
                ephemeral_auth_pubkey: Bytes(vec![5u8; 32]),
                sig: Bytes(vec![6u8; 64]),
            }),
            recipients: Vec::new(),
            created_at: "2026-12-29T00:00:00Z".to_owned(),
        }
    }

    fn test_owner_signer() -> OwnerJwtSigner {
        OwnerJwtSigner::Ed25519(EdSigningKey::from_bytes(&[9u8; 32]))
    }

    #[tokio::test]
    async fn list_batches_quarantined_fans_out_shards_concurrently_without_stalled_host_blocking() {
        let host_a = Arc::new(MockHost::new("writer-a"));
        let host_b = Arc::new(MockHost::new("writer-b"));
        let host_c = Arc::new(MockHost::new("writer-c"));

        host_a.insert_record(
            nsid::BATCH,
            "0000000000000001-aaaa-tid1",
            "3l2222222222a",
            serde_json::to_value(make_batch("thread-1", "msg-a1", 1, 1000)).unwrap(),
        );
        host_c.insert_record(
            nsid::BATCH,
            "0000000000000002-cccc-tid2",
            "3l2222222222c",
            serde_json::to_value(make_batch("thread-1", "msg-c1", 2, 2000)).unwrap(),
        );

        let release_stalled = Arc::new(Notify::new());
        let mut mock = MockSpaceTransport::new(vec![
            Arc::clone(&host_a),
            Arc::clone(&host_b),
            Arc::clone(&host_c),
        ]);
        // Both healthy hosts must arrive at listRecords concurrently to proceed.
        mock.list_barrier = Some(Arc::new(Barrier::new(2)));
        // Host B stalls until BOTH healthy hosts have completed their MAC-verified getRecord.
        mock.stalled_host = Some((host_b.endpoint.clone(), Arc::clone(&release_stalled)));
        mock.release_stalled_after_healthy =
            Some((2, Arc::new(AtomicUsize::new(0)), release_stalled));
        let transport = Arc::new(mock);

        let store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-a",
            test_owner_signer(),
            host_a.host_info(),
            transport.clone(),
        );
        store.register_writer_host("did:plc:writer-b", host_b.host_info());
        store.register_writer_host("did:plc:writer-c", host_c.host_info());
        store.register_thread_shard(
            "thread-1",
            1,
            &[42u8; 32],
            vec![
                "did:plc:writer-c".to_owned(),
                "did:plc:writer-b".to_owned(),
                "did:plc:writer-a".to_owned(),
            ],
        );

        let (batches, quarantined) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            store.list_batches_quarantined("thread-1", None, TimeRange::default()),
        )
        .await
        .expect("healthy shards must run concurrently without blocking on stalled host")
        .expect("list_batches_quarantined succeeds with partial quarantine");

        let authors: Vec<&str> = batches.iter().map(|b| b.author.as_str()).collect();
        assert_eq!(authors, vec!["did:plc:writer-a", "did:plc:writer-c"]);
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0].author, "did:plc:writer-b");

        let statuses = store.last_shard_statuses("thread-1");
        let status_summary: Vec<(&str, bool)> = statuses
            .iter()
            .map(|s| (s.writer_did.as_str(), s.ok))
            .collect();
        assert_eq!(
            status_summary,
            vec![
                ("did:plc:writer-a", true),
                ("did:plc:writer-b", false),
                ("did:plc:writer-c", true),
            ]
        );
    }

    #[tokio::test]
    async fn read_shard_batches_uses_single_exclude_values_pass_parallel_mac_gets_and_redaction_index(
    ) {
        let host_a = Arc::new(MockHost::new("writer-a"));
        for i in 1..=4u64 {
            let rev_char = (b'a' + (i as u8)) as char;
            host_a.insert_record(
                nsid::BATCH,
                &format!("{i:016x}-aaaa-tid{i}"),
                &format!("3l2222222222{rev_char}"),
                serde_json::to_value(make_batch(
                    "thread-single-pass",
                    &format!("msg-{i}"),
                    i,
                    i * 1000,
                ))
                .unwrap(),
            );
        }

        // Add a real signed AuthorRedaction targeting msg-3.
        let signer = TestSigner(EdSigningKey::from_bytes(&[77u8; 32]));
        let redaction = Redaction::sign("did:plc:writer-a", "thread-single-pass", "msg-3", &signer);
        let redaction_rec = AuthorRedaction::new(
            "thread-single-pass",
            "msg-3",
            &redaction,
            "2026-12-29T00:00:05Z".to_owned(),
        );
        host_a.insert_record(
            nsid::AUTHOR_REDACTION,
            &redaction_rec.rkey(),
            "3l2222222222z",
            serde_json::to_value(&redaction_rec).unwrap(),
        );

        let mut mock = MockSpaceTransport::new(vec![Arc::clone(&host_a)]);
        // All 4 Batch getRecord calls must be in flight concurrently to pass the barrier.
        mock.get_barrier = Some(Arc::new(Barrier::new(4)));
        let transport = Arc::new(mock);

        let store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-a",
            test_owner_signer(),
            host_a.host_info(),
            transport.clone(),
        );
        store.register_thread_shard("thread-single-pass", 1, &[55u8; 32], Vec::new());

        let (batches, quarantined) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            store.list_batches_quarantined("thread-single-pass", None, TimeRange::default()),
        )
        .await
        .expect("4 batch getRecord calls must fan out concurrently")
        .expect("read_shard_batches succeeds");

        assert!(quarantined.is_empty());
        assert_eq!(batches.len(), 4);

        // Verify redaction was applied to msg-3 only.
        for b in &batches {
            let item = &b.value.items[0];
            if item.message_id == "msg-3" {
                assert!(item.redaction.is_some(), "msg-3 must be redacted");
            } else {
                assert!(
                    item.redaction.is_none(),
                    "{} must not be redacted",
                    item.message_id
                );
            }
        }

        // Verify WriterRevFloors observed the max_rev from the single listing pass.
        let floors = store.export_writer_rev_floors();
        let space_uri = ShardedCapabilityThreadStore::shard_space_uri(
            "did:plc:writer-a",
            "thread-single-pass",
            1,
        );
        assert_eq!(
            floors
                .get(&(space_uri, "did:plc:writer-a".to_owned()))
                .map(String::as_str),
            Some("3l2222222222z")
        );

        let recorded = transport.recorded();
        let list_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == endpoint::LIST_RECORDS)
            .collect();
        assert_eq!(
            list_reqs.len(),
            1,
            "read_shard_batches must perform exactly one listRecords pass per shard"
        );
        assert_eq!(
            list_reqs[0].query.get("excludeValues").map(String::as_str),
            Some("true"),
            "listRecords must pass excludeValues=true"
        );
        assert!(
            !list_reqs[0].query.contains_key("collection"),
            "single-pass listRecords must omit collection filter"
        );

        let auth_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == AUTHORIZE_SPACE_SYNC_NSID)
            .collect();
        assert_eq!(
            auth_reqs.len(),
            1,
            "cold cred_cache must trigger only one authorizeSpaceSync exchange"
        );

        let get_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == endpoint::GET_RECORD)
            .collect();
        assert_eq!(
            get_reqs.len(),
            5,
            "4 Batch + 1 AuthorRedaction getRecord calls"
        );
        for req in &get_reqs {
            assert!(
                req.headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case(ACCEPT_SIGNATURE_HEADER)
                        && v.contains("atproto-space-record")),
                "every getRecord must negotiate MacProfile::Record via Accept-Signature"
            );
        }
        assert!(
            transport.peak_in_flight_gets.load(Ordering::SeqCst) >= 4,
            "getRecord calls must execute concurrently"
        );
    }

    #[tokio::test]
    async fn find_meks_probes_writers_concurrently_and_preserves_preferred_author_fast_path() {
        let host_a = Arc::new(MockHost::new("writer-a"));
        let host_b = Arc::new(MockHost::new("writer-b"));
        let host_c = Arc::new(MockHost::new("writer-c"));

        let mek_id = [0xabu8; 12];
        let rkey = hex::encode(mek_id);
        let mek = make_mek("thread-mek", mek_id);
        host_a.insert_record(
            nsid::MEK,
            &rkey,
            "3rev-1",
            serde_json::to_value(&mek).unwrap(),
        );
        host_c.insert_record(
            nsid::MEK,
            &rkey,
            "3rev-1",
            serde_json::to_value(&mek).unwrap(),
        );

        let mut gated = BTreeSet::new();
        gated.insert(host_b.endpoint.clone());
        gated.insert(host_c.endpoint.clone());

        let mut mock = MockSpaceTransport::new(vec![
            Arc::clone(&host_a),
            Arc::clone(&host_b),
            Arc::clone(&host_c),
        ]);
        // writer-b and writer-c must be probed concurrently to pass the 2-party barrier.
        mock.mek_barrier = Some((gated, Arc::new(Barrier::new(2))));
        let transport = Arc::new(mock);

        let store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-a",
            test_owner_signer(),
            host_a.host_info(),
            transport.clone(),
        );
        store.register_writer_host("did:plc:writer-b", host_b.host_info());
        store.register_writer_host("did:plc:writer-c", host_c.host_info());
        store.register_thread_shard(
            "thread-mek",
            1,
            &[11u8; 32],
            vec![
                "did:plc:writer-a".to_owned(),
                "did:plc:writer-b".to_owned(),
                "did:plc:writer-c".to_owned(),
            ],
        );

        // 1. find_meks_excluding_author excludes writer-a and probes writer-b & writer-c concurrently.
        let excluded_hits = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            store.find_meks_excluding_author("thread-mek", "did:plc:writer-a", &mek_id),
        )
        .await
        .expect("find_meks_excluding_author must probe writers concurrently")
        .expect("find_meks_excluding_author succeeds");
        assert_eq!(excluded_hits.len(), 1);
        assert_eq!(excluded_hits[0].author, "did:plc:writer-c");

        // 2. find_meks_with_hint probes preferred_author (writer-a) first, then fans out writer-b & writer-c concurrently.
        let before_hint = transport.recorded().len();
        let hint_hits = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            store.find_meks_with_hint("thread-mek", &mek_id, Some("did:plc:writer-a")),
        )
        .await
        .expect("find_meks_with_hint must probe remaining writers concurrently")
        .expect("find_meks_with_hint succeeds");
        let authors: Vec<&str> = hint_hits.iter().map(|m| m.author.as_str()).collect();
        assert_eq!(authors, vec!["did:plc:writer-a", "did:plc:writer-c"]);

        let hint_get_hosts: Vec<String> = transport.recorded()[before_hint..]
            .iter()
            .filter(|r| r.nsid == endpoint::GET_RECORD)
            .map(|r| r.host_endpoint.clone())
            .collect();
        assert_eq!(
            hint_get_hosts.first().map(String::as_str),
            Some(host_a.endpoint.as_str()),
            "preferred_author must be probed first before fanning out remaining writers"
        );
    }

    #[tokio::test]
    async fn clear_records_uses_exclude_values_zero_get_record_and_parallel_deletes() {
        let host_a = Arc::new(MockHost::new("writer-a"));
        host_a.insert_record(
            nsid::BATCH,
            "batch-1",
            "3rev-1",
            serde_json::to_value(make_batch("thread-clear", "m1", 1, 1000)).unwrap(),
        );
        host_a.insert_record(
            nsid::BATCH,
            "batch-2",
            "3rev-2",
            serde_json::to_value(make_batch("thread-clear", "m2", 2, 2000)).unwrap(),
        );
        host_a.insert_record(
            nsid::MEK,
            "010101010101010101010101",
            "3rev-3",
            serde_json::to_value(make_mek("thread-clear", [1u8; 12])).unwrap(),
        );
        host_a.insert_record(
            nsid::ATTACHMENT_MANIFEST,
            "att-1",
            "3rev-4",
            json!({ "$type": nsid::ATTACHMENT_MANIFEST }),
        );
        // AuthorRedaction is not in the cleared collection set and should remain untouched.
        host_a.insert_record(
            nsid::AUTHOR_REDACTION,
            "red-1",
            "3rev-5",
            json!({ "$type": nsid::AUTHOR_REDACTION }),
        );

        let mut mock = MockSpaceTransport::new(vec![Arc::clone(&host_a)]);
        // All 4 deleteRecord calls must run concurrently to pass the barrier.
        mock.delete_barrier = Some(Arc::new(Barrier::new(4)));
        let transport = Arc::new(mock);

        let store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-a",
            test_owner_signer(),
            host_a.host_info(),
            transport.clone(),
        );
        store.register_thread_shard("thread-clear", 1, &[22u8; 32], Vec::new());

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            store.clear_records("thread-clear"),
        )
        .await
        .expect("clear_records must issue deleteRecord calls concurrently")
        .expect("clear_records succeeds");

        let recorded = transport.recorded();
        let list_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == endpoint::LIST_RECORDS)
            .collect();
        assert_eq!(list_reqs.len(), 1);
        assert_eq!(
            list_reqs[0].query.get("excludeValues").map(String::as_str),
            Some("true"),
            "clear_records must pass excludeValues=true on listRecords"
        );

        let get_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == endpoint::GET_RECORD)
            .collect();
        assert!(
            get_reqs.is_empty(),
            "clear_records must issue zero getRecord calls"
        );

        let delete_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == DELETE_RECORD_NSID)
            .collect();
        assert_eq!(delete_reqs.len(), 4);

        let remaining: Vec<String> = host_a
            .records
            .lock()
            .unwrap()
            .iter()
            .map(|r| format!("{}/{}", r.collection, r.rkey))
            .collect();
        assert_eq!(remaining, vec![format!("{}/red-1", nsid::AUTHOR_REDACTION)]);
    }

    #[tokio::test]
    async fn clear_records_succeeds_on_empty_index_and_absent_space() {
        // Case 1: actually empty shard index returns Ok(()) with zero deletes.
        let empty_host = Arc::new(MockHost::new("writer-empty"));
        let empty_transport = Arc::new(MockSpaceTransport::new(vec![Arc::clone(&empty_host)]));
        let empty_store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-empty",
            test_owner_signer(),
            empty_host.host_info(),
            empty_transport.clone(),
        );
        empty_store.register_thread_shard("thread-empty", 1, &[23u8; 32], Vec::new());

        empty_store
            .clear_records("thread-empty")
            .await
            .expect("empty shard index must succeed");

        let empty_recorded = empty_transport.recorded();
        let empty_list_reqs: Vec<&RecordedRequest> = empty_recorded
            .iter()
            .filter(|r| r.nsid == endpoint::LIST_RECORDS)
            .collect();
        assert_eq!(empty_list_reqs.len(), 1);
        assert_eq!(
            empty_list_reqs[0]
                .query
                .get("excludeValues")
                .map(String::as_str),
            Some("true"),
        );
        assert!(empty_recorded
            .iter()
            .all(|r| r.nsid != endpoint::GET_RECORD && r.nsid != DELETE_RECORD_NSID));

        // Case 2: explicitly absent space (404 SpaceNotFound) returns Ok(()) with zero deletes.
        let absent_host = Arc::new(MockHost::new("writer-absent"));
        let mut absent_mock = MockSpaceTransport::new(vec![Arc::clone(&absent_host)]);
        absent_mock.list_failures.insert(
            1,
            Ok(HttpResponse {
                status: 404,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({
                    "error": "SpaceNotFound",
                    "message": "space does not exist",
                }))
                .unwrap(),
            }),
        );
        let absent_transport = Arc::new(absent_mock);
        let absent_store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-absent",
            test_owner_signer(),
            absent_host.host_info(),
            absent_transport.clone(),
        );
        absent_store.register_thread_shard("thread-absent", 1, &[24u8; 32], Vec::new());

        absent_store
            .clear_records("thread-absent")
            .await
            .expect("explicitly absent space must succeed");

        let absent_recorded = absent_transport.recorded();
        assert_eq!(
            absent_recorded
                .iter()
                .filter(|r| r.nsid == endpoint::LIST_RECORDS)
                .count(),
            1
        );
        assert!(absent_recorded
            .iter()
            .all(|r| r.nsid != endpoint::GET_RECORD && r.nsid != DELETE_RECORD_NSID));
    }

    #[tokio::test]
    async fn clear_records_propagates_failed_first_list_page() {
        let host_a = Arc::new(MockHost::new("writer-fail-first"));
        host_a.insert_record(
            nsid::BATCH,
            "batch-1",
            "3rev-1",
            serde_json::to_value(make_batch("thread-fail-first", "m1", 1, 1000)).unwrap(),
        );
        host_a.insert_record(
            nsid::MEK,
            "010101010101010101010101",
            "3rev-2",
            serde_json::to_value(make_mek("thread-fail-first", [1u8; 12])).unwrap(),
        );

        let mut mock = MockSpaceTransport::new(vec![Arc::clone(&host_a)]);
        mock.list_failures.insert(
            1,
            Ok(HttpResponse {
                status: 500,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({
                    "error": "InternalServerError",
                    "message": "listRecords failed on first page",
                }))
                .unwrap(),
            }),
        );
        let transport = Arc::new(mock);

        let store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-fail-first",
            test_owner_signer(),
            host_a.host_info(),
            transport.clone(),
        );
        store.register_thread_shard("thread-fail-first", 1, &[25u8; 32], Vec::new());

        let err = store
            .clear_records("thread-fail-first")
            .await
            .expect_err("failed first listRecords page must propagate error");
        assert!(
            matches!(err, Error::Backend(ref msg) if msg.contains("500")),
            "expected backend 500 error, got: {err:?}"
        );

        let recorded = transport.recorded();
        let list_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == endpoint::LIST_RECORDS)
            .collect();
        assert_eq!(list_reqs.len(), 1);
        assert_eq!(
            list_reqs[0].query.get("excludeValues").map(String::as_str),
            Some("true"),
        );
        assert!(recorded
            .iter()
            .all(|r| r.nsid != endpoint::GET_RECORD && r.nsid != DELETE_RECORD_NSID));
        assert_eq!(host_a.records.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn clear_records_propagates_failed_later_list_page() {
        let host_a = Arc::new(MockHost::new("writer-fail-later"));
        host_a.insert_record(
            nsid::BATCH,
            "batch-1",
            "3rev-1",
            serde_json::to_value(make_batch("thread-fail-later", "m1", 1, 1000)).unwrap(),
        );
        host_a.insert_record(
            nsid::BATCH,
            "batch-2",
            "3rev-2",
            serde_json::to_value(make_batch("thread-fail-later", "m2", 2, 2000)).unwrap(),
        );
        host_a.insert_record(
            nsid::MEK,
            "010101010101010101010101",
            "3rev-3",
            serde_json::to_value(make_mek("thread-fail-later", [1u8; 12])).unwrap(),
        );
        host_a.insert_record(
            nsid::ATTACHMENT_MANIFEST,
            "att-1",
            "3rev-4",
            json!({ "$type": nsid::ATTACHMENT_MANIFEST }),
        );

        let mut mock = MockSpaceTransport::new(vec![Arc::clone(&host_a)]);
        mock.list_page_size = Some(2);
        mock.list_failures.insert(
            2,
            Ok(HttpResponse {
                status: 503,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({
                    "error": "ServiceUnavailable",
                    "message": "listRecords interrupted on page 2",
                }))
                .unwrap(),
            }),
        );
        let transport = Arc::new(mock);

        let store = ShardedCapabilityThreadStore::with_transport(
            "did:plc:writer-fail-later",
            test_owner_signer(),
            host_a.host_info(),
            transport.clone(),
        );
        store.register_thread_shard("thread-fail-later", 1, &[26u8; 32], Vec::new());

        let err = store
            .clear_records("thread-fail-later")
            .await
            .expect_err("failed later listRecords page must propagate error");
        assert!(
            matches!(err, Error::Backend(ref msg) if msg.contains("503")),
            "expected backend 503 error, got: {err:?}"
        );

        let recorded = transport.recorded();
        let list_reqs: Vec<&RecordedRequest> = recorded
            .iter()
            .filter(|r| r.nsid == endpoint::LIST_RECORDS)
            .collect();
        assert_eq!(list_reqs.len(), 2);
        assert_eq!(list_reqs[0].query.get("cursor"), None);
        assert_eq!(
            list_reqs[1].query.get("cursor").map(String::as_str),
            Some("2"),
            "second page must pass the cursor returned by the first page"
        );
        assert!(list_reqs
            .iter()
            .all(|r| r.query.get("excludeValues").map(String::as_str) == Some("true")));
        assert!(recorded
            .iter()
            .all(|r| r.nsid != endpoint::GET_RECORD && r.nsid != DELETE_RECORD_NSID));
        assert_eq!(
            host_a.records.lock().unwrap().len(),
            4,
            "interrupted listing must not delete any records or report success"
        );
    }
}
