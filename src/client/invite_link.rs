//! Zero-trust cryptographic invite links for `blue.catbird.chat` (`Spec §5.1–§5.5`).
//!
//! Shared between native (`CatbirdMlsClient`) and browser (`WasmMlsClient`):
//! - HKDF-SHA256 key derivation (`inviteSecret` → `sk_inv`/`pk_inv` + `invitePreviewKey`)
//! - Strict canonical DAG-CBOR `#fragment` URL codec (`catbird.blue/join#`,
//!   `catmos.catbird.blue/join#`, `blue.catbird://join#`)
//! - `I14`-compliant text-only `encryptedPreview` AES-256-GCM + canonical DAG-CBOR AAD
//! - `sk_inv` Ed25519 proof-of-possession (`CATBIRD-CHAT-INVITE-LINK-PROOF\0`)
//! - Frozen `I13` `#sequencerReceipt.archiveCommitment` for open redemptions
//!   (`CATBIRD-CHAT-INVITE-REDEEM-COMMITMENT\0`)
//! - Hashed kicked-member guard (`CATBIRD-CHAT-INVITE-DENIED-DID\0`)
//! - Verified per-conversation active invite-link baseline state (for `0xff01` Welcome
//!   attestations and zero-trust `joinAdd` fulfillment verification).

use std::collections::{BTreeMap, BTreeSet};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use ed25519_dalek::{Signer as _, SigningKey};
use hkdf::Hkdf;
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing};

use crate::chat_v2::ids::{BareDid, CanonicalTimestamp, CanonicalUuid};
use crate::chat_v2::transcript::{verify_ed25519_strict, CanonicalBody, CanonicalValue};
use crate::error::MLSError;
use crate::orchestrator::canonical_transport::derive_key_id;

/// HKDF-SHA256 info string (exact UTF-8, no trailing NUL) for deriving the 32-byte Ed25519
/// invite signing seed `sk_inv` from `inviteSecret`.
pub const INVITE_SIGNING_KEY_INFO: &[u8] = b"CATBIRD-CHAT-INVITE-LINK-SIGNING-KEY-V1";

/// HKDF-SHA256 info string (exact UTF-8, no trailing NUL) for deriving the 32-byte AES-256-GCM
/// preview encryption key `invitePreviewKey` from `inviteSecret`.
pub const INVITE_PREVIEW_KEY_INFO: &[u8] = b"CATBIRD-CHAT-INVITE-LINK-PREVIEW-KEY-V1";

/// AAD domain prefix (including trailing NUL) for `encryptedPreview` AES-256-GCM.
pub const INVITE_PREVIEW_AAD_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-PREVIEW\0";

/// Ed25519 signing domain prefix (including trailing NUL) for `sk_inv` proof-of-possession.
pub const INVITE_LINK_PROOF_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-LINK-PROOF\0";

/// SHA-256 domain prefix (including trailing NUL) for `#inviteLinkRedemptionEntry`'s frozen
/// `I13` `#sequencerReceipt.archiveCommitment`.
pub const INVITE_REDEEM_COMMITMENT_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-REDEEM-COMMITMENT\0";

/// SHA-256 domain prefix (including trailing NUL) for hashed kicked-after-create DID entries.
pub const INVITE_DENIED_DID_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-DENIED-DID\0";

/// Canonical URL base for generated invite links.
pub const CANONICAL_INVITE_URL_PREFIX: &str = "https://catbird.blue/join#";

/// Accepted invite-link URL prefixes (closed allowlist per `Spec §5.1`).
///
/// [`decode_invite_link_url`] also normalizes surrounding whitespace, paired `<...>`
/// angle-bracket wrappers, scheme/host casing, and optional trailing slash (`/join/`
/// or `blue.catbird://join/`) for these accepted prefixes while failing closed on
/// disallowed origins, query strings, security-sensitive URL components, and fragment
/// validation.
pub const ACCEPTED_INVITE_URL_PREFIXES: &[&str] = &[
    "https://catbird.blue/join#",
    "https://catmos.catbird.blue/join#",
    "blue.catbird://join#",
];

/// Expected `protocol` tag inside canonical DAG-CBOR `encryptedPreview` plaintext.
pub const INVITE_PREVIEW_PROTOCOL: &str = "blue.catbird.chat.invitePreview";

/// Supported version for `#fragment` URL payload and `encryptedPreview` plaintext.
pub const INVITE_LINK_FORMAT_VERSION: u64 = 1;

/// Raw length of `inviteSecret` in bytes.
pub const INVITE_SECRET_LEN: usize = 32;

/// Raw length of AES-256-GCM `previewNonce` in bytes.
pub const INVITE_PREVIEW_NONCE_LEN: usize = 12;

/// Maximum canonical DAG-CBOR plaintext size for `encryptedPreview` (`Spec §5.2`).
pub const MAX_INVITE_PREVIEW_PLAINTEXT_BYTES: usize = 2_048;

/// Maximum ciphertext (including 16-byte GCM tag) size for `encryptedPreview` (`Spec §5.2`).
pub const MAX_INVITE_PREVIEW_CIPHERTEXT_BYTES: usize = 4_096;

/// Minimum ciphertext size (16-byte AES-GCM authentication tag).
pub const MIN_INVITE_PREVIEW_CIPHERTEXT_BYTES: usize = 16;

/// Maximum active invite links per conversation (`Spec §5.5`, `§5.6`).
pub const MAX_ACTIVE_INVITE_LINKS: usize = 10;

/// Maximum `allowedDids` count on a single invite link (`Spec §5.6`).
pub const MAX_INVITE_ALLOWED_DIDS: usize = 99;

/// Maximum `maxUses` bound on a group invite link (`Spec §5.6`).
pub const MAX_INVITE_LINK_USES: u64 = 100;

/// Maximum explicit `maxUses` bound on a workspace channel invite link (`blue.catbird.chat.defs`).
pub const MAX_CHANNEL_INVITE_LINK_USES: u64 = 2_000;

/// Invite-link admission mode (`open` vs `approvalRequired`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum InviteLinkMode {
    Open,
    ApprovalRequired,
}

impl InviteLinkMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ApprovalRequired => "approvalRequired",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, MLSError> {
        match raw {
            "open" => Ok(Self::Open),
            "approvalRequired" => Ok(Self::ApprovalRequired),
            other => Err(MLSError::invalid_input(format!(
                "invalid invite link mode: {other}"
            ))),
        }
    }
}

/// Keys deterministically derived via HKDF-SHA256 (empty salt) from a 32-byte `inviteSecret`.
#[derive(Clone)]
pub struct DerivedInviteLinkKeys {
    pub signing_seed: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
    pub key_id: String,
    pub preview_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for DerivedInviteLinkKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedInviteLinkKeys")
            .field("signing_seed", &"<redacted>")
            .field("public_key", &hex::encode(self.public_key))
            .field("key_id", &self.key_id)
            .field("preview_key", &"<redacted>")
            .finish()
    }
}

/// Derive `sk_inv` seed, raw 32-byte `pk_inv`, `inviteKeyId`, and `invitePreviewKey`
/// from a 32-byte `inviteSecret` via HKDF-SHA256 with empty salt (`Spec §5.1`).
pub fn derive_invite_link_keys(invite_secret: &[u8; INVITE_SECRET_LEN]) -> DerivedInviteLinkKeys {
    let hk = Hkdf::<Sha256>::new(None, invite_secret);

    let mut signing_seed = Zeroizing::new([0u8; 32]);
    hk.expand(INVITE_SIGNING_KEY_INFO, &mut *signing_seed)
        .expect("32-byte HKDF-SHA256 expand never fails");

    let mut preview_key = Zeroizing::new([0u8; 32]);
    hk.expand(INVITE_PREVIEW_KEY_INFO, &mut *preview_key)
        .expect("32-byte HKDF-SHA256 expand never fails");

    let signing_key = SigningKey::from_bytes(&signing_seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let key_id = derive_key_id(&public_key);

    DerivedInviteLinkKeys {
        signing_seed,
        public_key,
        key_id,
        preview_key,
    }
}

/// Decoded contents of a `v=1` invite link `#fragment` (`Spec §5.1`).
#[derive(Clone, PartialEq, Eq)]
pub struct InviteLinkUrlPayload {
    pub version: u64,
    pub invite_link_id: String,
    pub invite_secret: Zeroizing<[u8; INVITE_SECRET_LEN]>,
    pub sequencer_did: String,
}

impl std::fmt::Debug for InviteLinkUrlPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteLinkUrlPayload")
            .field("version", &self.version)
            .field("invite_link_id", &self.invite_link_id)
            .field("invite_secret", &"<redacted>")
            .field("sequencer_did", &self.sequencer_did)
            .finish()
    }
}

/// Validate 16 raw bytes as a canonical RFC 4122 UUIDv4 and return its lowercase hyphenated form.
pub fn canonical_uuid_from_bytes(raw: &[u8]) -> Result<CanonicalUuid, MLSError> {
    let bytes: [u8; 16] = raw
        .try_into()
        .map_err(|_| MLSError::invalid_input("UUID must be exactly 16 bytes"))?;
    let text = uuid::Uuid::from_bytes(bytes).hyphenated().to_string();
    CanonicalUuid::parse(&text)
        .map_err(|e| MLSError::invalid_input(format!("invalid canonical UUIDv4 bytes: {e}")))
}

fn parse_canonical_uuid(raw: &str, field: &str) -> Result<CanonicalUuid, MLSError> {
    CanonicalUuid::parse(raw)
        .map_err(|e| MLSError::invalid_input(format!("invalid {field} UUIDv4: {e}")))
}

fn parse_bare_did(raw: &str, field: &str) -> Result<BareDid, MLSError> {
    BareDid::parse(raw)
        .map_err(|e| MLSError::invalid_input(format!("invalid {field} bare DID: {e}")))
}

/// Encode a canonical DAG-CBOR map from a [`CanonicalBody`].
pub fn encode_canonical_dagcbor_map(map: &CanonicalBody) -> Result<Vec<u8>, MLSError> {
    serde_ipld_dagcbor::to_vec(&CanonicalValue::Map(map.clone()))
        .map_err(|e| MLSError::Cryptography(format!("DAG-CBOR encode failed: {e}")))
}

fn decode_strict_dagcbor_map(raw: &[u8]) -> Result<BTreeMap<String, Ipld>, MLSError> {
    let decoded: Ipld = serde_ipld_dagcbor::from_slice(raw)
        .map_err(|e| MLSError::invalid_input(format!("invalid DAG-CBOR: {e}")))?;
    // Re-encoding with serde_ipld_dagcbor enforces canonical RFC 8949 / DAG-CBOR key ordering,
    // minimal integer widths, definite lengths, and absence of trailing bytes.
    let canonical = serde_ipld_dagcbor::to_vec(&decoded)
        .map_err(|e| MLSError::invalid_input(format!("DAG-CBOR re-encode failed: {e}")))?;
    if canonical != raw {
        return Err(MLSError::invalid_input(
            "non-canonical DAG-CBOR encoding rejected",
        ));
    }
    match decoded {
        Ipld::Map(map) => Ok(map),
        _ => Err(MLSError::invalid_input("expected DAG-CBOR map")),
    }
}

/// Encode `payload` as the unpadded base64url canonical DAG-CBOR `#fragment` (without leading `#`).
pub fn encode_invite_link_fragment(
    invite_link_id: &str,
    invite_secret: &[u8; INVITE_SECRET_LEN],
    sequencer_did: &str,
) -> Result<String, MLSError> {
    let link_uuid = parse_canonical_uuid(invite_link_id, "inviteLinkId")?;
    let seq_did = parse_bare_did(sequencer_did, "sequencerDid")?;

    let map = BTreeMap::from([
        ("i".to_owned(), CanonicalValue::Uuid(*link_uuid.as_bytes())),
        (
            "k".to_owned(),
            CanonicalValue::Bytes(invite_secret.to_vec()),
        ),
        ("s".to_owned(), CanonicalValue::Did(seq_did.to_string())),
        (
            "v".to_owned(),
            CanonicalValue::Integer(INVITE_LINK_FORMAT_VERSION),
        ),
    ]);
    let cbor = encode_canonical_dagcbor_map(&map)?;
    Ok(URL_SAFE_NO_PAD.encode(cbor))
}

/// Encode the canonical `https://catbird.blue/join#<base64url>` invite link URL (`Spec §5.1`).
pub fn encode_invite_link_url(
    invite_link_id: &str,
    invite_secret: &[u8; INVITE_SECRET_LEN],
    sequencer_did: &str,
) -> Result<String, MLSError> {
    let fragment = encode_invite_link_fragment(invite_link_id, invite_secret, sequencer_did)?;
    Ok(format!("{CANONICAL_INVITE_URL_PREFIX}{fragment}"))
}

/// Decode and strictly validate a raw `#fragment` string (with or without leading `#`).
pub fn decode_invite_link_fragment(raw_fragment: &str) -> Result<InviteLinkUrlPayload, MLSError> {
    let trimmed = raw_fragment.trim();
    let encoded = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if encoded.is_empty() || encoded.contains('=') || encoded.contains('/') || encoded.contains('+')
    {
        return Err(MLSError::invalid_input(
            "invite link fragment must be non-empty unpadded base64url",
        ));
    }
    let cbor = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| MLSError::invalid_input(format!("invalid base64url invite fragment: {e}")))?;
    // Reject non-canonical trailing bits in base64url by requiring exact roundtrip.
    if URL_SAFE_NO_PAD.encode(&cbor) != encoded {
        return Err(MLSError::invalid_input(
            "non-canonical base64url invite fragment",
        ));
    }

    let map = decode_strict_dagcbor_map(&cbor)?;
    if map.len() != 4 {
        return Err(MLSError::invalid_input(
            "invite fragment must contain exactly 4 keys (i, k, s, v)",
        ));
    }

    let version = match map.get("v") {
        Some(Ipld::Integer(v)) if *v == i128::from(INVITE_LINK_FORMAT_VERSION) => {
            INVITE_LINK_FORMAT_VERSION
        }
        _ => {
            return Err(MLSError::invalid_input(
                "unsupported or missing invite link version",
            ))
        }
    };
    let invite_link_id = match map.get("i") {
        Some(Ipld::Bytes(raw)) => canonical_uuid_from_bytes(raw)?.to_string(),
        _ => {
            return Err(MLSError::invalid_input(
                "invite fragment missing 16-byte i field",
            ))
        }
    };
    let invite_secret: Zeroizing<[u8; INVITE_SECRET_LEN]> = match map.get("k") {
        Some(Ipld::Bytes(raw)) if raw.len() == INVITE_SECRET_LEN => {
            let mut buf = Zeroizing::new([0u8; INVITE_SECRET_LEN]);
            buf.copy_from_slice(raw);
            buf
        }
        _ => {
            return Err(MLSError::invalid_input(
                "invite fragment missing 32-byte k field",
            ))
        }
    };
    let sequencer_did = match map.get("s") {
        Some(Ipld::String(did)) => parse_bare_did(did, "sequencerDid")?.to_string(),
        _ => {
            return Err(MLSError::invalid_input(
                "invite fragment missing canonical bare DID s field",
            ))
        }
    };

    Ok(InviteLinkUrlPayload {
        version,
        invite_link_id,
        invite_secret,
        sequencer_did,
    })
}

/// Strip surrounding whitespace and a single pair of `<...>` angle brackets
/// commonly added by messengers and email clients.
pub(crate) fn strip_invite_url_wrapper(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
    {
        inner.trim()
    } else {
        trimmed
    }
}

/// Parse an invite link URL from the closed allowlist:
/// - `https://catbird.blue/join#<payload>` (or `/join/`)
/// - `https://catmos.catbird.blue/join#<payload>` (or `/join/`)
/// - `blue.catbird://join#<payload>` (or `blue.catbird://join/#<payload>`)
///
/// Normalizes surrounding whitespace, paired `<...>` wrappers, scheme/host casing, and
/// optional trailing slash. Fails closed on any other scheme, host, path, query string,
/// userinfo, non-default port, double `#` fragment, or malformed DAG-CBOR/base64url
/// payload (`Spec §5.1`).
pub fn decode_invite_link_url(raw_url: &str) -> Result<InviteLinkUrlPayload, MLSError> {
    let cleaned = strip_invite_url_wrapper(raw_url);
    if cleaned.is_empty()
        || cleaned
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(MLSError::invalid_input(
            "invite link URL must not be empty or contain control/whitespace characters",
        ));
    }

    // Defense-in-depth before WHATWG URL parsing: reject raw `@` in authority (including
    // empty userinfo like `https://@catbird.blue/join#...`) and raw dot-segments in path
    // (such as `https://catbird.blue/foo/../join#...`) that `url::Url` would otherwise normalize.
    let Some((_, after_scheme)) = cleaned.split_once("://") else {
        return Err(MLSError::invalid_input(
            "invite link URL must include a scheme separator",
        ));
    };
    let before_query_or_frag = after_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let (raw_authority, raw_path) = match before_query_or_frag.find('/') {
        Some(idx) => (&before_query_or_frag[..idx], &before_query_or_frag[idx..]),
        None => (before_query_or_frag, ""),
    };
    if raw_authority.contains('@') {
        return Err(MLSError::invalid_input(
            "invite link URL must not contain userinfo",
        ));
    }
    if raw_path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(MLSError::invalid_input(
            "invite link URL must not contain dot-segment paths",
        ));
    }

    let parsed = url::Url::parse(cleaned)
        .map_err(|e| MLSError::invalid_input(format!("invalid invite link URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MLSError::invalid_input(
            "invite link URL must not contain userinfo",
        ));
    }
    if parsed.port().is_some() {
        return Err(MLSError::invalid_input(
            "invite link URL must not specify a non-default port",
        ));
    }
    if parsed.query().is_some() {
        return Err(MLSError::invalid_input(
            "invite link URL must not contain query parameters",
        ));
    }

    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| MLSError::invalid_input("invite link URL missing host"))?
        .to_ascii_lowercase();
    let path = parsed.path();

    let allowed = match scheme {
        "https" => {
            matches!(host.as_str(), "catbird.blue" | "catmos.catbird.blue")
                && matches!(path, "/join" | "/join/")
        }
        "blue.catbird" => host == "join" && matches!(path, "" | "/"),
        _ => false,
    };
    if !allowed {
        return Err(MLSError::invalid_input(
            "invite link URL does not match accepted catbird.blue / catmos.catbird.blue / blue.catbird:// allowlist",
        ));
    }

    let fragment = parsed
        .fragment()
        .ok_or_else(|| MLSError::invalid_input("invite link URL missing fragment"))?;
    if fragment.is_empty() || fragment.contains('#') {
        return Err(MLSError::invalid_input(
            "invite link URL has missing or malformed double fragment",
        ));
    }
    decode_invite_link_fragment(fragment)
}

/// Plaintext payload inside `encryptedPreview` (`Spec §5.2`, `I14` text-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct InviteLinkPreviewPlaintext {
    pub conversation_id: String,
    pub title: String,
    pub description: Option<String>,
    pub inviter_handle: Option<String>,
}

impl InviteLinkPreviewPlaintext {
    /// Validate field constraints per `Spec §5.2` and encode as canonical DAG-CBOR.
    pub fn to_canonical_dagcbor(&self) -> Result<Vec<u8>, MLSError> {
        let cid_uuid = parse_canonical_uuid(&self.conversation_id, "conversationId")?;
        validate_preview_text_fields(
            &self.title,
            self.description.as_deref(),
            self.inviter_handle.as_deref(),
        )?;

        let mut map = CanonicalBody::new();
        map.insert(
            "protocol".to_owned(),
            CanonicalValue::Text(INVITE_PREVIEW_PROTOCOL.to_owned()),
        );
        map.insert(
            "version".to_owned(),
            CanonicalValue::Integer(INVITE_LINK_FORMAT_VERSION),
        );
        map.insert(
            "conversationId".to_owned(),
            CanonicalValue::Uuid(*cid_uuid.as_bytes()),
        );
        map.insert("title".to_owned(), CanonicalValue::Text(self.title.clone()));
        if let Some(description) = &self.description {
            map.insert(
                "description".to_owned(),
                CanonicalValue::Text(description.clone()),
            );
        }
        if let Some(inviter_handle) = &self.inviter_handle {
            map.insert(
                "inviterHandle".to_owned(),
                CanonicalValue::Text(inviter_handle.clone()),
            );
        }

        let encoded = encode_canonical_dagcbor_map(&map)?;
        if encoded.len() > MAX_INVITE_PREVIEW_PLAINTEXT_BYTES {
            return Err(MLSError::invalid_input(format!(
                "invite preview plaintext exceeds {} bytes ({})",
                MAX_INVITE_PREVIEW_PLAINTEXT_BYTES,
                encoded.len()
            )));
        }
        Ok(encoded)
    }

    /// Strictly decode and validate canonical DAG-CBOR preview plaintext.
    pub fn from_canonical_dagcbor(raw: &[u8]) -> Result<Self, MLSError> {
        if raw.len() > MAX_INVITE_PREVIEW_PLAINTEXT_BYTES {
            return Err(MLSError::invalid_input(
                "invite preview plaintext exceeds 2,048-byte cap",
            ));
        }
        let map = decode_strict_dagcbor_map(raw)?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "protocol"
                    | "version"
                    | "conversationId"
                    | "title"
                    | "description"
                    | "inviterHandle"
            ) {
                return Err(MLSError::invalid_input(format!(
                    "unexpected field in invite preview plaintext: {key}"
                )));
            }
        }
        match map.get("protocol") {
            Some(Ipld::String(p)) if p == INVITE_PREVIEW_PROTOCOL => {}
            _ => {
                return Err(MLSError::invalid_input(
                    "invite preview missing or wrong protocol",
                ))
            }
        }
        match map.get("version") {
            Some(Ipld::Integer(v)) if *v == i128::from(INVITE_LINK_FORMAT_VERSION) => {}
            _ => {
                return Err(MLSError::invalid_input(
                    "invite preview missing or unsupported version",
                ))
            }
        }
        let conversation_id = match map.get("conversationId") {
            Some(Ipld::Bytes(raw_cid)) => canonical_uuid_from_bytes(raw_cid)?.to_string(),
            _ => {
                return Err(MLSError::invalid_input(
                    "invite preview missing 16-byte conversationId",
                ))
            }
        };
        let title = match map.get("title") {
            Some(Ipld::String(t)) => t.clone(),
            _ => return Err(MLSError::invalid_input("invite preview missing title")),
        };
        let description = match map.get("description") {
            None => None,
            Some(Ipld::String(d)) => Some(d.clone()),
            Some(_) => {
                return Err(MLSError::invalid_input(
                    "invite preview description must be text",
                ))
            }
        };
        let inviter_handle = match map.get("inviterHandle") {
            None => None,
            Some(Ipld::String(h)) => Some(h.clone()),
            Some(_) => {
                return Err(MLSError::invalid_input(
                    "invite preview inviterHandle must be text",
                ))
            }
        };
        validate_preview_text_fields(&title, description.as_deref(), inviter_handle.as_deref())?;
        Ok(Self {
            conversation_id,
            title,
            description,
            inviter_handle,
        })
    }
}

fn validate_preview_text_fields(
    title: &str,
    description: Option<&str>,
    inviter_handle: Option<&str>,
) -> Result<(), MLSError> {
    let title_chars = title.chars().count();
    if !(1..=100).contains(&title_chars) {
        return Err(MLSError::invalid_input(
            "invite preview title must be 1..=100 UTF-8 characters",
        ));
    }
    if let Some(desc) = description {
        let desc_chars = desc.chars().count();
        if !(1..=240).contains(&desc_chars) {
            return Err(MLSError::invalid_input(
                "invite preview description must be 1..=240 UTF-8 characters",
            ));
        }
    }
    if let Some(handle) = inviter_handle {
        if !(1..=253).contains(&handle.len()) || !handle.is_ascii() {
            return Err(MLSError::invalid_input(
                "invite preview inviterHandle must be 1..=253 ASCII characters",
            ));
        }
    }
    Ok(())
}

/// Build the canonical AAD for `encryptedPreview` AES-256-GCM (`Spec §5.2`):
/// `UTF8("CATBIRD-CHAT-INVITE-PREVIEW\0") || canonical-DAG-CBOR({ "inviteLinkId": bytes16, "sequencerDid": text })`
pub fn invite_preview_aad(invite_link_id: &str, sequencer_did: &str) -> Result<Vec<u8>, MLSError> {
    let link_uuid = parse_canonical_uuid(invite_link_id, "inviteLinkId")?;
    let seq_did = parse_bare_did(sequencer_did, "sequencerDid")?;

    let map = BTreeMap::from([
        (
            "inviteLinkId".to_owned(),
            CanonicalValue::Uuid(*link_uuid.as_bytes()),
        ),
        (
            "sequencerDid".to_owned(),
            CanonicalValue::Did(seq_did.to_string()),
        ),
    ]);
    let cbor = encode_canonical_dagcbor_map(&map)?;
    let mut aad = Vec::with_capacity(INVITE_PREVIEW_AAD_DOMAIN.len() + cbor.len());
    aad.extend_from_slice(INVITE_PREVIEW_AAD_DOMAIN);
    aad.extend_from_slice(&cbor);
    Ok(aad)
}

/// Encrypted preview artifact returned by [`encrypt_invite_preview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedInvitePreview {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; INVITE_PREVIEW_NONCE_LEN],
    pub sha256: [u8; 32],
}

/// Encrypt an `I14`-compliant text-only group preview with `invitePreviewKey` and `preview_nonce`
/// under AES-256-GCM + canonical DAG-CBOR AAD (`Spec §5.2`).
pub fn encrypt_invite_preview(
    invite_preview_key: &[u8; 32],
    preview_nonce: &[u8; INVITE_PREVIEW_NONCE_LEN],
    invite_link_id: &str,
    sequencer_did: &str,
    plaintext: &InviteLinkPreviewPlaintext,
) -> Result<EncryptedInvitePreview, MLSError> {
    let msg = plaintext.to_canonical_dagcbor()?;
    let aad = invite_preview_aad(invite_link_id, sequencer_did)?;
    let cipher = Aes256Gcm::new_from_slice(invite_preview_key)
        .map_err(|_| MLSError::Cryptography("invalid AES-256-GCM invitePreviewKey".into()))?;
    let nonce = Nonce::from(*preview_nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &msg,
                aad: &aad,
            },
        )
        .map_err(|_| MLSError::Cryptography("invite preview encryption failed".into()))?;
    if ciphertext.len() > MAX_INVITE_PREVIEW_CIPHERTEXT_BYTES {
        return Err(MLSError::invalid_input(
            "encrypted invite preview exceeds 4,096-byte cap",
        ));
    }
    let sha256: [u8; 32] = Sha256::digest(&ciphertext).into();
    Ok(EncryptedInvitePreview {
        ciphertext,
        nonce: *preview_nonce,
        sha256,
    })
}

/// Decrypt and strictly validate `encryptedPreview` using `invitePreviewKey` (`Spec §5.2`).
pub fn decrypt_invite_preview(
    invite_preview_key: &[u8; 32],
    preview_nonce: &[u8],
    invite_link_id: &str,
    sequencer_did: &str,
    ciphertext: &[u8],
) -> Result<InviteLinkPreviewPlaintext, MLSError> {
    if preview_nonce.len() != INVITE_PREVIEW_NONCE_LEN {
        return Err(MLSError::invalid_input(
            "invite preview nonce must be 12 bytes",
        ));
    }
    if !(MIN_INVITE_PREVIEW_CIPHERTEXT_BYTES..=MAX_INVITE_PREVIEW_CIPHERTEXT_BYTES)
        .contains(&ciphertext.len())
    {
        return Err(MLSError::invalid_input(
            "invite preview ciphertext length out of bounds (16..=4096)",
        ));
    }
    let aad = invite_preview_aad(invite_link_id, sequencer_did)?;
    let cipher = Aes256Gcm::new_from_slice(invite_preview_key)
        .map_err(|_| MLSError::Cryptography("invalid AES-256-GCM invitePreviewKey".into()))?;
    let nonce_arr: [u8; INVITE_PREVIEW_NONCE_LEN] = preview_nonce
        .try_into()
        .map_err(|_| MLSError::invalid_input("invite preview nonce must be 12 bytes"))?;
    let nonce = Nonce::from(nonce_arr);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| MLSError::Cryptography("invite preview decryption failed".into()))?;
    InviteLinkPreviewPlaintext::from_canonical_dagcbor(&plaintext)
}

/// Inputs bound into the `sk_inv` proof-of-possession signature (`Spec §5.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteLinkProofInput<'a> {
    pub actor_device_id: &'a str,
    pub actor_did: &'a str,
    pub conversation_id: &'a str,
    pub invite_link_id: &'a str,
    pub key_package_ref: &'a [u8],
    pub recovery_request_id: &'a str,
    pub sequencer_did: &'a str,
    pub transition_id: &'a str,
}

/// Build the exact `sk_inv` proof-of-possession signing transcript (`Spec §5.4`):
/// ```text
/// UTF8("CATBIRD-CHAT-INVITE-LINK-PROOF\0") || canonical-DAG-CBOR({
///   "actorDeviceId": bytes16,
///   "actorDid": text,
///   "conversationId": bytes16,
///   "inviteLinkId": bytes16,
///   "keyPackageRef": bytes32,
///   "recoveryRequestId": bytes16,
///   "sequencerDid": text,
///   "transitionId": bytes16
/// })
/// ```
pub fn invite_link_proof_transcript(input: &InviteLinkProofInput<'_>) -> Result<Vec<u8>, MLSError> {
    if input.key_package_ref.len() != 32 {
        return Err(MLSError::invalid_input(
            "keyPackageRef must be exactly 32 bytes",
        ));
    }
    let actor_device_uuid = parse_canonical_uuid(input.actor_device_id, "actorDeviceId")?;
    let actor_did = parse_bare_did(input.actor_did, "actorDid")?;
    let conversation_uuid = parse_canonical_uuid(input.conversation_id, "conversationId")?;
    let invite_link_uuid = parse_canonical_uuid(input.invite_link_id, "inviteLinkId")?;
    let recovery_request_uuid =
        parse_canonical_uuid(input.recovery_request_id, "recoveryRequestId")?;
    let sequencer_did = parse_bare_did(input.sequencer_did, "sequencerDid")?;
    let transition_uuid = parse_canonical_uuid(input.transition_id, "transitionId")?;

    let map = BTreeMap::from([
        (
            "actorDeviceId".to_owned(),
            CanonicalValue::Uuid(*actor_device_uuid.as_bytes()),
        ),
        (
            "actorDid".to_owned(),
            CanonicalValue::Did(actor_did.to_string()),
        ),
        (
            "conversationId".to_owned(),
            CanonicalValue::Uuid(*conversation_uuid.as_bytes()),
        ),
        (
            "inviteLinkId".to_owned(),
            CanonicalValue::Uuid(*invite_link_uuid.as_bytes()),
        ),
        (
            "keyPackageRef".to_owned(),
            CanonicalValue::Bytes(input.key_package_ref.to_vec()),
        ),
        (
            "recoveryRequestId".to_owned(),
            CanonicalValue::Uuid(*recovery_request_uuid.as_bytes()),
        ),
        (
            "sequencerDid".to_owned(),
            CanonicalValue::Did(sequencer_did.to_string()),
        ),
        (
            "transitionId".to_owned(),
            CanonicalValue::Uuid(*transition_uuid.as_bytes()),
        ),
    ]);
    let cbor = encode_canonical_dagcbor_map(&map)?;
    let mut transcript = Vec::with_capacity(INVITE_LINK_PROOF_DOMAIN.len() + cbor.len());
    transcript.extend_from_slice(INVITE_LINK_PROOF_DOMAIN);
    transcript.extend_from_slice(&cbor);
    Ok(transcript)
}

/// Sign the `sk_inv` proof-of-possession transcript with `invite_signing_seed` (`Spec §5.4`).
pub fn sign_invite_link_proof(
    invite_signing_seed: &[u8; 32],
    input: &InviteLinkProofInput<'_>,
) -> Result<[u8; 64], MLSError> {
    let transcript = invite_link_proof_transcript(input)?;
    let signing_key = SigningKey::from_bytes(invite_signing_seed);
    Ok(signing_key.sign(&transcript).to_bytes())
}

/// Strictly verify an Ed25519 `linkProofSignature` under `pk_inv` (`Spec §5.4`, `O8`).
pub fn verify_invite_link_proof(
    invite_public_key: &[u8],
    signature: &[u8],
    input: &InviteLinkProofInput<'_>,
) -> Result<(), MLSError> {
    if invite_public_key.len() != 32 {
        return Err(MLSError::Cryptography(
            "invitePublicKey must be 32 bytes".into(),
        ));
    }
    let sig_arr: [u8; 64] = signature
        .try_into()
        .map_err(|_| MLSError::Cryptography("linkProofSignature must be 64 bytes".into()))?;
    let transcript = invite_link_proof_transcript(input)?;
    verify_ed25519_strict(invite_public_key, &transcript, &sig_arr)
        .map_err(|e| MLSError::Cryptography(format!("invite link proof verification failed: {e}")))
}

/// Compute the 32-byte `I13` `sequencerReceipt.archiveCommitment` for `#inviteLinkRedemptionEntry`
/// (`Spec §5.4`):
/// `SHA256("CATBIRD-CHAT-INVITE-REDEEM-COMMITMENT\0" || requestDigest[32] || canonical-DAG-CBOR(serverFields.next))`
pub fn compute_invite_redeem_commitment(
    request_digest: &[u8; 32],
    next_coordinate_dagcbor: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(INVITE_REDEEM_COMMITMENT_DOMAIN);
    hasher.update(request_digest);
    hasher.update(next_coordinate_dagcbor);
    hasher.finalize().into()
}

/// Compute `compute_invite_redeem_commitment` directly from a wire JSON `#conversationCoordinates`
/// object (projected canonically as DAG-CBOR through `chat_v2::transcript::project_ref`).
pub fn compute_invite_redeem_commitment_from_coordinate(
    request_digest: &[u8; 32],
    next_coordinate_json: &serde_json::Value,
) -> Result<[u8; 32], MLSError> {
    let normalized =
        crate::client::chat_wire::canonicalize_wire_coordinate(next_coordinate_json, None)?;
    // Project using bare standard base64 for bytes fields as expected by `StrictJson` / `project_ref`.
    let strict_json_val = serde_json::json!({
        "conversationId": normalized["conversationId"],
        "groupId": STANDARD.encode(crate::client::chat_wire::json_bytes(&normalized["groupId"])?),
        "generation": normalized["generation"],
        "stateVersion": normalized["stateVersion"],
        "epoch": normalized["epoch"],
        "groupContextHash": STANDARD.encode(crate::client::chat_wire::json_bytes(&normalized["groupContextHash"])?),
        "confirmationTag": STANDARD.encode(crate::client::chat_wire::json_bytes(&normalized["confirmationTag"])?),
        "lifecycle": normalized["lifecycle"],
    });
    let strict =
        crate::chat_v2::transcript::decode_strict_json(&serde_json::to_vec(&strict_json_val)?)
            .map_err(|e| MLSError::Cryptography(format!("strict JSON coordinate: {e}")))?;
    let projected =
        crate::chat_v2::transcript::project_ref("conversationCoordinates", &strict, false)
            .map_err(|e| MLSError::Cryptography(format!("project coordinate: {e}")))?;
    let cbor = serde_ipld_dagcbor::to_vec(&projected)
        .map_err(|e| MLSError::Cryptography(format!("encode coordinate DAG-CBOR: {e}")))?;
    Ok(compute_invite_redeem_commitment(request_digest, &cbor))
}

/// Compute the 32-byte hashed kicked-member marker (`Spec §5.5`):
/// `SHA256("CATBIRD-CHAT-INVITE-DENIED-DID\0" || inviteLinkId_bytes16 || removedDid)`
pub fn compute_invite_denied_did_hash(
    invite_link_id: &str,
    removed_did: &str,
) -> Result<[u8; 32], MLSError> {
    let link_uuid = parse_canonical_uuid(invite_link_id, "inviteLinkId")?;
    let did = parse_bare_did(removed_did, "removedDid")?;
    let mut hasher = Sha256::new();
    hasher.update(INVITE_DENIED_DID_DOMAIN);
    hasher.update(link_uuid.as_bytes());
    hasher.update(did.as_str().as_bytes());
    Ok(hasher.finalize().into())
}

// ---------------------------------------------------------------------------
// Verified per-conversation active invite-link state (for `0xff01` attestation
// & zero-trust `O8` verification across late-joiner gaps)
// ---------------------------------------------------------------------------

/// One verified active invite link tracked locally and attested in `0xff01` Welcome GroupInfo
/// (`Spec §5.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedActiveInviteLink {
    pub invite_link_id: String,
    pub invite_public_key: [u8; 32],
    pub mode: InviteLinkMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_dids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u64>,
    pub use_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub created_seq: u64,
    /// Sorted unique 32-byte hashes of DIDs removed at `removalSeq > createdSeq`.
    #[serde(default)]
    pub denied_did_hashes_after_created_seq: Vec<[u8; 32]>,
}

impl VerifiedActiveInviteLink {
    /// Validate invariants and normalize canonical sorting on `allowed_dids` and
    /// `denied_did_hashes_after_created_seq`.
    pub fn validate(&self) -> Result<(), MLSError> {
        let _ = parse_canonical_uuid(&self.invite_link_id, "inviteLinkId")?;
        if self.created_seq == 0 {
            return Err(MLSError::Cryptography(
                "invite link createdSeq must be positive".into(),
            ));
        }
        if let Some(allowed) = &self.allowed_dids {
            if allowed.is_empty() || allowed.len() > MAX_INVITE_ALLOWED_DIDS {
                return Err(MLSError::Cryptography(
                    "invite link allowedDids length out of bounds (1..=99)".into(),
                ));
            }
            let mut prev: Option<&str> = None;
            for did in allowed {
                let parsed = parse_bare_did(did, "allowedDids[]")?;
                if parsed.as_str() != did {
                    return Err(MLSError::Cryptography(
                        "invite link allowedDids must be canonical bare DIDs".into(),
                    ));
                }
                if prev.is_some_and(|p| p >= did.as_str()) {
                    return Err(MLSError::Cryptography(
                        "invite link allowedDids must be strictly sorted and unique".into(),
                    ));
                }
                prev = Some(did.as_str());
            }
        }
        if let Some(max_uses) = self.max_uses {
            if !(1..=MAX_CHANNEL_INVITE_LINK_USES).contains(&max_uses) {
                return Err(MLSError::Cryptography(
                    "invite link maxUses must be in 1..=2000".into(),
                ));
            }
            if self.use_count > max_uses {
                return Err(MLSError::Cryptography(
                    "invite link useCount exceeds maxUses".into(),
                ));
            }
        }
        if let Some(expires_at) = &self.expires_at {
            CanonicalTimestamp::parse(expires_at).map_err(|e| {
                MLSError::Cryptography(format!("invite link expiresAt invalid: {e}"))
            })?;
        }
        Ok(())
    }

    /// Convert to the canonical JSON wire shape embedded inside `0xff01` `activeInviteLinks`.
    pub fn to_attestation_json(&self) -> Result<serde_json::Value, MLSError> {
        self.validate()?;
        let mut denied = self.denied_did_hashes_after_created_seq.clone();
        denied.sort_unstable();
        denied.dedup();
        let denied_json: Vec<serde_json::Value> = denied
            .iter()
            .map(|h| serde_json::Value::String(STANDARD.encode(h)))
            .collect();
        let mut obj = serde_json::Map::new();
        obj.insert(
            "inviteLinkId".to_owned(),
            serde_json::Value::String(self.invite_link_id.clone()),
        );
        obj.insert(
            "invitePublicKey".to_owned(),
            serde_json::Value::String(STANDARD.encode(self.invite_public_key)),
        );
        obj.insert(
            "mode".to_owned(),
            serde_json::Value::String(self.mode.as_wire_str().to_owned()),
        );
        if let Some(allowed) = &self.allowed_dids {
            obj.insert(
                "allowedDids".to_owned(),
                serde_json::Value::Array(
                    allowed
                        .iter()
                        .map(|d| serde_json::Value::String(d.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(max_uses) = self.max_uses {
            obj.insert("maxUses".to_owned(), serde_json::json!(max_uses));
        }
        obj.insert(
            "useCountAtWelcomeSeq".to_owned(),
            serde_json::json!(self.use_count),
        );
        if let Some(expires_at) = &self.expires_at {
            obj.insert(
                "expiresAt".to_owned(),
                serde_json::Value::String(expires_at.clone()),
            );
        }
        obj.insert("createdSeq".to_owned(), serde_json::json!(self.created_seq));
        obj.insert(
            "deniedDidHashesAfterCreatedSeq".to_owned(),
            serde_json::Value::Array(denied_json),
        );
        Ok(serde_json::Value::Object(obj))
    }

    /// Decode and strictly validate one element of `0xff01` `activeInviteLinks`.
    pub fn from_attestation_json(value: &serde_json::Value) -> Result<Self, MLSError> {
        let refused =
            |what: &str| MLSError::Cryptography(format!("invite link attestation: {what}"));
        let obj = value.as_object().ok_or_else(|| refused("not an object"))?;
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "inviteLinkId"
                    | "invitePublicKey"
                    | "mode"
                    | "allowedDids"
                    | "maxUses"
                    | "useCountAtWelcomeSeq"
                    | "expiresAt"
                    | "createdSeq"
                    | "deniedDidHashesAfterCreatedSeq"
            ) {
                return Err(refused("unexpected field"));
            }
        }
        let invite_link_id = obj
            .get("inviteLinkId")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| refused("missing inviteLinkId"))?
            .to_owned();
        let pk_vec = obj
            .get("invitePublicKey")
            .ok_or_else(|| refused("missing invitePublicKey"))
            .and_then(crate::client::chat_wire::json_bytes)?;
        let invite_public_key: [u8; 32] = pk_vec
            .try_into()
            .map_err(|_| refused("invitePublicKey must be 32 bytes"))?;
        let mode = obj
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| refused("missing mode"))
            .and_then(InviteLinkMode::from_wire_str)?;
        let allowed_dids = match obj.get("allowedDids") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| refused("allowedDids element must be string"))?;
                    out.push(s.to_owned());
                }
                Some(out)
            }
            Some(_) => return Err(refused("allowedDids must be array")),
        };
        let max_uses = match obj.get("maxUses") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| refused("maxUses must be uint"))?),
        };
        let use_count = obj
            .get("useCountAtWelcomeSeq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| refused("missing useCountAtWelcomeSeq"))?;
        let expires_at = match obj.get("expiresAt") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| refused("expiresAt must be string"))?
                    .to_owned(),
            ),
        };
        let created_seq = obj
            .get("createdSeq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| refused("missing createdSeq"))?;
        let denied_arr = obj
            .get("deniedDidHashesAfterCreatedSeq")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| refused("missing deniedDidHashesAfterCreatedSeq"))?;
        let mut denied_hashes = Vec::with_capacity(denied_arr.len());
        for item in denied_arr {
            let raw = crate::client::chat_wire::json_bytes(item)?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| refused("denied DID hash must be 32 bytes"))?;
            denied_hashes.push(arr);
        }
        denied_hashes.sort_unstable();
        denied_hashes.dedup();
        let entry = Self {
            invite_link_id,
            invite_public_key,
            mode,
            allowed_dids,
            max_uses,
            use_count,
            expires_at,
            created_seq,
            denied_did_hashes_after_created_seq: denied_hashes,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Construct a [`VerifiedActiveInviteLink`] from a verified `#inviteLinkCreateBody` and its
    /// sequenced `created_seq`.
    pub fn from_create_body(body: &serde_json::Value, created_seq: u64) -> Result<Self, MLSError> {
        let invite_link_id = body["inviteLinkId"]
            .as_str()
            .ok_or_else(|| {
                MLSError::Cryptography("inviteLinkCreateBody missing inviteLinkId".into())
            })?
            .to_owned();
        let pk_raw =
            crate::client::chat_wire::json_bytes(body.get("invitePublicKey").ok_or_else(
                || MLSError::Cryptography("inviteLinkCreateBody missing invitePublicKey".into()),
            )?)?;
        let invite_public_key: [u8; 32] = pk_raw.try_into().map_err(|_| {
            MLSError::Cryptography("inviteLinkCreateBody invitePublicKey must be 32 bytes".into())
        })?;
        let expected_key_id =
            crate::orchestrator::canonical_transport::derive_key_id(&invite_public_key);
        if body["inviteKeyId"].as_str() != Some(expected_key_id.as_str()) {
            return Err(MLSError::Cryptography(
                "inviteLinkCreateBody inviteKeyId does not match invitePublicKey thumbprint".into(),
            ));
        }
        let mode = body["mode"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("inviteLinkCreateBody missing mode".into()))
            .and_then(InviteLinkMode::from_wire_str)?;
        let allowed_dids = match body.get("allowedDids") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        MLSError::Cryptography(
                            "inviteLinkCreateBody allowedDids element must be string".into(),
                        )
                    })?;
                    out.push(s.to_owned());
                }
                Some(out)
            }
            Some(_) => {
                return Err(MLSError::Cryptography(
                    "inviteLinkCreateBody allowedDids must be array".into(),
                ))
            }
        };
        let max_uses = match body.get("maxUses") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                MLSError::Cryptography("inviteLinkCreateBody maxUses must be uint".into())
            })?),
        };
        let expires_at = match body.get("expiresAt") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "inviteLinkCreateBody expiresAt must be string".into(),
                        )
                    })?
                    .to_owned(),
            ),
        };
        let link = Self {
            invite_link_id,
            invite_public_key,
            mode,
            allowed_dids,
            max_uses,
            use_count: 0,
            expires_at,
            created_seq,
            denied_did_hashes_after_created_seq: Vec::new(),
        };
        link.validate()?;
        Ok(link)
    }

    /// Record a participant removal at `removal_seq` (only affects links created before `removal_seq`).
    pub fn record_removal(&mut self, removed_did: &str, removal_seq: u64) -> Result<(), MLSError> {
        if removal_seq > self.created_seq {
            let hash = compute_invite_denied_did_hash(&self.invite_link_id, removed_did)?;
            if !self.denied_did_hashes_after_created_seq.contains(&hash) {
                self.denied_did_hashes_after_created_seq.push(hash);
                self.denied_did_hashes_after_created_seq.sort_unstable();
            }
        }
        Ok(())
    }

    /// Return `true` iff `did` was removed after this link was created (`O8` kicked-member guard).
    pub fn is_did_denied(&self, did: &str) -> Result<bool, MLSError> {
        let hash = compute_invite_denied_did_hash(&self.invite_link_id, did)?;
        Ok(self.denied_did_hashes_after_created_seq.contains(&hash))
    }

    /// Verify policy eligibility for a redemption at `received_at` by `redeemer_did` BEFORE
    /// incrementing `use_count` (`Spec §5.5`).
    pub fn check_redemption_policy(
        &self,
        redeemer_did: &str,
        received_at: &str,
        expected_mode: Option<InviteLinkMode>,
    ) -> Result<(), MLSError> {
        if let Some(mode) = expected_mode {
            if self.mode != mode {
                return Err(MLSError::Cryptography(format!(
                    "invite link {} mode mismatch (expected {:?}, have {:?})",
                    self.invite_link_id, mode, self.mode
                )));
            }
        }
        if let Some(expires_at) = &self.expires_at {
            let exp_ms = chrono::DateTime::parse_from_rfc3339(expires_at)
                .map_err(|_| MLSError::Cryptography("invalid link expiresAt".into()))?
                .timestamp_millis();
            let recv_ms = chrono::DateTime::parse_from_rfc3339(received_at)
                .map_err(|_| MLSError::Cryptography("invalid redemption receivedAt".into()))?
                .timestamp_millis();
            if recv_ms > exp_ms {
                return Err(MLSError::Cryptography(format!(
                    "O8: invite link {} expired at {} (redemption at {})",
                    self.invite_link_id, expires_at, received_at
                )));
            }
        }
        if let Some(max_uses) = self.max_uses {
            if self.use_count >= max_uses {
                return Err(MLSError::Cryptography(format!(
                    "O8: invite link {} exhausted (useCount {} >= maxUses {})",
                    self.invite_link_id, self.use_count, max_uses
                )));
            }
        }
        if let Some(allowed) = &self.allowed_dids {
            if !allowed.iter().any(|d| d == redeemer_did) {
                return Err(MLSError::Cryptography(format!(
                    "O8: redeemer {redeemer_did} not in allowedDids for invite link {}",
                    self.invite_link_id
                )));
            }
        }
        if self.is_did_denied(redeemer_did)? {
            return Err(MLSError::Cryptography(format!(
                "O8: redeemer {redeemer_did} was removed after invite link {} was created",
                self.invite_link_id
            )));
        }
        Ok(())
    }
}

/// Validate a slice of `VerifiedActiveInviteLink` (≤10, unique IDs, all valid).
pub fn validate_active_invite_links(links: &[VerifiedActiveInviteLink]) -> Result<(), MLSError> {
    if links.len() > MAX_ACTIVE_INVITE_LINKS {
        return Err(MLSError::Cryptography(format!(
            "activeInviteLinks exceeds cap of {MAX_ACTIVE_INVITE_LINKS}"
        )));
    }
    let mut seen = BTreeSet::new();
    for link in links {
        link.validate()?;
        if !seen.insert(link.invite_link_id.as_str()) {
            return Err(MLSError::Cryptography(format!(
                "duplicate inviteLinkId in activeInviteLinks: {}",
                link.invite_link_id
            )));
        }
    }
    Ok(())
}

/// Persisted verified invite-link table for one conversation (`account_meta` key
/// `verified_invite_links:{cid}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedInviteLinkTable {
    /// Active links keyed by `inviteLinkId` (at most 10).
    pub active: BTreeMap<String, VerifiedActiveInviteLink>,
    /// Generation-scoped `joinAdd` authorizations verified from `#inviteLinkRedemptionEntry`
    /// or `#joinRequestApprovedEntry`, keyed by `recoveryRequestId`.
    #[serde(default)]
    pub pending_join_adds: BTreeMap<String, VerifiedJoinAddAuthorization>,
}

/// Generation-scoped `joinAdd` authorization persisted when a client verifies either
/// `#inviteLinkRedemptionEntry` (open mode) or `#joinRequestApprovedEntry` (approvalRequired).
/// Immune to sibling `stateVersion`/`epoch` increments within the same `generation` (`Spec §5.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedJoinAddAuthorization {
    pub recovery_request_id: String,
    pub requester_did: String,
    pub requester_device_id: String,
    pub key_id: String,
    pub auth_generation: i64,
    pub key_package_ref: [u8; 32],
    pub bound_generation: i64,
    pub invite_link_id: String,
    pub transition_id: String,
    pub admitted_seq: u64,
}

/// Return the canonical receipt time for invite-link policy after the caller has
/// verified the entry's sequencer receipt. The delivery service places the same
/// sequencing instant in `receivedAt` and the receipt's signed `issuedAtMs`.
pub fn invite_entry_received_at(entry: &serde_json::Value) -> Result<&str, MLSError> {
    let received_at = entry["receivedAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("invite entry missing receivedAt".into()))?;
    CanonicalTimestamp::parse(received_at)
        .map_err(|e| MLSError::Cryptography(format!("invalid invite entry receivedAt: {e}")))?;
    let received_at_ms = chrono::DateTime::parse_from_rfc3339(received_at)
        .map_err(|e| MLSError::Cryptography(format!("invalid invite entry receivedAt: {e}")))?
        .timestamp_millis();
    if entry["sequencerReceipt"]["issuedAtMs"].as_i64() != Some(received_at_ms) {
        return Err(MLSError::Cryptography(
            "invite entry receivedAt differs from sequencer receipt time".into(),
        ));
    }
    Ok(received_at)
}

impl VerifiedInviteLinkTable {
    pub fn from_baseline(links: Vec<VerifiedActiveInviteLink>) -> Result<Self, MLSError> {
        validate_active_invite_links(&links)?;
        let active = links
            .into_iter()
            .map(|l| (l.invite_link_id.clone(), l))
            .collect();
        Ok(Self {
            active,
            pending_join_adds: BTreeMap::new(),
        })
    }

    pub fn active_sorted(&self) -> Vec<VerifiedActiveInviteLink> {
        self.active.values().cloned().collect()
    }

    /// Prune links in `self.active` whose `expiresAt` is `<= at_rfc3339` (`Spec §5.6`).
    ///
    /// Uses the sequenced creation entry's timestamp (never local wall-clock time) so historical
    /// transcript replay remains deterministic while matching the delivery service's
    /// `expires_at <= now` active-count check.
    pub fn prune_expired_at(&mut self, at_rfc3339: &str) -> Result<(), MLSError> {
        let at_ms = chrono::DateTime::parse_from_rfc3339(at_rfc3339)
            .map_err(|_| MLSError::Cryptography("invalid inviteLinkCreated timestamp".into()))?
            .timestamp_millis();
        let mut expired_ids = Vec::new();
        for (id, existing) in &self.active {
            if let Some(exp) = &existing.expires_at {
                let exp_ms = chrono::DateTime::parse_from_rfc3339(exp)
                    .map_err(|_| MLSError::Cryptography("invalid link expiresAt".into()))?
                    .timestamp_millis();
                if exp_ms <= at_ms {
                    expired_ids.push(id.clone());
                }
            }
        }
        for id in expired_ids {
            self.active.remove(&id);
        }
        Ok(())
    }

    /// Apply a verified `#inviteLinkCreatedEntry`.
    pub fn apply_link_created(
        &mut self,
        link: VerifiedActiveInviteLink,
        replace_invite_link_id: Option<&str>,
    ) -> Result<(), MLSError> {
        self.apply_link_created_at(link, replace_invite_link_id, None)
    }

    /// Apply a verified `#inviteLinkCreatedEntry` sequenced at `created_at` (when available),
    /// pruning links that have already expired by `created_at` before enforcing the 10-link cap.
    pub fn apply_link_created_at(
        &mut self,
        link: VerifiedActiveInviteLink,
        replace_invite_link_id: Option<&str>,
        created_at: Option<&str>,
    ) -> Result<(), MLSError> {
        link.validate()?;
        if let Some(ts) = created_at {
            self.prune_expired_at(ts)?;
        }
        if let Some(replace_id) = replace_invite_link_id {
            self.active.remove(replace_id);
        }
        if self.active.contains_key(&link.invite_link_id) {
            return Err(MLSError::Cryptography(format!(
                "duplicate active inviteLinkId {}",
                link.invite_link_id
            )));
        }
        if self.active.len() >= MAX_ACTIVE_INVITE_LINKS {
            return Err(MLSError::Cryptography(
                "active invite links exceed maximum of 10".into(),
            ));
        }
        self.active.insert(link.invite_link_id.clone(), link);
        Ok(())
    }

    /// Apply a verified `#inviteLinkRevokedEntry`.
    pub fn apply_link_revoked(&mut self, invite_link_id: &str) {
        self.active.remove(invite_link_id);
    }

    /// Record a participant removal at `removal_seq` across all active links and invalidate any
    /// pending `joinAdd` authorizations for the removed DID.
    pub fn apply_participant_removed(
        &mut self,
        removed_did: &str,
        removal_seq: u64,
    ) -> Result<(), MLSError> {
        for link in self.active.values_mut() {
            link.record_removal(removed_did, removal_seq)?;
        }
        self.pending_join_adds
            .retain(|_, auth| auth.requester_did != removed_did);
        Ok(())
    }

    /// Record a verified redemption (either open `#inviteLinkRedemptionEntry` or approved
    /// `#joinRequestApprovedEntry`): checks policy, increments `use_count` (dropping link from
    /// active set if `use_count == max_uses`), and registers the optional `joinAdd` authorization.
    pub fn apply_verified_redemption(
        &mut self,
        invite_link_id: &str,
        expected_mode: Option<InviteLinkMode>,
        requester_did: &str,
        received_at: &str,
        auth: Option<VerifiedJoinAddAuthorization>,
    ) -> Result<(), MLSError> {
        let link = self.active.get_mut(invite_link_id).ok_or_else(|| {
            MLSError::Cryptography(format!(
                "O8: invite link {invite_link_id} is not active in local verified state"
            ))
        })?;
        link.check_redemption_policy(requester_did, received_at, expected_mode)?;
        link.use_count = link.use_count.saturating_add(1);
        let exhausted = link
            .max_uses
            .is_some_and(|max_uses| link.use_count >= max_uses);
        if exhausted {
            self.active.remove(invite_link_id);
        }
        if let Some(auth) = auth {
            self.pending_join_adds
                .insert(auth.recovery_request_id.clone(), auth);
        }
        Ok(())
    }

    /// Register a verified linkless OD-1C channel `joinAdd` authorization (without requiring an
    /// active static invite link entry).
    pub fn record_linkless_join_add(&mut self, auth: Option<VerifiedJoinAddAuthorization>) {
        if let Some(auth) = auth {
            self.pending_join_adds
                .insert(auth.recovery_request_id.clone(), auth);
        }
    }

    /// Mark a `joinAdd` authorization consumed (after verified fulfillment or removal/leave).
    pub fn consume_join_add(&mut self, recovery_request_id: &str) {
        self.pending_join_adds.remove(recovery_request_id);
    }

    /// Return active invite links whose `denied_did_hashes_after_created_seq` list has reached
    /// the channel auto-rotation threshold (`>= 100`, `Spec §6.2 #2`).
    pub fn links_needing_denial_auto_rotation(&self) -> Vec<VerifiedActiveInviteLink> {
        self.active
            .values()
            .filter(|link| {
                link.denied_did_hashes_after_created_seq.len()
                    >= crate::client::channel_scaling::CHANNEL_INVITE_DENIAL_AUTO_ROTATE_THRESHOLD
            })
            .cloned()
            .collect()
    }

    /// Clear all links and `joinAdd` authorizations on generation reset or terminal close.
    pub fn clear_for_reset_or_close(&mut self) {
        self.active.clear();
        self.pending_join_adds.clear();
    }
}

/// Verify a verified `#inviteLinkRedemptionBody`'s `sk_inv` `linkProofSignature` against a local
/// verified active invite link (`O8`). Returns the validated 32-byte `keyPackageRef`.
pub fn verify_redemption_proof_against_link(
    cid: &str,
    sequencer_did: &str,
    verified_redemption: &serde_json::Value,
    link: &VerifiedActiveInviteLink,
) -> Result<[u8; 32], MLSError> {
    if verified_redemption["conversationId"].as_str() != Some(cid) {
        return Err(MLSError::Cryptography(
            "O8: inviteLinkRedemptionBody conversationId mismatch".into(),
        ));
    }
    if verified_redemption["sequencerDid"].as_str() != Some(sequencer_did) {
        return Err(MLSError::Cryptography(
            "O8: inviteLinkRedemptionBody sequencerDid mismatch".into(),
        ));
    }
    if verified_redemption["inviteLinkId"].as_str() != Some(link.invite_link_id.as_str()) {
        return Err(MLSError::Cryptography(
            "O8: inviteLinkRedemptionBody inviteLinkId mismatch".into(),
        ));
    }
    let transition_id = verified_redemption["transitionId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("redemption missing transitionId".into()))?;
    let recovery_request_id = verified_redemption["recoveryRequestId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("redemption missing recoveryRequestId".into()))?;
    let actor_did = verified_redemption["actorDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("redemption missing actorDid".into()))?;
    let actor_device_id = verified_redemption["actorDeviceId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("redemption missing actorDeviceId".into()))?;
    let kp_ref: [u8; 32] = crate::client::chat_wire::json_bytes(
        verified_redemption
            .get("keyPackageRef")
            .ok_or_else(|| MLSError::Cryptography("redemption missing keyPackageRef".into()))?,
    )?
    .try_into()
    .map_err(|_| MLSError::Cryptography("redemption keyPackageRef must be 32 bytes".into()))?;
    let sig_bytes = crate::client::chat_wire::json_bytes(
        verified_redemption
            .get("linkProofSignature")
            .ok_or_else(|| {
                MLSError::Cryptography("redemption missing linkProofSignature".into())
            })?,
    )?;
    verify_invite_link_proof(
        &link.invite_public_key,
        &sig_bytes,
        &InviteLinkProofInput {
            actor_device_id,
            actor_did,
            conversation_id: cid,
            invite_link_id: &link.invite_link_id,
            key_package_ref: &kp_ref,
            recovery_request_id,
            sequencer_did,
            transition_id,
        },
    )?;
    Ok(kp_ref)
}

/// Build and strictly validate a [`VerifiedJoinAddAuthorization`] from a verified
/// `#inviteLinkRedemptionBody` and the entry's `#leafRecoveryView`.
#[allow(clippy::too_many_arguments)]
pub fn verified_join_add_from_entry(
    cid: &str,
    verified_redemption: &serde_json::Value,
    recovery: &serde_json::Value,
    key_package_ref: [u8; 32],
    expected_generation: i64,
    expected_join_request_id: Option<&str>,
    admitted_seq: u64,
) -> Result<VerifiedJoinAddAuthorization, MLSError> {
    let refused = |what: &str| MLSError::Cryptography(format!("O8 joinAdd recovery: {what}"));
    let actor_did = verified_redemption["actorDid"]
        .as_str()
        .ok_or_else(|| refused("missing actorDid"))?;
    let actor_device_id = verified_redemption["actorDeviceId"]
        .as_str()
        .ok_or_else(|| refused("missing actorDeviceId"))?;
    let recovery_request_id = verified_redemption["recoveryRequestId"]
        .as_str()
        .ok_or_else(|| refused("missing recoveryRequestId"))?;
    let invite_link_id = verified_redemption["inviteLinkId"]
        .as_str()
        .ok_or_else(|| refused("missing inviteLinkId"))?;
    let transition_id = verified_redemption["transitionId"]
        .as_str()
        .ok_or_else(|| refused("missing transitionId"))?;
    let key_id = verified_redemption["keyId"]
        .as_str()
        .ok_or_else(|| refused("missing keyId"))?;
    let auth_generation = verified_redemption["authGeneration"]
        .as_i64()
        .ok_or_else(|| refused("missing authGeneration"))?;

    if recovery["conversationId"].as_str() != Some(cid)
        || recovery["recoveryKind"].as_str() != Some("joinAdd")
        || recovery["requesterDid"].as_str() != Some(actor_did)
        || recovery["requesterDeviceId"].as_str() != Some(actor_device_id)
        || recovery["recoveryRequestId"].as_str() != Some(recovery_request_id)
        || recovery["inviteLinkId"].as_str() != Some(invite_link_id)
    {
        return Err(refused("view fields do not match verified redemption"));
    }
    if recovery["boundCoordinate"]["generation"].as_i64() != Some(expected_generation) {
        return Err(refused("boundCoordinate generation mismatch"));
    }
    if let Some(bg) = recovery
        .get("boundGeneration")
        .and_then(serde_json::Value::as_i64)
    {
        if bg != expected_generation {
            return Err(refused("boundGeneration mismatch"));
        }
    }
    if let Some(jrid) = expected_join_request_id {
        if recovery["joinRequestId"].as_str() != Some(jrid) {
            return Err(refused("joinRequestId mismatch"));
        }
    }
    let res_kp_ref = crate::client::chat_wire::json_bytes(
        recovery
            .pointer("/reservation/keyPackageRef")
            .ok_or_else(|| refused("missing reservation.keyPackageRef"))?,
    )?;
    if res_kp_ref.as_slice() != key_package_ref {
        return Err(refused(
            "reservation keyPackageRef differs from signed redemption",
        ));
    }
    Ok(VerifiedJoinAddAuthorization {
        recovery_request_id: recovery_request_id.to_owned(),
        requester_did: actor_did.to_owned(),
        requester_device_id: actor_device_id.to_owned(),
        key_id: key_id.to_owned(),
        auth_generation,
        key_package_ref,
        bound_generation: expected_generation,
        invite_link_id: invite_link_id.to_owned(),
        transition_id: transition_id.to_owned(),
        admitted_seq,
    })
}

/// Bind every outer `joinRequestView` field (`conversationId`, `inviteLinkId`, `requesterDid`,
/// `requesterDeviceId`, `recoveryRequestId`, and `keyPackageRef`) strictly to the verified
/// `signedRedemption.body` (`O8`), preventing Byzantine UI-spoofing or confused-deputy approvals.
pub fn verify_join_request_view_binding(
    cid: &str,
    view: &serde_json::Value,
    verified_redemption: &serde_json::Value,
    expected_kp_ref: [u8; 32],
) -> Result<(), MLSError> {
    let refused = |what: &str| MLSError::Cryptography(format!("O8 joinRequestView: {what}"));
    let body_cid = verified_redemption["conversationId"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing conversationId"))?;
    let body_link_id = verified_redemption["inviteLinkId"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing inviteLinkId"))?;
    let body_actor_did = verified_redemption["actorDid"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing actorDid"))?;
    let body_actor_dev = verified_redemption["actorDeviceId"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing actorDeviceId"))?;
    let body_recovery_id = verified_redemption["recoveryRequestId"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing recoveryRequestId"))?;

    if body_cid != cid
        || view["conversationId"].as_str() != Some(cid)
        || view["inviteLinkId"].as_str() != Some(body_link_id)
        || view["requesterDid"].as_str() != Some(body_actor_did)
        || view["requesterDeviceId"].as_str() != Some(body_actor_dev)
        || view["recoveryRequestId"].as_str() != Some(body_recovery_id)
    {
        return Err(refused("outer view fields do not match signedRedemption"));
    }
    if let Some(raw_kp) = view.get("keyPackageRef").filter(|v| !v.is_null()) {
        let view_kp = crate::client::chat_wire::json_bytes(raw_kp)?;
        if view_kp.as_slice() != expected_kp_ref {
            return Err(refused("keyPackageRef does not match signedRedemption"));
        }
    } else {
        return Err(refused("missing keyPackageRef"));
    }
    Ok(())
}

/// Build and strictly validate a linkless OD-1C channel [`VerifiedJoinAddAuthorization`] from a
/// verified `#inviteLinkRedemptionBody` (omitting `inviteLinkId` & `linkProofSignature`) and its
/// `#leafRecoveryView`.
#[allow(clippy::too_many_arguments)]
pub fn verified_linkless_join_add_from_entry(
    cid: &str,
    verified_redemption: &serde_json::Value,
    recovery: &serde_json::Value,
    key_package_ref: [u8; 32],
    expected_generation: i64,
    expected_join_request_id: Option<&str>,
    admitted_seq: u64,
) -> Result<VerifiedJoinAddAuthorization, MLSError> {
    let refused = |what: &str| MLSError::Cryptography(format!("O8 OD-1C joinAdd recovery: {what}"));
    let actor_did = verified_redemption["actorDid"]
        .as_str()
        .ok_or_else(|| refused("missing actorDid"))?;
    let actor_device_id = verified_redemption["actorDeviceId"]
        .as_str()
        .ok_or_else(|| refused("missing actorDeviceId"))?;
    let recovery_request_id = verified_redemption["recoveryRequestId"]
        .as_str()
        .ok_or_else(|| refused("missing recoveryRequestId"))?;
    let transition_id = verified_redemption["transitionId"]
        .as_str()
        .ok_or_else(|| refused("missing transitionId"))?;
    let key_id = verified_redemption["keyId"]
        .as_str()
        .ok_or_else(|| refused("missing keyId"))?;
    let auth_generation = verified_redemption["authGeneration"]
        .as_i64()
        .ok_or_else(|| refused("missing authGeneration"))?;

    if verified_redemption
        .get("inviteLinkId")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return Err(refused("linkless OD-1C redemption must omit inviteLinkId"));
    }

    if recovery["conversationId"].as_str() != Some(cid)
        || recovery["recoveryKind"].as_str() != Some("joinAdd")
        || recovery["requesterDid"].as_str() != Some(actor_did)
        || recovery["requesterDeviceId"].as_str() != Some(actor_device_id)
        || recovery["recoveryRequestId"].as_str() != Some(recovery_request_id)
    {
        return Err(refused("view fields do not match verified redemption"));
    }
    if recovery["boundCoordinate"]["generation"].as_i64() != Some(expected_generation) {
        return Err(refused("boundCoordinate generation mismatch"));
    }
    if let Some(bg) = recovery
        .get("boundGeneration")
        .and_then(serde_json::Value::as_i64)
    {
        if bg != expected_generation {
            return Err(refused("boundGeneration mismatch"));
        }
    }
    if let Some(jrid) = expected_join_request_id {
        if recovery["joinRequestId"].as_str() != Some(jrid) {
            return Err(refused("joinRequestId mismatch"));
        }
    }
    let res_kp_ref = crate::client::chat_wire::json_bytes(
        recovery
            .pointer("/reservation/keyPackageRef")
            .ok_or_else(|| refused("missing reservation.keyPackageRef"))?,
    )?;
    if res_kp_ref.as_slice() != key_package_ref {
        return Err(refused(
            "reservation keyPackageRef differs from signed redemption",
        ));
    }
    Ok(VerifiedJoinAddAuthorization {
        recovery_request_id: recovery_request_id.to_owned(),
        requester_did: actor_did.to_owned(),
        requester_device_id: actor_device_id.to_owned(),
        key_id: key_id.to_owned(),
        auth_generation,
        key_package_ref,
        bound_generation: expected_generation,
        invite_link_id: String::new(),
        transition_id: transition_id.to_owned(),
        admitted_seq,
    })
}

/// Bind every outer `joinRequestView` field strictly to a linkless OD-1C channel
/// `signedRedemption.body` keyed by `(conversationId, requesterDid)` (`Task W4-2`).
pub fn verify_linkless_join_request_view_binding(
    cid: &str,
    view: &serde_json::Value,
    verified_redemption: &serde_json::Value,
    expected_kp_ref: [u8; 32],
) -> Result<(), MLSError> {
    let refused = |what: &str| MLSError::Cryptography(format!("O8 OD-1C joinRequestView: {what}"));
    let body_cid = verified_redemption["conversationId"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing conversationId"))?;
    let body_actor_did = verified_redemption["actorDid"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing actorDid"))?;
    let body_actor_dev = verified_redemption["actorDeviceId"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing actorDeviceId"))?;
    let body_recovery_id = verified_redemption["recoveryRequestId"]
        .as_str()
        .ok_or_else(|| refused("verified redemption missing recoveryRequestId"))?;

    if verified_redemption
        .get("inviteLinkId")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty())
        || view
            .get("inviteLinkId")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty())
    {
        return Err(refused(
            "linkless OD-1C join request must not carry conflicting inviteLinkId",
        ));
    }

    if body_cid != cid
        || view["conversationId"].as_str() != Some(cid)
        || view["requesterDid"].as_str() != Some(body_actor_did)
        || view["requesterDeviceId"].as_str() != Some(body_actor_dev)
        || view["recoveryRequestId"].as_str() != Some(body_recovery_id)
    {
        return Err(refused("outer view fields do not match signedRedemption"));
    }
    if let Some(raw_kp) = view.get("keyPackageRef").filter(|v| !v.is_null()) {
        let view_kp = crate::client::chat_wire::json_bytes(raw_kp)?;
        if view_kp.as_slice() != expected_kp_ref {
            return Err(refused("keyPackageRef does not match signedRedemption"));
        }
    } else {
        return Err(refused("missing keyPackageRef"));
    }
    Ok(())
}
pub fn verified_invite_links_key(cid: &str) -> String {
    format!("verified_invite_links:{cid}")
}

/// `account_meta` key storing the local admin's encrypted/SQLCipher copy of an `inviteSecret`
/// record (`Spec §5.3`).
pub fn local_invite_link_secret_key(invite_link_id: &str) -> String {
    format!("invite_link_secret:{invite_link_id}")
}

/// `account_meta` key staging an in-flight `createInviteLink` request before HTTP submission so
/// an interrupted response, receipt fetch, or worker restart retains `inviteSecret` and replays
/// the exact `idempotencyKey`.
pub fn pending_invite_link_create_key(cid: &str) -> String {
    format!("pending_invite_link_create:{cid}")
}

/// Staged `createInviteLink` request persisted prior to network submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingInviteLinkCreate {
    pub prior: serde_json::Value,
    pub next: serde_json::Value,
    pub actor_did: String,
    pub actor_device_id: String,
    pub auth_generation: i64,
    pub key_id: String,
    pub mode: String,
    pub allowed_dids: Option<Vec<String>>,
    pub max_uses: Option<u32>,
    pub expires_at: Option<String>,
    pub replace_id: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub inviter_handle: Option<String>,
    pub invite_link_id: String,
    pub secret_record: AdminInviteLinkSecretRecord,
    pub submitted: serde_json::Value,
}

impl PendingInviteLinkCreate {
    #[allow(clippy::too_many_arguments)]
    pub fn matches_request(
        &self,
        prior: &serde_json::Value,
        actor_did: &str,
        actor_device_id: &str,
        auth_generation: i64,
        key_id: &str,
        mode: &str,
        allowed_dids: &Option<Vec<String>>,
        max_uses: Option<u32>,
        expires_at: &Option<String>,
        replace_id: &Option<String>,
        title: &str,
        description: &Option<String>,
        inviter_handle: &Option<String>,
    ) -> bool {
        &self.prior == prior
            && self.actor_did == actor_did
            && self.actor_device_id == actor_device_id
            && self.auth_generation == auth_generation
            && self.key_id == key_id
            && self.mode == mode
            && &self.allowed_dids == allowed_dids
            && self.max_uses == max_uses
            && &self.expires_at == expires_at
            && &self.replace_id == replace_id
            && self.title == title
            && &self.description == description
            && &self.inviter_handle == inviter_handle
    }
}

/// Record stored in admin `OwnerMailbox` (`blue.catbird.partridge.inviteLinkSecret`,
/// `rkey = inviteLinkId`) and cached in local SQLCipher (`Spec §5.3`).
#[derive(Clone, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminInviteLinkSecretRecord {
    pub invite_link_id: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    /// STANDARD base64 of the 32-byte `inviteSecret`.
    #[serde(rename = "inviteSecret")]
    pub invite_secret_b64: String,
    pub created_at: String,
}

impl PartialEq for AdminInviteLinkSecretRecord {
    fn eq(&self, other: &Self) -> bool {
        self.invite_link_id == other.invite_link_id
            && self.conversation_id == other.conversation_id
            && self.sequencer_did == other.sequencer_did
            && self.invite_secret_b64.len() == other.invite_secret_b64.len()
            && bool::from(
                self.invite_secret_b64
                    .as_bytes()
                    .ct_eq(other.invite_secret_b64.as_bytes()),
            )
            && self.created_at == other.created_at
    }
}

impl Zeroize for AdminInviteLinkSecretRecord {
    fn zeroize(&mut self) {
        self.invite_secret_b64.zeroize();
    }
}

impl Drop for AdminInviteLinkSecretRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for AdminInviteLinkSecretRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminInviteLinkSecretRecord")
            .field("invite_link_id", &self.invite_link_id)
            .field("conversation_id", &self.conversation_id)
            .field("sequencer_did", &self.sequencer_did)
            .field("invite_secret_b64", &"<redacted>")
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl AdminInviteLinkSecretRecord {
    pub fn new(
        invite_link_id: String,
        conversation_id: String,
        sequencer_did: String,
        invite_secret: &[u8; INVITE_SECRET_LEN],
        created_at: String,
    ) -> Result<Self, MLSError> {
        let _ = parse_canonical_uuid(&invite_link_id, "inviteLinkId")?;
        let _ = parse_canonical_uuid(&conversation_id, "conversationId")?;
        let _ = parse_bare_did(&sequencer_did, "sequencerDid")?;
        Ok(Self {
            invite_link_id,
            conversation_id,
            sequencer_did,
            invite_secret_b64: STANDARD.encode(invite_secret),
            created_at,
        })
    }

    pub fn invite_secret_bytes(&self) -> Result<Zeroizing<[u8; INVITE_SECRET_LEN]>, MLSError> {
        let raw = STANDARD
            .decode(self.invite_secret_b64.trim())
            .map_err(|e| MLSError::Cryptography(format!("invalid inviteSecret base64: {e}")))?;
        if raw.len() != INVITE_SECRET_LEN {
            return Err(MLSError::Cryptography(
                "inviteSecret must decode to 32 bytes".into(),
            ));
        }
        let mut out = Zeroizing::new([0u8; INVITE_SECRET_LEN]);
        out.copy_from_slice(&raw);
        Ok(out)
    }

    pub fn invite_url(&self) -> Result<String, MLSError> {
        let secret = self.invite_secret_bytes()?;
        encode_invite_link_url(&self.invite_link_id, &secret, &self.sequencer_did)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK_ID: &str = "11111111-2222-4333-8444-555555555555";
    const CONVO_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const DEV_ID: &str = "22222222-3333-4444-8555-666666666666";
    const REC_ID: &str = "33333333-4444-4555-8666-777777777777";
    const TRANS_ID: &str = "44444444-5555-4666-8777-888888888888";
    const SEQ_DID: &str = "did:web:chat.catbird.blue";
    const ACTOR_DID: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    const BOB_DID: &str = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    const CAROL_DID: &str = "did:plc:carolccccccccccccccccccc";

    #[test]
    fn hkdf_empty_salt_matches_none_and_produces_deterministic_keys() {
        let secret = [0x42u8; 32];
        let derived = derive_invite_link_keys(&secret);

        let hk_empty = Hkdf::<Sha256>::new(Some(&[]), &secret);
        let mut seed_check = [0u8; 32];
        hk_empty
            .expand(INVITE_SIGNING_KEY_INFO, &mut seed_check)
            .unwrap();
        assert_eq!(*derived.signing_seed, seed_check);

        let mut preview_check = [0u8; 32];
        hk_empty
            .expand(INVITE_PREVIEW_KEY_INFO, &mut preview_check)
            .unwrap();
        assert_eq!(*derived.preview_key, preview_check);
        assert_ne!(*derived.signing_seed, *derived.preview_key);
        assert_eq!(derived.key_id.len(), 43);
    }

    #[test]
    fn url_codec_roundtrips_all_accepted_prefixes_and_rejects_invalid_inputs() {
        let secret = [0x99u8; 32];
        let canonical = encode_invite_link_url(LINK_ID, &secret, SEQ_DID).unwrap();
        assert!(canonical.starts_with(CANONICAL_INVITE_URL_PREFIX));
        let frag = canonical.strip_prefix(CANONICAL_INVITE_URL_PREFIX).unwrap();

        for prefix in ACCEPTED_INVITE_URL_PREFIXES {
            let parsed = decode_invite_link_url(&format!("{prefix}{frag}")).unwrap();
            assert_eq!(parsed.version, 1);
            assert_eq!(parsed.invite_link_id, LINK_ID);
            assert_eq!(*parsed.invite_secret, secret);
            assert_eq!(parsed.sequencer_did, SEQ_DID);
        }

        // Normalized wrappers: uppercase scheme/host, optional trailing slash,
        // and paired `<...>` angle-bracket wrappers succeed for the closed allowlist.
        let normalized_variants = [
            format!("HTTPS://CATBIRD.BLUE/join#{frag}"),
            format!("HTTPS://CATMOS.CATBIRD.BLUE/join/#{frag}"),
            format!("https://catbird.blue/join/#{frag}"),
            format!("https://catmos.catbird.blue/join/#{frag}"),
            format!("BLUE.CATBIRD://JOIN#{frag}"),
            format!("blue.catbird://join/#{frag}"),
            format!("<https://catbird.blue/join#{frag}>"),
            format!("  < https://catbird.blue/join/#{frag} >  "),
            format!("<BLUE.CATBIRD://JOIN/#{frag}>"),
        ];
        for variant in &normalized_variants {
            let parsed = decode_invite_link_url(variant)
                .unwrap_or_else(|e| panic!("expected variant `{variant}` to succeed, got {e}"));
            assert_eq!(parsed.version, 1);
            assert_eq!(parsed.invite_link_id, LINK_ID);
            assert_eq!(*parsed.invite_secret, secret);
            assert_eq!(parsed.sequencer_did, SEQ_DID);
        }

        // Disallowed hosts / schemes / query strings / userinfo / ports / extra paths / double `#` fail closed.
        let rejected_variants = [
            format!("https://evil.example/join#{frag}"),
            format!("https://catbird.blue.evil.example/join#{frag}"),
            format!("https://www.catbird.blue/join#{frag}"),
            format!("https://www.catbird.blue/join/#{frag}"),
            format!("http://catbird.blue/join#{frag}"),
            format!("http://www.catbird.blue/join#{frag}"),
            format!("https://catbird.blue/join?foo=1#{frag}"),
            format!("https://catbird.blue/join?#{frag}"),
            format!("https://catbird.blue/join/?utm_source=sms#{frag}"),
            format!("blue.catbird://join/?ref=share#{frag}"),
            format!("https://user@catbird.blue/join#{frag}"),
            format!("https://user:pass@catbird.blue/join#{frag}"),
            format!("https://@catbird.blue/join#{frag}"),
            format!("https://catbird.blue:8443/join#{frag}"),
            format!("blue.catbird://join:443#{frag}"),
            format!("https://catbird.blue/join/extra#{frag}"),
            format!("https://catbird.blue/foo/../join#{frag}"),
            format!("https://catbird.blue/JOIN#{frag}"),
            format!("blue.catbird://join/extra#{frag}"),
            format!("blue.catbird://other#{frag}"),
            format!("https://catbird.blue/join##{frag}"),
            format!("https://catbird.blue/join#{frag}#extra"),
            "https://catbird.blue/join".to_owned(),
            "https://catbird.blue/join#".to_owned(),
            format!("<https://catbird.blue/join#{frag}"),
            format!("https://catbird.blue/join#{frag}>"),
            format!("https://catbird.blue/join#{frag}="),
        ];
        for variant in &rejected_variants {
            assert!(
                decode_invite_link_url(variant).is_err(),
                "expected variant `{variant}` to fail closed"
            );
        }
        assert!(decode_invite_link_fragment(&format!("{frag}=")).is_err());

        // Unknown key in DAG-CBOR map fails closed.
        let mut extra_map = BTreeMap::new();
        extra_map.insert(
            "i".to_owned(),
            CanonicalValue::Uuid(*CanonicalUuid::parse(LINK_ID).unwrap().as_bytes()),
        );
        extra_map.insert("k".to_owned(), CanonicalValue::Bytes(secret.to_vec()));
        extra_map.insert("s".to_owned(), CanonicalValue::Did(SEQ_DID.to_owned()));
        extra_map.insert("v".to_owned(), CanonicalValue::Integer(1));
        extra_map.insert("x".to_owned(), CanonicalValue::Integer(0));
        let extra_frag = URL_SAFE_NO_PAD.encode(encode_canonical_dagcbor_map(&extra_map).unwrap());
        assert!(decode_invite_link_fragment(&extra_frag).is_err());

        // Unsupported version fails closed.
        extra_map.remove("x");
        extra_map.insert("v".to_owned(), CanonicalValue::Integer(2));
        let v2_frag = URL_SAFE_NO_PAD.encode(encode_canonical_dagcbor_map(&extra_map).unwrap());
        assert!(decode_invite_link_fragment(&v2_frag).is_err());
    }

    #[test]
    fn encrypted_preview_roundtrips_and_binds_aad_strictly() {
        let secret = [0x11u8; 32];
        let keys = derive_invite_link_keys(&secret);
        let nonce = [0x22u8; 12];
        let preview = InviteLinkPreviewPlaintext {
            conversation_id: CONVO_ID.to_owned(),
            title: "Weekend Trip".to_owned(),
            description: Some("Packing list & cabins".to_owned()),
            inviter_handle: Some("alice.bsky.social".to_owned()),
        };

        let enc =
            encrypt_invite_preview(&keys.preview_key, &nonce, LINK_ID, SEQ_DID, &preview).unwrap();
        let dec = decrypt_invite_preview(
            &keys.preview_key,
            &enc.nonce,
            LINK_ID,
            SEQ_DID,
            &enc.ciphertext,
        )
        .unwrap();
        assert_eq!(dec, preview);

        // Wrong AAD (different sequencerDid or inviteLinkId) fails decryption.
        assert!(decrypt_invite_preview(
            &keys.preview_key,
            &enc.nonce,
            LINK_ID,
            "did:web:other.example",
            &enc.ciphertext,
        )
        .is_err());
        assert!(decrypt_invite_preview(
            &keys.preview_key,
            &enc.nonce,
            CONVO_ID,
            SEQ_DID,
            &enc.ciphertext,
        )
        .is_err());
    }

    #[test]
    fn link_proof_signature_verifies_and_rejects_tampered_fields() {
        let secret = [0x77u8; 32];
        let keys = derive_invite_link_keys(&secret);
        let kp_ref = [0x33u8; 32];
        let input = InviteLinkProofInput {
            actor_device_id: DEV_ID,
            actor_did: ACTOR_DID,
            conversation_id: CONVO_ID,
            invite_link_id: LINK_ID,
            key_package_ref: &kp_ref,
            recovery_request_id: REC_ID,
            sequencer_did: SEQ_DID,
            transition_id: TRANS_ID,
        };
        let sig = sign_invite_link_proof(&keys.signing_seed, &input).unwrap();
        verify_invite_link_proof(&keys.public_key, &sig, &input).unwrap();

        let mut tampered_kp = kp_ref;
        tampered_kp[0] ^= 0x01;
        let bad_input = InviteLinkProofInput {
            key_package_ref: &tampered_kp,
            ..input
        };
        assert!(verify_invite_link_proof(&keys.public_key, &sig, &bad_input).is_err());
    }

    #[test]
    fn verified_link_table_enforces_kicked_member_allowlist_expiry_and_max_uses() {
        let secret = [0x55u8; 32];
        let keys = derive_invite_link_keys(&secret);
        let link = VerifiedActiveInviteLink {
            invite_link_id: LINK_ID.to_owned(),
            invite_public_key: keys.public_key,
            mode: InviteLinkMode::Open,
            allowed_dids: Some(vec![ACTOR_DID.to_owned(), BOB_DID.to_owned()]),
            max_uses: Some(1),
            use_count: 0,
            expires_at: Some("2026-12-10T00:00:00.000Z".to_owned()),
            created_seq: 5,
            denied_did_hashes_after_created_seq: Vec::new(),
        };

        let mut table = VerifiedInviteLinkTable::from_baseline(vec![link]).unwrap();

        // Kicking Bob at seq 6 adds his hashed DID to denied list.
        table.apply_participant_removed(BOB_DID, 6).unwrap();
        assert!(table
            .active
            .get(LINK_ID)
            .unwrap()
            .is_did_denied(BOB_DID)
            .unwrap());

        let mk_auth = |did: &str, rec: &str| VerifiedJoinAddAuthorization {
            recovery_request_id: rec.to_owned(),
            requester_did: did.to_owned(),
            requester_device_id: DEV_ID.to_owned(),
            key_id: keys.key_id.clone(),
            auth_generation: 1,
            key_package_ref: [0x12; 32],
            bound_generation: 0,
            invite_link_id: LINK_ID.to_owned(),
            transition_id: TRANS_ID.to_owned(),
            admitted_seq: 7,
        };

        // Bob is denied (kicked after link created).
        assert!(table
            .apply_verified_redemption(
                LINK_ID,
                Some(InviteLinkMode::Open),
                BOB_DID,
                "2026-12-05T00:00:00.000Z",
                Some(mk_auth(BOB_DID, REC_ID)),
            )
            .is_err());

        // Carol is not in allowedDids.
        assert!(table
            .apply_verified_redemption(
                LINK_ID,
                Some(InviteLinkMode::Open),
                CAROL_DID,
                "2026-12-05T00:00:00.000Z",
                Some(mk_auth(CAROL_DID, REC_ID)),
            )
            .is_err());

        // Expired timestamp fails.
        assert!(table
            .apply_verified_redemption(
                LINK_ID,
                Some(InviteLinkMode::Open),
                ACTOR_DID,
                "2026-12-11T00:00:00.000Z",
                Some(mk_auth(ACTOR_DID, REC_ID)),
            )
            .is_err());

        // Valid redemption by Alice succeeds and exhausts max_uses = 1.
        table
            .apply_verified_redemption(
                LINK_ID,
                Some(InviteLinkMode::Open),
                ACTOR_DID,
                "2026-12-05T00:00:00.000Z",
                Some(mk_auth(ACTOR_DID, REC_ID)),
            )
            .unwrap();
        assert!(!table.active.contains_key(LINK_ID));
        assert!(table.pending_join_adds.contains_key(REC_ID));
    }

    #[test]
    fn recovery_attestation_roundtrips_active_invite_links_and_enforces_cap() {
        let keys = derive_invite_link_keys(&[0x33u8; 32]);
        let denied_hash = compute_invite_denied_did_hash(LINK_ID, BOB_DID).unwrap();
        let link = VerifiedActiveInviteLink {
            invite_link_id: LINK_ID.to_owned(),
            invite_public_key: keys.public_key,
            mode: InviteLinkMode::ApprovalRequired,
            allowed_dids: Some(vec![ACTOR_DID.to_owned()]),
            max_uses: Some(5),
            use_count: 2,
            expires_at: Some("2026-12-10T00:00:00.000Z".to_owned()),
            created_seq: 4,
            denied_did_hashes_after_created_seq: vec![denied_hash],
        };
        let ext = crate::client::chat_wire::recovery_attestation_extension_with_invite_links(
            CONVO_ID,
            3,
            None,
            true,
            Some(std::slice::from_ref(&link)),
        )
        .unwrap();
        let openmls::prelude::Extension::Unknown(ext_type, payload) = ext else {
            panic!("expected unknown 0xff01 extension");
        };
        assert_eq!(
            ext_type,
            crate::client::chat_wire::ROSTER_ATTESTATION_EXTENSION_TYPE
        );
        let decoded =
            crate::client::chat_wire::attested_active_invite_links(&payload.0, CONVO_ID, 3)
                .unwrap()
                .expect("activeInviteLinks present");
        assert_eq!(decoded, vec![link.clone()]);

        // Wrong generation fails closed.
        assert!(
            crate::client::chat_wire::attested_active_invite_links(&payload.0, CONVO_ID, 4)
                .is_err()
        );

        // >10 active links fails closed.
        let mut too_many = Vec::new();
        for i in 0..11u8 {
            let mut item = link.clone();
            item.invite_link_id = format!("11111111-2222-4333-8444-5555555555{:02x}", i);
            too_many.push(item);
        }
        assert!(
            crate::client::chat_wire::recovery_attestation_extension_with_invite_links(
                CONVO_ID,
                3,
                None,
                true,
                Some(&too_many),
            )
            .is_err()
        );
    }

    #[test]
    fn golden_manifest_vectors_verify_byte_for_byte() {
        let manifest_path = std::path::Path::new(
            "/Users/joshlacalamito/Developer/Catbird+Petrel/docs/generated-artifacts/chat-invite-link-v1/manifest.json",
        );
        if !manifest_path.exists() {
            // Portable fallback when running in an isolated CI checkout without the monorepo root.
            let rel = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../docs/generated-artifacts/chat-invite-link-v1/manifest.json");
            if !rel.exists() {
                return;
            }
        }
        let path = if manifest_path.exists() {
            manifest_path.to_path_buf()
        } else {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../docs/generated-artifacts/chat-invite-link-v1/manifest.json")
        };
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read manifest.json"))
                .expect("parse manifest.json");

        // 1. HKDF vectors
        for vec in manifest["hkdfVectors"].as_array().unwrap() {
            let secret: [u8; 32] = hex::decode(vec["inviteSecretHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let derived = derive_invite_link_keys(&secret);
            assert_eq!(
                hex::encode(*derived.signing_seed),
                vec["inviteSigningSeedHex"].as_str().unwrap(),
                "signingSeed mismatch on {}",
                vec["id"]
            );
            assert_eq!(
                hex::encode(derived.public_key),
                vec["invitePublicKeyHex"].as_str().unwrap(),
                "publicKey mismatch on {}",
                vec["id"]
            );
            assert_eq!(
                derived.key_id,
                vec["inviteKeyId"].as_str().unwrap(),
                "keyId mismatch on {}",
                vec["id"]
            );
            assert_eq!(
                hex::encode(*derived.preview_key),
                vec["invitePreviewKeyHex"].as_str().unwrap(),
                "previewKey mismatch on {}",
                vec["id"]
            );
        }

        // 2. Fragment encode/decode vectors
        for vec in manifest["fragmentVectors"].as_array().unwrap() {
            let secret: [u8; 32] = hex::decode(vec["inviteSecretHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let link_id = vec["inviteLinkId"].as_str().unwrap();
            let seq_did = vec["sequencerDid"].as_str().unwrap();

            let frag = encode_invite_link_fragment(link_id, &secret, seq_did).unwrap();
            assert_eq!(frag, vec["fragmentBase64Url"].as_str().unwrap());
            assert_eq!(
                hex::encode(URL_SAFE_NO_PAD.decode(&frag).unwrap()),
                vec["canonicalDagCborHex"].as_str().unwrap()
            );
            assert_eq!(
                encode_invite_link_url(link_id, &secret, seq_did).unwrap(),
                vec["canonicalUrl"].as_str().unwrap()
            );
            for alias in vec["acceptedAliases"].as_array().unwrap() {
                let parsed = decode_invite_link_url(alias.as_str().unwrap()).unwrap();
                assert_eq!(parsed.version, 1);
                assert_eq!(parsed.invite_link_id, link_id);
                assert_eq!(*parsed.invite_secret, secret);
                assert_eq!(parsed.sequencer_did, seq_did);
            }
        }

        // 3. Fragment rejection vectors
        for vec in manifest["fragmentRejectionVectors"].as_array().unwrap() {
            let bad_frag = vec["fragmentBase64Url"].as_str().unwrap();
            assert!(
                decode_invite_link_fragment(bad_frag).is_err(),
                "rejection vector {} must fail closed",
                vec["id"]
            );
        }

        // 4. Preview AEAD + AAD vectors
        for vec in manifest["previewVectors"].as_array().unwrap() {
            let secret: [u8; 32] = hex::decode(vec["inviteSecretHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let keys = derive_invite_link_keys(&secret);
            assert_eq!(
                hex::encode(*keys.preview_key),
                vec["invitePreviewKeyHex"].as_str().unwrap()
            );
            let link_id = vec["inviteLinkId"].as_str().unwrap();
            let seq_did = vec["sequencerDid"].as_str().unwrap();
            let fields = &vec["plaintextFields"];
            let plaintext = InviteLinkPreviewPlaintext {
                conversation_id: fields["conversationId"].as_str().unwrap().to_owned(),
                title: fields["title"].as_str().unwrap().to_owned(),
                description: fields
                    .get("description")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                inviter_handle: fields
                    .get("inviterHandle")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
            };
            assert_eq!(
                hex::encode(plaintext.to_canonical_dagcbor().unwrap()),
                vec["plaintextDagCborHex"].as_str().unwrap()
            );
            assert_eq!(
                hex::encode(invite_preview_aad(link_id, seq_did).unwrap()),
                vec["aadBytesHex"].as_str().unwrap()
            );
            let nonce: [u8; 12] = hex::decode(vec["previewNonceHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let enc =
                encrypt_invite_preview(&keys.preview_key, &nonce, link_id, seq_did, &plaintext)
                    .unwrap();
            assert_eq!(
                hex::encode(&enc.ciphertext),
                vec["encryptedPreviewHex"].as_str().unwrap()
            );
            assert_eq!(
                hex::encode(enc.sha256),
                vec["previewSha256Hex"].as_str().unwrap()
            );
            let dec = decrypt_invite_preview(
                &keys.preview_key,
                &nonce,
                link_id,
                seq_did,
                &enc.ciphertext,
            )
            .unwrap();
            assert_eq!(dec, plaintext);
        }

        // 5. sk_inv link proof vectors
        for vec in manifest["linkProofVectors"].as_array().unwrap() {
            let secret: [u8; 32] = hex::decode(vec["inviteSecretHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let keys = derive_invite_link_keys(&secret);
            let f = &vec["fields"];
            let kp_ref = hex::decode(f["keyPackageRefHex"].as_str().unwrap()).unwrap();
            let input = InviteLinkProofInput {
                actor_device_id: f["actorDeviceId"].as_str().unwrap(),
                actor_did: f["actorDid"].as_str().unwrap(),
                conversation_id: f["conversationId"].as_str().unwrap(),
                invite_link_id: f["inviteLinkId"].as_str().unwrap(),
                key_package_ref: &kp_ref,
                recovery_request_id: f["recoveryRequestId"].as_str().unwrap(),
                sequencer_did: f["sequencerDid"].as_str().unwrap(),
                transition_id: f["transitionId"].as_str().unwrap(),
            };
            assert_eq!(
                hex::encode(invite_link_proof_transcript(&input).unwrap()),
                vec["transcriptHex"].as_str().unwrap()
            );
            let sig = sign_invite_link_proof(&keys.signing_seed, &input).unwrap();
            assert_eq!(
                hex::encode(sig),
                vec["linkProofSignatureHex"].as_str().unwrap()
            );
            verify_invite_link_proof(&keys.public_key, &sig, &input).unwrap();
        }

        // 6. Redeem commitment vectors
        for vec in manifest["redeemCommitmentVectors"].as_array().unwrap() {
            let req_digest: [u8; 32] = hex::decode(vec["requestDigestHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let next_cbor =
                hex::decode(vec["serverFieldsNextDagCborHex"].as_str().unwrap()).unwrap();
            let commitment = compute_invite_redeem_commitment(&req_digest, &next_cbor);
            assert_eq!(
                hex::encode(commitment),
                vec["archiveCommitmentHex"].as_str().unwrap()
            );

            // Also verify coordinate JSON -> DAG-CBOR projection produces the exact same commitment!
            let next = &vec["serverFieldsNext"];
            let next_json = serde_json::json!({
                "conversationId": next["conversationId"],
                "generation": next["generation"],
                "stateVersion": next["stateVersion"],
                "groupId": { "$bytes": STANDARD.encode(hex::decode(next["groupIdHex"].as_str().unwrap()).unwrap()) },
                "epoch": next["epoch"],
                "groupContextHash": { "$bytes": STANDARD.encode(hex::decode(next["groupContextHashHex"].as_str().unwrap()).unwrap()) },
                "confirmationTag": { "$bytes": STANDARD.encode(hex::decode(next["confirmationTagHex"].as_str().unwrap()).unwrap()) },
                "lifecycle": next["lifecycle"],
            });
            let from_coord =
                compute_invite_redeem_commitment_from_coordinate(&req_digest, &next_json).unwrap();
            assert_eq!(
                hex::encode(from_coord),
                vec["archiveCommitmentHex"].as_str().unwrap()
            );
        }

        // 7. Denied DID hash vectors
        for vec in manifest["deniedDidVectors"].as_array().unwrap() {
            let hash = compute_invite_denied_did_hash(
                vec["inviteLinkId"].as_str().unwrap(),
                vec["removedDid"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(hex::encode(hash), vec["deniedDidHashHex"].as_str().unwrap());
        }
    }

    #[test]
    fn verified_invite_link_table_prunes_expired_links_before_active_limit() {
        let mut table = VerifiedInviteLinkTable::default();
        for idx in 0..MAX_ACTIVE_INVITE_LINKS {
            let link = VerifiedActiveInviteLink {
                invite_link_id: format!("00000000-0000-4000-8000-{idx:012}"),
                invite_public_key: [idx as u8 + 1; 32],
                mode: InviteLinkMode::Open,
                allowed_dids: None,
                max_uses: None,
                use_count: 0,
                expires_at: Some("2026-12-02T10:00:00.000Z".into()),
                created_seq: idx as u64 + 1,
                denied_did_hashes_after_created_seq: Vec::new(),
            };
            table
                .apply_link_created_at(link, None, Some("2026-12-02T09:00:00.000Z"))
                .unwrap();
        }
        assert_eq!(table.active.len(), MAX_ACTIVE_INVITE_LINKS);

        // Before 10:00Z, an 11th link still fails the cap (historical replay safety).
        let early_eleventh = VerifiedActiveInviteLink {
            invite_link_id: "00000000-0000-4000-8000-000000000098".into(),
            invite_public_key: [98u8; 32],
            mode: InviteLinkMode::Open,
            allowed_dids: None,
            max_uses: None,
            use_count: 0,
            expires_at: Some("2026-12-02T12:00:00.000Z".into()),
            created_seq: 11,
            denied_did_hashes_after_created_seq: Vec::new(),
        };
        assert!(table
            .apply_link_created_at(early_eleventh, None, Some("2026-12-02T09:30:00.000Z"))
            .is_err());

        // Historical redemptions before 10:00Z still succeed against the 10 unpruned links.
        table
            .apply_verified_redemption(
                "00000000-0000-4000-8000-000000000000",
                Some(InviteLinkMode::Open),
                "did:plc:redeemer2222222222222222",
                "2026-12-02T09:45:00.000Z",
                None,
            )
            .unwrap();

        // At or after 10:00Z, all 10 expired links are pruned and the 11th creation succeeds.
        let post_expiry_eleventh = VerifiedActiveInviteLink {
            invite_link_id: "00000000-0000-4000-8000-000000000099".into(),
            invite_public_key: [99u8; 32],
            mode: InviteLinkMode::Open,
            allowed_dids: None,
            max_uses: None,
            use_count: 0,
            expires_at: Some("2026-12-02T12:00:00.000Z".into()),
            created_seq: 12,
            denied_did_hashes_after_created_seq: Vec::new(),
        };
        table
            .apply_link_created_at(post_expiry_eleventh, None, Some("2026-12-02T10:00:00.000Z"))
            .unwrap();
        assert_eq!(table.active.len(), 1);
        assert!(table
            .active
            .contains_key("00000000-0000-4000-8000-000000000099"));
    }
}
