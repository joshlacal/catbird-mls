//! Inbound MLS message verification (`I13` `archive_commitment` AAD) and `accountDeleted`
//! local database purge (`Spec §5 I13`).

use labyrinth_protocol::limits::{ARCHIVE_COMMITMENT_LEN, FRAME_NONCE_LEN};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::MLSError;

/// Domain-separation prefix for deterministic frame commitments when no separate nonce is supplied.
pub const ARCHIVE_COMMITMENT_DOMAIN: &[u8] = b"CATBIRD-PARTRIDGE-ARCHIVE-COMMITMENT-V1\0";

/// OpenMLS `PrivateMessage` AAD envelope (`Spec §5 I13`):
/// carries **only** `archive_commitment = HMAC-SHA256(frame_nonce, canonical_payload_bytes)`
/// (never `frame_nonce` itself, which stays encrypted inside the `PrivateMessage` ciphertext
/// so `archive_commitment` remains cryptographically hiding to `mls-ds`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateMessageAadEnvelope {
    pub version: u8,
    pub archive_commitment: [u8; ARCHIVE_COMMITMENT_LEN],
}

impl PrivateMessageAadEnvelope {
    pub fn for_payload(
        frame_nonce: &[u8; FRAME_NONCE_LEN],
        canonical_payload_bytes: &[u8],
    ) -> Self {
        Self {
            version: 1,
            archive_commitment: labyrinth_protocol::receipt::compute_archive_commitment(
                frame_nonce,
                canonical_payload_bytes,
            ),
        }
    }

    pub fn to_aad_bytes(&self) -> Result<Vec<u8>, MLSError> {
        serde_json::to_vec(self)
            .map_err(|e| MLSError::Internal(format!("serialize PrivateMessageAadEnvelope: {e}")))
    }

    pub fn from_aad_bytes(aad: &[u8]) -> Result<Self, MLSError> {
        let env: Self = serde_json::from_slice(aad).map_err(|e| {
            MLSError::Cryptography(format!("invalid I13 PrivateMessage AAD JSON: {e}"))
        })?;
        if env.version != 1 {
            return Err(MLSError::Cryptography(format!(
                "unsupported I13 PrivateMessage AAD version: {}",
                env.version
            )));
        }
        Ok(env)
    }

    pub fn verify_payload(
        &self,
        frame_nonce: &[u8; FRAME_NONCE_LEN],
        canonical_payload_bytes: &[u8],
    ) -> Result<(), MLSError> {
        let actual = labyrinth_protocol::receipt::compute_archive_commitment(
            frame_nonce,
            canonical_payload_bytes,
        );
        if bool::from(actual.ct_eq(&self.archive_commitment)) {
            Ok(())
        } else {
            Err(MLSError::Cryptography(
                "I13 PrivateMessage AAD archive_commitment mismatch".to_string(),
            ))
        }
    }
}

/// Original sender device signature retained in both the encrypted MLS body
/// and its authenticated application AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalSenderArchiveAttestationEnvelope {
    pub sender_did: String,
    pub sender_device_id: String,
    pub sender_transport_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl OriginalSenderArchiveAttestationEnvelope {
    pub fn verify(
        &self,
        thread_id: &str,
        message_id: &str,
        archive_commitment: &[u8; 32],
    ) -> Result<(), MLSError> {
        let public: [u8; 32] = self
            .sender_transport_public_key
            .as_slice()
            .try_into()
            .map_err(|_| {
                MLSError::Cryptography("original sender archive public key must be 32 bytes".into())
            })?;
        let signature: [u8; 64] = self.signature.as_slice().try_into().map_err(|_| {
            MLSError::Cryptography("original sender archive signature must be 64 bytes".into())
        })?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&public).map_err(|_| {
            MLSError::Cryptography("invalid original sender archive public key".into())
        })?;
        let sig = ed25519_dalek::Signature::from_bytes(&signature);
        let transcript_v2 = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            &self.sender_did,
            &self.sender_device_id,
            &public,
            thread_id,
            message_id,
            archive_commitment,
        );
        key.verify_strict(&transcript_v2, &sig).map_err(|_| {
            MLSError::Cryptography("invalid v2 original sender archive attestation".into())
        })
    }

    pub fn to_aad_json(&self) -> serde_json::Value {
        use base64::Engine as _;
        let base64 = &base64::engine::general_purpose::STANDARD;
        serde_json::json!({
            "senderDid": self.sender_did,
            "senderDeviceId": self.sender_device_id,
            "senderTransportPubkey": {
                "$bytes": base64.encode(&self.sender_transport_public_key)
            },
            "signature": {
                "$bytes": base64.encode(&self.signature)
            }
        })
    }

    pub fn from_aad_json(value: &serde_json::Value) -> Result<Self, MLSError> {
        let sender_did = value["senderDid"]
            .as_str()
            .ok_or_else(|| {
                MLSError::Cryptography("original sender attestation missing senderDid".into())
            })?
            .to_owned();
        let sender_device_id = value["senderDeviceId"]
            .as_str()
            .ok_or_else(|| {
                MLSError::Cryptography("original sender attestation missing senderDeviceId".into())
            })?
            .to_owned();
        Ok(Self {
            sender_did,
            sender_device_id,
            sender_transport_public_key: crate::client::chat_wire::json_bytes(
                value.get("senderTransportPubkey").ok_or_else(|| {
                    MLSError::Cryptography(
                        "original sender attestation missing senderTransportPubkey".into(),
                    )
                })?,
            )?,
            signature: crate::client::chat_wire::json_bytes(value.get("signature").ok_or_else(
                || MLSError::Cryptography("original sender attestation missing signature".into()),
            )?)?,
        })
    }

    #[cfg(feature = "labyrinth")]
    pub fn to_labyrinth(
        &self,
    ) -> Result<labyrinth::message::OriginalSenderArchiveAttestation, MLSError> {
        Ok(labyrinth::message::OriginalSenderArchiveAttestation {
            sender_did: self.sender_did.clone(),
            sender_device_id: self.sender_device_id.clone(),
            sender_transport_public_key: self
                .sender_transport_public_key
                .as_slice()
                .try_into()
                .map_err(|_| {
                    MLSError::Cryptography(
                        "original sender archive public key must be 32 bytes".into(),
                    )
                })?,
            signature: self.signature.as_slice().try_into().map_err(|_| {
                MLSError::Cryptography("original sender archive signature must be 64 bytes".into())
            })?,
        })
    }

    #[cfg(feature = "labyrinth")]
    pub fn from_labyrinth(value: &labyrinth::message::OriginalSenderArchiveAttestation) -> Self {
        Self {
            sender_did: value.sender_did.clone(),
            sender_device_id: value.sender_device_id.clone(),
            sender_transport_public_key: value.sender_transport_public_key.to_vec(),
            signature: value.signature.to_vec(),
        }
    }
}

/// Encrypted inner payload envelope carrying the secret 32-byte `frame_nonce` alongside
/// `canonical_payload_bytes` inside OpenMLS `PrivateMessage` ciphertext (`Spec §5 I13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateMessagePlaintextEnvelope {
    pub frame_nonce: [u8; FRAME_NONCE_LEN],
    pub canonical_payload_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sender_attestation: Option<OriginalSenderArchiveAttestationEnvelope>,
}

/// OpenMLS `PrivateMessage` padding block size (`P1 S5`, defense-in-depth alongside PADMÉ).
pub const LIVE_MLS_PADDING_SIZE: usize = 64;

const LIVE_PADME_MIN_LEN: usize = 10;
const LIVE_PADME_PREFIX_LEN: usize = 4;

/// PADMÉ padded length for an input of `len` bytes (Nikitin et al., PoPETs 2019, Algorithm 1;
/// ≤12% overhead, minimum 10 data bytes matching `labyrinth::padding::padme_len`).
pub fn padme_len(len: usize) -> usize {
    let l = len.max(LIVE_PADME_MIN_LEN);
    let e = usize::BITS - 1 - l.leading_zeros();
    let s = (u32::BITS - 1 - e.leading_zeros()) + 1;
    let last_bits = e - s;
    let mask = (1usize << last_bits) - 1;
    (l + mask) & !mask
}

/// Wrap live MLS application plaintext in `u32_be(len) || data || zeros` padded to `padme_len(len)`.
pub fn pad_live_plaintext(data: &[u8]) -> Result<Vec<u8>, MLSError> {
    let len_u32 = u32::try_from(data.len())
        .map_err(|_| MLSError::invalid_input("live MLS plaintext exceeds u32 length prefix"))?;
    let total = LIVE_PADME_PREFIX_LEN
        .checked_add(padme_len(data.len()))
        .ok_or_else(|| MLSError::invalid_input("live MLS PADMÉ length overflow"))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(data);
    out.resize(total, 0u8);
    Ok(out)
}

/// Strictly unpad a length-prefixed PADMÉ live MLS application plaintext frame.
pub fn unpad_live_plaintext(padded: &[u8]) -> Result<Vec<u8>, MLSError> {
    let Some((prefix, rest)) = padded.split_first_chunk::<LIVE_PADME_PREFIX_LEN>() else {
        return Err(MLSError::Cryptography(
            "P1 S5: live MLS plaintext shorter than 4-byte PADMÉ length prefix".into(),
        ));
    };
    let len = usize::try_from(u32::from_be_bytes(*prefix)).map_err(|_| {
        MLSError::Cryptography("P1 S5: live MLS PADMÉ length prefix overflow".into())
    })?;
    if len > rest.len() {
        return Err(MLSError::Cryptography(
            "P1 S5: live MLS PADMÉ length prefix exceeds buffer".into(),
        ));
    }
    if rest.len() != padme_len(len) {
        return Err(MLSError::Cryptography(
            "P1 S5: live MLS plaintext length does not match PADMÉ padded length".into(),
        ));
    }
    if rest[len..].iter().any(|&b| b != 0) {
        return Err(MLSError::Cryptography(
            "P1 S5: non-zero byte in live MLS PADMÉ padding".into(),
        ));
    }
    Ok(rest[..len].to_vec())
}

impl PrivateMessagePlaintextEnvelope {
    /// Serialize and wrap this envelope in length-prefixed PADMÉ padding (`P1 S5`).
    pub fn to_padded_bytes(&self) -> Result<Vec<u8>, MLSError> {
        let raw = serde_json::to_vec(self).map_err(|e| {
            MLSError::Internal(format!("serialize PrivateMessagePlaintextEnvelope: {e}"))
        })?;
        pad_live_plaintext(&raw)
    }

    /// Strictly unpad a length-prefixed PADMÉ frame and decode `PrivateMessagePlaintextEnvelope`.
    pub fn from_padded_bytes(padded: &[u8]) -> Result<Self, MLSError> {
        let raw = unpad_live_plaintext(padded)?;
        serde_json::from_slice(&raw).map_err(|e| {
            MLSError::Cryptography(format!(
                "I13/S5: invalid PADMÉ-wrapped PrivateMessagePlaintextEnvelope: {e}"
            ))
        })
    }

    pub fn seal_with_aad(
        frame_nonce: [u8; FRAME_NONCE_LEN],
        canonical_payload_bytes: Vec<u8>,
    ) -> Result<(Vec<u8>, Vec<u8>), MLSError> {
        let aad = PrivateMessageAadEnvelope::for_payload(&frame_nonce, &canonical_payload_bytes)
            .to_aad_bytes()?;
        let inner = Self {
            frame_nonce,
            canonical_payload_bytes,
            original_sender_attestation: None,
        };
        let plaintext = inner.to_padded_bytes()?;
        Ok((plaintext, aad))
    }
}

/// Compute the 32-byte `I13` `archive_commitment` binding `(conversation_id, group_id,
/// message_id, plaintext_bytes, created_at_ms)` for local metadata commitment checks.
pub fn compute_archive_commitment(
    conversation_id: &str,
    group_id: &[u8],
    message_id: &str,
    plaintext_bytes: &[u8],
    created_at_ms: i64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ARCHIVE_COMMITMENT_DOMAIN);
    h.update((conversation_id.len() as u32).to_be_bytes());
    h.update(conversation_id.as_bytes());
    h.update((group_id.len() as u32).to_be_bytes());
    h.update(group_id);
    h.update((message_id.len() as u32).to_be_bytes());
    h.update(message_id.as_bytes());
    h.update((plaintext_bytes.len() as u32).to_be_bytes());
    h.update(plaintext_bytes);
    h.update(created_at_ms.to_be_bytes());
    h.finalize().into()
}

/// Constant-time verification of an archived message frame against its `I13` `archive_commitment`.
pub fn verify_archive_commitment(
    expected_commitment: &[u8; 32],
    conversation_id: &str,
    group_id: &[u8],
    message_id: &str,
    plaintext_bytes: &[u8],
    created_at_ms: i64,
) -> Result<(), MLSError> {
    let actual = compute_archive_commitment(
        conversation_id,
        group_id,
        message_id,
        plaintext_bytes,
        created_at_ms,
    );
    if bool::from(actual.ct_eq(expected_commitment)) {
        Ok(())
    } else {
        Err(MLSError::Cryptography(format!(
            "I13 archive_commitment mismatch for message {message_id} in conversation {conversation_id}"
        )))
    }
}

/// Parsed and classified canonical message body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessageBody {
    /// Human-readable preview text for displayable payloads, or `None` for non-displayable
    /// control / `Unknown` payloads.
    pub display_body: Option<String>,
    /// Canonical JSON representation persisted to `messages.plaintext_json`. Valid JSON payloads
    /// are preserved verbatim without synthetic `{"text": ...}` wrapping.
    pub canonical_json: String,
    /// Whether this payload should be rendered as a user-visible message, shown in lock-screen
    /// previews, and counted toward `unread_count`.
    pub is_displayable: bool,
}

fn classify_mls_payload(
    payload: &crate::orchestrator::MLSMessagePayload,
) -> (Option<String>, bool) {
    // A shared post is still content when its optional caption is whitespace.
    let has_attachment = payload.message_type == crate::orchestrator::MLSMessageType::Text
        && payload.embed.is_some();
    if !has_attachment && !payload.is_displayable() {
        return (None, false);
    }
    let display_text = payload.display_text();
    let display_body = if !display_text.trim().is_empty() {
        Some(display_text)
    } else if payload.audio_embed().is_some() {
        Some("🎤 Voice message".to_string())
    } else if payload.embed.is_some() {
        Some("[Attachment]".to_string())
    } else {
        None
    };
    // Stored history markers may have no text. A silent marker must not
    // leave a blank alert or a phantom unread count.
    let is_displayable = display_body.is_some();
    (display_body, is_displayable)
}

/// Compatibility view for callers that consume the display string and stored JSON.
/// Hidden control frames have no display string. Use [`classify_canonical_message_body`]
/// for explicit unread and preview eligibility.
pub fn parse_canonical_message_body(payload_bytes: &[u8]) -> Result<(String, String), MLSError> {
    let parsed = classify_canonical_message_body(payload_bytes)?;
    Ok((
        parsed.display_body.unwrap_or_default(),
        parsed.canonical_json,
    ))
}

/// Parse and classify a canonical message body (`MLSMessagePayload` JSON, legacy `{"text":...}` /
/// `{"content":...}` JSON, or raw UTF-8) into [`ParsedMessageBody`].
pub fn classify_canonical_message_body(
    payload_bytes: &[u8],
) -> Result<ParsedMessageBody, MLSError> {
    let raw_str = std::str::from_utf8(payload_bytes)
        .map_err(|e| MLSError::invalid_input(format!("message payload is not UTF-8: {e}")))?;

    if let Ok(payload) = crate::orchestrator::MLSMessagePayload::decode(payload_bytes) {
        let (display_body, is_displayable) = classify_mls_payload(&payload);
        return Ok(ParsedMessageBody {
            display_body,
            canonical_json: raw_str.to_string(),
            is_displayable,
        });
    }

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_str) {
        // A malformed typed envelope must never fall through to the legacy
        // text/content shortcut and expose a control frame on the lock screen.
        if val.get("messageType").is_some() {
            return Ok(ParsedMessageBody {
                display_body: None,
                canonical_json: raw_str.to_string(),
                is_displayable: false,
            });
        }
        // Backward compatibility for legacy double-wrapped SQLite rows (`{"text": "<frame>"}`):
        // if a single-key `{"text": s}` wraps a valid `MLSMessagePayload`, classify the inner
        // payload so cached previews never echo raw control JSON.
        if val.as_object().is_some_and(|map| map.len() == 1) {
            if let Some(inner_str) = val.get("text").and_then(|v| v.as_str()) {
                if let Ok(inner_payload) =
                    crate::orchestrator::MLSMessagePayload::decode(inner_str.as_bytes())
                {
                    let (display_body, is_displayable) = classify_mls_payload(&inner_payload);
                    return Ok(ParsedMessageBody {
                        display_body,
                        canonical_json: raw_str.to_string(),
                        is_displayable,
                    });
                }
                if inner_str.trim_start().starts_with('{')
                    && serde_json::from_str::<serde_json::Value>(inner_str)
                        .is_ok_and(|inner| inner.get("messageType").is_some())
                {
                    return Ok(ParsedMessageBody {
                        display_body: None,
                        canonical_json: raw_str.to_string(),
                        is_displayable: false,
                    });
                }
            }
        }

        if let Some(text) = val
            .get("text")
            .and_then(|v| v.as_str())
            .or_else(|| val.get("content").and_then(|v| v.as_str()))
        {
            let is_displayable = !text.trim().is_empty();
            return Ok(ParsedMessageBody {
                display_body: is_displayable.then(|| text.to_string()),
                canonical_json: raw_str.to_string(),
                is_displayable,
            });
        }

        // Valid JSON without an `MLSMessagePayload` envelope and without `text`/`content`:
        // preserve canonical JSON unmodified and classify as non-displayable.
        return Ok(ParsedMessageBody {
            display_body: None,
            canonical_json: raw_str.to_string(),
            is_displayable: false,
        });
    }

    // Legacy plain non-JSON UTF-8 text.
    let wrapped_json = serde_json::json!({ "text": raw_str }).to_string();
    let is_displayable = !raw_str.trim().is_empty();
    Ok(ParsedMessageBody {
        display_body: is_displayable.then(|| raw_str.to_string()),
        canonical_json: wrapped_json,
        is_displayable,
    })
}

struct CborBytesVisitor;

impl<'de> serde::de::Visitor<'de> for CborBytesVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a CBOR byte string")
    }

    fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(v.to_vec())
    }

    fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(v)
    }
}

#[derive(Debug, Clone)]
struct CborByteVec(Vec<u8>);

impl<'de> Deserialize<'de> for CborByteVec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_bytes(CborBytesVisitor).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CanonicalOriginalSenderAttestationMap {
    sender_did: String,
    sender_device_id: CborByteVec,
    sender_transport_pubkey: CborByteVec,
    signature: CborByteVec,
}

impl TryFrom<CanonicalOriginalSenderAttestationMap> for OriginalSenderArchiveAttestationEnvelope {
    type Error = MLSError;

    fn try_from(value: CanonicalOriginalSenderAttestationMap) -> Result<Self, Self::Error> {
        let sender_device_id = uuid::Uuid::from_slice(&value.sender_device_id.0)
            .map_err(|_| {
                MLSError::Cryptography(
                    "original sender attestation device ID must be 16 bytes".into(),
                )
            })?
            .hyphenated()
            .to_string();
        Ok(Self {
            sender_did: value.sender_did,
            sender_device_id,
            sender_transport_public_key: value.sender_transport_pubkey.0,
            signature: value.signature.0,
        })
    }
}

#[derive(Deserialize)]
struct CanonicalApplicationAadMap {
    #[serde(rename = "conversationId", default)]
    conversation_id: Option<CborByteVec>,
    #[serde(rename = "messageId", default)]
    message_id: Option<CborByteVec>,
    #[serde(rename = "archiveCommitment", default)]
    archive_commitment: Option<CborByteVec>,
    #[serde(rename = "originalSenderAttestation", default)]
    original_sender_attestation: Option<CanonicalOriginalSenderAttestationMap>,
}

const CANONICAL_APP_AAD_PREFIX: &[u8] = b"CATBIRD-CHAT-MLS-AAD-MESSAGE\0";
const DIRECT_REQUEST_APP_AAD_PREFIX: &[u8] = b"CATBIRD-DIRECT-REQUEST-APPLICATION-AAD\0";

/// `(conversation_id, message_id, archive_commitment, original_sender_attestation)` of a
/// canonical application AAD with its domain prefix stripped. Both archive fields are required,
/// and the attestation must verify over the AAD's own conversation and message IDs.
fn canonical_aad_archive_evidence(
    cbor_aad: &[u8],
) -> Result<
    (
        uuid::Uuid,
        uuid::Uuid,
        [u8; ARCHIVE_COMMITMENT_LEN],
        OriginalSenderArchiveAttestationEnvelope,
    ),
    MLSError,
> {
    let parsed: CanonicalApplicationAadMap =
        serde_ipld_dagcbor::from_slice(cbor_aad).map_err(|e| {
            MLSError::Cryptography(format!("invalid canonical applicationAad CBOR: {e}"))
        })?;
    let uuid = |value: Option<CborByteVec>, field: &str| {
        value
            .and_then(|value| uuid::Uuid::from_slice(&value.0).ok())
            .ok_or_else(|| {
                MLSError::Cryptography(format!("applicationAad {field} must be UUID bytes"))
            })
    };
    let conversation_id = uuid(parsed.conversation_id, "conversationId")?;
    let message_id = uuid(parsed.message_id, "messageId")?;
    let commitment: [u8; ARCHIVE_COMMITMENT_LEN] = parsed
        .archive_commitment
        .ok_or_else(|| {
            MLSError::Cryptography("I13: canonical applicationAad missing archiveCommitment".into())
        })?
        .0
        .as_slice()
        .try_into()
        .map_err(|_| {
            MLSError::Cryptography(
                "I13 canonical applicationAad archiveCommitment must be 32 bytes".into(),
            )
        })?;
    let attestation = OriginalSenderArchiveAttestationEnvelope::try_from(
        parsed.original_sender_attestation.ok_or_else(|| {
            MLSError::Cryptography(
                "canonical applicationAad missing original sender attestation".into(),
            )
        })?,
    )?;
    attestation.verify(
        &conversation_id.hyphenated().to_string(),
        &message_id.hyphenated().to_string(),
        &commitment,
    )?;
    Ok((conversation_id, message_id, commitment, attestation))
}

/// Authenticate the archive evidence a signed canonical application AAD carries for the entry
/// `(cid, msg_id)` without decrypting it: its `archiveCommitment` and the original sender's
/// attestation over exactly that conversation, message and commitment. An entry this device
/// can never decrypt is bound to its sender and receipt through this evidence alone.
pub fn verify_application_aad_archive_evidence(
    aad_bytes: &[u8],
    cid: &str,
    msg_id: &str,
) -> Result<
    (
        [u8; ARCHIVE_COMMITMENT_LEN],
        OriginalSenderArchiveAttestationEnvelope,
    ),
    MLSError,
> {
    let cbor_aad = aad_bytes
        .strip_prefix(CANONICAL_APP_AAD_PREFIX)
        .ok_or_else(|| MLSError::Cryptography("application AAD is not canonical".into()))?;
    let (conversation_id, message_id, commitment, attestation) =
        canonical_aad_archive_evidence(cbor_aad)?;
    if uuid::Uuid::parse_str(cid).ok() != Some(conversation_id)
        || uuid::Uuid::parse_str(msg_id).ok() != Some(message_id)
    {
        return Err(MLSError::Cryptography(
            "applicationAad names a different conversation or message".into(),
        ));
    }
    Ok((commitment, attestation))
}

/// Preserve the original tuple contract for downstream SDKs. The classified
/// entry point performs the same archive verification before any data is returned.
pub fn extract_plaintext_body_and_verify_aad(
    decrypted_bytes: &[u8],
    aad_bytes: &[u8],
) -> Result<
    (
        String,
        String,
        Option<[u8; 32]>,
        Option<OriginalSenderArchiveAttestationEnvelope>,
    ),
    MLSError,
> {
    let (parsed, commitment, attestation) =
        extract_classified_body_and_verify_aad(decrypted_bytes, aad_bytes)?;
    Ok((
        parsed.display_body.unwrap_or_default(),
        parsed.canonical_json,
        commitment,
        attestation,
    ))
}

/// Extract `(parsed_body, verified_archive_commitment, original_sender_attestation)` from an
/// OpenMLS `ApplicationMessage` plaintext and its `PrivateMessage` AAD (`Spec §5 I13`, `C33`).
/// A canonical application AAD always carries a verified commitment and attestation, matched by
/// the encrypted frame.
pub fn extract_classified_body_and_verify_aad(
    decrypted_bytes: &[u8],
    aad_bytes: &[u8],
) -> Result<
    (
        ParsedMessageBody,
        Option<[u8; 32]>,
        Option<OriginalSenderArchiveAttestationEnvelope>,
    ),
    MLSError,
> {
    if let Some(cbor_aad) = aad_bytes.strip_prefix(CANONICAL_APP_AAD_PREFIX) {
        let (_, _, commitment, attestation) = canonical_aad_archive_evidence(cbor_aad)?;
        let inner = PrivateMessagePlaintextEnvelope::from_padded_bytes(decrypted_bytes)?;
        let actual = labyrinth_protocol::receipt::compute_archive_commitment(
            &inner.frame_nonce,
            &inner.canonical_payload_bytes,
        );
        if !bool::from(actual.ct_eq(&commitment)) {
            return Err(MLSError::Cryptography(
                "I13 canonical applicationAad archiveCommitment mismatch".to_string(),
            ));
        }
        if inner.original_sender_attestation.as_ref() != Some(&attestation) {
            return Err(MLSError::Cryptography(
                "original sender attestation missing or differs between MLS body and AAD".into(),
            ));
        }
        let parsed = classify_canonical_message_body(&inner.canonical_payload_bytes)?;
        return Ok((parsed, Some(commitment), Some(attestation)));
    }

    if let Some(cbor_aad) = aad_bytes.strip_prefix(DIRECT_REQUEST_APP_AAD_PREFIX) {
        let aad: CanonicalApplicationAadMap = serde_ipld_dagcbor::from_slice(cbor_aad)
            .map_err(|e| MLSError::Cryptography(format!("invalid C33 application AAD: {e}")))?;
        let commitment: [u8; 32] = aad
            .archive_commitment
            .ok_or_else(|| MLSError::Cryptography("C33 opening missing archiveCommitment".into()))?
            .0
            .try_into()
            .map_err(|_| {
                MLSError::Cryptography("C33 opening archiveCommitment must be 32 bytes".into())
            })?;
        let opening = crate::chat_v2::transcript::direct_request::decode_direct_request_opening(
            decrypted_bytes,
        )
        .map_err(|e| MLSError::Cryptography(format!("invalid committed C33 introduction: {e}")))?;
        opening.verify(&commitment).map_err(|e| {
            MLSError::Cryptography(format!("C33 introduction commitment mismatch: {e}"))
        })?;
        let parsed = classify_canonical_message_body(&opening.canonical_payload_bytes)?;
        return Ok((parsed, Some(commitment), None));
    }

    // Support both PADMÉ-padded PrivateMessagePlaintextEnvelope (carrying secret 32-byte
    // frame_nonce) and direct JSON/UTF-8 payloads when AAD is empty.
    if let Ok(inner) = PrivateMessagePlaintextEnvelope::from_padded_bytes(decrypted_bytes) {
        let commitment = if !aad_bytes.is_empty() {
            let aad_env = PrivateMessageAadEnvelope::from_aad_bytes(aad_bytes)?;
            aad_env.verify_payload(&inner.frame_nonce, &inner.canonical_payload_bytes)?;
            Some(aad_env.archive_commitment)
        } else {
            None
        };
        let parsed = classify_canonical_message_body(&inner.canonical_payload_bytes)?;
        // Outside a canonical AAD an attestation is never authenticated: it is not returned.
        return Ok((parsed, commitment, None));
    }

    if !aad_bytes.is_empty() {
        return Err(MLSError::Cryptography(
            "I13: non-empty PrivateMessage AAD requires PrivateMessagePlaintextEnvelope with frame_nonce"
                .to_string(),
        ));
    }

    let parsed = classify_canonical_message_body(decrypted_bytes)?;
    Ok((parsed, None, None))
}

/// Purge locally stored messages authored by `deleted_did` after `conversation_id` sequenced an
/// `accountDeleted` entry (`Spec §5 I13`).
#[cfg(not(target_arch = "wasm32"))]
pub fn handle_account_deleted_event(
    db: &crate::storage::MlsAccountDb,
    conversation_id: &str,
    deleted_did: &str,
) -> Result<usize, MLSError> {
    if deleted_did.trim().is_empty() {
        return Err(MLSError::invalid_input("deleted_did must not be empty"));
    }
    db.write_tx(|tx| {
        let purged = tx.purge_messages_from_sender(Some(conversation_id), deleted_did)?;
        tx.purge_labyrinth_queue_from_sender(conversation_id, deleted_did)?;
        Ok(purged)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use ed25519_dalek::Signer as _;

    const CID: &str = "a1234567-89ab-4cde-8123-456789abcdef";
    const MID: &str = "b2234567-89ab-4cde-8123-456789abcdef";
    const OTHER_MID: &str = "c3234567-89ab-4cde-8123-456789abcdef";
    const NONCE: [u8; FRAME_NONCE_LEN] = [9; FRAME_NONCE_LEN];
    const PAYLOAD: &[u8] = br#"{"text":"hello"}"#;

    /// `(decrypted envelope, canonical AAD)` for message `MID`, whose inner attestation is
    /// signed over `attested_mid`; the AAD binds the archive evidence only if `aad_evidence`.
    fn sealed(attested_mid: &str, aad_evidence: bool) -> (Vec<u8>, Vec<u8>) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let commitment = labyrinth_protocol::receipt::compute_archive_commitment(&NONCE, PAYLOAD);
        let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            "did:plc:bob",
            "b0b00000-0000-4000-8000-000000000001",
            &key.verifying_key().to_bytes(),
            CID,
            attested_mid,
            &commitment,
        );
        let attestation = OriginalSenderArchiveAttestationEnvelope {
            sender_did: "did:plc:bob".into(),
            sender_device_id: "b0b00000-0000-4000-8000-000000000001".into(),
            sender_transport_public_key: key.verifying_key().to_bytes().to_vec(),
            signature: key.sign(&transcript).to_bytes().to_vec(),
        };
        let id = |id: &str| STANDARD.encode(uuid::Uuid::parse_str(id).unwrap().as_bytes());
        let mut aad = serde_json::json!({
            "protocolVersion": "1", "conversationId": id(CID), "generation": 0, "messageId": id(MID),
            "prior": {
                "conversationId": id(CID), "generation": 0, "stateVersion": 0, "epoch": 1,
                "groupId": { "$bytes": STANDARD.encode([3u8; 32]) },
                "groupContextHash": { "$bytes": STANDARD.encode([2u8; 32]) },
                "confirmationTag": { "$bytes": STANDARD.encode([1u8; 32]) }, "lifecycle": "active",
            },
        });
        if aad_evidence {
            aad["archiveCommitment"] = serde_json::json!({ "$bytes": STANDARD.encode(commitment) });
            aad["originalSenderAttestation"] = attestation.to_aad_json();
        }
        let envelope = PrivateMessagePlaintextEnvelope {
            frame_nonce: NONCE,
            canonical_payload_bytes: PAYLOAD.to_vec(),
            original_sender_attestation: Some(attestation),
        }
        .to_padded_bytes()
        .unwrap();
        let aad = crate::orchestrator::canonical_transport::canonical_application_aad_bytes(&aad)
            .unwrap();
        (envelope, aad)
    }

    /// R4: a canonical AAD yields only the attestation it binds and that verifies for its own
    /// message; an unbound or forged inner attestation is an error, never returned.
    #[test]
    fn canonical_aad_returns_only_a_bound_verified_attestation() {
        let (envelope, aad) = sealed(MID, true);
        let (parsed, commitment, attestation) =
            extract_classified_body_and_verify_aad(&envelope, &aad).unwrap();
        assert_eq!(parsed.display_body.as_deref(), Some("hello"));
        assert!(parsed.is_displayable);
        assert!(commitment.is_some() && attestation.is_some());
        for (attested_mid, aad_evidence) in [(MID, false), (OTHER_MID, false), (OTHER_MID, true)] {
            let (envelope, aad) = sealed(attested_mid, aad_evidence);
            let result = extract_classified_body_and_verify_aad(&envelope, &aad);
            assert!(
                result.is_err(),
                "{attested_mid} bound={aad_evidence}: {result:?}"
            );
        }
    }

    /// R4: outside a canonical AAD nothing authenticates the inner attestation, so even a valid
    /// one is never returned.
    #[test]
    fn non_canonical_aad_never_returns_an_attestation() {
        let (envelope, _) = sealed(MID, true);
        let legacy_aad = PrivateMessageAadEnvelope::for_payload(&NONCE, PAYLOAD)
            .to_aad_bytes()
            .unwrap();
        for aad in [Vec::new(), legacy_aad] {
            let (parsed, _, attestation) =
                extract_classified_body_and_verify_aad(&envelope, &aad).unwrap();
            assert_eq!(parsed.display_body.as_deref(), Some("hello"));
            assert!(parsed.is_displayable);
            assert!(attestation.is_none(), "AAD {aad:?}");
        }
    }

    #[test]
    fn live_padme_roundtrip_overhead_and_malformed_rejection() {
        for len in [0usize, 1, 9, 10, 11, 63, 64, 255, 256, 257, 1000, 1500] {
            let data: Vec<u8> = (0..len).map(|i| ((i % 251) + 1) as u8).collect();
            let padded = pad_live_plaintext(&data).unwrap();
            assert_eq!(padded.len(), 4 + padme_len(len));
            #[cfg(feature = "labyrinth")]
            assert_eq!(padded, labyrinth::padding::pad(&data));
            if len >= 10 {
                assert!((padme_len(len) - len) * 100 <= len * 12 + 100);
            }
            assert_eq!(unpad_live_plaintext(&padded).unwrap(), data);
        }

        // Unpadded raw JSON is rejected under canonical AAD (clean-slate, zero v1 shim).
        let (padded_env, aad) = sealed(MID, true);
        let raw_json = unpad_live_plaintext(&padded_env).unwrap();
        assert!(extract_classified_body_and_verify_aad(&raw_json, &aad).is_err());

        // Non-zero padding byte is rejected.
        let mut tampered = pad_live_plaintext(b"hello world!!").unwrap();
        *tampered.last_mut().unwrap() = 0x01;
        assert!(unpad_live_plaintext(&tampered).is_err());
    }

    #[test]
    fn live_padme_with_openmls_padding_size_64_respects_i12_inline_push_ceiling() {
        use openmls::prelude::tls_codec::Serialize as _;
        use openmls::prelude::*;
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_rust_crypto::OpenMlsRustCrypto;

        let provider = OpenMlsRustCrypto::default();
        let suite = crate::CLEAN_CHAT_CIPHERSUITE;
        let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(suite)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(LIVE_MLS_PADDING_SIZE)
            .build();
        let mut group = MlsGroup::new(
            &provider,
            &signer,
            &cfg,
            CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:alice#dev-1".to_vec()).into(),
                signature_key: signer.public().into(),
            },
        )
        .unwrap();

        let (env_short, aad_short) = sealed(MID, true);
        let mut env_medium =
            PrivateMessagePlaintextEnvelope::from_padded_bytes(&env_short).unwrap();
        env_medium.canonical_payload_bytes = br#"{"text":"hello world 123456"}"#.to_vec();
        let padded_medium = env_medium.to_padded_bytes().unwrap();

        group.set_aad(aad_short.clone());
        let ct_short = group
            .create_message(&provider, &signer, &env_short)
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        group.set_aad(aad_short);
        let ct_medium = group
            .create_message(&provider, &signer, &padded_medium)
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        group.set_aad(Vec::new());

        // Distinct short messages collapse into the same PADMÉ + 64B padded ciphertext length.
        assert_eq!(ct_short.len(), ct_medium.len());
        // Standard short chat messages remain well below the I12 2,200-byte inline push ceiling.
        assert!(
            crate::push::should_inline_push_ciphertext(&ct_short),
            "short PADMÉ + 64B live MLS ciphertext ({}B) must fit I12 inline push cap ({}B)",
            ct_short.len(),
            crate::push::INLINE_CIPHERTEXT_MAX_BYTES,
        );
    }

    #[test]
    fn parse_canonical_message_body_classifies_control_unknown_and_embed_payloads() {
        use crate::orchestrator::{
            MLSAudioEmbed, MLSEmbedData, MLSImageEmbed, MLSMessagePayload, ReactionAction,
        };

        // 1. Reaction payload -> non-displayable, canonical unwrapped JSON, no raw JSON body.
        let reaction_json =
            serde_json::to_string(&MLSMessagePayload::reaction(MID, "❤️", ReactionAction::Add))
                .unwrap();
        let parsed = classify_canonical_message_body(reaction_json.as_bytes()).unwrap();
        let (text, json) = parse_canonical_message_body(reaction_json.as_bytes()).unwrap();
        assert!(text.is_empty());
        assert_eq!(json, parsed.canonical_json);
        assert!(!parsed.is_displayable);
        assert_eq!(parsed.display_body, None);
        assert_eq!(parsed.canonical_json, reaction_json);

        // 2. Typing, readReceipt, adminRoster, adminAction, deliveryAck, recoveryRequest, Unknown
        let non_displayable_frames = [
            r#"{"version":1,"messageType":"typing"}"#,
            r#"{"version":1,"messageType":"readReceipt"}"#,
            r#"{"version":1,"messageType":"adminRoster"}"#,
            r#"{"version":1,"messageType":"adminAction"}"#,
            r#"{"version":1,"messageType":"deliveryAck","deliveryAck":{"messageId":"m1"}}"#,
            r#"{"version":1,"messageType":"recoveryRequest","recoveryRequest":{"messageId":"m1","epoch":2,"sequenceNumber":5}}"#,
            r#"{"version":1,"messageType":"futureWidgetV9","widget":{"id":42}}"#,
            r#"{"version":1,"messageType":"reaction","reaction":42,"text":"hidden"}"#,
            r#"{"messageType":"typing","content":"hidden"}"#,
            r#"{"version":1,"messageType":"system","historyBackupChange":false}"#,
            r#"{"version":1,"messageType":"system","text":"  "}"#,
            // Valid non-envelope JSON without `text` or `content`
            r#"{"kind":"customControl","seq":7}"#,
        ];
        for frame in non_displayable_frames {
            let parsed = classify_canonical_message_body(frame.as_bytes()).unwrap();
            assert!(
                !parsed.is_displayable,
                "expected non-displayable for {frame}"
            );
            assert_eq!(
                parsed.display_body, None,
                "must never echo raw JSON for {frame}"
            );
            assert_eq!(
                parsed.canonical_json, frame,
                "valid JSON must not be double-wrapped for {frame}"
            );
        }

        let notice = MLSMessagePayload::system("History backup turned off");
        let parsed = classify_canonical_message_body(&notice.encode().unwrap()).unwrap();
        assert!(parsed.is_displayable);
        assert_eq!(
            parsed.display_body.as_deref(),
            Some("History backup turned off")
        );

        // 3. Captionless image embed (both text: None and text: Some("")) -> displayable "[Attachment]"
        let img = MLSEmbedData::image(MLSImageEmbed {
            blob_id: "blob-img-1".into(),
            key: vec![1u8; 32],
            iv: vec![2u8; 12],
            sha256: "abc".into(),
            content_type: "image/jpeg".into(),
            size: 1234,
            width: 800,
            height: 600,
            alt_text: None,
            blurhash: None,
        })
        .unwrap();
        let img_empty_text =
            serde_json::to_string(&MLSMessagePayload::text_with_embed("", img.clone())).unwrap();
        let parsed = classify_canonical_message_body(img_empty_text.as_bytes()).unwrap();
        assert!(parsed.is_displayable);
        assert_eq!(parsed.display_body.as_deref(), Some("[Attachment]"));
        assert_eq!(parsed.canonical_json, img_empty_text);

        let img_none_text = serde_json::to_string(&MLSMessagePayload {
            text: None,
            ..MLSMessagePayload::text_with_embed("", img)
        })
        .unwrap();
        let parsed = classify_canonical_message_body(img_none_text.as_bytes()).unwrap();
        assert!(parsed.is_displayable);
        assert_eq!(parsed.display_body.as_deref(), Some("[Attachment]"));
        assert_eq!(parsed.canonical_json, img_none_text);

        // 4. Captionless audio embed -> displayable "🎤 Voice message"
        let audio = MLSEmbedData::audio(MLSAudioEmbed {
            blob_id: "blob-aud-1".into(),
            key: vec![3u8; 32],
            iv: vec![4u8; 12],
            sha256: "def".into(),
            content_type: "audio/ogg".into(),
            size: 4096,
            duration_ms: 3200,
            waveform: vec![0.1, 0.5, 0.9],
            transcript: None,
        })
        .unwrap();
        let audio_empty_text =
            serde_json::to_string(&MLSMessagePayload::text_with_embed("", audio)).unwrap();
        let parsed = classify_canonical_message_body(audio_empty_text.as_bytes()).unwrap();
        assert!(parsed.is_displayable);
        assert_eq!(parsed.display_body.as_deref(), Some("🎤 Voice message"));
        assert_eq!(parsed.canonical_json, audio_empty_text);

        // 5. Legacy plain non-JSON UTF-8 text is still wrapped in {"text": ...}
        let parsed = classify_canonical_message_body(b"plain legacy hello").unwrap();
        assert!(parsed.is_displayable);
        assert_eq!(parsed.display_body.as_deref(), Some("plain legacy hello"));
        assert_eq!(parsed.canonical_json, r#"{"text":"plain legacy hello"}"#);

        // 6. Legacy double-wrapped control row already stored in SQLite is classified safely
        let legacy_double_wrapped = serde_json::json!({ "text": reaction_json }).to_string();
        let parsed = classify_canonical_message_body(legacy_double_wrapped.as_bytes()).unwrap();
        assert!(!parsed.is_displayable);
        assert_eq!(parsed.display_body, None);
        assert_eq!(parsed.canonical_json, legacy_double_wrapped);

        let malformed = r#"{"messageType":"typing","text":"hidden"}"#;
        let wrapped = serde_json::json!({ "text": malformed }).to_string();
        let parsed = classify_canonical_message_body(wrapped.as_bytes()).unwrap();
        assert!(!parsed.is_displayable);
        assert_eq!(parsed.display_body, None);

        // A new typed text envelope is unambiguous even when its text resembles a control.
        let literal = serde_json::to_vec(&MLSMessagePayload::text(malformed)).unwrap();
        let parsed = classify_canonical_message_body(&literal).unwrap();
        assert!(parsed.is_displayable);
        assert_eq!(parsed.display_body.as_deref(), Some(malformed));

        for caption in ["", "   "] {
            let shared_post = serde_json::json!({
                "version": 1, "messageType": "text", "text": caption,
                "embed": {"type": "post", "data": {
                    "uri": "at://did:web:example.test/app.bsky.feed.post/3jzfcijpj2z2a",
                    "author_did": "did:web:example.test"
                }}
            });
            let parsed =
                classify_canonical_message_body(shared_post.to_string().as_bytes()).unwrap();
            assert!(parsed.is_displayable);
            assert_eq!(parsed.display_body.as_deref(), Some("[Attachment]"));
        }
    }
}
