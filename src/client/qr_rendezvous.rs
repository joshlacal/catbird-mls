//! P2 Hybrid Post-Quantum (`ML-KEM-768 + X25519`) Stateless QR Rendezvous & Post-OAuth
//! 1-Scan Partridge E2EE Handoff (`docs/specs/partridge-stateless-qr-rendezvous.md`).
//!
//! Runs strictly after standard AT Protocol OAuth 2.1 (PAR + PKCE + DPoP) sign-in without any
//! custom Authorization Server extension or OAuth token transfer. Supports both:
//! - **Untrusted stateless rendezvous relay** (`POST /rendezvous`, `GET/PUT/DELETE /rendezvous/:id`,
//!   1..=16,384 B opaque frames, 180 s hard TTL, monotonic strong ETag `"1"` → `"2"` → `"3"`), AND
//! - **Authenticated `OwnerMailbox` Space fallback** (any Spaces-capable PDS: carries the same
//!   3-stage hybrid-PQ Partridge handoff frames without an external HTTP relay).
//!
//! Security properties:
//! - Hybrid PQ KEM (`ML-KEM-768` FIPS 203 + `X25519` RFC 7748) prevents HNDL decryption (`I16`).
//! - QR commitment `k = SHA-256("ATPROTO-RENDEZVOUS-OFFER-V1" || offer_bytes)` stops an active
//!   MitM relay from substituting `offer_bytes` (`mlkem768_ek`, `x25519_pk`, `jkt_new`).
//! - 3-stage handshake (`seq = 1` offer → `seq = 2` `kem_accept` → `seq = 3` `handoff_bundle`)
//!   ensures the 2-digit transcript check code is derived and verified by the user AFTER the
//!   existing device scans the QR code and BEFORE any Partridge secret is released.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hkdf::Hkdf;
use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
#[cfg(any(not(target_arch = "wasm32"), test))]
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing};

use crate::error::MLSError;

/// Protocol version encoded in QR codes and handshake frames.
pub const RENDEZVOUS_PROTOCOL_VERSION: u8 = 1;
/// Suite identifier per draft spec §4.1.
pub const RENDEZVOUS_SUITE: &str = "mlkem768-x25519-hkdf-sha256-aes256gcm";
/// Maximum opaque relay frame size in bytes (16 KiB, draft spec §3.1).
pub const MAX_RENDEZVOUS_FRAME_BYTES: usize = 16 * 1024;
/// Exact ML-KEM-768 encapsulation key length in bytes.
pub const MLKEM768_EK_LEN: usize = 1184;
/// Exact ML-KEM-768 ciphertext length in bytes.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Exact X25519 key length in bytes.
pub const X25519_KEY_LEN: usize = 32;

const OFFER_DIGEST_DOMAIN: &[u8] = b"ATPROTO-RENDEZVOUS-OFFER-V1";
const TRANSCRIPT_DOMAIN: &[u8] = b"ATPROTO-RENDEZVOUS-TRANSCRIPT-V1";
const AEAD_KEY_INFO: &[u8] = b"ATPROTO-RENDEZVOUS-AEAD-KEY-V1";
const AEAD_NONCE_INFO: &[u8] = b"ATPROTO-RENDEZVOUS-AEAD-NONCE-V1";
const CHECK_CODE_INFO: &[u8] = b"ATPROTO-RENDEZVOUS-CHECK-CODE-V1";

/// Transport channel carrying the 3-stage handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "camelCase")]
pub enum QrRendezvousChannelKind {
    /// Optional untrusted stateless HTTP relay (`https://<relay>/rendezvous/<id>`).
    StatelessRelay,
    /// Universal baseline fallback over the user's authenticated `OwnerMailbox` Space.
    OwnerMailboxSpace,
}

/// Compact QR payload displayed by the New Device (draft spec §4.2 step 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct QrRendezvousQrPayload {
    pub v: u8,
    /// Relay channel URL (`https://.../rendezvous/<id>`) or `OwnerMailbox` rendezvous URI
    /// (`at:space/<did>/blue.catbird.partridge.mailbox/self#<session_id>`).
    pub r: String,
    /// Base64url-encoded 32-byte `offer_digest = SHA-256("ATPROTO-RENDEZVOUS-OFFER-V1" || offer_bytes)`.
    pub k: String,
}

impl QrRendezvousQrPayload {
    pub fn to_qr_json(&self) -> Result<String, MLSError> {
        serde_json::to_string(self)
            .map_err(|e| MLSError::Internal(format!("serialize QR payload: {e}")))
    }

    pub fn from_qr_json(raw: &str) -> Result<Self, MLSError> {
        let parsed: Self = serde_json::from_str(raw.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid QR rendezvous payload: {e}")))?;
        if parsed.v != RENDEZVOUS_PROTOCOL_VERSION {
            return Err(MLSError::invalid_input(format!(
                "unsupported QR rendezvous version {}",
                parsed.v
            )));
        }
        let digest_bytes = URL_SAFE_NO_PAD
            .decode(&parsed.k)
            .map_err(|_| MLSError::invalid_input("invalid QR rendezvous offer digest encoding"))?;
        if digest_bytes.len() != 32 {
            return Err(MLSError::invalid_input(
                "QR rendezvous offer digest must be 32 bytes",
            ));
        }
        let _ = classify_and_validate_channel_url(&parsed.r)?;
        Ok(parsed)
    }

    pub fn channel_kind(&self) -> Result<QrRendezvousChannelKind, MLSError> {
        classify_and_validate_channel_url(&self.r)
    }
}

/// Validate a rendezvous channel locator (public `https://` relay URL, test-only plaintext
/// loopback under `cfg(any(test, feature = "fixture-public-reads"))`, or
/// `at:space/<did>/blue.catbird.partridge.mailbox/self#...`).
pub fn classify_and_validate_channel_url(url: &str) -> Result<QrRendezvousChannelKind, MLSError> {
    if url.bytes().any(|b| b.is_ascii_control()) {
        return Err(MLSError::invalid_input("invalid rendezvous channel URL"));
    }
    let trimmed = url.trim();
    if trimmed.starts_with("at:space/") {
        if !trimmed.contains("/blue.catbird.partridge.mailbox/") {
            return Err(MLSError::invalid_input(
                "OwnerMailbox rendezvous URI must target blue.catbird.partridge.mailbox",
            ));
        }
        return Ok(QrRendezvousChannelKind::OwnerMailboxSpace);
    }
    if super::did_url::validated_public_endpoint(url).is_some() {
        return Ok(QrRendezvousChannelKind::StatelessRelay);
    }
    Err(MLSError::invalid_input("invalid rendezvous channel URL"))
}

/// Stage-1 Offer JSON posted by the New Device (`seq = 1`, draft spec §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrRendezvousOffer {
    pub v: u8,
    pub suite: String,
    pub mlkem768_ek: String,
    pub x25519_pk: String,
    pub jkt_new: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub nonce: String,
}

/// Stage-2 KEM Acceptance JSON written by the Existing Device (`seq = 2`, draft spec §4.3).
/// Carries zero secrets so the New Device can derive and display the 2-digit check code before
/// credentials are released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrRendezvousKemAccept {
    pub v: u8,
    pub stage: String,
    pub mlkem768_ct: String,
    pub x25519_epk: String,
}

/// Stage-3 Encrypted Handoff Frame written by the Existing Device (`seq = 3`, draft spec §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrRendezvousHandoffFrame {
    pub v: u8,
    pub stage: String,
    pub ciphertext: String,
}

/// Application-level Partridge E2EE handoff carried inside `RendezvousHandoffBundle.app_handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct PartridgeAppHandoff {
    /// Base64url-encoded 32-byte Partridge epoch root secret.
    pub partridge_epoch_root: String,
    /// Base64url-encoded 64-byte Ed25519 signature for `approveDevice` / sibling approval.
    pub sibling_approve_sig: String,
    /// JSON-serialized `blue.catbird.chat.defs#siblingLeafApproval` certificate enabling
    /// immediate dual-proof `add` leaf recovery into existing MLS conversations.
    pub sibling_leaf_cert_json: String,
}

/// Unified plaintext handoff bundle encrypted under the hybrid PQ session key (draft spec §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct RendezvousHandoffBundle {
    pub v: u8,
    pub did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_auth_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_handoff: Option<PartridgeAppHandoff>,
}

/// Derived hybrid PQ rendezvous session secrets (`Zeroize` on drop).
pub struct DerivedRendezvousSession {
    pub transcript_hash: [u8; 32],
    aead_key: Zeroizing<[u8; 32]>,
    aead_nonce: Zeroizing<[u8; 12]>,
    pub check_code: String,
}

impl DerivedRendezvousSession {
    fn derive(
        offer_digest: &[u8; 32],
        ct_pq: &[u8],
        epk_old: &[u8; 32],
        ss_pq: &[u8; 32],
        ss_x: &[u8; 32],
    ) -> Result<Self, MLSError> {
        // transcript_hash = SHA-256("ATPROTO-RENDEZVOUS-TRANSCRIPT-V1" || offer_digest || ct_pq || epk_old)
        let mut h = Sha256::new();
        h.update(TRANSCRIPT_DOMAIN);
        h.update(offer_digest);
        h.update(ct_pq);
        h.update(epk_old);
        let transcript_hash: [u8; 32] = h.finalize().into();

        // PRK = HKDF-Extract(salt = transcript_hash, IKM = ss_pq || ss_x)
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(ss_pq);
        ikm[32..].copy_from_slice(ss_x);
        let hkdf = Hkdf::<Sha256>::new(Some(&transcript_hash), &*ikm);

        let mut aead_key = Zeroizing::new([0u8; 32]);
        hkdf.expand(AEAD_KEY_INFO, aead_key.as_mut())
            .map_err(|_| MLSError::Cryptography("rendezvous HKDF aead_key".into()))?;
        let mut aead_nonce = Zeroizing::new([0u8; 12]);
        hkdf.expand(AEAD_NONCE_INFO, aead_nonce.as_mut())
            .map_err(|_| MLSError::Cryptography("rendezvous HKDF aead_nonce".into()))?;
        let mut check_bytes = [0u8; 4];
        hkdf.expand(CHECK_CODE_INFO, &mut check_bytes)
            .map_err(|_| MLSError::Cryptography("rendezvous HKDF check_code".into()))?;
        let check_code = format!("{:02}", u32::from_be_bytes(check_bytes) % 100);

        Ok(Self {
            transcript_hash,
            aead_key,
            aead_nonce,
            check_code,
        })
    }

    /// Seal a [`RendezvousHandoffBundle`] into a stage-3 JSON frame (`seq = 3`).
    pub fn seal_handoff_frame(
        &self,
        bundle: &RendezvousHandoffBundle,
    ) -> Result<Vec<u8>, MLSError> {
        if bundle.v != RENDEZVOUS_PROTOCOL_VERSION {
            return Err(MLSError::invalid_input("handoff bundle version must be 1"));
        }
        let plaintext = Zeroizing::new(serde_json::to_vec(bundle).map_err(|e| {
            MLSError::Internal(format!("serialize rendezvous handoff bundle: {e}"))
        })?);
        let cipher = Aes256Gcm::new_from_slice(&*self.aead_key)
            .map_err(|e| MLSError::Cryptography(format!("rendezvous AES-256-GCM init: {e}")))?;
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(*self.aead_nonce),
                Payload {
                    msg: &plaintext,
                    aad: &self.transcript_hash,
                },
            )
            .map_err(|e| MLSError::Cryptography(format!("rendezvous AES-256-GCM encrypt: {e}")))?;
        let frame = QrRendezvousHandoffFrame {
            v: RENDEZVOUS_PROTOCOL_VERSION,
            stage: "handoff_bundle".to_owned(),
            ciphertext: URL_SAFE_NO_PAD.encode(&ciphertext),
        };
        let encoded = serde_json::to_vec(&frame)
            .map_err(|e| MLSError::Internal(format!("serialize handoff frame: {e}")))?;
        if encoded.len() > MAX_RENDEZVOUS_FRAME_BYTES {
            return Err(MLSError::invalid_input(format!(
                "handoff frame ({}B) exceeds {}B relay limit",
                encoded.len(),
                MAX_RENDEZVOUS_FRAME_BYTES
            )));
        }
        Ok(encoded)
    }

    /// Open a stage-3 JSON frame (`seq = 3`) back into [`RendezvousHandoffBundle`].
    pub fn open_handoff_frame(
        &self,
        frame_bytes: &[u8],
    ) -> Result<RendezvousHandoffBundle, MLSError> {
        if frame_bytes.is_empty() || frame_bytes.len() > MAX_RENDEZVOUS_FRAME_BYTES {
            return Err(MLSError::Cryptography(
                "rendezvous handoff frame outside valid byte bounds".into(),
            ));
        }
        let frame: QrRendezvousHandoffFrame = serde_json::from_slice(frame_bytes)
            .map_err(|e| MLSError::Cryptography(format!("parse handoff frame: {e}")))?;
        if frame.v != RENDEZVOUS_PROTOCOL_VERSION || frame.stage != "handoff_bundle" {
            return Err(MLSError::Cryptography(
                "unexpected rendezvous handoff frame version or stage".into(),
            ));
        }
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&frame.ciphertext)
            .map_err(|_| MLSError::Cryptography("invalid handoff ciphertext base64url".into()))?;
        let cipher = Aes256Gcm::new_from_slice(&*self.aead_key)
            .map_err(|e| MLSError::Cryptography(format!("rendezvous AES-256-GCM init: {e}")))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(*self.aead_nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &self.transcript_hash,
                    },
                )
                .map_err(|_| {
                    MLSError::Cryptography("rendezvous handoff AEAD decryption failed".into())
                })?,
        );
        let bundle: RendezvousHandoffBundle = serde_json::from_slice(&plaintext)
            .map_err(|e| MLSError::Cryptography(format!("parse handoff bundle JSON: {e}")))?;
        if bundle.v != RENDEZVOUS_PROTOCOL_VERSION {
            return Err(MLSError::Cryptography(
                "unexpected handoff bundle version".into(),
            ));
        }
        Ok(bundle)
    }
}

/// Compute `offer_digest = SHA-256("ATPROTO-RENDEZVOUS-OFFER-V1" || offer_bytes)`.
pub fn compute_offer_digest(offer_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(OFFER_DIGEST_DOMAIN);
    h.update(offer_bytes);
    h.finalize().into()
}

/// New Device state for a single P2 QR rendezvous handshake (ephemeral keys zeroized on drop).
pub struct QrRendezvousInitiator {
    mlkem_dk_bytes: Zeroizing<Vec<u8>>,
    x25519_sk_bytes: Zeroizing<[u8; 32]>,
    pub offer_bytes: Vec<u8>,
    pub offer_digest: [u8; 32],
    session: Option<DerivedRendezvousSession>,
}

impl QrRendezvousInitiator {
    /// Generate fresh ephemeral `ML-KEM-768` + `X25519` keypairs and build the Stage-1 offer frame.
    pub fn start(
        jkt_new: &str,
        client_id: Option<&str>,
        device_label: Option<&str>,
    ) -> Result<Self, MLSError> {
        let jkt_decoded = URL_SAFE_NO_PAD
            .decode(jkt_new.trim())
            .map_err(|_| MLSError::invalid_input("jkt_new must be valid base64url"))?;
        if jkt_decoded.len() != 32 {
            return Err(MLSError::invalid_input(
                "jkt_new must decode to a 32-byte RFC 7638 SHA-256 thumbprint",
            ));
        }
        if let Some(label) = device_label {
            if label.len() > 128 {
                return Err(MLSError::invalid_input(
                    "device_label must not exceed 128 UTF-8 bytes",
                ));
            }
        }
        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        getrandom::fill(mlkem_seed.as_mut())
            .map_err(|e| MLSError::Cryptography(format!("OS CSPRNG: {e}")))?;
        let mut x25519_seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(x25519_seed.as_mut())
            .map_err(|e| MLSError::Cryptography(format!("OS CSPRNG: {e}")))?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| MLSError::Cryptography(format!("OS CSPRNG: {e}")))?;

        let (mlkem_sk, mlkem_pk) =
            libcrux_kem::key_gen_derand(Algorithm::MlKem768, &*mlkem_seed)
                .map_err(|e| MLSError::Cryptography(format!("ML-KEM-768 keygen: {e:?}")))?;
        let (x_sk, x_pk) = libcrux_kem::key_gen_derand(Algorithm::X25519, &*x25519_seed)
            .map_err(|e| MLSError::Cryptography(format!("X25519 keygen: {e:?}")))?;

        let ek_bytes = mlkem_pk.encode();
        let xpk_bytes = x_pk.encode();
        if ek_bytes.len() != MLKEM768_EK_LEN || xpk_bytes.len() != X25519_KEY_LEN {
            return Err(MLSError::Cryptography(
                "unexpected ephemeral KEM key lengths".into(),
            ));
        }

        let offer = QrRendezvousOffer {
            v: RENDEZVOUS_PROTOCOL_VERSION,
            suite: RENDEZVOUS_SUITE.to_owned(),
            mlkem768_ek: URL_SAFE_NO_PAD.encode(&ek_bytes),
            x25519_pk: URL_SAFE_NO_PAD.encode(&xpk_bytes),
            jkt_new: jkt_new.trim().to_owned(),
            client_id: client_id.map(str::to_owned),
            device_label: device_label.map(str::to_owned),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
        };
        let offer_bytes = serde_json::to_vec(&offer)
            .map_err(|e| MLSError::Internal(format!("serialize rendezvous offer: {e}")))?;
        if offer_bytes.len() > MAX_RENDEZVOUS_FRAME_BYTES {
            return Err(MLSError::invalid_input(
                "rendezvous offer exceeds 16 KiB relay frame limit",
            ));
        }
        let offer_digest = compute_offer_digest(&offer_bytes);

        let x_sk_arr: [u8; 32] = x_sk
            .encode()
            .try_into()
            .map_err(|_| MLSError::Cryptography("unexpected X25519 sk length".into()))?;
        Ok(Self {
            mlkem_dk_bytes: Zeroizing::new(mlkem_sk.encode()),
            x25519_sk_bytes: Zeroizing::new(x_sk_arr),
            offer_bytes,
            offer_digest,
            session: None,
        })
    }

    /// Build the compact QR code payload once `channel_url` is obtained from the relay or Space.
    pub fn qr_payload(&self, channel_url: &str) -> Result<QrRendezvousQrPayload, MLSError> {
        let _ = classify_and_validate_channel_url(channel_url)?;
        Ok(QrRendezvousQrPayload {
            v: RENDEZVOUS_PROTOCOL_VERSION,
            r: channel_url.to_owned(),
            k: URL_SAFE_NO_PAD.encode(self.offer_digest),
        })
    }

    /// Process Stage-2 `kem_accept` frame (`seq = 2`), decapsulate `ML-KEM-768 + X25519`,
    /// and return the 2-digit transcript check code to display on the New Device.
    pub fn accept_kem_reply(&mut self, kem_accept_bytes: &[u8]) -> Result<String, MLSError> {
        if kem_accept_bytes.is_empty() || kem_accept_bytes.len() > MAX_RENDEZVOUS_FRAME_BYTES {
            return Err(MLSError::Cryptography(
                "kem_accept frame outside valid byte bounds".into(),
            ));
        }
        let msg: QrRendezvousKemAccept = serde_json::from_slice(kem_accept_bytes)
            .map_err(|e| MLSError::Cryptography(format!("parse kem_accept: {e}")))?;
        if msg.v != RENDEZVOUS_PROTOCOL_VERSION || msg.stage != "kem_accept" {
            return Err(MLSError::Cryptography(
                "unexpected kem_accept version or stage".into(),
            ));
        }
        let ct_pq_bytes = URL_SAFE_NO_PAD
            .decode(&msg.mlkem768_ct)
            .map_err(|_| MLSError::Cryptography("invalid mlkem768_ct base64url".into()))?;
        if ct_pq_bytes.len() != MLKEM768_CT_LEN {
            return Err(MLSError::Cryptography(
                "mlkem768_ct must be 1,088 bytes".into(),
            ));
        }
        let epk_vec = URL_SAFE_NO_PAD
            .decode(&msg.x25519_epk)
            .map_err(|_| MLSError::Cryptography("invalid x25519_epk base64url".into()))?;
        let epk_old: [u8; 32] = epk_vec
            .try_into()
            .map_err(|_| MLSError::Cryptography("x25519_epk must be 32 bytes".into()))?;

        let mlkem_dk = PrivateKey::decode(Algorithm::MlKem768, &self.mlkem_dk_bytes)
            .map_err(|e| MLSError::Cryptography(format!("decode ML-KEM-768 dk: {e:?}")))?;
        let mlkem_ct = Ct::decode(Algorithm::MlKem768, &ct_pq_bytes)
            .map_err(|e| MLSError::Cryptography(format!("decode ML-KEM-768 ct: {e:?}")))?;
        let ss_pq_vec = Zeroizing::new(
            mlkem_ct
                .decapsulate(&mlkem_dk)
                .map_err(|e| MLSError::Cryptography(format!("ML-KEM-768 decaps: {e:?}")))?
                .encode(),
        );
        let ss_pq = Zeroizing::new(
            <[u8; 32]>::try_from(ss_pq_vec.as_slice())
                .map_err(|_| MLSError::Cryptography("unexpected ML-KEM-768 ss len".into()))?,
        );

        let x_sk = PrivateKey::decode(Algorithm::X25519, &*self.x25519_sk_bytes)
            .map_err(|e| MLSError::Cryptography(format!("decode X25519 sk: {e:?}")))?;
        let x_ct = Ct::decode(Algorithm::X25519, &epk_old)
            .map_err(|e| MLSError::Cryptography(format!("decode X25519 epk: {e:?}")))?;
        let ss_x_vec = Zeroizing::new(
            x_ct.decapsulate(&x_sk)
                .map_err(|e| match e {
                    libcrux_kem::Error::EcDhError(_) => {
                        MLSError::Cryptography("non-contributory X25519 shared secret".into())
                    }
                    other => MLSError::Cryptography(format!("X25519 decaps: {other:?}")),
                })?
                .encode(),
        );
        let ss_x = Zeroizing::new(
            <[u8; 32]>::try_from(ss_x_vec.as_slice())
                .map_err(|_| MLSError::Cryptography("unexpected X25519 ss len".into()))?,
        );
        if bool::from(ss_x.ct_eq(&[0u8; 32])) {
            return Err(MLSError::Cryptography(
                "non-contributory X25519 shared secret".into(),
            ));
        }

        let derived = DerivedRendezvousSession::derive(
            &self.offer_digest,
            &ct_pq_bytes,
            &epk_old,
            &ss_pq,
            &ss_x,
        )?;
        let code = derived.check_code.clone();
        self.session = Some(derived);
        // Zeroize private KEM keys immediately after deriving the session key.
        self.mlkem_dk_bytes.zeroize();
        self.x25519_sk_bytes.zeroize();
        Ok(code)
    }

    /// Decrypt Stage-3 `handoff_bundle` frame (`seq = 3`) and consume/zeroize the session
    /// only once the frame is verified and decrypted.
    pub fn finish_handoff(
        &mut self,
        handoff_frame_bytes: &[u8],
    ) -> Result<RendezvousHandoffBundle, MLSError> {
        let session = self.session.as_ref().ok_or_else(|| {
            MLSError::InvalidState("accept_kem_reply must succeed before finish_handoff".into())
        })?;
        let bundle = session.open_handoff_frame(handoff_frame_bytes)?;
        self.session = None;
        Ok(bundle)
    }
}

/// Existing Device state after scanning the QR code and encapsulating against `offer_bytes`.
pub struct QrRendezvousResponder {
    pub offer: QrRendezvousOffer,
    pub kem_accept_bytes: Vec<u8>,
    session: Option<DerivedRendezvousSession>,
}

impl QrRendezvousResponder {
    /// Verify `offer_bytes` against QR commitment `qr.k` in constant time, perform hybrid
    /// `ML-KEM-768 + X25519` encapsulation, and produce the Stage-2 `kem_accept` frame + 2-digit
    /// check code.
    pub fn accept_offer(qr: &QrRendezvousQrPayload, offer_bytes: &[u8]) -> Result<Self, MLSError> {
        if offer_bytes.is_empty() || offer_bytes.len() > MAX_RENDEZVOUS_FRAME_BYTES {
            return Err(MLSError::Cryptography(
                "rendezvous offer outside valid byte bounds".into(),
            ));
        }
        let expected_digest = URL_SAFE_NO_PAD
            .decode(&qr.k)
            .map_err(|_| MLSError::invalid_input("invalid QR offer digest base64url"))?;
        if expected_digest.len() != 32 {
            return Err(MLSError::invalid_input("QR offer digest must be 32 bytes"));
        }
        let actual_digest = compute_offer_digest(offer_bytes);
        if !bool::from(actual_digest.as_slice().ct_eq(expected_digest.as_slice())) {
            return Err(MLSError::Cryptography(
                "rendezvous offer digest mismatch (possible relay tampering)".into(),
            ));
        }
        let offer: QrRendezvousOffer = serde_json::from_slice(offer_bytes)
            .map_err(|e| MLSError::Cryptography(format!("parse rendezvous offer: {e}")))?;
        if offer.v != RENDEZVOUS_PROTOCOL_VERSION || offer.suite != RENDEZVOUS_SUITE {
            return Err(MLSError::Cryptography(
                "unsupported rendezvous offer version or suite".into(),
            ));
        }
        let jkt_decoded = URL_SAFE_NO_PAD
            .decode(&offer.jkt_new)
            .map_err(|_| MLSError::Cryptography("invalid jkt_new base64url".into()))?;
        if jkt_decoded.len() != 32 {
            return Err(MLSError::Cryptography("jkt_new must be 32 bytes".into()));
        }
        let ek_bytes = URL_SAFE_NO_PAD
            .decode(&offer.mlkem768_ek)
            .map_err(|_| MLSError::Cryptography("invalid mlkem768_ek base64url".into()))?;
        if ek_bytes.len() != MLKEM768_EK_LEN {
            return Err(MLSError::Cryptography(
                "mlkem768_ek must be 1,184 bytes".into(),
            ));
        }
        let xpk_bytes = URL_SAFE_NO_PAD
            .decode(&offer.x25519_pk)
            .map_err(|_| MLSError::Cryptography("invalid x25519_pk base64url".into()))?;
        if xpk_bytes.len() != X25519_KEY_LEN {
            return Err(MLSError::Cryptography("x25519_pk must be 32 bytes".into()));
        }

        let mut pq_seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(pq_seed.as_mut())
            .map_err(|e| MLSError::Cryptography(format!("OS CSPRNG: {e}")))?;
        let mut x_seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(x_seed.as_mut())
            .map_err(|e| MLSError::Cryptography(format!("OS CSPRNG: {e}")))?;

        let mlkem_pk = PublicKey::decode(Algorithm::MlKem768, &ek_bytes)
            .map_err(|e| MLSError::Cryptography(format!("invalid ML-KEM-768 ek: {e:?}")))?;
        let (ss_pq_raw, ct_pq_raw) = mlkem_pk
            .encapsulate_derand(&*pq_seed)
            .map_err(|e| MLSError::Cryptography(format!("ML-KEM-768 encaps: {e:?}")))?;
        let ct_pq_bytes = ct_pq_raw.encode();
        let ss_pq_vec = Zeroizing::new(ss_pq_raw.encode());
        let ss_pq = Zeroizing::new(
            <[u8; 32]>::try_from(ss_pq_vec.as_slice())
                .map_err(|_| MLSError::Cryptography("unexpected ML-KEM-768 ss len".into()))?,
        );

        let x_pk = PublicKey::decode(Algorithm::X25519, &xpk_bytes)
            .map_err(|e| MLSError::Cryptography(format!("invalid X25519 pk: {e:?}")))?;
        let (ss_x_raw, epk_old_raw) = x_pk.encapsulate_derand(&*x_seed).map_err(|e| match e {
            libcrux_kem::Error::EcDhError(_) => {
                MLSError::Cryptography("non-contributory X25519 shared secret".into())
            }
            other => MLSError::Cryptography(format!("X25519 encaps: {other:?}")),
        })?;
        let epk_old: [u8; 32] = epk_old_raw
            .encode()
            .try_into()
            .map_err(|_| MLSError::Cryptography("unexpected X25519 epk len".into()))?;
        let ss_x_vec = Zeroizing::new(ss_x_raw.encode());
        let ss_x = Zeroizing::new(
            <[u8; 32]>::try_from(ss_x_vec.as_slice())
                .map_err(|_| MLSError::Cryptography("unexpected X25519 ss len".into()))?,
        );
        if bool::from(ss_x.ct_eq(&[0u8; 32])) {
            return Err(MLSError::Cryptography(
                "non-contributory X25519 shared secret".into(),
            ));
        }

        let session = DerivedRendezvousSession::derive(
            &actual_digest,
            &ct_pq_bytes,
            &epk_old,
            &ss_pq,
            &ss_x,
        )?;
        let kem_accept = QrRendezvousKemAccept {
            v: RENDEZVOUS_PROTOCOL_VERSION,
            stage: "kem_accept".to_owned(),
            mlkem768_ct: URL_SAFE_NO_PAD.encode(&ct_pq_bytes),
            x25519_epk: URL_SAFE_NO_PAD.encode(epk_old),
        };
        let kem_accept_bytes = serde_json::to_vec(&kem_accept)
            .map_err(|e| MLSError::Internal(format!("serialize kem_accept: {e}")))?;

        Ok(Self {
            offer,
            kem_accept_bytes,
            session: Some(session),
        })
    }

    /// 2-digit transcript check code that MUST be confirmed against the New Device after OS
    /// biometric authentication before calling [`Self::seal_confirmed_handoff`].
    /// Returns an empty string once the session has been consumed.
    pub fn check_code(&self) -> &str {
        self.session
            .as_ref()
            .map(|s| s.check_code.as_str())
            .unwrap_or("")
    }

    /// Returns `true` if the responder session has already been consumed (either after a
    /// successful handoff seal or after a check-code mismatch).
    pub fn is_consumed(&self) -> bool {
        self.session.is_none()
    }

    /// Verify user-entered 2-digit `entered_check_code` in constant time and seal the unified
    /// encrypted handoff bundle (`seq = 3`).
    ///
    /// Validates inputs (supported bundle version and 2-ASCII-digit check-code format) before
    /// consuming the session. Preserves the single-attempt check-code budget: a mismatched
    /// 2-digit code immediately consumes and zeroizes `self.session`. Likewise, a successful
    /// seal immediately consumes and zeroizes `self.session` so the single derived AES-256-GCM
    /// nonce is never reused.
    pub fn seal_confirmed_handoff(
        &mut self,
        entered_check_code: &str,
        bundle: &RendezvousHandoffBundle,
    ) -> Result<Vec<u8>, MLSError> {
        let Some(session) = self.session.as_ref() else {
            return Err(MLSError::InvalidState(
                "QR rendezvous responder already consumed".into(),
            ));
        };
        if bundle.v != RENDEZVOUS_PROTOCOL_VERSION {
            return Err(MLSError::invalid_input("handoff bundle version must be 1"));
        }
        let entered = entered_check_code.trim();
        if entered.len() != 2 || !entered.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MLSError::invalid_input(
                "2-digit rendezvous check code must be 2 ASCII digits",
            ));
        }
        let expected = session.check_code.as_str();
        if !bool::from(entered.as_bytes().ct_eq(expected.as_bytes())) {
            self.session = None;
            return Err(MLSError::insufficient_permissions(
                "2-digit rendezvous check code mismatch",
            ));
        }
        let frame = session.seal_handoff_frame(bundle)?;
        self.session = None;
        Ok(frame)
    }
}

/// Relay creation metadata returned by `POST /rendezvous` (`201 Created`, draft spec §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct RendezvousChannelCreated {
    pub id: String,
    pub url: String,
    pub expires_in: u64,
    pub etag: String,
}

/// Poll outcome from `GET /rendezvous/:id` (draft spec §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RendezvousPollResult {
    NotModified {
        etag: String,
        expires_in: Option<u64>,
    },
    Payload {
        etag: String,
        expires_in: Option<u64>,
        body: Vec<u8>,
    },
    ExpiredOrNotFound,
}

/// Stateless relay HTTP client routed over the anonymous SSRF-checked public HTTP client
/// (`POST /rendezvous`, `GET/PUT/DELETE /rendezvous/:id`, zero auth, zero DIDs).
#[cfg(not(target_arch = "wasm32"))]
pub mod relay_http {
    use std::time::Duration;

    use super::*;
    use crate::client::traits::{PlatformHttpHeader, PlatformHttpRequest, PlatformTransport};

    const RELAY_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

    fn validated_relay_url(raw: &str, err_msg: &'static str) -> Result<String, MLSError> {
        crate::client::did_url::validated_public_endpoint(raw)
            .ok_or_else(|| MLSError::invalid_input(err_msg))
    }

    fn verify_created_channel_url(relay_base_url: &str, created_url: &str) -> Result<(), MLSError> {
        let normalized_created = crate::client::did_url::validated_public_endpoint(created_url)
            .ok_or_else(|| {
                MLSError::invalid_input("relay returned invalid rendezvous channel URL")
            })?;
        let base_parsed = url::Url::parse(relay_base_url)
            .map_err(|_| MLSError::invalid_input("invalid relay_base_url"))?;
        let created_parsed = url::Url::parse(&normalized_created).map_err(|_| {
            MLSError::invalid_input("relay returned invalid rendezvous channel URL")
        })?;
        let same_origin = base_parsed.scheme() == created_parsed.scheme()
            && base_parsed.host_str() == created_parsed.host_str()
            && base_parsed.port_or_known_default() == created_parsed.port_or_known_default();
        let path = created_parsed.path();
        let valid_path = path.starts_with("/rendezvous/") && path.len() > "/rendezvous/".len();
        if !same_origin || !valid_path {
            return Err(MLSError::invalid_input(
                "relay returned mismatched rendezvous channel URL",
            ));
        }
        Ok(())
    }

    /// `POST <relay_origin>/rendezvous` with opaque `offer_bytes` (`seq = 1`).
    pub fn post_rendezvous_offer(
        transport: &dyn PlatformTransport,
        relay_base_url: &str,
        offer_bytes: &[u8],
    ) -> Result<RendezvousChannelCreated, MLSError> {
        let base = validated_relay_url(
            relay_base_url,
            "relay_base_url must be an HTTPS stateless relay URL",
        )?;
        if offer_bytes.is_empty() || offer_bytes.len() > MAX_RENDEZVOUS_FRAME_BYTES {
            return Err(MLSError::invalid_input(
                "offer_bytes must be 1..=16384 bytes",
            ));
        }
        let resp = transport.request_public(
            PlatformHttpRequest {
                method: "POST".to_owned(),
                url: format!("{base}/rendezvous"),
                headers: vec![
                    PlatformHttpHeader {
                        name: "Content-Type".to_owned(),
                        value: "application/octet-stream".to_owned(),
                    },
                    PlatformHttpHeader {
                        name: "Accept".to_owned(),
                        value: "application/json".to_owned(),
                    },
                ],
                body: Some(offer_bytes.to_vec()),
            },
            MAX_RENDEZVOUS_FRAME_BYTES,
            RELAY_HTTP_TIMEOUT,
        )?;
        if resp.status != 201 && resp.status != 200 {
            return Err(MLSError::Internal(format!(
                "POST /rendezvous failed with HTTP {}",
                resp.status
            )));
        }
        let created: RendezvousChannelCreated = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse POST /rendezvous response: {e}")))?;
        verify_created_channel_url(&base, &created.url)?;
        Ok(created)
    }

    /// `GET <channel_url>` with optional `If-None-Match`.
    pub fn get_rendezvous_frame(
        transport: &dyn PlatformTransport,
        channel_url: &str,
        if_none_match: Option<&str>,
    ) -> Result<RendezvousPollResult, MLSError> {
        let normalized_url =
            validated_relay_url(channel_url, "channel_url must be a stateless relay URL")?;
        let mut headers = Vec::new();
        if let Some(etag) = if_none_match {
            headers.push(PlatformHttpHeader {
                name: "If-None-Match".to_owned(),
                value: etag.to_owned(),
            });
        }
        let resp = transport.request_public(
            PlatformHttpRequest {
                method: "GET".to_owned(),
                url: normalized_url,
                headers,
                body: None,
            },
            MAX_RENDEZVOUS_FRAME_BYTES,
            RELAY_HTTP_TIMEOUT,
        )?;
        let etag = resp.header("etag").unwrap_or("").to_owned();
        let expires_in = resp
            .header("x-rendezvous-expires-in")
            .and_then(|v| v.parse::<u64>().ok());
        match resp.status {
            304 => Ok(RendezvousPollResult::NotModified { etag, expires_in }),
            404 => Ok(RendezvousPollResult::ExpiredOrNotFound),
            200 => {
                if resp.body.is_empty() || resp.body.len() > MAX_RENDEZVOUS_FRAME_BYTES {
                    return Err(MLSError::Cryptography(
                        "GET /rendezvous frame outside valid byte bounds".into(),
                    ));
                }
                Ok(RendezvousPollResult::Payload {
                    etag,
                    expires_in,
                    body: resp.body,
                })
            }
            other => Err(MLSError::Internal(format!(
                "GET /rendezvous failed with HTTP {other}"
            ))),
        }
    }

    /// `PUT <channel_url>` advancing `seq = 1 → 2` or `2 → 3` with `If-Match`.
    pub fn put_rendezvous_frame(
        transport: &dyn PlatformTransport,
        channel_url: &str,
        expected_etag: &str,
        body: &[u8],
    ) -> Result<String, MLSError> {
        let normalized_url =
            validated_relay_url(channel_url, "channel_url must be a stateless relay URL")?;
        if body.is_empty() || body.len() > MAX_RENDEZVOUS_FRAME_BYTES {
            return Err(MLSError::invalid_input(
                "rendezvous frame must be 1..=16384 bytes",
            ));
        }
        let resp = transport.request_public(
            PlatformHttpRequest {
                method: "PUT".to_owned(),
                url: normalized_url,
                headers: vec![
                    PlatformHttpHeader {
                        name: "Content-Type".to_owned(),
                        value: "application/octet-stream".to_owned(),
                    },
                    PlatformHttpHeader {
                        name: "If-Match".to_owned(),
                        value: expected_etag.to_owned(),
                    },
                ],
                body: Some(body.to_vec()),
            },
            MAX_RENDEZVOUS_FRAME_BYTES,
            RELAY_HTTP_TIMEOUT,
        )?;
        if resp.status != 200 {
            return Err(MLSError::Internal(format!(
                "PUT /rendezvous failed with HTTP {}",
                resp.status
            )));
        }
        if let Some(hdr_etag) = resp.header("etag") {
            return Ok(hdr_etag.to_owned());
        }
        let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
        Ok(parsed["etag"].as_str().unwrap_or("").to_owned())
    }

    /// `DELETE <channel_url>` to zeroize and destroy the channel immediately.
    pub fn delete_rendezvous_channel(
        transport: &dyn PlatformTransport,
        channel_url: &str,
    ) -> Result<(), MLSError> {
        let normalized_url =
            validated_relay_url(channel_url, "channel_url must be a stateless relay URL")?;
        let _ = transport.request_public(
            PlatformHttpRequest {
                method: "DELETE".to_owned(),
                url: normalized_url,
                headers: Vec::new(),
                body: None,
            },
            MAX_RENDEZVOUS_FRAME_BYTES,
            RELAY_HTTP_TIMEOUT,
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_pq_qr_rendezvous_full_3_stage_roundtrip_and_mitm_rejection() {
        let jkt_new = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        let mut new_dev = QrRendezvousInitiator::start(
            &jkt_new,
            Some("https://catbird.blue/oauth/client-metadata.json"),
            Some("MacBook Pro"),
        )
        .unwrap();

        let channel_url =
            "https://chat.catbird.blue/rendezvous/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let qr = new_dev.qr_payload(channel_url).unwrap();
        let qr_json = qr.to_qr_json().unwrap();
        let scanned_qr = QrRendezvousQrPayload::from_qr_json(&qr_json).unwrap();
        assert_eq!(scanned_qr, qr);
        assert_eq!(
            scanned_qr.channel_kind().unwrap(),
            QrRendezvousChannelKind::StatelessRelay
        );

        // Tampered offer bytes must be rejected by QR commitment check `k`.
        let mut tampered_offer = new_dev.offer_bytes.clone();
        tampered_offer[0] ^= 0x01;
        assert!(QrRendezvousResponder::accept_offer(&scanned_qr, &tampered_offer).is_err());

        // Existing device accepts verified offer -> Stage 2 `kem_accept` + 2-digit check code.
        let mut responder =
            QrRendezvousResponder::accept_offer(&scanned_qr, &new_dev.offer_bytes).unwrap();
        let old_check_code = responder.check_code().to_owned();
        assert_eq!(old_check_code.len(), 2);
        assert!(old_check_code.bytes().all(|b| b.is_ascii_digit()));

        // New device processes Stage 2 `kem_accept` and derives the exact same 2-digit check code.
        let new_check_code = new_dev
            .accept_kem_reply(&responder.kem_accept_bytes)
            .unwrap();
        assert_eq!(new_check_code, old_check_code);

        let bundle = RendezvousHandoffBundle {
            v: 1,
            did: "did:plc:alice".to_owned(),
            issuer: Some("https://swan.example".to_owned()),
            token_endpoint: Some("https://swan.example/oauth/token".to_owned()),
            delegated_auth_code: Some("single-use-60s-delegated-code".to_owned()),
            scope: Some("atproto".to_owned()),
            app_handoff: Some(PartridgeAppHandoff {
                partridge_epoch_root: URL_SAFE_NO_PAD.encode([0xAAu8; 32]),
                sibling_approve_sig: URL_SAFE_NO_PAD.encode([0xBBu8; 64]),
                sibling_leaf_cert_json: r#"{"$type":"blue.catbird.chat.defs#siblingLeafApproval"}"#
                    .to_owned(),
            }),
        };

        // Wrong 2-digit check code MUST fail and never emit encrypted handoff secrets.
        let wrong_code = format!("{:02}", (old_check_code.parse::<u32>().unwrap() + 1) % 100);
        let mut responder_for_wrong =
            QrRendezvousResponder::accept_offer(&scanned_qr, &new_dev.offer_bytes).unwrap();
        let wrong_code2 = format!(
            "{:02}",
            (responder_for_wrong.check_code().parse::<u32>().unwrap() + 1) % 100
        );
        assert!(responder_for_wrong
            .seal_confirmed_handoff(&wrong_code2, &bundle)
            .is_err());
        let _ = wrong_code;

        // Correct 2-digit check code seals Stage 3 handoff bundle; New Device opens it cleanly.
        let handoff_frame = responder
            .seal_confirmed_handoff(&old_check_code, &bundle)
            .unwrap();
        assert!(handoff_frame.len() <= MAX_RENDEZVOUS_FRAME_BYTES);
        let recovered = new_dev.finish_handoff(&handoff_frame).unwrap();
        assert_eq!(recovered, bundle);
    }

    fn sample_handoff_bundle() -> RendezvousHandoffBundle {
        RendezvousHandoffBundle {
            v: 1,
            did: "did:plc:alice".to_owned(),
            issuer: Some("https://swan.example".to_owned()),
            token_endpoint: Some("https://swan.example/oauth/token".to_owned()),
            delegated_auth_code: Some("single-use-60s-delegated-code".to_owned()),
            scope: Some("atproto".to_owned()),
            app_handoff: Some(PartridgeAppHandoff {
                partridge_epoch_root: URL_SAFE_NO_PAD.encode([0xAAu8; 32]),
                sibling_approve_sig: URL_SAFE_NO_PAD.encode([0xBBu8; 64]),
                sibling_leaf_cert_json: r#"{"$type":"blue.catbird.chat.defs#siblingLeafApproval"}"#
                    .to_owned(),
            }),
        }
    }

    #[test]
    fn responder_validates_inputs_before_consuming_and_consumes_on_success() {
        let jkt_new = URL_SAFE_NO_PAD.encode([0x51u8; 32]);
        let mut initiator = QrRendezvousInitiator::start(&jkt_new, None, Some("iPad")).unwrap();
        let channel_url =
            "https://chat.catbird.blue/rendezvous/CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
        let qr = initiator.qr_payload(channel_url).unwrap();

        let mut responder =
            QrRendezvousResponder::accept_offer(&qr, &initiator.offer_bytes).unwrap();
        let expected_code = responder.check_code().to_owned();
        let initiator_code = initiator
            .accept_kem_reply(&responder.kem_accept_bytes)
            .unwrap();
        assert_eq!(initiator_code, expected_code);

        let bundle = sample_handoff_bundle();

        // Malformed check-code inputs fail with InvalidInput without consuming the session.
        for bad_input in ["", "1", "123", "ab", "1a"] {
            let err = responder
                .seal_confirmed_handoff(bad_input, &bundle)
                .unwrap_err();
            assert!(
                matches!(err, MLSError::InvalidInput { .. }),
                "expected InvalidInput on malformed check code {bad_input:?}, got {err:?}"
            );
            assert!(!responder.is_consumed());
            assert_eq!(responder.check_code(), expected_code);
        }

        // Unsupported bundle version fails with InvalidInput without consuming the session.
        let mut bad_bundle = bundle.clone();
        bad_bundle.v = 99;
        let version_err = responder
            .seal_confirmed_handoff(&expected_code, &bad_bundle)
            .unwrap_err();
        assert!(
            matches!(version_err, MLSError::InvalidInput { .. }),
            "expected InvalidInput on unsupported bundle version, got {version_err:?}"
        );
        assert!(!responder.is_consumed());
        assert_eq!(responder.check_code(), expected_code);

        // Entering the right check code with a valid bundle succeeds and consumes the session.
        let handoff_frame = responder
            .seal_confirmed_handoff(&expected_code, &bundle)
            .unwrap();
        assert!(responder.is_consumed());
        assert_eq!(responder.check_code(), "");

        // Reusing the responder after successful seal must fail with InvalidState (no nonce reuse).
        let reuse_err = responder
            .seal_confirmed_handoff(&expected_code, &bundle)
            .unwrap_err();
        assert!(
            matches!(reuse_err, MLSError::InvalidState(_)),
            "expected InvalidState after responder consumption, got {reuse_err:?}"
        );

        // Initiator recovers the bundle cleanly and consumes its session.
        let recovered = initiator.finish_handoff(&handoff_frame).unwrap();
        assert_eq!(recovered, bundle);
        let init_reuse_err = initiator.finish_handoff(&handoff_frame).unwrap_err();
        assert!(
            matches!(init_reuse_err, MLSError::InvalidState(_)),
            "expected InvalidState after initiator consumption, got {init_reuse_err:?}"
        );
    }

    #[test]
    fn responder_consumes_session_on_check_code_mismatch() {
        let jkt_new = URL_SAFE_NO_PAD.encode([0x52u8; 32]);
        let initiator = QrRendezvousInitiator::start(&jkt_new, None, None).unwrap();
        let channel_url =
            "https://chat.catbird.blue/rendezvous/DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
        let qr = initiator.qr_payload(channel_url).unwrap();

        let mut responder =
            QrRendezvousResponder::accept_offer(&qr, &initiator.offer_bytes).unwrap();
        let expected_code = responder.check_code().to_owned();
        let wrong_code = format!("{:02}", (expected_code.parse::<u32>().unwrap() + 7) % 100);
        let bundle = sample_handoff_bundle();

        // A single 2-digit check-code mismatch immediately consumes the session (1-attempt budget).
        let err = responder
            .seal_confirmed_handoff(&wrong_code, &bundle)
            .unwrap_err();
        assert!(
            matches!(err, MLSError::InsufficientPermissions { .. }),
            "expected InsufficientPermissions on check-code mismatch, got {err:?}"
        );
        assert!(responder.is_consumed());
        assert_eq!(responder.check_code(), "");

        // Subsequent call even with the correct code must fail with InvalidState.
        let retry_err = responder
            .seal_confirmed_handoff(&expected_code, &bundle)
            .unwrap_err();
        assert!(
            matches!(retry_err, MLSError::InvalidState(_)),
            "expected InvalidState after check-code mismatch consumption, got {retry_err:?}"
        );
    }

    #[test]
    fn initiator_retries_after_malformed_handoff_frame_and_consumes_on_success() {
        let jkt_new = URL_SAFE_NO_PAD.encode([0x53u8; 32]);
        let mut initiator = QrRendezvousInitiator::start(&jkt_new, None, None).unwrap();
        let channel_url =
            "https://chat.catbird.blue/rendezvous/EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE";
        let qr = initiator.qr_payload(channel_url).unwrap();

        let mut responder =
            QrRendezvousResponder::accept_offer(&qr, &initiator.offer_bytes).unwrap();
        let expected_code = responder.check_code().to_owned();
        let initiator_code = initiator
            .accept_kem_reply(&responder.kem_accept_bytes)
            .unwrap();
        assert_eq!(initiator_code, expected_code);

        let bundle = sample_handoff_bundle();
        let valid_frame = responder
            .seal_confirmed_handoff(&expected_code, &bundle)
            .unwrap();

        // Malformed JSON and tampered ciphertext must fail without consuming initiator session.
        let bad_json_err = initiator.finish_handoff(b"not-json").unwrap_err();
        assert!(
            matches!(bad_json_err, MLSError::Cryptography(_)),
            "expected Cryptography error on malformed frame, got {bad_json_err:?}"
        );

        let mut tampered_frame = valid_frame.clone();
        let mid = tampered_frame.len() / 2;
        tampered_frame[mid] ^= 0xFF;
        let tampered_err = initiator.finish_handoff(&tampered_frame).unwrap_err();
        assert!(
            matches!(tampered_err, MLSError::Cryptography(_)),
            "expected Cryptography error on tampered frame, got {tampered_err:?}"
        );

        // Retry with the valid frame succeeds and consumes the session.
        let recovered = initiator.finish_handoff(&valid_frame).unwrap();
        assert_eq!(recovered, bundle);

        // Subsequent call must fail with InvalidState.
        let reuse_err = initiator.finish_handoff(&valid_frame).unwrap_err();
        assert!(
            matches!(reuse_err, MLSError::InvalidState(_)),
            "expected InvalidState after initiator consumption, got {reuse_err:?}"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn uniffi_handles_preserve_state_on_invalid_input_and_consume_on_mismatch_or_success() {
        use crate::error::MlsFfiError;
        use crate::ffi::uniffi_exports::{
            QrRendezvousInitiatorHandle, QrRendezvousResponderHandle,
        };

        let jkt_new = URL_SAFE_NO_PAD.encode([0x54u8; 32]);
        let channel_url =
            "https://chat.catbird.blue/rendezvous/FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        let bundle = sample_handoff_bundle();

        // 1. Invalid input / malformed frame keeps handles alive; successful transfer consumes them.
        let init_handle =
            QrRendezvousInitiatorHandle::start(jkt_new.clone(), None, Some("Phone".to_owned()))
                .unwrap();
        let qr_json = init_handle.qr_payload_json(channel_url.to_owned()).unwrap();
        let offer_bytes = init_handle.offer_bytes().unwrap();

        let resp_handle =
            QrRendezvousResponderHandle::accept_offer(qr_json.clone(), offer_bytes.clone())
                .unwrap();
        let expected_code = resp_handle.check_code().unwrap();
        let kem_accept = resp_handle.kem_accept_bytes().unwrap();

        let derived_code = init_handle.accept_kem_reply(kem_accept).unwrap();
        assert_eq!(derived_code, expected_code);

        // Malformed check-code syntax keeps responder handle alive.
        let syntax_err = resp_handle
            .seal_confirmed_handoff("ab".to_owned(), bundle.clone())
            .unwrap_err();
        assert!(matches!(syntax_err, MlsFfiError::InvalidInput { .. }));
        assert_eq!(resp_handle.check_code().unwrap(), expected_code);

        // Invalid bundle version keeps responder handle alive.
        let mut bad_bundle = bundle.clone();
        bad_bundle.v = 2;
        let version_err = resp_handle
            .seal_confirmed_handoff(expected_code.clone(), bad_bundle)
            .unwrap_err();
        assert!(matches!(version_err, MlsFfiError::InvalidInput { .. }));
        assert_eq!(resp_handle.check_code().unwrap(), expected_code);

        // Correct check code seals and consumes responder handle.
        let frame = resp_handle
            .seal_confirmed_handoff(expected_code.clone(), bundle.clone())
            .unwrap();
        assert!(matches!(
            resp_handle.check_code().unwrap_err(),
            MlsFfiError::Internal { ref message } if message.contains("already consumed")
        ));
        assert!(matches!(
            resp_handle
                .seal_confirmed_handoff(expected_code, bundle.clone())
                .unwrap_err(),
            MlsFfiError::Internal { ref message } if message.contains("already consumed")
        ));

        // Bad handoff frame keeps initiator handle alive; valid frame succeeds and consumes handle.
        let bad_err = init_handle.finish_handoff(b"{}".to_vec()).unwrap_err();
        assert!(matches!(bad_err, MlsFfiError::Cryptography { .. }));
        let recovered = init_handle.finish_handoff(frame.clone()).unwrap();
        assert_eq!(recovered, bundle);
        assert!(matches!(
            init_handle.finish_handoff(frame).unwrap_err(),
            MlsFfiError::Internal { ref message } if message.contains("already consumed")
        ));

        // 2. A single 2-digit check-code mismatch immediately consumes the responder handle.
        let resp_mismatch =
            QrRendezvousResponderHandle::accept_offer(qr_json, offer_bytes).unwrap();
        let code2 = resp_mismatch.check_code().unwrap();
        let wrong2 = format!("{:02}", (code2.parse::<u32>().unwrap() + 3) % 100);
        let mismatch_err = resp_mismatch
            .seal_confirmed_handoff(wrong2, bundle.clone())
            .unwrap_err();
        assert!(matches!(
            mismatch_err,
            MlsFfiError::InsufficientPermissions { .. }
        ));
        assert!(matches!(
            resp_mismatch.check_code().unwrap_err(),
            MlsFfiError::Internal { ref message } if message.contains("already consumed")
        ));
        assert!(matches!(
            resp_mismatch
                .seal_confirmed_handoff(code2, bundle)
                .unwrap_err(),
            MlsFfiError::Internal { ref message } if message.contains("already consumed")
        ));
    }

    #[test]
    fn owner_mailbox_baseline_qr_uri_is_supported() {
        let jkt_new = URL_SAFE_NO_PAD.encode([0x11u8; 32]);
        let new_dev = QrRendezvousInitiator::start(&jkt_new, None, Some("iPhone")).unwrap();
        let space_uri = "at:space/did:plc:alice/blue.catbird.partridge.mailbox/self#session-abc123";
        let qr = new_dev.qr_payload(space_uri).unwrap();
        assert_eq!(
            qr.channel_kind().unwrap(),
            QrRendezvousChannelKind::OwnerMailboxSpace
        );
        assert!(QrRendezvousQrPayload::from_qr_json(&qr.to_qr_json().unwrap()).is_ok());
    }

    #[test]
    fn small_order_x25519_keys_fail_closed_on_both_responder_and_initiator() {
        let jkt_new = URL_SAFE_NO_PAD.encode([0x33u8; 32]);
        let mut new_dev = QrRendezvousInitiator::start(&jkt_new, None, None).unwrap();
        let channel_url =
            "https://chat.catbird.blue/rendezvous/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

        // 1. Forge an offer whose X25519 public key is the all-zero small-order point, with a
        // matching QR commitment `k`, and verify responder rejects it via all-zero DH check.
        let mut offer_val: Value = serde_json::from_slice(&new_dev.offer_bytes).unwrap();
        offer_val["x25519_pk"] = serde_json::json!(URL_SAFE_NO_PAD.encode([0u8; 32]));
        let forged_offer = serde_json::to_vec(&offer_val).unwrap();
        let forged_qr = QrRendezvousQrPayload {
            v: RENDEZVOUS_PROTOCOL_VERSION,
            r: channel_url.to_owned(),
            k: URL_SAFE_NO_PAD.encode(compute_offer_digest(&forged_offer)),
        };
        let responder_err = QrRendezvousResponder::accept_offer(&forged_qr, &forged_offer)
            .err()
            .expect("responder must reject small-order X25519 public key");
        assert!(
            responder_err.to_string().contains("non-contributory X25519"),
            "responder must fail specifically on non-contributory X25519 DH check, got: {responder_err}"
        );

        // 2. Valid offer accepted by responder, then tamper responder's `x25519_epk` to all-zero;
        // initiator must reject it via all-zero DH check.
        let valid_qr = new_dev.qr_payload(channel_url).unwrap();
        let responder =
            QrRendezvousResponder::accept_offer(&valid_qr, &new_dev.offer_bytes).unwrap();
        let mut accept_val: Value = serde_json::from_slice(&responder.kem_accept_bytes).unwrap();
        accept_val["x25519_epk"] = serde_json::json!(URL_SAFE_NO_PAD.encode([0u8; 32]));
        let forged_accept = serde_json::to_vec(&accept_val).unwrap();
        let initiator_err = new_dev
            .accept_kem_reply(&forged_accept)
            .expect_err("initiator must reject small-order X25519 ephemeral key");
        assert!(
            initiator_err.to_string().contains("non-contributory X25519"),
            "initiator must fail specifically on non-contributory X25519 DH check, got: {initiator_err}"
        );
    }

    #[test]
    fn stateless_relay_url_rejects_query_fragment_userinfo_and_redacts_errors() {
        let secret_token = "SECRET_BEARER_CAPABILITY_TOKEN_999";
        for bad_url in [
            format!("https://chat.catbird.blue/rendezvous/{secret_token}?q=1"),
            format!("https://chat.catbird.blue/rendezvous/{secret_token}#frag"),
            format!("https://user@chat.catbird.blue/rendezvous/{secret_token}"),
            format!("http://evil.example/rendezvous/{secret_token}"),
            format!("https://127.0.0.1/rendezvous/{secret_token}"),
            format!("https://169.254.169.254/rendezvous/{secret_token}"),
            format!("https://10.0.0.1/rendezvous/{secret_token}"),
            format!("https://[::1]/rendezvous/{secret_token}"),
            format!("https://relay.local/rendezvous/{secret_token}"),
            format!("https://relay.internal/rendezvous/{secret_token}"),
            format!("https://singlelabel/rendezvous/{secret_token}"),
            format!("https://chat.catbird.blue/rendezvous/{secret_token}\r\n"),
        ] {
            let err = classify_and_validate_channel_url(&bad_url).unwrap_err();
            let msg = err.to_string();
            assert!(
                !msg.contains(secret_token),
                "channel URL error must not leak capability token: {msg}"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn post_rendezvous_offer_rejects_mismatched_origin_or_non_rendezvous_path() {
        use crate::client::traits::{
            PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformTransport,
        };

        struct StaticCreatedRelay {
            created_url: String,
        }
        impl PlatformTransport for StaticCreatedRelay {
            fn execute_http(
                &self,
                _request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, MLSError> {
                let body = serde_json::to_vec(&RendezvousChannelCreated {
                    id: "chan-1".to_owned(),
                    url: self.created_url.clone(),
                    expires_in: 180,
                    etag: "\"1\"".to_owned(),
                })
                .unwrap();
                Ok(PlatformHttpResponse {
                    status: 201,
                    headers: vec![PlatformHttpHeader {
                        name: "ETag".to_owned(),
                        value: "\"1\"".to_owned(),
                    }],
                    body,
                })
            }
            fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
                Ok(())
            }
        }

        let base = "https://relay.catbird.blue";
        let secret = "CAPABILITY_SECRET_TOKEN";
        for bad_created in [
            format!("https://other.catbird.blue/rendezvous/{secret}"),
            format!("https://relay.catbird.blue:8443/rendezvous/{secret}"),
            format!("http://127.0.0.1:8080/rendezvous/{secret}"),
            format!("https://relay.catbird.blue/other/{secret}"),
            "https://relay.catbird.blue/rendezvous/".to_owned(),
            format!("https://relay.catbird.blue/rendezvous/../admin/{secret}"),
            format!("https://relay.catbird.blue/rendezvous/{secret}?x=1"),
        ] {
            let transport = StaticCreatedRelay {
                created_url: bad_created.clone(),
            };
            let err = relay_http::post_rendezvous_offer(&transport, base, b"offer")
                .expect_err(&format!("must reject created.url `{bad_created}`"));
            assert!(
                matches!(err, MLSError::InvalidInput { .. }),
                "expected InvalidInput for `{bad_created}`, got {err:?}"
            );
            assert!(
                !err.to_string().contains(secret),
                "error must not leak capability token: {err}"
            );
        }

        let good_transport = StaticCreatedRelay {
            created_url: "https://relay.catbird.blue:443/rendezvous/chan-1".to_owned(),
        };
        let created = relay_http::post_rendezvous_offer(&good_transport, base, b"offer").unwrap();
        assert_eq!(created.id, "chan-1");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn relay_http_roundtrip_preserves_allowlisted_headers() {
        use crate::client::traits::{
            PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformTransport,
        };

        struct RoundtripRelay;
        impl PlatformTransport for RoundtripRelay {
            fn execute_http(
                &self,
                request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, MLSError> {
                match request.method.as_str() {
                    "GET" => {
                        let status = if request
                            .headers
                            .iter()
                            .any(|h| h.name == "If-None-Match" && h.value == "\"1\"")
                        {
                            304
                        } else {
                            200
                        };
                        Ok(PlatformHttpResponse {
                            status,
                            headers: vec![
                                PlatformHttpHeader {
                                    name: "ETag".to_owned(),
                                    value: "\"2\"".to_owned(),
                                },
                                PlatformHttpHeader {
                                    name: "X-Rendezvous-Expires-In".to_owned(),
                                    value: "150".to_owned(),
                                },
                                PlatformHttpHeader {
                                    name: "Set-Cookie".to_owned(),
                                    value: "leak=1".to_owned(),
                                },
                            ],
                            body: if status == 304 {
                                vec![]
                            } else {
                                b"frame-2".to_vec()
                            },
                        })
                    }
                    "PUT" => Ok(PlatformHttpResponse {
                        status: 200,
                        headers: vec![PlatformHttpHeader {
                            name: "ETag".to_owned(),
                            value: "\"3\"".to_owned(),
                        }],
                        body: vec![],
                    }),
                    "DELETE" => Ok(PlatformHttpResponse {
                        status: 204,
                        headers: vec![],
                        body: vec![],
                    }),
                    other => Err(MLSError::Internal(format!("unexpected {other}"))),
                }
            }
            fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
                Ok(())
            }
        }

        let url = "https://relay.catbird.blue/rendezvous/chan-ok";
        assert_eq!(
            relay_http::get_rendezvous_frame(&RoundtripRelay, url, Some("\"1\"")).unwrap(),
            RendezvousPollResult::NotModified {
                etag: "\"2\"".to_owned(),
                expires_in: Some(150),
            }
        );
        assert_eq!(
            relay_http::get_rendezvous_frame(&RoundtripRelay, url, None).unwrap(),
            RendezvousPollResult::Payload {
                etag: "\"2\"".to_owned(),
                expires_in: Some(150),
                body: b"frame-2".to_vec(),
            }
        );
        assert_eq!(
            relay_http::put_rendezvous_frame(&RoundtripRelay, url, "\"2\"", b"frame-3").unwrap(),
            "\"3\""
        );
        relay_http::delete_rendezvous_channel(&RoundtripRelay, url).unwrap();
    }
}
