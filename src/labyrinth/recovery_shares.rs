//! Version-3 recovery-share transport (`CB-48`).
//!
//! The code-derived fetch token is sent ONLY after:
//! 1. An enrolled-device-signed [`RecoveryCustodianBinding`] (optionally
//!    co-signed by `#labyrinth_witness`) is verified and pinned in the
//!    placement vault;
//! 2. The target recovery custodian DID matches that verified binding; and
//! 3. The custodian's explicit hybrid-PQ transit capability (`RECOVERY_SHARE_PQ_SUITE`,
//!    protocol version 2) has been checked (`Rule I16` / `P1 S6`).
//!
//! Completely independent of `#mls_ds`: changing the account's home delivery
//! service has zero effect on existing v3 recovery shares or restore.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use labyrinth::protocol::bindings::RecoveryCustodianBinding;
use labyrinth::protocol::transcripts::push_len_prefixed;
use labyrinth::protocol::ProtocolError;
use labyrinth::recovery_share::{RecoveryShare, ShareStore};
use labyrinth::virtual_device::Mechanism;
use labyrinth::{Error, Result};
use labyrinth_protocol::limits::{
    RECOVERY_SHARE_ENC_LEN, RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN, RECOVERY_SHARE_SEALED_LEN,
};
use labyrinth_protocol::recovery_transit::{
    RecoveryTransitKeypair, RECOVERY_SHARE_PQ_SUITE, RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::state::StateVault;
use super::transport::{map_xrpc_error, GatewayXrpcTransport, XrpcTransportError};

const CAPABILITY_NSID: &str = "blue.catbird.partridge.getRecoveryShareCapabilities";
const PUT_NSID: &str = "blue.catbird.partridge.putRecoveryShare";
const GET_NSID: &str = "blue.catbird.partridge.getRecoveryShare";
const DELETE_NSID: &str = "blue.catbird.partridge.deleteRecoveryShare";
pub(crate) const EXPECTED_SUITE: &str = RECOVERY_SHARE_PQ_SUITE;

/// Domain separator used by `#labyrinth_witness` when co-signing a [`RecoveryCustodianBinding`].
pub const WITNESS_CUSTODIAN_DOMAIN_V1: &[u8] = b"CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0";

pub(crate) fn custodian_pin_key(did: &str) -> String {
    format!("recovery_custodian_binding:{did}")
}

pub(crate) fn diagnostic_key_id_key(did: &str) -> String {
    format!("recovery_share_last_key_id:{did}")
}

/// Witness co-signed wrapper over a [`RecoveryCustodianBinding`] returned by
/// `#labyrinth_witness` (`blue.catbird.partridge.{publish,get}CustodianBinding`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessedCustodianBinding {
    pub binding: RecoveryCustodianBinding,
    pub witness_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_key_id: Option<String>,
    #[serde(default)]
    pub witness_signature: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_verifying_key: Option<[u8; 32]>,
}

/// Canonical domain-separated bytes co-signed by `#labyrinth_witness` over a [`RecoveryCustodianBinding`].
pub fn witness_custodian_signing_bytes(
    witness_did: &str,
    binding: &RecoveryCustodianBinding,
) -> Vec<u8> {
    let canonical = binding.canonical_signable_bytes();
    let mut out = Vec::with_capacity(
        WITNESS_CUSTODIAN_DOMAIN_V1.len()
            + witness_did.len()
            + canonical.len()
            + binding.signature.len()
            + 16,
    );
    out.extend_from_slice(WITNESS_CUSTODIAN_DOMAIN_V1);
    push_len_prefixed(&mut out, witness_did.as_bytes());
    push_len_prefixed(&mut out, &canonical);
    push_len_prefixed(&mut out, &binding.signature);
    out
}

fn is_bare_did(did: &str) -> bool {
    (did.starts_with("did:plc:") || did.starts_with("did:web:")) && !did.contains('#')
}

/// Verify a witnessed custodian binding against `expected_binding` and strictly verify its
/// Ed25519 co-signature over [`witness_custodian_signing_bytes`]. Fails closed whenever
/// `witness_verifying_key` is absent or the signature is missing or invalid.
pub fn verify_witnessed_custodian_binding(
    expected_binding: &RecoveryCustodianBinding,
    witnessed: &WitnessedCustodianBinding,
) -> Result<()> {
    if !is_bare_did(&witnessed.witness_did) {
        return Err(Error::Malformed("witness DID must be a bare DID"));
    }
    if witnessed.binding != *expected_binding {
        return Err(Error::BadSignature);
    }
    let pk_bytes = witnessed.witness_verifying_key.ok_or(Error::BadPublicKey)?;
    let sig_bytes: [u8; 64] = witnessed
        .witness_signature
        .as_slice()
        .try_into()
        .map_err(|_| Error::BadSignature)?;
    let vk = EdVerifyingKey::from_bytes(&pk_bytes).map_err(|_| Error::BadPublicKey)?;
    let sig = EdSignature::from_bytes(&sig_bytes);
    let msg = witness_custodian_signing_bytes(&witnessed.witness_did, &witnessed.binding);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| Error::BadSignature)?;
    Ok(())
}

/// Load the currently pinned [`RecoveryCustodianBinding`] for `did`, if one is stored.
pub fn load_pinned_custodian_binding(
    placements: &dyn StateVault,
    did: &str,
) -> Result<Option<RecoveryCustodianBinding>> {
    let key = custodian_pin_key(did);
    let Some(raw) = placements
        .load(&key)
        .map_err(|e| Error::Backend(format!("recovery custodian pin load: {e}")))?
    else {
        return Ok(None);
    };
    let binding: RecoveryCustodianBinding = serde_json::from_slice(&raw)
        .map_err(|_| Error::Malformed("corrupt recovery custodian binding pin"))?;
    binding
        .validate_structure()
        .map_err(|_| Error::Malformed("invalid persisted recovery custodian binding"))?;
    if binding.account_did != did {
        return Err(Error::Malformed(
            "persisted recovery custodian binding account mismatch",
        ));
    }
    Ok(Some(binding))
}

/// Sign a [`RecoveryCustodianBinding`] using the crate's `ed25519_dalek` `SigningKey`,
/// populating `binding.signature` over its canonical signable bytes.
pub fn sign_custodian_binding(
    binding: &mut RecoveryCustodianBinding,
    signing_key: &EdSigningKey,
) -> Result<()> {
    binding
        .validate_structure()
        .map_err(|_| Error::Malformed("invalid recovery custodian binding"))?;
    let msg = binding.canonical_signable_bytes();
    let sig = signing_key.sign(&msg);
    binding.signature = sig.to_bytes().to_vec();
    Ok(())
}

/// Verify an enrolled-device-signed [`RecoveryCustodianBinding`] (and optional `#labyrinth_witness`
/// co-signed [`WitnessedCustodianBinding`]), enforce monotonic `share_generation` +
/// `prev_custodian_did` chaining, and atomically pin it in `placements` (`CB-48`).
pub fn verify_and_pin_custodian_binding(
    placements: &dyn StateVault,
    binding: &RecoveryCustodianBinding,
    signer_verifying_key: &EdVerifyingKey,
    witnessed_binding: Option<&WitnessedCustodianBinding>,
) -> Result<RecoveryCustodianBinding> {
    binding
        .validate_structure()
        .map_err(|_| Error::Malformed("invalid recovery custodian binding"))?;
    binding
        .verify_bytes(&signer_verifying_key.to_bytes())
        .map_err(|_| Error::BadSignature)?;
    let witness_verified = if let Some(witnessed) = witnessed_binding {
        verify_witnessed_custodian_binding(binding, witnessed)?;
        true
    } else {
        false
    };

    let key = custodian_pin_key(&binding.account_did);
    let current_raw = placements
        .load(&key)
        .map_err(|e| Error::Backend(format!("recovery custodian pin load: {e}")))?;
    let current_binding = current_raw
        .as_deref()
        .map(|raw| {
            let parsed: RecoveryCustodianBinding = serde_json::from_slice(raw)
                .map_err(|_| Error::Malformed("corrupt recovery custodian binding pin"))?;
            parsed
                .validate_structure()
                .map_err(|_| Error::Malformed("invalid persisted recovery custodian binding"))?;
            Ok::<_, Error>(parsed)
        })
        .transpose()?;

    if current_binding.as_ref() == Some(binding) {
        return Ok(binding.clone());
    }

    if current_binding.is_some() || !witness_verified {
        RecoveryCustodianBinding::validate_transition(current_binding.as_ref(), binding).map_err(
            |err| match err {
                ProtocolError::EpochRollback {
                    latest_seq,
                    floor_seq,
                } => Error::EpochRollback {
                    pinned: floor_seq,
                    offered: latest_seq,
                },
                _ => Error::Malformed("recovery custodian binding chain mismatch"),
            },
        )?;
    } else if binding.share_generation == 0 {
        return Err(Error::Malformed("invalid recovery custodian generation"));
    }

    let encoded = serde_json::to_vec(binding)
        .map_err(|e| Error::Backend(format!("encode recovery custodian binding: {e}")))?;
    if !placements
        .compare_exchange(&key, current_raw.as_deref(), &encoded)
        .map_err(|e| Error::Backend(format!("recovery custodian pin store: {e}")))?
    {
        let raced = load_pinned_custodian_binding(placements, &binding.account_did)?;
        if raced.as_ref() == Some(binding) {
            return Ok(binding.clone());
        }
        return Err(Error::Conflict);
    }

    Ok(binding.clone())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Capability {
    pub(crate) supported: bool,
    pub(crate) version: u8,
    pub(crate) hpke_suite: String,
    pub(crate) key_id: String,
}

#[derive(Serialize)]
struct BytesOut<'a> {
    #[serde(rename = "$bytes")]
    value: &'a str,
}

#[derive(Deserialize)]
pub(crate) struct BytesIn {
    #[serde(rename = "$bytes")]
    value: String,
}

impl BytesIn {
    pub(crate) fn decode<const N: usize>(&self) -> Result<[u8; N]> {
        let bytes = STANDARD_NO_PAD
            .decode(&self.value)
            .or_else(|_| STANDARD.decode(&self.value))
            .map_err(|_| Error::Malformed("recovery-share $bytes encoding"))?;
        bytes
            .try_into()
            .map_err(|_| Error::Malformed("recovery-share $bytes length"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetShareOutput {
    vdevice_id: BytesIn,
    enc: BytesIn,
    sealed_share: BytesIn,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareMutationOutput {
    vdevice_id: BytesIn,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GetShareInput<'a> {
    vdevice_id: BytesOut<'a>,
    fetch_token: BytesOut<'a>,
    recipient_public_key: BytesOut<'a>,
    purpose: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PutShareInput<'a> {
    vdevice_id: BytesOut<'a>,
    share: BytesOut<'a>,
    fetch_verifier: BytesOut<'a>,
    mechanism: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteShareInput<'a> {
    vdevice_id: BytesOut<'a>,
}

/// Recovery custodian share store bound strictly to a verified [`RecoveryCustodianBinding`]
/// (`CB-48`) over [`GatewayXrpcTransport`], completely independent of `#mls_ds`.
pub struct CustodianRecoveryShareStore {
    did: String,
    custodian_did: String,
    transport: Arc<GatewayXrpcTransport>,
    placements: Arc<dyn StateVault>,
    verify_vids: Mutex<BTreeSet<[u8; 16]>>,
}

impl CustodianRecoveryShareStore {
    pub fn new(
        did: String,
        custodian_did: String,
        transport: Arc<GatewayXrpcTransport>,
        placements: Arc<dyn StateVault>,
    ) -> Self {
        Self {
            did,
            custodian_did,
            transport,
            placements,
            verify_vids: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn custodian_did(&self) -> &str {
        &self.custodian_did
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
        let raw = self
            .transport
            .query(CAPABILITY_NSID, &[])
            .await
            .map_err(map_xrpc_error)?;
        validate_and_cache_capability(&self.did, self.placements.as_ref(), &raw)
    }

    fn parse_mutation(&self, raw: &[u8], expected_vid: &[u8; 16]) -> Result<()> {
        parse_share_mutation(raw, expected_vid)
    }
}

pub(crate) fn validate_and_cache_capability(
    did: &str,
    placements: &dyn StateVault,
    raw: &[u8],
) -> Result<()> {
    let capability: Capability = serde_json::from_slice(raw)
        .map_err(|_| Error::Malformed("recovery-share capability response"))?;
    if !capability.supported
        || capability.version != RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION
        || capability.hpke_suite != EXPECTED_SUITE
        || capability.key_id.is_empty()
        || capability.key_id.len() > 128
    {
        return Err(Error::NotSupported("recovery-share service capability"));
    }
    // The KEK id is operational metadata, not a trust anchor: a custodian
    // may rotate its KEK without invalidating its DID or HPKE suite.
    let key = diagnostic_key_id_key(did);
    let previous = placements
        .load(&key)
        .map_err(|e| Error::Backend(format!("recovery-share key id: {e}")))?;
    if previous.as_deref() != Some(capability.key_id.as_bytes()) {
        let swapped = placements
            .compare_exchange(&key, previous.as_deref(), capability.key_id.as_bytes())
            .map_err(|e| Error::Backend(format!("recovery-share key id: {e}")))?;
        if !swapped {
            return Err(Error::Backend(
                "recovery-share key id changed concurrently".into(),
            ));
        }
    }
    Ok(())
}

fn parse_share_mutation(raw: &[u8], expected_vid: &[u8; 16]) -> Result<()> {
    let result: ShareMutationOutput = serde_json::from_slice(raw)
        .map_err(|_| Error::Malformed("recovery-share mutation response"))?;
    if &result.vdevice_id.decode::<16>()? != expected_vid {
        return Err(Error::Malformed(
            "recovery-share response vdeviceId mismatch",
        ));
    }
    Ok(())
}

pub(crate) fn prepare_hpke_ephemeral() -> Result<(
    RecoveryTransitKeypair,
    [u8; RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN],
)> {
    let keypair = RecoveryTransitKeypair::generate().map_err(|_| Error::Rng)?;
    let recipient_key = keypair.public_key_bytes();
    debug_assert_eq!(recipient_key.len(), RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN);
    Ok((keypair, recipient_key))
}

pub(crate) fn open_hpke_sealed_share(
    keypair: &RecoveryTransitKeypair,
    did: &str,
    vdevice_id: &[u8; 16],
    raw: &[u8],
) -> Result<RecoveryShare> {
    let response: GetShareOutput =
        serde_json::from_slice(raw).map_err(|_| Error::Malformed("recovery-share get response"))?;
    if response.vdevice_id.decode::<16>()? != *vdevice_id {
        return Err(Error::Malformed(
            "recovery-share response vdeviceId mismatch",
        ));
    }
    let enc = response.enc.decode::<RECOVERY_SHARE_ENC_LEN>()?;
    let sealed = response
        .sealed_share
        .decode::<RECOVERY_SHARE_SEALED_LEN>()?;
    let clear = keypair
        .open(did, vdevice_id, &enc, &sealed)
        .map_err(|_| Error::Decrypt)?;
    Ok(RecoveryShare::from_bytes(*clear))
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ShareStore for CustodianRecoveryShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        fetch_verifier: &[u8; 32],
        mechanism: Mechanism,
    ) -> Result<()> {
        self.check_capability().await?;
        let mechanism = match mechanism {
            Mechanism::Code => "code",
            Mechanism::Passkey => "passkey",
            _ => return Err(Error::NotSupported("recovery-share mechanism")),
        };
        let vid = STANDARD_NO_PAD.encode(vdevice_id);
        let share_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(share.as_bytes()));
        let verifier = STANDARD_NO_PAD.encode(fetch_verifier);
        let payload = Zeroizing::new(
            serde_json::to_vec(&PutShareInput {
                vdevice_id: BytesOut { value: &vid },
                share: BytesOut { value: &share_b64 },
                fetch_verifier: BytesOut { value: &verifier },
                mechanism,
            })
            .map_err(|_| Error::Malformed("recovery-share put request"))?,
        );
        let raw = self
            .transport
            .procedure(
                PUT_NSID,
                &payload,
                super::transport::deterministic_op_id(PUT_NSID, &payload),
            )
            .await
            .map_err(map_xrpc_error)?;
        self.parse_mutation(&raw, vdevice_id)?;
        self.verify_vids
            .lock()
            .map_err(|_| Error::Backend("recovery-share verify set poisoned".into()))?
            .insert(*vdevice_id);
        Ok(())
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> Result<Option<RecoveryShare>> {
        // Signed custodian binding verification and hybrid-PQ capability check
        // happen BEFORE `fetch_token` is serialized or sent (`Rule I16` / `P1 S6`).
        self.check_capability().await?;
        let (keypair, recipient_key) = prepare_hpke_ephemeral()?;
        let vid = STANDARD_NO_PAD.encode(vdevice_id);
        let token = Zeroizing::new(STANDARD_NO_PAD.encode(fetch_token));
        let recipient = STANDARD_NO_PAD.encode(recipient_key);
        let purpose = if self
            .verify_vids
            .lock()
            .map_err(|_| Error::Backend("recovery-share verify set poisoned".into()))?
            .remove(vdevice_id)
        {
            "verify"
        } else {
            "restore"
        };
        let payload = Zeroizing::new(
            serde_json::to_vec(&GetShareInput {
                vdevice_id: BytesOut { value: &vid },
                fetch_token: BytesOut { value: &token },
                recipient_public_key: BytesOut { value: &recipient },
                purpose,
            })
            .map_err(|_| Error::Malformed("recovery-share get request"))?,
        );
        let raw = match self
            .transport
            .procedure(
                GET_NSID,
                &payload,
                super::transport::deterministic_op_id(GET_NSID, &payload),
            )
            .await
        {
            Ok(raw) => raw,
            Err(XrpcTransportError {
                status: 404,
                error: Some(name),
                ..
            }) if name == "RecoveryShareUnavailable" => return Ok(None),
            Err(error) => return Err(map_xrpc_error(error)),
        };
        open_hpke_sealed_share(&keypair, &self.did, vdevice_id, &raw).map(Some)
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        self.check_capability().await?;
        let vid = STANDARD_NO_PAD.encode(vdevice_id);
        let payload = serde_json::to_vec(&DeleteShareInput {
            vdevice_id: BytesOut { value: &vid },
        })
        .map_err(|_| Error::Malformed("recovery-share delete request"))?;
        match self
            .transport
            .procedure(
                DELETE_NSID,
                &payload,
                super::transport::deterministic_op_id(DELETE_NSID, &payload),
            )
            .await
        {
            Ok(raw) => self.parse_mutation(&raw, vdevice_id),
            Err(XrpcTransportError {
                status: 404,
                error: Some(name),
                ..
            }) if name == "RecoveryShareNotFound" => Ok(()),
            Err(error) => Err(map_xrpc_error(error)),
        }
    }
}

/// Compatibility gateway share store that enforces a verified [`RecoveryCustodianBinding`]
/// from `placements` (never hard-coupling to `#mls_ds`).
pub struct GatewayRecoveryShareStore {
    did: String,
    custodian_did: Option<String>,
    transport: Arc<GatewayXrpcTransport>,
    placements: Arc<dyn StateVault>,
    verify_vids: Mutex<BTreeSet<[u8; 16]>>,
}

impl GatewayRecoveryShareStore {
    pub fn new(
        did: String,
        transport: Arc<GatewayXrpcTransport>,
        placements: Arc<dyn StateVault>,
    ) -> Self {
        Self {
            did,
            custodian_did: None,
            transport,
            placements,
            verify_vids: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn with_custodian_did(mut self, custodian_did: String) -> Self {
        self.custodian_did = Some(custodian_did);
        self
    }

    fn check_service_pin(&self) -> Result<()> {
        let pinned = load_pinned_custodian_binding(self.placements.as_ref(), &self.did)?
            .ok_or(Error::NotSupported("recovery custodian binding proof"))?;
        if let Some(target) = &self.custodian_did {
            if &pinned.custodian_did != target {
                return Err(Error::Backend(
                    "recovery custodian differs from its verified binding".into(),
                ));
            }
        }
        Ok(())
    }

    async fn check_capability(&self) -> Result<()> {
        self.check_service_pin()?;
        let raw = self
            .transport
            .query(CAPABILITY_NSID, &[])
            .await
            .map_err(map_xrpc_error)?;
        validate_and_cache_capability(&self.did, self.placements.as_ref(), &raw)
    }

    fn parse_mutation(&self, raw: &[u8], expected_vid: &[u8; 16]) -> Result<()> {
        parse_share_mutation(raw, expected_vid)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ShareStore for GatewayRecoveryShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        fetch_verifier: &[u8; 32],
        mechanism: Mechanism,
    ) -> Result<()> {
        self.check_capability().await?;
        let mechanism = match mechanism {
            Mechanism::Code => "code",
            Mechanism::Passkey => "passkey",
            _ => return Err(Error::NotSupported("recovery-share mechanism")),
        };
        let vid = STANDARD_NO_PAD.encode(vdevice_id);
        let share_b64 = Zeroizing::new(STANDARD_NO_PAD.encode(share.as_bytes()));
        let verifier = STANDARD_NO_PAD.encode(fetch_verifier);
        let payload = Zeroizing::new(
            serde_json::to_vec(&PutShareInput {
                vdevice_id: BytesOut { value: &vid },
                share: BytesOut { value: &share_b64 },
                fetch_verifier: BytesOut { value: &verifier },
                mechanism,
            })
            .map_err(|_| Error::Malformed("recovery-share put request"))?,
        );
        let raw = self
            .transport
            .procedure(
                PUT_NSID,
                &payload,
                super::transport::deterministic_op_id(PUT_NSID, &payload),
            )
            .await
            .map_err(map_xrpc_error)?;
        self.parse_mutation(&raw, vdevice_id)?;
        self.verify_vids
            .lock()
            .map_err(|_| Error::Backend("recovery-share verify set poisoned".into()))?
            .insert(*vdevice_id);
        Ok(())
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> Result<Option<RecoveryShare>> {
        // This signed read and exact hybrid-PQ suite check happen before the token is
        // serialized or sent to the custodian (`Rule I16` / `P1 S6`).
        self.check_capability().await?;
        let (keypair, recipient_key) = prepare_hpke_ephemeral()?;
        let vid = STANDARD_NO_PAD.encode(vdevice_id);
        let token = Zeroizing::new(STANDARD_NO_PAD.encode(fetch_token));
        let recipient = STANDARD_NO_PAD.encode(recipient_key);
        let purpose = if self
            .verify_vids
            .lock()
            .map_err(|_| Error::Backend("recovery-share verify set poisoned".into()))?
            .remove(vdevice_id)
        {
            "verify"
        } else {
            "restore"
        };
        let payload = Zeroizing::new(
            serde_json::to_vec(&GetShareInput {
                vdevice_id: BytesOut { value: &vid },
                fetch_token: BytesOut { value: &token },
                recipient_public_key: BytesOut { value: &recipient },
                purpose,
            })
            .map_err(|_| Error::Malformed("recovery-share get request"))?,
        );
        let raw = match self
            .transport
            .procedure(
                GET_NSID,
                &payload,
                super::transport::deterministic_op_id(GET_NSID, &payload),
            )
            .await
        {
            Ok(raw) => raw,
            Err(XrpcTransportError {
                status: 404,
                error: Some(name),
                ..
            }) if name == "RecoveryShareUnavailable" => return Ok(None),
            Err(error) => return Err(map_xrpc_error(error)),
        };
        open_hpke_sealed_share(&keypair, &self.did, vdevice_id, &raw).map(Some)
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        self.check_capability().await?;
        let vid = STANDARD_NO_PAD.encode(vdevice_id);
        let payload = serde_json::to_vec(&DeleteShareInput {
            vdevice_id: BytesOut { value: &vid },
        })
        .map_err(|_| Error::Malformed("recovery-share delete request"))?;
        match self
            .transport
            .procedure(
                DELETE_NSID,
                &payload,
                super::transport::deterministic_op_id(DELETE_NSID, &payload),
            )
            .await
        {
            Ok(raw) => self.parse_mutation(&raw, vdevice_id),
            Err(XrpcTransportError {
                status: 404,
                error: Some(name),
                ..
            }) if name == "RecoveryShareNotFound" => Ok(()),
            Err(error) => Err(map_xrpc_error(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use ed25519_dalek::SigningKey;

    use crate::labyrinth::signer::ChatKeySigner;
    use crate::labyrinth::LabyrinthRequest;
    use crate::orchestrator::canonical_transport::{GatewayResponse, PreparedRequest};
    use crate::MLSError;

    #[derive(Default)]
    struct Vault(Mutex<BTreeMap<String, Vec<u8>>>);

    impl StateVault for Vault {
        fn load(&self, key: &str) -> std::result::Result<Option<Vec<u8>>, MLSError> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }

        fn compare_exchange(
            &self,
            key: &str,
            expected: Option<&[u8]>,
            next: &[u8],
        ) -> std::result::Result<bool, MLSError> {
            let mut values = self.0.lock().unwrap();
            if values.get(key).map(Vec::as_slice) != expected {
                return Ok(false);
            }
            values.insert(key.to_owned(), next.to_vec());
            Ok(true)
        }

        fn delete(&self, key: &str) -> std::result::Result<(), MLSError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
    }

    struct Signer(SigningKey);

    impl Signer {
        fn new(seed: u8) -> Self {
            Self(SigningKey::from_bytes(&[seed; 32]))
        }
    }

    impl ChatKeySigner for Signer {
        fn public_key(&self) -> [u8; 32] {
            self.0.verifying_key().to_bytes()
        }

        fn sign(&self, message: &[u8]) -> std::result::Result<[u8; 64], String> {
            Ok(self.0.sign(message).to_bytes())
        }
    }

    #[derive(Default)]
    struct Gateway {
        key_id: Mutex<String>,
        supported: Mutex<bool>,
        requests: Mutex<Vec<LabyrinthRequest>>,
    }

    #[async_trait::async_trait]
    impl super::super::transport::LabyrinthGateway for Gateway {
        async fn submit_labyrinth(
            &self,
            request: LabyrinthRequest,
        ) -> std::result::Result<GatewayResponse, String> {
            let nsid = request.nsid.clone();
            self.requests.lock().unwrap().push(request);
            match nsid.as_str() {
                CAPABILITY_NSID => Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: serde_json::to_vec(&serde_json::json!({
                        "supported": *self.supported.lock().unwrap(),
                        "version": RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
                        "hpkeSuite": EXPECTED_SUITE,
                        "keyId": self.key_id.lock().unwrap().as_str(),
                    }))
                    .unwrap(),
                }),
                GET_NSID => Ok(GatewayResponse {
                    status: 404,
                    content_type: Some("application/json".into()),
                    body: br#"{"error":"RecoveryShareUnavailable"}"#.to_vec(),
                }),
                _ => panic!("unexpected recovery-share endpoint: {nsid}"),
            }
        }

        async fn submit_canonical(
            &self,
            _request: PreparedRequest,
            _headers: Vec<(String, String)>,
        ) -> std::result::Result<GatewayResponse, String> {
            panic!("recovery-share calls must use the Labyrinth route")
        }
    }

    fn signed_binding(
        sk: &SigningKey,
        did: &str,
        custodian_did: &str,
        gen: u64,
        prev_custodian: Option<&str>,
    ) -> RecoveryCustodianBinding {
        let mut b = RecoveryCustodianBinding {
            account_did: did.to_owned(),
            custodian_did: custodian_did.to_owned(),
            share_generation: gen,
            prev_custodian_did: prev_custodian.map(str::to_owned),
            epoch_number: gen,
            signer_device_id: "device-a".to_owned(),
            signature: Vec::new(),
        };
        sign_custodian_binding(&mut b, sk).unwrap();
        b
    }

    #[tokio::test]
    async fn fetch_token_waits_for_custodian_binding_and_ignores_home_ds_switch() {
        const DID: &str = "did:plc:recoverytest000000000000000";
        const REC_1: &str = "did:web:recovery1.example";
        const REC_2: &str = "did:web:recovery2.example";
        const DS_1: &str = "did:web:ds1.example";
        const DS_2: &str = "did:web:ds2.example";

        let vault = Arc::new(Vault::default());
        let gateway = Arc::new(Gateway::default());
        *gateway.key_id.lock().unwrap() = "kek-1".into();
        let signer = Arc::new(Signer::new(9));
        let vk = signer.0.verifying_key();

        let transport_ds1 = Arc::new(
            GatewayXrpcTransport::new(
                gateway.clone(),
                signer.clone(),
                DID.into(),
                "device-a".into(),
            )
            .with_home_ds_did(DS_1.into()),
        );
        let store = CustodianRecoveryShareStore::new(
            DID.into(),
            REC_1.into(),
            transport_ds1,
            vault.clone(),
        );
        let vid = [5; 16];
        let token = [6; 32];

        // No binding yet -> zero network requests and fetch_token is NOT sent.
        assert!(store.get_share(&vid, &token).await.is_err());
        assert!(gateway.requests.lock().unwrap().is_empty());

        // Unsigned or wrong-key binding must fail closed and never pin.
        let rogue_sk = SigningKey::from_bytes(&[0x77; 32]);
        let forged = signed_binding(&rogue_sk, DID, "did:web:evil.example", 1, None);
        assert!(verify_and_pin_custodian_binding(vault.as_ref(), &forged, &vk, None).is_err());
        assert!(store.get_share(&vid, &token).await.is_err());
        assert!(gateway.requests.lock().unwrap().is_empty());

        // Valid witnessed binding to REC_1 pins cleanly.
        let b1 = signed_binding(&signer.0, DID, REC_1, 1, None);
        let witness_sk = SigningKey::from_bytes(&[0x55; 32]);
        let witness_did = "did:web:witness.example";
        let witness_sig = witness_sk
            .sign(&witness_custodian_signing_bytes(witness_did, &b1))
            .to_bytes()
            .to_vec();
        let w1 = WitnessedCustodianBinding {
            binding: b1.clone(),
            witness_did: witness_did.into(),
            witness_key_id: Some(format!("{witness_did}#labyrinth-witness-1")),
            witness_signature: witness_sig,
            witness_verifying_key: Some(witness_sk.verifying_key().to_bytes()),
        };
        // Rogue witness mismatch (substituted custodian) must be rejected.
        let mut rogue_w = w1.clone();
        rogue_w.binding.custodian_did = "did:web:evil.example".into();
        assert!(
            verify_and_pin_custodian_binding(vault.as_ref(), &b1, &vk, Some(&rogue_w)).is_err()
        );
        assert!(gateway.requests.lock().unwrap().is_empty());

        verify_and_pin_custodian_binding(vault.as_ref(), &b1, &vk, Some(&w1)).unwrap();

        // Capability unsupported still blocks fetchToken.
        assert!(store.get_share(&vid, &token).await.is_err());
        let requests = gateway.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].nsid, CAPABILITY_NSID);
        assert_eq!(requests[0].path, format!("/xrpc/{CAPABILITY_NSID}"));

        // Capability supported -> getRecoveryShare runs.
        *gateway.supported.lock().unwrap() = true;
        assert!(store.get_share(&vid, &token).await.unwrap().is_none());

        // Switching #mls_ds from DS_1 to DS_2 has ZERO effect on v3 recovery!
        let transport_ds2 = Arc::new(
            GatewayXrpcTransport::new(
                gateway.clone(),
                signer.clone(),
                DID.into(),
                "device-a".into(),
            )
            .with_home_ds_did(DS_2.into()),
        );
        let store_after_ds_switch = CustodianRecoveryShareStore::new(
            DID.into(),
            REC_1.into(),
            transport_ds2.clone(),
            vault.clone(),
        );
        assert!(store_after_ds_switch
            .get_share(&vid, &token)
            .await
            .unwrap()
            .is_none());

        // Swapping target custodian to an unpinned evil DID is rejected BEFORE fetchToken!
        let count_before_swap = gateway.requests.lock().unwrap().len();
        let evil_store = CustodianRecoveryShareStore::new(
            DID.into(),
            "did:web:evil.example".into(),
            transport_ds2.clone(),
            vault.clone(),
        );
        assert!(evil_store.get_share(&vid, &token).await.is_err());
        assert_eq!(gateway.requests.lock().unwrap().len(), count_before_swap);

        // Monotonic rotation REC_1 -> REC_2 replaces old pin; rollback or broken prev fails.
        let bad_gen = signed_binding(&signer.0, DID, REC_2, 1, Some(REC_1));
        assert!(verify_and_pin_custodian_binding(vault.as_ref(), &bad_gen, &vk, None).is_err());
        let bad_prev = signed_binding(&signer.0, DID, REC_2, 2, Some("did:web:other.example"));
        assert!(verify_and_pin_custodian_binding(vault.as_ref(), &bad_prev, &vk, None).is_err());

        let b2 = signed_binding(&signer.0, DID, REC_2, 2, Some(REC_1));
        verify_and_pin_custodian_binding(vault.as_ref(), &b2, &vk, None).unwrap();
        assert_eq!(
            load_pinned_custodian_binding(vault.as_ref(), DID)
                .unwrap()
                .unwrap()
                .custodian_did,
            REC_2
        );
        let rotated_store =
            CustodianRecoveryShareStore::new(DID.into(), REC_2.into(), transport_ds2, vault);
        assert!(rotated_store
            .get_share(&vid, &token)
            .await
            .unwrap()
            .is_none());
    }

    #[test]
    fn verify_witnessed_custodian_binding_fails_closed_without_key_or_valid_signature() {
        const DID: &str = "did:plc:recoverytest000000000000000";
        const REC_1: &str = "did:web:recovery1.example";
        const WITNESS_DID: &str = "did:web:witness.example";

        let device_sk = SigningKey::from_bytes(&[0x11; 32]);
        let witness_sk = SigningKey::from_bytes(&[0x22; 32]);
        let wrong_witness_sk = SigningKey::from_bytes(&[0x33; 32]);
        let binding = signed_binding(&device_sk, DID, REC_1, 1, None);
        let valid_sig = witness_sk
            .sign(&witness_custodian_signing_bytes(WITNESS_DID, &binding))
            .to_bytes()
            .to_vec();

        // Missing verifying key with empty signature -> error.
        let missing_key_empty_sig = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: Vec::new(),
            witness_verifying_key: None,
        };
        assert!(matches!(
            verify_witnessed_custodian_binding(&binding, &missing_key_empty_sig),
            Err(Error::BadPublicKey)
        ));

        // Missing verifying key with arbitrary 64-byte signature -> error.
        let missing_key_dummy_sig = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: vec![0xAB; 64],
            witness_verifying_key: None,
        };
        assert!(matches!(
            verify_witnessed_custodian_binding(&binding, &missing_key_dummy_sig),
            Err(Error::BadPublicKey)
        ));

        // Missing verifying key even with valid signature bytes -> error.
        let missing_key_valid_sig = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: valid_sig.clone(),
            witness_verifying_key: None,
        };
        assert!(matches!(
            verify_witnessed_custodian_binding(&binding, &missing_key_valid_sig),
            Err(Error::BadPublicKey)
        ));

        // Present verifying key with empty signature -> error.
        let empty_sig = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: Vec::new(),
            witness_verifying_key: Some(witness_sk.verifying_key().to_bytes()),
        };
        assert!(matches!(
            verify_witnessed_custodian_binding(&binding, &empty_sig),
            Err(Error::BadSignature)
        ));

        // Present verifying key with arbitrary 64-byte forged signature -> error.
        let forged_sig = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: vec![0xCD; 64],
            witness_verifying_key: Some(witness_sk.verifying_key().to_bytes()),
        };
        assert!(matches!(
            verify_witnessed_custodian_binding(&binding, &forged_sig),
            Err(Error::BadSignature)
        ));

        // Present verifying key mismatched against signing key -> error.
        let wrong_key = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: valid_sig.clone(),
            witness_verifying_key: Some(wrong_witness_sk.verifying_key().to_bytes()),
        };
        assert!(matches!(
            verify_witnessed_custodian_binding(&binding, &wrong_key),
            Err(Error::BadSignature)
        ));

        // Valid verifying key and valid signature -> succeeds.
        let valid = WitnessedCustodianBinding {
            binding: binding.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: valid_sig,
            witness_verifying_key: Some(witness_sk.verifying_key().to_bytes()),
        };
        verify_witnessed_custodian_binding(&binding, &valid).unwrap();
    }

    #[test]
    fn verify_and_pin_first_pin_gt_one_requires_verified_witness_signature() {
        const DID: &str = "did:plc:recoverytest000000000000000";
        const REC_1: &str = "did:web:recovery1.example";
        const REC_2: &str = "did:web:recovery2.example";
        const WITNESS_DID: &str = "did:web:witness.example";

        let vault = Vault::default();
        let device_sk = SigningKey::from_bytes(&[0x15; 32]);
        let device_vk = device_sk.verifying_key();
        let witness_sk = SigningKey::from_bytes(&[0x25; 32]);

        // Generation 2 binding on a fresh device (first pin).
        let gen2 = signed_binding(&device_sk, DID, REC_2, 2, Some(REC_1));

        // Without witness -> rejected by validate_transition.
        assert!(verify_and_pin_custodian_binding(&vault, &gen2, &device_vk, None).is_err());
        assert!(load_pinned_custodian_binding(&vault, DID)
            .unwrap()
            .is_none());

        // Unverified witness (witness_verifying_key: None) -> rejected, never pinned.
        let unverified_no_key = WitnessedCustodianBinding {
            binding: gen2.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: vec![0x99; 64],
            witness_verifying_key: None,
        };
        assert!(verify_and_pin_custodian_binding(
            &vault,
            &gen2,
            &device_vk,
            Some(&unverified_no_key),
        )
        .is_err());
        assert!(load_pinned_custodian_binding(&vault, DID)
            .unwrap()
            .is_none());

        // Forged witness signature with real key -> rejected, never pinned.
        let forged_witness = WitnessedCustodianBinding {
            binding: gen2.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: vec![0x42; 64],
            witness_verifying_key: Some(witness_sk.verifying_key().to_bytes()),
        };
        assert!(
            verify_and_pin_custodian_binding(&vault, &gen2, &device_vk, Some(&forged_witness),)
                .is_err()
        );
        assert!(load_pinned_custodian_binding(&vault, DID)
            .unwrap()
            .is_none());

        // Properly signed by witness -> accepted and pinned on first pin.
        let valid_sig = witness_sk
            .sign(&witness_custodian_signing_bytes(WITNESS_DID, &gen2))
            .to_bytes()
            .to_vec();
        let valid_witness = WitnessedCustodianBinding {
            binding: gen2.clone(),
            witness_did: WITNESS_DID.into(),
            witness_key_id: Some(format!("{WITNESS_DID}#labyrinth-witness-1")),
            witness_signature: valid_sig,
            witness_verifying_key: Some(witness_sk.verifying_key().to_bytes()),
        };
        let pinned =
            verify_and_pin_custodian_binding(&vault, &gen2, &device_vk, Some(&valid_witness))
                .unwrap();
        assert_eq!(pinned.share_generation, 2);
        assert_eq!(pinned.custodian_did, REC_2);
    }
}
