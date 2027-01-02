use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use labyrinth_protocol::receipt::{
    compute_archive_commitment, expected_receipt_key_id, sign_sequencer_receipt,
    SequencerReceiptPayload,
};
use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use openmls_traits::OpenMlsProvider;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::{json, Value};
use sha2::Sha256;

use super::*;
use crate::client::chat_wire::sign_clean_chat_mutation;
use crate::client::config::CatbirdMlsClientConfig;
use crate::client::traits::{
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore,
    PlatformTransport,
};
use crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope;
use crate::metadata::derive_metadata_key_from_group;
use crate::orchestrator::canonical_transport::{derive_key_id, CanonicalOperation};
use crate::orchestrator::MLSMessagePayload;
use crate::storage::{ConversationRow, MessageRow, OpenMlsKvStorage, RusqliteKvBackend};

const CIPHERSUITE: Ciphersuite = crate::CLEAN_CHAT_CIPHERSUITE;

const SEQUENCER_DID: &str = "did:web:sequencer.example.com";
const PINNED_SEQUENCER_DID: &str = "did:web:pinned.example.com";
const UNTRUSTED_SEQUENCER_DID: &str = "did:web:untrusted.example.com";
const DS_URL: &str = "https://sequencer.example.com";
const PDS_URL: &str = "https://pds.example.com";
const ALICE_DID: &str = "did:plc:aliceunitaaaaaaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobunitbbbbbbbbbbbbbbbbb";
const CAROL_DID: &str = "did:plc:carolunitccccccccccccccc";
const CONVO_ID: &str = "11111111-1111-4111-8111-111111111111";
const DEV_A1: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const DEV_A2: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const DEV_B1: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const DEV_C1: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

struct UnitMemKeyStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl UnitMemKeyStore {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

impl PlatformKeyStore for UnitMemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let mut g = self.map.lock().unwrap();
        Ok(g.entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x42; 32])
            .clone())
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.map.lock().unwrap().get(&key_id).cloned())
    }

    fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
        self.map.lock().unwrap().insert(key_id, bytes);
        Ok(())
    }

    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        let mut g = self.map.lock().unwrap();
        g.remove(&format!("db:{account_did_hash}"));
        g.remove(&format!("mls-signer:{account_did_hash}"));
        Ok(())
    }

    fn load_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        Ok(None)
    }

    fn store_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
        _token: String,
        _expires_at_ms: i64,
    ) -> Result<(), MLSError> {
        Ok(())
    }
}

#[derive(Default)]
struct SyncMockState {
    authority_keys: BTreeMap<String, P256SigningKey>,
    pds_devices: BTreeMap<String, Vec<(String, Vec<u8>)>>,
    pds_sync_records: BTreeMap<(String, String, String), Vec<u8>>,
    fail_next_did_resolve_for: Option<String>,
    entries_by_after: BTreeMap<i64, Vec<Value>>,
    conversation_state: Option<Value>,
    pending_leaf_recoveries: Vec<Value>,
    submitted_transitions: Vec<Value>,
    /// Sequence number of the next accepted transition; 2 when unset.
    next_transition_seq: Option<i64>,
    submitted_leaf_recoveries: Vec<Value>,
    return_leaf_recovery_already_open: bool,
    acked_welcomes: Vec<Value>,
    before_conversation_state_response: Option<Box<dyn FnOnce() + Send>>,
}

struct MlsSignerTransport<'a> {
    signer: &'a SignatureKeyPair,
    device_id: &'a str,
}

impl<'a> labyrinth::sign::TransportSigner for MlsSignerTransport<'a> {
    fn transport_public_key(&self) -> [u8; 32] {
        self.signer.public().try_into().expect("32-byte Ed25519 pk")
    }

    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.signer
            .sign(msg)
            .expect("ed25519 sign")
            .try_into()
            .expect("64-byte Ed25519 sig")
    }

    fn transport_device_id(&self) -> Option<&str> {
        Some(self.device_id)
    }
}

/// Seed a contiguous 2-epoch `blue.catbird.partridge.mailboxKeys` chain (`000000000000` ->
/// `000000000001`) into `SyncMockState::pds_sync_records` with CARv1 proofs signed under
/// `did#atproto`, where `ep0` is attested by `(ep0_device_id, ep0_signer)` and `ep1` is
/// attested by `(ep1_device_id, ep1_signer)`. Returns `(recovery_chain_proof, ep0.head, ep1.head)`.
fn seed_recovery_chain_proof(
    state: &Arc<Mutex<SyncMockState>>,
    did: &str,
    ep0_device_id: &str,
    ep0_signer: &SignatureKeyPair,
    ep1_device_id: &str,
    ep1_signer: &SignatureKeyPair,
) -> (Value, [u8; 32], [u8; 32]) {
    const COLLECTION: &str = "blue.catbird.partridge.mailboxKeys";
    let t0 = MlsSignerTransport {
        signer: ep0_signer,
        device_id: ep0_device_id,
    };
    let t1 = MlsSignerTransport {
        signer: ep1_signer,
        device_id: ep1_device_id,
    };
    let ep0_keys = labyrinth::mailbox::MailboxKeys::derive(&[0xB0; 32], 0);
    let ep1_keys = labyrinth::mailbox::MailboxKeys::derive(&[0xB1; 32], 1);
    let ep0 = labyrinth::mailbox::EpochPublic::sign(did, 0, &ep0_keys, [0x10; 32], None, None, &t0)
        .unwrap();
    let ep1 = labyrinth::mailbox::EpochPublic::sign(
        did,
        1,
        &ep1_keys,
        [0x11; 32],
        Some(ep0.head),
        Some(&ep0_keys.sig_secret),
        &t1,
    )
    .unwrap();
    let rec0 = serde_json::to_value(labyrinth::records::MailboxKeysRecord::from_public(
        &ep0,
        None,
        "2026-11-13T00:00:00.000Z".into(),
    ))
    .unwrap();
    let rec1 = serde_json::to_value(labyrinth::records::MailboxKeysRecord::from_public(
        &ep1,
        None,
        "2026-11-13T00:01:00.000Z".into(),
    ))
    .unwrap();
    let signing_key =
        petrel_spaces::SigningKeyPair::from_p256_bytes(&plc_atproto_secret(did).to_bytes())
            .unwrap();
    let (_, cbor0) = crate::repo_proof::encode_atproto_json_record_dagcbor(&rec0).unwrap();
    let (_, cbor1) = crate::repo_proof::encode_atproto_json_record_dagcbor(&rec1).unwrap();
    let (_, car0) = crate::repo_proof::build_repo_proof_car_v1(
        did,
        "3lb2zzzzzzzzz",
        &[(format!("{COLLECTION}/000000000000"), cbor0)],
        &signing_key,
    )
    .unwrap();
    let (_, car1) = crate::repo_proof::build_repo_proof_car_v1(
        did,
        "3lb2zzzzzzzzz",
        &[(format!("{COLLECTION}/000000000001"), cbor1)],
        &signing_key,
    )
    .unwrap();
    {
        let mut st = state.lock().unwrap();
        st.pds_sync_records.insert(
            (
                did.to_string(),
                COLLECTION.to_string(),
                "000000000000".to_string(),
            ),
            car0,
        );
        st.pds_sync_records.insert(
            (
                did.to_string(),
                COLLECTION.to_string(),
                "000000000001".to_string(),
            ),
            car1.clone(),
        );
    }
    let pk32: [u8; 32] = ep1_signer.public().try_into().expect("32-byte Ed25519 pk");
    let promotion_sig = labyrinth_protocol::epoch_chain::sign_promotion_sig(
        &ep1_keys.sig_secret.to_bytes(),
        did,
        ep1_device_id,
        &pk32,
        &ep1.head,
    )
    .unwrap();
    (
        chat_wire::build_recovery_chain_proof(1, &ep1.head, &promotion_sig, Some(&car1)),
        ep0.head,
        ep1.head,
    )
}

struct SyncMockTransport {
    state: Arc<Mutex<SyncMockState>>,
}

impl SyncMockTransport {
    fn new() -> (Arc<Self>, Arc<Mutex<SyncMockState>>) {
        let mut st = SyncMockState::default();
        st.authority_keys.insert(
            SEQUENCER_DID.to_string(),
            P256SigningKey::from_slice(&[11u8; 32]).unwrap(),
        );
        st.authority_keys.insert(
            PINNED_SEQUENCER_DID.to_string(),
            P256SigningKey::from_slice(&[22u8; 32]).unwrap(),
        );
        st.authority_keys.insert(
            UNTRUSTED_SEQUENCER_DID.to_string(),
            P256SigningKey::from_slice(&[33u8; 32]).unwrap(),
        );
        let state = Arc::new(Mutex::new(st));
        (
            Arc::new(Self {
                state: state.clone(),
            }),
            state,
        )
    }
}

fn json_http(status: u16, val: &Value) -> Result<PlatformHttpResponse, MLSError> {
    Ok(PlatformHttpResponse {
        status,
        headers: vec![PlatformHttpHeader {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        body: serde_json::to_vec(val).unwrap(),
    })
}

fn query_params(url: &str) -> BTreeMap<String, String> {
    let Some((_, q)) = url.split_once('?') else {
        return BTreeMap::new();
    };
    q.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((
                k.replace("%3A", ":").replace("%23", "#"),
                v.replace("%3A", ":").replace("%23", "#"),
            ))
        })
        .collect()
}

fn authority_did_doc(did: &str, sk: &P256SigningKey) -> Value {
    let sec1 = sk.verifying_key().to_sec1_point(true);
    let mut multikey = vec![0x80, 0x24];
    multikey.extend_from_slice(sec1.as_bytes());
    let multibase_str = multibase::encode(multibase::Base::Base58Btc, multikey);
    json!({
        "id": did,
        "verificationMethod": [{
            "id": expected_receipt_key_id(did),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multibase_str,
        }],
    })
}

fn plc_atproto_secret(did: &str) -> p256::SecretKey {
    let mut hasher = Sha256::new();
    hasher.update(b"catbird-sync-mock-atproto:");
    hasher.update(did.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    p256::SecretKey::from_slice(&digest).unwrap()
}

fn plc_did_doc(did: &str) -> Value {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    let did_key = petrel_spaces::kem::encode_p256_did_key(
        plc_atproto_secret(did)
            .public_key()
            .to_sec1_point(true)
            .as_bytes(),
    )
    .unwrap();
    json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#atproto"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": did_key.strip_prefix("did:key:").unwrap(),
        }],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": PDS_URL,
        }],
    })
}

impl PlatformTransport for SyncMockTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let q = query_params(&request.url);
        let mut st = self.state.lock().unwrap();
        if let Some(plc_did) = request.url.strip_prefix("https://plc.directory/") {
            if st.fail_next_did_resolve_for.as_deref() == Some(plc_did) {
                st.fail_next_did_resolve_for = None;
                return Err(MLSError::Internal("injected DID resolver outage".into()));
            }
            return json_http(200, &plc_did_doc(plc_did));
        }
        if request.url.ends_with("/.well-known/did.json") {
            let host = request
                .url
                .strip_prefix("https://")
                .or_else(|| request.url.strip_prefix("http://"))
                .unwrap_or(&request.url)
                .split('/')
                .next()
                .unwrap_or("sequencer.example.com");
            let did = format!("did:web:{host}");
            if let Some(sk) = st.authority_keys.get(&did) {
                return json_http(200, &authority_did_doc(&did, sk));
            }
        }
        if request
            .url
            .contains("/xrpc/com.atproto.identity.resolveDid")
        {
            let did = q.get("did").cloned().unwrap_or_default();
            if let Some(sk) = st.authority_keys.get(&did) {
                return json_http(200, &json!({ "didDoc": authority_did_doc(&did, sk) }));
            }
            return json_http(200, &json!({ "didDoc": plc_did_doc(&did) }));
        }
        if request
            .url
            .contains("/xrpc/blue.catbird.chat.getOwnDevices")
        {
            let actor_device = q.get("actorDeviceId").map(String::as_str);
            let owner_devices = st
                .pds_devices
                .values()
                .find(|devs| {
                    devs.iter()
                        .any(|(device_id, _)| Some(device_id.as_str()) == actor_device)
                })
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let items: Vec<Value> = owner_devices
                .iter()
                .map(|(device_id, public_key)| {
                    json!({
                        "device": {
                            "deviceId": device_id,
                            "status": "active",
                            "verificationTier": "verified",
                            "authGeneration": 1,
                            "signaturePublicKey": {
                                "$bytes": STANDARD.encode(public_key)
                            },
                        }
                    })
                })
                .collect();
            return json_http(200, &json!({ "items": items }));
        }
        if request.url.contains("/xrpc/com.atproto.sync.getRecord") {
            let did = q.get("did").cloned().unwrap_or_default();
            let collection = q.get("collection").cloned().unwrap_or_default();
            let rkey = q.get("rkey").cloned().unwrap_or_default();
            if let Some(car) = st.pds_sync_records.get(&(did, collection, rkey)).cloned() {
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![PlatformHttpHeader {
                        name: "content-type".to_string(),
                        value: "application/vnd.ipld.car".to_string(),
                    }],
                    body: car,
                });
            }
            return json_http(404, &json!({ "error": "RecordNotFound" }));
        }
        if request.url.contains("/xrpc/com.atproto.repo.listRecords") {
            if request
                .url
                .contains("collection=blue.catbird.chat.deviceRevocation")
            {
                return json_http(200, &json!({ "records": [] }));
            }
            let repo = q.get("repo").cloned().unwrap_or_default();
            let devices = st.pds_devices.get(&repo).cloned().unwrap_or_default();
            let mut records: Vec<Value> = devices
                .into_iter()
                .map(|(dev_id, pk)| {
                    let value = json!({
                        "$type": "blue.catbird.chat.device",
                        "algorithm": "Ed25519",
                        "mlsSignaturePublicKey": { "$bytes": STANDARD.encode(pk) },
                        "createdAt": "2026-11-14T00:00:00.000Z",
                    });
                    json!({
                        "uri": format!("at://{repo}/blue.catbird.chat.device/{dev_id}"),
                        "value": value,
                    })
                })
                .collect();
            let signing_key = petrel_spaces::SigningKeyPair::from_p256_bytes(
                &plc_atproto_secret(&repo).to_bytes(),
            )
            .unwrap();
            let mut paths = Vec::new();
            for row in &mut records {
                let (cid, dag) =
                    crate::repo_proof::encode_atproto_json_record_dagcbor(&row["value"]).unwrap();
                row["cid"] = json!(cid.to_string());
                paths.push((
                    row["uri"]
                        .as_str()
                        .unwrap()
                        .strip_prefix(&format!("at://{repo}/"))
                        .unwrap()
                        .to_owned(),
                    dag,
                ));
            }
            let (_, car) = crate::repo_proof::build_repo_proof_car_v1(
                &repo,
                "3lb2zzzzzzzzz",
                &paths,
                &signing_key,
            )
            .unwrap();
            for row in &mut records {
                row["proof"] = json!(STANDARD.encode(&car));
            }
            return json_http(200, &json!({ "records": records }));
        }
        if request.url.contains("/xrpc/blue.catbird.chat.getEntries") {
            let after = q
                .get("afterSeq")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let entries = st.entries_by_after.get(&after).cloned().unwrap_or_default();
            return json_http(200, &json!({ "entries": entries }));
        }
        if request
            .url
            .contains("/xrpc/blue.catbird.chat.getConversationState")
        {
            let state = st.conversation_state.clone().unwrap_or_else(|| json!({}));
            let pending_leaf_recoveries = st.pending_leaf_recoveries.clone();
            let before_response = st.before_conversation_state_response.take();
            drop(st);
            if let Some(before_response) = before_response {
                before_response();
            }
            return json_http(
                200,
                &json!({
                    "state": state,
                    "pendingLeafRecoveryRequests": pending_leaf_recoveries,
                    "pendingResetRequests": [],
                    "pendingLeaveRequests": [],
                    "accountDeletions": [],
                }),
            );
        }
        if request
            .url
            .contains("/xrpc/blue.catbird.chat.submitTransition")
        {
            let req_json: Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}")).unwrap();
            let sr = req_json["signedRequest"].clone();
            let body = &sr["body"];
            let cid = body["next"]["conversationId"]
                .as_str()
                .or_else(|| body["prior"]["conversationId"].as_str())
                .unwrap_or(CONVO_ID);
            let (_, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                &sr,
                chat_wire::signed_entry_kind(&json!({ "signedRequest": &sr })).unwrap(),
                &st.pds_devices
                    .get(body["actorDid"].as_str().unwrap_or_default())
                    .and_then(|list| {
                        list.iter()
                            .find(|(d, _)| Some(d.as_str()) == body["actorDeviceId"].as_str())
                    })
                    .map(|(_, pk)| pk.clone())
                    .unwrap(),
            )
            .unwrap();
            let seq = st.next_transition_seq.unwrap_or(2);
            let entry_id = body["transitionId"].as_str().unwrap_or("entry-2");
            let sk = st.authority_keys.get(SEQUENCER_DID).unwrap().clone();
            let receipt = sign_control_receipt(
                &sk,
                SEQUENCER_DID,
                body,
                &body["next"],
                entry_id,
                seq as u64,
                digest,
            );
            let entry = json!({
                "entryId": entry_id,
                "conversationId": cid,
                "seq": seq,
                "receivedAt": body["signedAt"],
                "signedRequest": sr,
                "sequencerReceipt": receipt,
            });
            st.submitted_transitions.push(entry.clone());
            return json_http(
                200,
                &json!({
                    "coordinates": body["next"],
                    "entry": entry,
                }),
            );
        }
        if request
            .url
            .contains("/xrpc/blue.catbird.chat.requestLeafRecovery")
        {
            let req_json: Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}")).unwrap();
            let body = req_json["signedRequest"]["body"].clone();
            st.submitted_leaf_recoveries.push(body.clone());
            if st.return_leaf_recovery_already_open {
                return json_http(
                    400,
                    &json!({
                        "error": "LeafRecoveryAlreadyOpen",
                        "message": "leaf recovery already open"
                    }),
                );
            }
            return json_http(
                200,
                &json!({
                    "recovery": {
                        "recoveryRequestId": body["recoveryRequestId"],
                        "conversationId": body["prior"]["conversationId"],
                        "requesterDid": body["actorDid"],
                        "requesterDeviceId": body["actorDeviceId"],
                        "recoveryKind": body["recoveryKind"],
                        "status": "open",
                        "boundCoordinate": body["prior"],
                        "expiresAt": "2099-01-01T00:00:00.000Z",
                    }
                }),
            );
        }
        if request
            .url
            .contains("/xrpc/blue.catbird.chat.acknowledgeWelcome")
        {
            let req_json: Value =
                serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}")).unwrap();
            st.acked_welcomes.push(req_json);
            return json_http(200, &json!({ "acknowledged": true }));
        }
        if request
            .url
            .contains("/xrpc/blue.catbird.chat.acknowledgeEntries")
        {
            return json_http(200, &json!({ "watermarkSeq": 1 }));
        }
        json_http(200, &json!({}))
    }

    fn connect_realtime_stream(&self, _url: String, _cursor: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn open_unit_client(
    tmp: &tempfile::TempDir,
    label: &str,
    did: &str,
    device_id: &str,
    transport: Arc<dyn PlatformTransport>,
    hooks: crate::sim_hooks::SimClientHooks,
) -> (Arc<CatbirdMlsClient>, Arc<UnitMemKeyStore>) {
    let ks = Arc::new(UnitMemKeyStore::new());
    let client = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join(label).to_string_lossy().into_owned(),
            account_did: did.to_string(),
            device_id: device_id.to_string(),
            home_ds_did: SEQUENCER_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        ks.clone(),
        transport,
        None,
        hooks,
    )
    .expect("open unit client");
    (client, ks)
}

#[allow(clippy::too_many_arguments)]
fn sign_control_receipt(
    sk: &P256SigningKey,
    authority_did: &str,
    body: &Value,
    coord: &Value,
    entry_id: &str,
    seq: u64,
    request_digest: [u8; 32],
) -> Value {
    let group_id = chat_wire::json_bytes(&coord["groupId"]).unwrap();
    let payload = SequencerReceiptPayload {
        sequencer_did: authority_did.to_string(),
        conversation_id: coord["conversationId"].as_str().unwrap().to_string(),
        group_id: group_id.clone(),
        epoch: coord["epoch"].as_u64().unwrap(),
        sender_device_did_url: format!(
            "{}#{}",
            body["actorDid"].as_str().unwrap(),
            body["actorDeviceId"].as_str().unwrap()
        ),
        entry_id: entry_id.to_string(),
        archive_commitment: request_digest,
        seq,
        issued_at_ms: 1_762_000_000_000,
    };
    let key_id = expected_receipt_key_id(authority_did);
    let signed = sign_sequencer_receipt(sk, &key_id, &payload).unwrap();
    json!({
        "sequencerDid": authority_did,
        "conversationId": payload.conversation_id,
        "generation": coord["generation"],
        "groupId": { "$bytes": STANDARD.encode(group_id) },
        "epoch": payload.epoch,
        "senderDid": body["actorDid"],
        "senderDeviceId": body["actorDeviceId"],
        "entryId": entry_id,
        "archiveCommitment": { "$bytes": STANDARD.encode(request_digest) },
        "seq": seq,
        "issuedAtMs": payload.issued_at_ms,
        "kid": signed.key_id,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_app_receipt(
    sk: &P256SigningKey,
    authority_did: &str,
    cid: &str,
    generation: i64,
    group_id: &[u8],
    epoch: u64,
    sender_did: &str,
    sender_device_id: &str,
    entry_id: &str,
    seq: u64,
    commitment: [u8; 32],
) -> Value {
    let payload = SequencerReceiptPayload {
        sequencer_did: authority_did.to_string(),
        conversation_id: cid.to_string(),
        group_id: group_id.to_vec(),
        epoch,
        sender_device_did_url: format!("{sender_did}#{sender_device_id}"),
        entry_id: entry_id.to_string(),
        archive_commitment: commitment,
        seq,
        issued_at_ms: 1_762_000_000_000,
    };
    let key_id = expected_receipt_key_id(authority_did);
    let signed = sign_sequencer_receipt(sk, &key_id, &payload).unwrap();
    json!({
        "sequencerDid": authority_did,
        "conversationId": cid,
        "generation": generation,
        "groupId": { "$bytes": STANDARD.encode(group_id) },
        "epoch": epoch,
        "senderDid": sender_did,
        "senderDeviceId": sender_device_id,
        "entryId": entry_id,
        "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
        "seq": seq,
        "issuedAtMs": payload.issued_at_ms,
        "kid": signed.key_id,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

fn build_kp_value_and_bundle(
    client: &CatbirdMlsClient,
    did: &str,
    device_id: &str,
) -> (SignatureKeyPair, KeyPackage, Value) {
    let now_secs = client.hooks.now_secs();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("ed25519 signer");
    let scoped = format!("{did}#{device_id}");
    let caps = Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    );
    let cred = CredentialWithKey {
        credential: BasicCredential::new(scoped.into_bytes()).into(),
        signature_key: signer.public().into(),
    };
    let (kp, kp_val) = client
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = client.hooks.openmls_provider(storage);
            signer
                .store(provider.storage())
                .map_err(|e| MLSError::Internal(format!("store signer: {e:?}")))?;
            let bundle = KeyPackage::builder()
                .key_package_lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + 86_400,
                ))
                .leaf_node_capabilities(caps)
                .build(CIPHERSUITE, &provider, &signer, cred)
                .map_err(|e| MLSError::Cryptography(format!("build KP: {e:?}")))?;
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap();
            let kp_ref = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .unwrap()
                .as_slice()
                .to_vec();
            let val = json!({
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                "sha256": STANDARD.encode(Sha256::digest(&kp_bytes)),
                "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
            });
            Ok((bundle.key_package().clone(), val))
        })
        .expect("build KP in db");
    (signer, kp, kp_val)
}

/// Seed a 1-member (or multi-member) active MLS group in `client.db`, returning
/// `(alice_signer, group_id, current_coords)`.
fn seed_active_group(
    client: &CatbirdMlsClient,
    cid: &str,
    sequencer_did: &str,
    generation: i64,
    last_seq: i64,
    extra_kps: &[KeyPackage],
) -> (SignatureKeyPair, Vec<u8>, Value) {
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("group signer");
    let group_id = vec![0x55; 32];
    let now_secs = client.hooks.now_secs();
    let now_ms = client.hooks.now_ms();
    let scoped = format!("{}#{}", client.normalized_did, client.config.device_id);
    let coords = client
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = client.hooks.openmls_provider(storage);
            signer
                .store(provider.storage())
                .map_err(|e| MLSError::Internal(format!("store signer: {e:?}")))?;
            let caps = Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[CIPHERSUITE]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            );
            let create_cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(CIPHERSUITE)
                .capabilities(caps)
                .lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + 29 * 86_400,
                ))
                .use_ratchet_tree_extension(true)
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(5)
                .sender_ratchet_configuration(
                    crate::types::GroupConfig::default().sender_ratchet_configuration(),
                )
                .build();
            let mut group = MlsGroup::new_with_group_id(
                &provider,
                &signer,
                &create_cfg,
                GroupId::from_slice(&group_id),
                CredentialWithKey {
                    credential: BasicCredential::new(scoped.into_bytes()).into(),
                    signature_key: signer.public().into(),
                },
            )
            .map_err(|e| MLSError::Cryptography(format!("new group: {e:?}")))?;
            if !extra_kps.is_empty() {
                group
                    .add_members(&provider, &signer, extra_kps)
                    .map_err(|e| MLSError::Cryptography(format!("add_members: {e:?}")))?;
                group
                    .merge_pending_commit(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("merge_pending_commit: {e:?}")))?;
            }
            let epoch = group.epoch().as_u64() as i64;
            let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            let metadata_key = derive_metadata_key_from_group(
                &mut group,
                provider.crypto(),
                provider.storage(),
                &group_id,
                epoch as u64,
            )
            .map_err(|e| MLSError::Cryptography(format!("derive fixture metadata key: {e}")))?;
            let metadata = crate::metadata::GroupMetadataV1::new("Unit Group", "");
            let metadata_snapshot = chat_wire::build_encrypted_metadata_snapshot_json_for_metadata(
                &metadata_key,
                &group_id,
                &uuid::Uuid::parse_str(cid)
                    .map_err(|e| MLSError::Internal(format!("fixture cid: {e}")))?,
                generation,
                epoch as u64,
                &gch,
                &ctag,
                "77777777-7777-4777-8777-777777777777",
                1,
                last_seq.max(0) as u64,
                &client.normalized_did,
                &client.config.device_id,
                1,
                signer.public(),
                &metadata,
                [0x5a; 12],
            )?;
            let coords = json!({
                "conversationId": cid,
                "generation": generation,
                "stateVersion": 1,
                "groupId": { "$bytes": STANDARD.encode(&group_id) },
                "epoch": epoch,
                "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
                "lifecycle": "active",
            });
            let canon = chat_wire::canonicalize_wire_coordinate(&coords, Some(cid))?;
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                generation,
                epoch,
                last_seq,
                space_uri: None,
                sequencer_did: sequencer_did.to_string(),
                title: Some("Unit Group".to_string()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.put_account_meta(&format!("conversation_kind:{cid}"), "group", now_ms)?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &canon.to_string(),
                now_ms,
            )?;
            tx.upsert_group_metadata(&chat_wire::group_metadata_row_from_v1(
                cid, 1, epoch, &metadata, now_ms,
            )?)?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &metadata_snapshot.to_string(),
                now_ms,
            )?;
            Ok(canon)
        })
        .expect("seed active group");
    (signer, group_id, coords)
}

#[test]
fn store_roster_clears_invitation_closed_only_for_pending_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, _) = SyncMockTransport::new();
    let (client, _) = open_unit_client(
        &tmp,
        "roster",
        ALICE_DID,
        DEV_A1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );

    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::invitation_closed_key(CONVO_ID, BOB_DID),
                "3",
                100,
            )?;
            tx.put_account_meta(
                &chat_wire::invitation_closed_key(CONVO_ID, CAROL_DID),
                "4",
                100,
            )?;
            tx.put_account_meta(
                &chat_wire::invitation_closed_key(CONVO_ID, ALICE_DID),
                "5",
                100,
            )?;
            let roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "pending" },
                CAROL_DID: { "role": "member", "status": "removed" },
            });
            store_roster(tx, CONVO_ID, &roster, 200)
        })
        .unwrap();

    client
        .db
        .read_tx(|tx| {
            assert_eq!(
                tx.get_account_meta(&chat_wire::verified_participant_admission_key(
                    CONVO_ID, ALICE_DID
                ))?,
                Some("true".to_string())
            );
            assert!(
                tx.get_account_meta(&chat_wire::invitation_closed_key(CONVO_ID, BOB_DID))?
                    .is_none(),
                "pending participant must clear closed invitation marker"
            );
            assert_eq!(
                tx.get_account_meta(&chat_wire::invitation_closed_key(CONVO_ID, CAROL_DID))?,
                Some("4".to_string()),
                "non-pending participant must preserve closed invitation marker"
            );
            assert_eq!(
                tx.get_account_meta(&chat_wire::invitation_closed_key(CONVO_ID, ALICE_DID))?,
                Some("5".to_string()),
                "active participant must preserve closed invitation marker"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn require_participant_enforces_roster_admission_seq_window_and_provenance() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (client, _) = open_unit_client(
        &tmp,
        "req_part",
        ALICE_DID,
        DEV_A1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (alice_signer, _, coords) = seed_active_group(&client, CONVO_ID, SEQUENCER_DID, 0, 1, &[]);
    let sk = state
        .lock()
        .unwrap()
        .authority_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();

    let mut keys_by_did: BTreeMap<String, Vec<AuthorizedPeerDeviceKey>> = BTreeMap::new();
    keys_by_did.insert(
        ALICE_DID.to_string(),
        vec![
            AuthorizedPeerDeviceKey {
                did: ALICE_DID.to_string(),
                device_id: DEV_A1.to_string(),
                signature_public_key: alice_signer.public().to_vec(),
            },
            AuthorizedPeerDeviceKey {
                did: ALICE_DID.to_string(),
                device_id: DEV_A2.to_string(),
                signature_public_key: alice_signer.public().to_vec(),
            },
        ],
    );

    // 1. `admission.is_some() && roster_active(...)`: each half alone must NOT short-circuit.
    // Put a seq=1 non-inviting entry so falling through reaches `reads_seq_one == true` -> `Err`.
    state.lock().unwrap().entries_by_after.insert(
        0,
        vec![json!({
            "seq": 1,
            "signedRequest": { "body": { "$type": "blue.catbird.chat.defs#metadataTransitionBody" } }
        })],
    );
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::verified_participant_admission_key(CONVO_ID, CAROL_DID),
                "true",
                100,
            )
        })
        .unwrap();
    assert!(
        client
            .require_participant(
                DEV_A1,
                &alice_signer,
                CONVO_ID,
                SEQUENCER_DID,
                CAROL_DID,
                None,
                5,
                &[],
                &keys_by_did,
            )
            .is_err(),
        "admission without active roster must not short-circuit"
    );

    client
        .db
        .write_tx(|tx| {
            let roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                CAROL_DID: { "role": "member", "status": "active" },
            });
            store_roster(tx, CONVO_ID, &roster, 100)?;
            tx.delete_account_meta(&chat_wire::verified_participant_admission_key(
                CONVO_ID, CAROL_DID,
            ))
        })
        .unwrap();
    assert!(
        client
            .require_participant(
                DEV_A1,
                &alice_signer,
                CONVO_ID,
                SEQUENCER_DID,
                CAROL_DID,
                None,
                5,
                &[],
                &keys_by_did,
            )
            .is_err(),
        "active roster without verified admission must not short-circuit"
    );

    // Clear roster so subsequent checks traverse `entries`.
    client
        .db
        .write_tx(|tx| clear_roster_baseline(tx, CONVO_ID))
        .unwrap();

    // 2. Strict window `seq > after_seq && seq < before_seq` (`after_seq = 0`, `before_seq = 5`):
    // Unsigned inviting entries at exact boundaries `seq = 0` and `seq = 5` (no `seq = 1`) must be
    // excluded, returning `Ok(None)` instead of selecting an unverified boundary entry (`Err`).
    let transition_id = "22222222-2222-4222-8222-222222222222";
    let mut next_coords = coords.clone();
    next_coords["stateVersion"] = json!(2);
    let invite_body = json!({
        "$type": "blue.catbird.chat.defs#policyTransitionBody",
        "signatureDomain": "CATBIRD-CHAT-POLICY\0",
        "transitionId": transition_id,
        "idempotencyKey": transition_id,
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": derive_key_id(alice_signer.public()),
        "authGeneration": 1,
        "signedAt": "2026-11-13T00:00:00.000Z",
        "prior": coords,
        "next": next_coords,
        "participantChanges": [{
            "$type": "blue.catbird.chat.defs#addParticipant",
            "userDid": CAROL_DID,
            "role": "member",
            "status": "pending",
            "invitationProvenance": {
                "invitationTransitionId": transition_id,
                "invitedByDid": ALICE_DID,
                "invitedByDeviceId": DEV_A1,
            }
        }],
    });
    let boundary_unsigned = |seq: i64| {
        json!({
            "seq": seq,
            "signedRequest": {
                "body": invite_body,
                "signature": { "$bytes": STANDARD.encode([0u8; 64]) },
            }
        })
    };
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(0, vec![boundary_unsigned(0), boundary_unsigned(5)]);
    assert_eq!(
        client
            .require_participant(
                DEV_A1,
                &alice_signer,
                CONVO_ID,
                SEQUENCER_DID,
                CAROL_DID,
                None,
                5,
                &[],
                &keys_by_did,
            )
            .unwrap(),
        None
    );

    // 3. Exact provenance guard (`*provenance == invited`):
    let prepared = sign_clean_chat_mutation(
        ALICE_DID,
        DEV_A1,
        Some(1),
        CanonicalOperation::SubmitTransition,
        &invite_body,
        &alice_signer,
    )
    .unwrap();
    let req_val: Value = serde_json::from_slice(prepared.body.as_deref().unwrap()).unwrap();
    let sr = req_val["signedRequest"].clone();
    let (_, req_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &sr,
        SignedMutationKind::PolicyTransition,
        alice_signer.public(),
    )
    .unwrap();
    let receipt = sign_control_receipt(
        &sk,
        SEQUENCER_DID,
        &invite_body,
        &next_coords,
        transition_id,
        2,
        req_digest,
    );
    let signed_invite_entry = json!({
        "entryId": transition_id,
        "conversationId": CONVO_ID,
        "seq": 2,
        "signedRequest": sr,
        "sequencerReceipt": receipt,
    });
    let exact_provenance = json!({
        "invitationTransitionId": transition_id,
        "invitedByDid": ALICE_DID,
        "invitedByDeviceId": DEV_A1,
    });
    assert_eq!(
        client
            .require_participant(
                DEV_A1,
                &alice_signer,
                CONVO_ID,
                SEQUENCER_DID,
                CAROL_DID,
                Some(&exact_provenance),
                5,
                std::slice::from_ref(&signed_invite_entry),
                &keys_by_did,
            )
            .unwrap(),
        Some(2)
    );

    let wrong_device_provenance = json!({
        "invitationTransitionId": transition_id,
        "invitedByDid": ALICE_DID,
        "invitedByDeviceId": DEV_A2,
    });
    assert!(
        client
            .require_participant(
                DEV_A1,
                &alice_signer,
                CONVO_ID,
                SEQUENCER_DID,
                CAROL_DID,
                Some(&wrong_device_provenance),
                5,
                std::slice::from_ref(&signed_invite_entry),
                &keys_by_did,
            )
            .is_err(),
        "provenance naming a different inviter device must be rejected even when its key verifies"
    );
}

#[test]
fn finish_received_archive_evidence_validates_outer_sender_own_device_and_counter_presence() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (client, _) = open_unit_client(
        &tmp,
        "finish_ev",
        ALICE_DID,
        DEV_A1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (_, group_id, _) = seed_active_group(&client, CONVO_ID, SEQUENCER_DID, 0, 5, &[]);
    let sk = state
        .lock()
        .unwrap()
        .authority_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();

    let stage_cached_message = |msg_id: &str, sender_did: &str, sender_dev: &str, seq: i64| {
        let sender_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let payload_json = serde_json::to_string(&MLSMessagePayload::text("hello unit")).unwrap();
        let nonce = [0x24u8; 32];
        let commitment = compute_archive_commitment(&nonce, payload_json.as_bytes());
        let sender_pk: [u8; 32] = sender_signer.public().try_into().unwrap();
        let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            sender_did,
            sender_dev,
            &sender_pk,
            CONVO_ID,
            msg_id,
            &commitment,
        );
        let attestation = OriginalSenderArchiveAttestationEnvelope {
            sender_did: sender_did.to_string(),
            sender_device_id: sender_dev.to_string(),
            sender_transport_public_key: sender_signer.public().to_vec(),
            signature: sender_signer.sign(&transcript).unwrap(),
        };
        let evidence = json!({
            "version": 1,
            "message_id": msg_id,
            "conversation_id": CONVO_ID,
            "group_id_hex": hex::encode(&group_id),
            "epoch": 0u64,
            "expected_member_dids": [ALICE_DID],
            "seq": 0i64,
            "sender_did": sender_did,
            "sender_device_id": sender_dev,
            "sequencer_did": SEQUENCER_DID,
            "space_uri": Value::Null,
            "plaintext_json": payload_json,
            "labyrinth_frame_json": payload_json,
            "mls_ciphertext_b64": STANDARD.encode([1u8; 16]),
            "frame_nonce_b64": STANDARD.encode(nonce),
            "sequencer_receipt_json": Value::Null,
            "original_sender_attestation_json": serde_json::to_string(&attestation).unwrap(),
            "created_at_ms": 1_000i64,
        });
        client
            .db
            .write_tx(|tx| {
                tx.insert_message(&MessageRow {
                    message_id: msg_id.to_string(),
                    conversation_id: CONVO_ID.to_string(),
                    group_id: group_id.clone(),
                    epoch: 0,
                    seq: 0,
                    sender_did: sender_did.to_string(),
                    sender_device_id: sender_dev.to_string(),
                    plaintext_json: payload_json.clone(),
                    created_at_ms: 1_000,
                    is_own: sender_did == ALICE_DID,
                })?;
                tx.put_labyrinth_state(
                    &format!("native.message:{CONVO_ID}:{msg_id}"),
                    &serde_json::to_vec(&evidence)?,
                    1_000,
                )
            })
            .unwrap();
        sign_app_receipt(
            &sk,
            SEQUENCER_DID,
            CONVO_ID,
            0,
            &group_id,
            0,
            sender_did,
            sender_dev,
            msg_id,
            seq as u64,
            commitment,
        )
    };

    // 1. Outer sender mismatch on device ID alone or DID alone must fail closed.
    let m1 = "33333333-3333-4333-8333-333333333331";
    let r1 = stage_cached_message(m1, BOB_DID, DEV_B1, 6);
    assert!(client
        .finish_received_archive_evidence(
            CONVO_ID,
            m1,
            6,
            m1,
            &r1,
            Some((BOB_DID, DEV_A1)),
            Some(1),
            DEV_A1,
        )
        .is_err());
    assert!(client
        .finish_received_archive_evidence(
            CONVO_ID,
            m1,
            6,
            m1,
            &r1,
            Some((ALICE_DID, DEV_B1)),
            Some(1),
            DEV_A1,
        )
        .is_err());

    // 2. Own `(ALICE_DID, DEV_A1)` never writes `peer_send_counter_key`.
    let m_own = "33333333-3333-4333-8333-333333333332";
    let r_own = stage_cached_message(m_own, ALICE_DID, DEV_A1, 5);
    client
        .finish_received_archive_evidence(
            CONVO_ID,
            m_own,
            5,
            m_own,
            &r_own,
            Some((ALICE_DID, DEV_A1)),
            Some(1),
            DEV_A1,
        )
        .unwrap();
    let own_counter_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, 0, ALICE_DID, DEV_A1);
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta(&own_counter_key))
            .unwrap(),
        None
    );

    // 3. Own sibling `(ALICE_DID, DEV_A2)` DOES record `peer_send_counter_key`.
    let m_sib = "33333333-3333-4333-8333-333333333333";
    let r_sib = stage_cached_message(m_sib, ALICE_DID, DEV_A2, 5);
    client
        .finish_received_archive_evidence(
            CONVO_ID,
            m_sib,
            5,
            m_sib,
            &r_sib,
            Some((ALICE_DID, DEV_A2)),
            Some(1),
            DEV_A1,
        )
        .unwrap();
    let sib_counter_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, 0, ALICE_DID, DEV_A2);
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta(&sib_counter_key))
            .unwrap(),
        Some("1".to_string())
    );

    // 4. `send_counter = None` (a counter this device cannot learn) completes the entry and
    // counts it, so the device's next counter is still compared exactly; it never refuses.
    let bob_counter_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, 0, BOB_DID, DEV_B1);
    client
        .db
        .write_tx(|tx| tx.put_account_meta(&bob_counter_key, "3", 1_000))
        .unwrap();
    client
        .finish_received_archive_evidence(
            CONVO_ID,
            m1,
            6,
            m1,
            &r1,
            Some((BOB_DID, DEV_B1)),
            None,
            DEV_A1,
        )
        .unwrap();
    let m_next = "33333333-3333-4333-8333-333333333335";
    let r_next = stage_cached_message(m_next, BOB_DID, DEV_B1, 7);
    client
        .finish_received_archive_evidence(
            CONVO_ID,
            m_next,
            7,
            m_next,
            &r_next,
            Some((BOB_DID, DEV_B1)),
            Some(5),
            DEV_A1,
        )
        .unwrap();
    assert_eq!(
        client
            .db
            .read_tx(|tx| crate::client::send_counter::list_send_counter_evidence(tx, CONVO_ID))
            .unwrap(),
        vec![],
        "3, one uncounted entry, then 5 is contiguous"
    );
    // A regressed counter is recorded alongside the authenticated message.
    let m_back = "33333333-3333-4333-8333-333333333336";
    let r_back = stage_cached_message(m_back, BOB_DID, DEV_B1, 8);
    client
        .finish_received_archive_evidence(
            CONVO_ID,
            m_back,
            8,
            m_back,
            &r_back,
            Some((BOB_DID, DEV_B1)),
            Some(5),
            DEV_A1,
        )
        .unwrap();
    let evidence = client
        .db
        .read_tx(|tx| crate::client::send_counter::list_send_counter_evidence(tx, CONVO_ID))
        .unwrap();
    let anomaly = evidence.last().unwrap();
    assert_eq!(
        (
            anomaly.kind.as_str(),
            anomaly.last,
            anomaly.received,
            anomaly.seq
        ),
        ("regressed", 5, 5, 8)
    );
}

#[test]
fn record_undecryptable_entry_tracks_sibling_counter_without_touching_own_device() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (client, _) = open_unit_client(
        &tmp,
        "undec",
        ALICE_DID,
        DEV_A1,
        transport.clone(),
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (sib_client, _) = open_unit_client(
        &tmp,
        "undec_sib",
        ALICE_DID,
        DEV_A2,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (sib_signer, sib_kp, _) = build_kp_value_and_bundle(&sib_client, ALICE_DID, DEV_A2);
    let (own_signer, group_id, _) =
        seed_active_group(&client, CONVO_ID, SEQUENCER_DID, 0, 0, &[sib_kp]);

    let sk = state
        .lock()
        .unwrap()
        .authority_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();
    let receipt_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    let keys = vec![
        AuthorizedPeerDeviceKey {
            did: ALICE_DID.to_string(),
            device_id: DEV_A1.to_string(),
            signature_public_key: own_signer.public().to_vec(),
        },
        AuthorizedPeerDeviceKey {
            did: ALICE_DID.to_string(),
            device_id: DEV_A2.to_string(),
            signature_public_key: sib_signer.public().to_vec(),
        },
    ];
    let convo_uuid = uuid::Uuid::parse_str(CONVO_ID).unwrap();

    let record_one =
        |msg_id: &str, seq: i64, dev_id: &str, signer: &SignatureKeyPair, counter: u64| {
            let msg_uuid = uuid::Uuid::parse_str(msg_id).unwrap();
            let commitment = [0x5Au8; 32];
            let sender_pk: [u8; 32] = signer.public().try_into().unwrap();
            let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                ALICE_DID,
                dev_id,
                &sender_pk,
                CONVO_ID,
                msg_id,
                &commitment,
            );
            let attestation = OriginalSenderArchiveAttestationEnvelope {
                sender_did: ALICE_DID.to_string(),
                sender_device_id: dev_id.to_string(),
                sender_transport_public_key: signer.public().to_vec(),
                signature: signer.sign(&transcript).unwrap(),
            };
            let aad_prior = chat_wire::build_aad_prior_coordinate(
                &convo_uuid,
                &group_id,
                0,
                1,
                1,
                &[8u8; 32],
                &[9u8; 32],
            );
            let signed_aad = json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                "generation": 0,
                "messageId": STANDARD.encode(msg_uuid.as_bytes()),
                "prior": aad_prior,
                "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
                "originalSenderAttestation": attestation.to_aad_json(),
            });
            let receipt = sign_app_receipt(
                &sk,
                SEQUENCER_DID,
                CONVO_ID,
                0,
                &group_id,
                1,
                ALICE_DID,
                dev_id,
                msg_id,
                seq as u64,
                commitment,
            );
            let evidence = chat_wire::UndecryptableEntryEvidence {
                version: 1,
                conversation_id: CONVO_ID.to_string(),
                message_id: msg_id.to_string(),
                entry_id: msg_id.to_string(),
                seq,
                epoch: 1,
                sender_did: ALICE_DID.to_string(),
                sender_device_id: dev_id.to_string(),
                send_counter: Some(counter),
                reason: "SecretReuseError".to_string(),
                recorded_at_ms: 2_000,
            };
            client
                .record_undecryptable_entry(&evidence, &signed_aad, &receipt, &receipt_sec1, &keys)
                .unwrap();
        };

    record_one(
        "44444444-4444-4444-8444-444444444441",
        1,
        DEV_A1,
        &own_signer,
        1,
    );
    let own_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, 1, ALICE_DID, DEV_A1);
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta(&own_key))
            .unwrap(),
        None
    );

    record_one(
        "44444444-4444-4444-8444-444444444442",
        2,
        DEV_A2,
        &sib_signer,
        1,
    );
    let sib_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, 1, ALICE_DID, DEV_A2);
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta(&sib_key))
            .unwrap(),
        Some("1".to_string())
    );
}

#[test]
fn record_undecryptable_entry_persists_history_gap_and_emits_event() {
    #[derive(Default)]
    struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);
    impl crate::client::PlatformChangeObserver for RecordingObserver {
        fn on_change(&self, event: PlatformChangeEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let observer = Arc::new(RecordingObserver::default());
    let ks = Arc::new(UnitMemKeyStore::new());
    let client = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("undec_gap").to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: DEV_A1.to_string(),
            home_ds_did: SEQUENCER_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        ks,
        transport.clone(),
        Some(observer.clone()),
        crate::sim_hooks::SimClientHooks::system_default(),
    )
    .expect("open client");
    let (own_signer, group_id, _) = seed_active_group(&client, CONVO_ID, SEQUENCER_DID, 0, 0, &[]);
    let sk = state
        .lock()
        .unwrap()
        .authority_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();
    let receipt_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    let keys = vec![AuthorizedPeerDeviceKey {
        did: ALICE_DID.to_string(),
        device_id: DEV_A1.to_string(),
        signature_public_key: own_signer.public().to_vec(),
    }];
    let convo_uuid = uuid::Uuid::parse_str(CONVO_ID).unwrap();
    let msg_id = "55555555-5555-4555-8555-555555555551";
    let msg_uuid = uuid::Uuid::parse_str(msg_id).unwrap();
    let commitment = [0x6Bu8; 32];
    let sender_pk: [u8; 32] = own_signer.public().try_into().unwrap();
    let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
        ALICE_DID,
        DEV_A1,
        &sender_pk,
        CONVO_ID,
        msg_id,
        &commitment,
    );
    let attestation = OriginalSenderArchiveAttestationEnvelope {
        sender_did: ALICE_DID.to_string(),
        sender_device_id: DEV_A1.to_string(),
        sender_transport_public_key: own_signer.public().to_vec(),
        signature: own_signer.sign(&transcript).unwrap(),
    };
    let aad_prior = chat_wire::build_aad_prior_coordinate(
        &convo_uuid,
        &group_id,
        0,
        1,
        1,
        &[8u8; 32],
        &[9u8; 32],
    );
    let signed_aad = json!({
        "protocolVersion": "1",
        "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
        "generation": 0,
        "messageId": STANDARD.encode(msg_uuid.as_bytes()),
        "prior": aad_prior,
        "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
        "originalSenderAttestation": attestation.to_aad_json(),
    });
    let receipt = sign_app_receipt(
        &sk,
        SEQUENCER_DID,
        CONVO_ID,
        0,
        &group_id,
        1,
        ALICE_DID,
        DEV_A1,
        msg_id,
        7,
        commitment,
    );
    let evidence = chat_wire::UndecryptableEntryEvidence {
        version: 1,
        conversation_id: CONVO_ID.to_string(),
        message_id: msg_id.to_string(),
        entry_id: msg_id.to_string(),
        seq: 7,
        epoch: 1,
        sender_did: ALICE_DID.to_string(),
        sender_device_id: DEV_A1.to_string(),
        send_counter: Some(1),
        reason: "SecretReuseError".to_string(),
        recorded_at_ms: 2_500,
    };

    let notified = client
        .record_undecryptable_entry(&evidence, &signed_aad, &receipt, &receipt_sec1, &keys)
        .unwrap();
    assert!(notified);

    let gaps = client.list_history_gaps(CONVO_ID).unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps[0].kind,
        crate::client::HistoryGapKind::UndecryptableEntry
    );
    assert_eq!(gaps[0].status, crate::client::HistoryGapStatus::Permanent);
    assert_eq!(gaps[0].seq_numbers, vec![7]);
    assert_eq!(gaps[0].message_id.as_deref(), Some(msg_id));
    assert_eq!(gaps[0].sender_did.as_deref(), Some(ALICE_DID));
    assert_eq!(gaps[0].sender_device_id.as_deref(), Some(DEV_A1));
    assert_eq!(gaps[0].reason.as_deref(), Some("SecretReuseError"));
    assert_eq!(
        *observer.0.lock().unwrap(),
        vec![PlatformChangeEvent::MessagesUpdated {
            conversation_id: CONVO_ID.to_string(),
        }]
    );

    // Recording the same undecryptable entry again is a no-op and does not emit another refresh.
    let notified_again = client
        .record_undecryptable_entry(&evidence, &signed_aad, &receipt, &receipt_sec1, &keys)
        .unwrap();
    assert!(!notified_again);
    assert_eq!(observer.0.lock().unwrap().len(), 1);
}

#[test]
fn fulfill_leaf_recovery_and_join_pending_welcome_boundary_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (alice, _) = open_unit_client(
        &tmp,
        "alice_lr",
        ALICE_DID,
        DEV_A1,
        transport.clone(),
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (bob, _) = open_unit_client(
        &tmp,
        "bob_lr",
        BOB_DID,
        DEV_B1,
        transport.clone(),
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (carol, _) = open_unit_client(
        &tmp,
        "carol_lr",
        CAROL_DID,
        DEV_C1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );

    let (alice_signer, _, prior_coords) =
        seed_active_group(&alice, CONVO_ID, SEQUENCER_DID, 0, 1, &[]);
    let (bob_signer, _, bob_kp_val) = build_kp_value_and_bundle(&bob, BOB_DID, DEV_B1);
    let (carol_signer, _, carol_kp_val) = build_kp_value_and_bundle(&carol, CAROL_DID, DEV_C1);
    let (_, _, alice_kp_val) = build_kp_value_and_bundle(&alice, ALICE_DID, DEV_A1);

    {
        let mut st = state.lock().unwrap();
        st.pds_devices.insert(
            ALICE_DID.to_string(),
            vec![(DEV_A1.to_string(), alice_signer.public().to_vec())],
        );
        st.pds_devices.insert(
            BOB_DID.to_string(),
            vec![(DEV_B1.to_string(), bob_signer.public().to_vec())],
        );
        st.pds_devices.insert(
            CAROL_DID.to_string(),
            vec![(DEV_C1.to_string(), carol_signer.public().to_vec())],
        );
        st.conversation_state = Some(json!({
            "conversationKind": "group",
            "sequencerDid": SEQUENCER_DID,
            "coordinates": prior_coords,
        }));
    }

    let make_recovery_view = |req_id: &str,
                              did: &str,
                              dev: &str,
                              kind: &str,
                              signer: &SignatureKeyPair,
                              kp_val: &Value,
                              admission_proof: Option<&Value>| {
        let body = chat_wire::leaf_recovery_request_body_with_admission_proof(
            req_id,
            did,
            dev,
            &derive_key_id(signer.public()),
            1,
            &prior_coords,
            kind,
            "2026-11-13T00:00:00.000Z",
            admission_proof,
        )
        .unwrap();
        let prepared = sign_clean_chat_mutation(
            did,
            dev,
            Some(1),
            CanonicalOperation::RequestLeafRecovery,
            &body,
            signer,
        )
        .unwrap();
        let req_json: Value = serde_json::from_slice(prepared.body.as_deref().unwrap()).unwrap();
        json!({
            "conversationId": CONVO_ID,
            "recoveryRequestId": req_id,
            "requesterDid": did,
            "requesterDeviceId": dev,
            "recoveryKind": kind,
            "boundCoordinate": prior_coords,
            "status": "open",
            "requestedAt": "2026-11-13T00:00:00.000Z",
            "expiresAt": "2099-01-01T00:00:00.000Z",
            "signedRequest": req_json["signedRequest"],
            "reservation": {
                "conversationId": CONVO_ID,
                "recoveryRequestId": req_id,
                "boundCoordinate": prior_coords,
                "requesterDid": did,
                "requesterDeviceId": dev,
                "requesterKeyId": derive_key_id(signer.public()),
                "requesterAuthGeneration": 1,
                "keyPackageRef": kp_val["keyPackageRef"],
                "cipherSuite": crate::CLEAN_CHAT_CIPHERSUITE_NAME,
                "purpose": "leafRecovery",
                "status": "active",
                "expiresAt": "2099-01-01T00:00:00.000Z",
                "keyPackage": kp_val,
            }
        })
    };

    // 1. Zero-leaf Carol asking for `"replace"` -> skipped cleanly (`Ok(0)`), never `AdmissionProofUnavailable`.
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "55555555-5555-4555-8555-555555555551",
        CAROL_DID,
        DEV_C1,
        "replace",
        &carol_signer,
        &carol_kp_val,
        None,
    )];
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        0
    );

    // 2. Own `(ALICE_DID, DEV_A1)` asking for `"add"` with no stored admission -> skipped (`Ok(0)`).
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "55555555-5555-4555-8555-555555555552",
        ALICE_DID,
        DEV_A1,
        "add",
        &alice_signer,
        &alice_kp_val,
        None,
    )];
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        0
    );

    // 3. Zero-leaf Carol asking for `"add"` with active roster row BUT missing `verified_participant_admission` -> `Err(AdmissionProofUnavailable)`.
    alice
        .db
        .write_tx(|tx| {
            let roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "active" },
                CAROL_DID: { "role": "member", "status": "active" },
            });
            store_roster(tx, CONVO_ID, &roster, 100)?;
            tx.delete_account_meta(&chat_wire::verified_participant_admission_key(
                CONVO_ID, CAROL_DID,
            ))
        })
        .unwrap();
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "55555555-5555-4555-8555-555555555553",
        CAROL_DID,
        DEV_C1,
        "add",
        &carol_signer,
        &carol_kp_val,
        None,
    )];
    assert!(matches!(
        alice.fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1),
        Err(MLSError::AdmissionProofUnavailable { .. })
    ));

    // 3b. P0 S2b: Bob's `"add"` without `admissionProof` must NOT be fulfilled (`Ok(0)`).
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "55555555-5555-4555-8555-55555555555a",
        BOB_DID,
        DEV_B1,
        "add",
        &bob_signer,
        &bob_kp_val,
        None,
    )];
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        0,
        "P0 S2b: add without admissionProof must not be fulfilled"
    );

    // 4. Fulfill Bob's valid `"add"` recovery (with CARv1-verified `#recoveryChainProof` anchored
    // to Alice's pinned Partridge epoch head for Bob), first confirming an unanchored
    // PDS-fabricated chain attested solely by the requester is rejected (`Ok(0)`).
    let bob_prior_signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    let (bob_unanchored_proof, _, _) =
        seed_recovery_chain_proof(&state, BOB_DID, DEV_B1, &bob_signer, DEV_B1, &bob_signer);
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "55555555-5555-4555-8555-55555555555b",
        BOB_DID,
        DEV_B1,
        "add",
        &bob_signer,
        &bob_kp_val,
        Some(&bob_unanchored_proof),
    )];
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        0,
        "P0 S2b: unanchored self-attested recoveryChainProof must be rejected"
    );

    let (bob_recovery_proof, bob_ep0_head, _bob_ep1_head) = seed_recovery_chain_proof(
        &state,
        BOB_DID,
        "bob-prior-dev-0",
        &bob_prior_signer,
        DEV_B1,
        &bob_signer,
    );
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::partridge_epoch_anchor_key(BOB_DID),
                &chat_wire::encode_partridge_epoch_anchor(0, &bob_ep0_head),
                100,
            )
        })
        .unwrap();
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "55555555-5555-4555-8555-555555555554",
        BOB_DID,
        DEV_B1,
        "add",
        &bob_signer,
        &bob_kp_val,
        Some(&bob_recovery_proof),
    )];
    // The call began while backup was ON. Complete an authenticated OFF control while recovery
    // discovery I/O is outstanding; GroupInfo must read policy after that I/O, not from preflight.
    let alice_db = alice.db.clone();
    state.lock().unwrap().before_conversation_state_response = Some(Box::new(move || {
        alice_db
            .write_tx(|tx| {
                crate::client::archive_policy::observe_frame(
                    tx,
                    &QueuedLabyrinthArchivePayload {
                        version: 1,
                        message_id: "55555555-5555-4555-8555-555555555559".into(),
                        conversation_id: CONVO_ID.into(),
                        group_id_hex: String::new(),
                        epoch: 0,
                        expected_member_dids: vec![],
                        seq: 2,
                        sender_did: ALICE_DID.into(),
                        sender_device_id: DEV_A1.into(),
                        sequencer_did: SEQUENCER_DID.into(),
                        space_uri: None,
                        plaintext_json: String::new(),
                        labyrinth_frame_json: json!({
                            "version": 1,
                            "messageType": "system",
                            "historyBackupChange": false,
                            "backupPolicy": 1,
                            "noBackup": true,
                        })
                        .to_string(),
                        mls_ciphertext_b64: String::new(),
                        frame_nonce_b64: None,
                        sequencer_receipt_json: None,
                        original_sender_attestation_json: None,
                        created_at_ms: 2,
                    },
                )
            })
            .unwrap();
    }));
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        1
    );
    assert!(
        !alice
            .db
            .read_tx(|tx| crate::client::archive_policy::current_enabled(tx, CONVO_ID))
            .unwrap(),
        "the OFF control completed during discovery"
    );

    let mut fulfillment = state
        .lock()
        .unwrap()
        .submitted_transitions
        .pop()
        .expect("fulfillment transition");
    let (_, f_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &fulfillment["signedRequest"],
        SignedMutationKind::LeafRecoveryFulfillment,
        alice_signer.public(),
    )
    .unwrap();
    let pinned_sk = state
        .lock()
        .unwrap()
        .authority_keys
        .get(PINNED_SEQUENCER_DID)
        .unwrap()
        .clone();
    let f_body = fulfillment["signedRequest"]["body"].clone();
    let next_coords = f_body["next"].clone();
    fulfillment["sequencerReceipt"] = sign_control_receipt(
        &pinned_sk,
        PINNED_SEQUENCER_DID,
        &f_body,
        &next_coords,
        f_body["transitionId"].as_str().unwrap(),
        2,
        f_digest,
    );
    let welcome_bytes_val = f_body["manifest"]["welcomeBundle"]["opaqueWelcome"].clone();
    {
        let mut st = state.lock().unwrap();
        st.entries_by_after.insert(1, vec![fulfillment]);
        st.conversation_state = Some(json!({
            "conversationKind": "group",
            "sequencerDid": UNTRUSTED_SEQUENCER_DID,
            "coordinates": next_coords,
        }));
    }

    // Seed retired ConversationRow on Bob (`group_id` has no MlsGroup in Bob's openmls_kv).
    bob.db
        .write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CONVO_ID.to_string(),
                group_id: vec![0x99; 32],
                generation: 0,
                epoch: 0,
                last_seq: 1,
                space_uri: None,
                sequencer_did: PINNED_SEQUENCER_DID.to_string(),
                title: Some("Retired".to_string()),
                unread_count: 2,
                updated_at_ms: 500,
            })
        })
        .unwrap();

    let w_env = json!({
        "welcomeId": "66666666-6666-4666-8666-666666666666",
        "transitionSeq": 2,
        "coordinates": next_coords,
        "opaqueWelcome": welcome_bytes_val,
    });
    assert!(
        bob.join_pending_welcome(DEV_B1, &bob_signer, 1, &w_env, CONVO_ID)
            .unwrap(),
        "retired row must retain non-empty pinned sequencer authority over state view"
    );
    let bob_row = bob
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    assert_eq!(bob_row.sequencer_did, PINNED_SEQUENCER_DID);
    assert_eq!(bob_row.unread_count, 2);
    assert!(
        !bob.db
            .read_tx(|tx| crate::client::archive_policy::current_enabled(tx, CONVO_ID))
            .unwrap(),
        "the recovery GroupInfo must attest the post-I/O OFF policy"
    );
}

#[test]
fn maybe_auto_self_update_respects_thresholds_group_kind_retired_and_closed_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, _) = SyncMockTransport::new();
    let base_now_ms = 1_762_000_000_000i64;

    let open_with_pcs = |label: &str, max_age_ms: i64, max_msgs: u64| {
        let mut hooks = crate::sim_hooks::SimClientHooks::system_default();
        hooks.clock = Arc::new(crate::sim_hooks::FixedStepClock::new(base_now_ms, 0));
        hooks.pcs_max_age_ms = max_age_ms;
        hooks.pcs_max_messages = max_msgs;
        let (client, _) =
            open_unit_client(&tmp, label, ALICE_DID, DEV_A1, transport.clone(), hooks);
        seed_active_group(&client, CONVO_ID, SEQUENCER_DID, 0, 1, &[]);
        client
    };

    let marker = format!("pcs_epoch_started_at:{CONVO_ID}:0:0");

    // Note: keystore holds no enrolled MLS signer, so any `self_update(cid)` call deterministically
    // returns `Err(...)`, while skipping `self_update` returns `Ok(())`.

    // 1. `pcs_max_age_ms = 100, pcs_max_messages = 0`:
    let c_age = open_with_pcs("pcs_age", 100, 0);
    // Exact boundary `age == 100` (`> 100` is false) -> `Ok(())`.
    c_age
        .db
        .write_tx(|tx| tx.put_account_meta(&marker, &(base_now_ms - 100).to_string(), base_now_ms))
        .unwrap();
    c_age.maybe_auto_self_update(CONVO_ID).unwrap();

    // `age == 50` with 1 stored message (`pcs_max_messages == 0` disabled) -> `Ok(())`.
    c_age
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&marker, &(base_now_ms - 50).to_string(), base_now_ms)?;
            tx.insert_message(&MessageRow {
                message_id: "66666666-6666-4666-8666-666666666661".to_string(),
                conversation_id: CONVO_ID.to_string(),
                group_id: vec![0x55; 32],
                epoch: 0,
                seq: 1,
                sender_did: ALICE_DID.to_string(),
                sender_device_id: DEV_A1.to_string(),
                plaintext_json: "{\"text\":\"m1\"}".to_string(),
                created_at_ms: base_now_ms,
                is_own: true,
            })
        })
        .unwrap();
    c_age.maybe_auto_self_update(CONVO_ID).unwrap();

    // `age == 101 > 100` on active group -> triggers `self_update` (`Err`).
    c_age
        .db
        .write_tx(|tx| tx.put_account_meta(&marker, &(base_now_ms - 101).to_string(), base_now_ms))
        .unwrap();
    assert!(c_age.maybe_auto_self_update(CONVO_ID).is_err());

    // Non-group (`conversation_kind` != `"group"`), active, unclosed -> skipped (`Ok(())`).
    c_age
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &format!("conversation_kind:{CONVO_ID}"),
                "direct",
                base_now_ms,
            )
        })
        .unwrap();
    c_age.maybe_auto_self_update(CONVO_ID).unwrap();

    // Restore `"group"`, mark conversation closed (active MLS group, not retired) -> skipped (`Ok(())`).
    c_age
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &format!("conversation_kind:{CONVO_ID}"),
                "group",
                base_now_ms,
            )?;
            tx.put_account_meta(
                &format!("conversation_closed:{CONVO_ID}"),
                "true",
                base_now_ms,
            )
        })
        .unwrap();
    c_age.maybe_auto_self_update(CONVO_ID).unwrap();

    // Unclose, but make conversation retired (point `group_id` at missing MlsGroup) -> skipped (`Ok(())`).
    c_age
        .db
        .write_tx(|tx| {
            tx.delete_account_meta(&format!("conversation_closed:{CONVO_ID}"))?;
            let mut row = tx.get_conversation(CONVO_ID)?.unwrap();
            row.group_id = vec![0xEE; 32];
            tx.upsert_conversation(&row)
        })
        .unwrap();
    c_age.maybe_auto_self_update(CONVO_ID).unwrap();

    // 2. `pcs_max_age_ms = 0` (disabled), `pcs_max_messages = 1`:
    let c_msg = open_with_pcs("pcs_msg", 0, 1);
    // `age = 500`, `message_count = 0` -> `Ok(())` (age threshold disabled when `pcs_max_age_ms == 0`).
    c_msg
        .db
        .write_tx(|tx| tx.put_account_meta(&marker, &(base_now_ms - 500).to_string(), base_now_ms))
        .unwrap();
    c_msg.maybe_auto_self_update(CONVO_ID).unwrap();

    // Exact boundary `message_count == 1 == pcs_max_messages` -> `Ok(())`.
    c_msg
        .db
        .write_tx(|tx| {
            tx.insert_message(&MessageRow {
                message_id: "66666666-6666-4666-8666-666666666662".to_string(),
                conversation_id: CONVO_ID.to_string(),
                group_id: vec![0x55; 32],
                epoch: 0,
                seq: 1,
                sender_did: ALICE_DID.to_string(),
                sender_device_id: DEV_A1.to_string(),
                plaintext_json: "{\"text\":\"m1\"}".to_string(),
                created_at_ms: base_now_ms,
                is_own: true,
            })
        })
        .unwrap();
    c_msg.maybe_auto_self_update(CONVO_ID).unwrap();

    // `message_count == 2 > pcs_max_messages` -> triggers `self_update` (`Err`).
    c_msg
        .db
        .write_tx(|tx| {
            tx.insert_message(&MessageRow {
                message_id: "66666666-6666-4666-8666-666666666663".to_string(),
                conversation_id: CONVO_ID.to_string(),
                group_id: vec![0x55; 32],
                epoch: 0,
                seq: 2,
                sender_did: ALICE_DID.to_string(),
                sender_device_id: DEV_A1.to_string(),
                plaintext_json: "{\"text\":\"m2\"}".to_string(),
                created_at_ms: base_now_ms,
                is_own: true,
            })
        })
        .unwrap();
    assert!(c_msg.maybe_auto_self_update(CONVO_ID).is_err());
}

#[test]
fn verify_application_prior_and_nse_deferred_marker_boundaries() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, _) = SyncMockTransport::new();
    let (client, _) = open_unit_client(
        &tmp,
        "prior_fork",
        ALICE_DID,
        DEV_A1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (signer, _, _) = seed_active_group(&client, CONVO_ID, SEQUENCER_DID, 1, 1, &[]);

    let coord_at = |generation: i64, epoch: i64, gch_byte: u8| {
        json!({
            "conversationId": CONVO_ID,
            "generation": generation,
            "stateVersion": 1,
            "groupId": { "$bytes": STANDARD.encode([0x55u8; 32]) },
            "epoch": epoch,
            "groupContextHash": { "$bytes": STANDARD.encode([gch_byte; 32]) },
            "confirmationTag": { "$bytes": STANDARD.encode([0x09u8; 32]) },
            "lifecycle": "active",
        })
    };
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &format!("conversation_coords:{CONVO_ID}"),
                &coord_at(1, 2, 0x08).to_string(),
                100,
            )
        })
        .unwrap();

    // 1. `prior_epoch = 1 < local_epoch = 2` (even with different hash) -> `Ok(())`.
    client
        .verify_application_prior_or_flag_fork(
            CONVO_ID,
            2,
            &json!({ "prior": coord_at(1, 1, 0xFE) }),
            || Ok(()),
        )
        .unwrap();

    // 2. `prior_epoch = 3 > local_epoch = 2` (same generation & hash) -> `WrongEpoch` (`!ForkDetected`).
    let err_ahead = client
        .verify_application_prior_or_flag_fork(
            CONVO_ID,
            2,
            &json!({ "prior": coord_at(1, 3, 0x08) }),
            || Ok(()),
        )
        .unwrap_err();
    assert!(!matches!(err_ahead, MLSError::ForkDetected { .. }));

    // 3. `prior_epoch == local_epoch == 2`, `prior.generation = 0 != local.generation = 1` -> `WrongEpoch`.
    let err_gen = client
        .verify_application_prior_or_flag_fork(
            CONVO_ID,
            2,
            &json!({ "prior": coord_at(0, 2, 0x08) }),
            || Ok(()),
        )
        .unwrap_err();
    assert!(!matches!(err_gen, MLSError::ForkDetected { .. }));

    // 4. `sync_conversation_entries` NSE deferred-control marker boundary (`< 1` invalid; `== 1` valid + cleared):
    let convo = client
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    client
        .db
        .write_tx(|tx| tx.put_pending_op(NSE_DEFERRED_CONTROL_OP, CONVO_ID, "0", 100))
        .unwrap();
    assert!(client
        .sync_conversation_entries(DEV_A1, &signer, &convo)
        .is_err());

    client
        .db
        .write_tx(|tx| tx.put_pending_op(NSE_DEFERRED_CONTROL_OP, CONVO_ID, "1", 100))
        .unwrap();
    assert_eq!(
        client
            .sync_conversation_entries(DEV_A1, &signer, &convo)
            .unwrap(),
        0
    );
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_pending_op(NSE_DEFERRED_CONTROL_OP, CONVO_ID))
            .unwrap(),
        None
    );
}

#[test]
fn apply_conversation_entries_reset_pruned_redelivery_fork_and_counter_boundaries() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (alice, _) = open_unit_client(
        &tmp,
        "apply_alice",
        ALICE_DID,
        DEV_A1,
        transport.clone(),
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (alice_sib, _) = open_unit_client(
        &tmp,
        "apply_sib",
        ALICE_DID,
        DEV_A2,
        transport.clone(),
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    // Give Bob the SAME UUID string `DEV_A1` as Alice's canonical device so we isolate
    // `sender_did == self.normalized_did` from `sender_device_id == canonical_dev_id`!
    let (bob_same_dev, _) = open_unit_client(
        &tmp,
        "apply_bob",
        BOB_DID,
        DEV_A1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );

    let (sib_signer, sib_kp, _) = build_kp_value_and_bundle(&alice_sib, ALICE_DID, DEV_A2);
    let (bob_signer, bob_kp, _) = build_kp_value_and_bundle(&bob_same_dev, BOB_DID, DEV_A1);
    let (alice_signer, group_id, coords) =
        seed_active_group(&alice, CONVO_ID, SEQUENCER_DID, 0, 1, &[sib_kp, bob_kp]);

    let sk = state
        .lock()
        .unwrap()
        .authority_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();
    {
        let mut st = state.lock().unwrap();
        st.pds_devices.insert(
            ALICE_DID.to_string(),
            vec![
                (DEV_A1.to_string(), alice_signer.public().to_vec()),
                (DEV_A2.to_string(), sib_signer.public().to_vec()),
            ],
        );
        st.pds_devices.insert(
            BOB_DID.to_string(),
            vec![(DEV_A1.to_string(), bob_signer.public().to_vec())],
        );
    }

    // Export group info / ratchet tree is already in Alice's DB; create independent sender MlsGroups
    // for `(ALICE_DID, DEV_A2)` and `(BOB_DID, DEV_A1)` by cloning Alice's openmls_kv into their DBs
    // or building a signed application entry! Wait: for `ForkDetected` (`L4821-4822`) and stale
    // `sendCounter` (`L4865`), lines 4790-4889 execute BEFORE `MlsGroup::process_message` (`L4986`)!
    // And for `entry_seq == current.last_seq` (`L4790`), let's build a real `Welcome` for Bob so Bob
    // creates real `PrivateMessage`s that Alice decrypts cleanly!
    let convo_uuid = uuid::Uuid::parse_str(CONVO_ID).unwrap();

    // 1. Own `LeaveRequest` at seq 2 must NOT write `verified_reset_request_key`; own `ResetRequest`
    // at seq 3 MUST write `verified_reset_request_key`.
    let leave_id = "77777777-7777-4777-8777-777777777771";
    let leave_body = json!({
        "$type": "blue.catbird.chat.defs#leaveRequestBody",
        "signatureDomain": "CATBIRD-CHAT-LEAVE-REQUEST\0",
        "leaveRequestId": leave_id,
        "idempotencyKey": leave_id,
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": derive_key_id(alice_signer.public()),
        "authGeneration": 1,
        "prior": coords,
        "signedAt": "2026-11-13T00:00:00.000Z",
    });
    let leave_prep = sign_clean_chat_mutation(
        ALICE_DID,
        DEV_A1,
        Some(1),
        CanonicalOperation::RequestLeave,
        &leave_body,
        &alice_signer,
    )
    .unwrap();
    let leave_sr = serde_json::from_slice::<Value>(leave_prep.body.as_deref().unwrap()).unwrap()
        ["signedRequest"]
        .clone();
    let (_, leave_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &leave_sr,
        SignedMutationKind::LeaveRequest,
        alice_signer.public(),
    )
    .unwrap();
    let leave_entry = json!({
        "$type": "blue.catbird.chat.defs#leaveRequestEntry",
        "entryId": leave_id,
        "conversationId": CONVO_ID,
        "seq": 2,
        "receivedAt": "2026-11-13T00:00:00.000Z",
        "signedRequest": leave_sr,
        "sequencerReceipt": sign_control_receipt(&sk, SEQUENCER_DID, &leave_body, &coords, leave_id, 2, leave_digest),
    });

    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(1, vec![leave_entry]);
    let convo_row = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_account_meta(&chat_wire::verified_reset_request_key(CONVO_ID)))
            .unwrap(),
        None,
        "own LeaveRequest must never write verified_reset_request_key"
    );

    // 2. Pruned application entries (`L4753-4754`):
    // Pre-seed counters for own `(ALICE_DID, DEV_A1)` = `"3"` and sibling `(ALICE_DID, DEV_A2)` = `"3"`.
    let epoch = coords["epoch"].as_i64().unwrap();
    let own_counter_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, epoch, ALICE_DID, DEV_A1);
    let sib_counter_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, epoch, ALICE_DID, DEV_A2);
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&own_counter_key, "3", 100)?;
            tx.put_account_meta(&sib_counter_key, "3", 100)
        })
        .unwrap();

    let pruned_own_id = "77777777-7777-4777-8777-777777777772";
    let pruned_sib_id = "77777777-7777-4777-8777-777777777773";
    let pruned_own = json!({
        "$type": crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
        "entryId": pruned_own_id,
        "conversationId": CONVO_ID,
        "seq": 3,
        "payloadPruned": true,
        "sequencerReceipt": sign_app_receipt(&sk, SEQUENCER_DID, CONVO_ID, 0, &group_id, epoch as u64, ALICE_DID, DEV_A1, pruned_own_id, 3, [9u8; 32]),
    });
    let pruned_sib = json!({
        "$type": crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
        "entryId": pruned_sib_id,
        "conversationId": CONVO_ID,
        "seq": 4,
        "payloadPruned": true,
        "sequencerReceipt": sign_app_receipt(&sk, SEQUENCER_DID, CONVO_ID, 0, &group_id, epoch as u64, ALICE_DID, DEV_A2, pruned_sib_id, 4, [9u8; 32]),
    });
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(2, vec![pruned_own, pruned_sib]);
    let convo_row = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_account_meta(&own_counter_key))
            .unwrap(),
        Some("3".to_string()),
        "pruned entry from own device must not advance peer_send_counter_key"
    );
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_account_meta(&sib_counter_key))
            .unwrap(),
        Some("3".to_string()),
        "a pruned entry never invents a counter for the sibling device"
    );
    // Never received here: each pruned entry leaves receipt evidence and a neutral placeholder,
    // and counts once toward the sibling's next counter.
    for pruned_id in [pruned_own_id, pruned_sib_id] {
        assert!(alice
            .db
            .read_tx(|tx| tx
                .get_labyrinth_state(&chat_wire::unavailable_message_key(CONVO_ID, pruned_id)))
            .unwrap()
            .is_some());
        let row = alice
            .db
            .read_tx(|tx| tx.get_message(pruned_id))
            .unwrap()
            .expect("placeholder row");
        assert!(row
            .plaintext_json
            .contains(chat_wire::UNAVAILABLE_MESSAGE_NOTICE));
    }
    let continuity: crate::client::send_counter::PeerCounterContinuity = serde_json::from_str(
        &alice
            .db
            .read_tx(|tx| {
                tx.get_account_meta(&crate::client::send_counter::peer_send_continuity_key(
                    CONVO_ID, 0, ALICE_DID, DEV_A2,
                ))
            })
            .unwrap()
            .expect("sibling continuity"),
    )
    .unwrap();
    assert_eq!((continuity.counter, continuity.skipped), (3, 1));

    // Helper to build a signed `applicationMessageEntry` at `seq` (before ciphertext decryption).
    let make_signed_app_entry = |msg_id: &str,
                                 seq: i64,
                                 actor_did: &str,
                                 actor_dev: &str,
                                 outer_signer: &SignatureKeyPair,
                                 prior: &Value,
                                 send_counter: u64,
                                 att_dev: &str,
                                 att_signer: &SignatureKeyPair,
                                 ct_bytes: &[u8]| {
        let msg_uuid = uuid::Uuid::parse_str(msg_id).unwrap();
        let commitment = [0x33u8; 32];
        let sender_pk: [u8; 32] = att_signer.public().try_into().unwrap();
        let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            actor_did,
            att_dev,
            &sender_pk,
            CONVO_ID,
            msg_id,
            &commitment,
        );
        let attestation = OriginalSenderArchiveAttestationEnvelope {
            sender_did: actor_did.to_string(),
            sender_device_id: att_dev.to_string(),
            sender_transport_public_key: att_signer.public().to_vec(),
            signature: att_signer.sign(&transcript).unwrap(),
        };
        let gch = chat_wire::json_bytes(&prior["groupContextHash"]).unwrap();
        let ctag = chat_wire::json_bytes(&prior["confirmationTag"]).unwrap();
        let aad_prior =
            chat_wire::build_aad_prior_coordinate(&convo_uuid, &group_id, 0, 1, epoch, &gch, &ctag);
        let aad_val = json!({
            "protocolVersion": "1",
            "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
            "generation": 0,
            "messageId": STANDARD.encode(msg_uuid.as_bytes()),
            "prior": aad_prior,
            "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
            "originalSenderAttestation": attestation.to_aad_json(),
        });
        let body = json!({
            "$type": "blue.catbird.chat.defs#applicationSendBody",
            "signatureDomain": "CATBIRD-CHAT-MESSAGE\0",
            "messageId": msg_id,
            "actorDid": actor_did,
            "actorDeviceId": actor_dev,
            "keyId": derive_key_id(outer_signer.public()),
            "authGeneration": 1,
            "sendCounter": send_counter,
            "signedAt": "2026-11-13T00:00:00.000Z",
            "prior": prior,
            "aad": aad_val,
            "applicationMessage": {
                "framing": "mlsMessage",
                "contentType": "privateMessageApplication",
                "bytes": { "$bytes": STANDARD.encode(ct_bytes) },
                "sha256": { "$bytes": STANDARD.encode(Sha256::digest(ct_bytes)) },
            },
            "blobBindings": [],
        });
        let prep = sign_clean_chat_mutation(
            actor_did,
            actor_dev,
            Some(1),
            CanonicalOperation::SendMessage,
            &body,
            outer_signer,
        )
        .unwrap();
        let sr = serde_json::from_slice::<Value>(prep.body.as_deref().unwrap()).unwrap()
            ["signedRequest"]
            .clone();
        let receipt = sign_app_receipt(
            &sk,
            SEQUENCER_DID,
            CONVO_ID,
            0,
            &group_id,
            epoch as u64,
            actor_did,
            att_dev,
            msg_id,
            seq as u64,
            commitment,
        );
        json!({
            "$type": crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
            "entryId": msg_id,
            "conversationId": CONVO_ID,
            "seq": seq,
            "receivedAt": "2026-11-13T00:00:00.000Z",
            "signedRequest": sr,
            "sequencerReceipt": receipt,
        })
    };

    // 3. Fork-evidence attestation checks (`L4821-4822`):
    // Forked prior at current epoch (`gch` differs from local `coords`):
    let mut forked_prior = coords.clone();
    forked_prior["groupContextHash"] = json!({ "$bytes": STANDARD.encode([0xDDu8; 32]) });

    // (a) Mismatched `attestation.sender_device_id` (`DEV_B1 != DEV_A1`) with matching key ->
    // must reject with `Cryptography`, NOT `ForkDetected` (`fork_detected_key` stays `None`).
    let fork_bad_dev = make_signed_app_entry(
        "77777777-7777-4777-8777-777777777774",
        5,
        BOB_DID,
        DEV_A1,
        &bob_signer,
        &forked_prior,
        1,
        DEV_B1,
        &bob_signer,
        &[0u8; 8],
    );
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(4, vec![fork_bad_dev]);
    let convo_row = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    let err_dev = alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .unwrap_err();
    assert!(!matches!(err_dev, MLSError::ForkDetected { .. }));
    assert!(
        err_dev
            .to_string()
            .contains("fork evidence sender is not the signed current leaf"),
        "expected fork sender device check failure, got: {err_dev}"
    );
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_account_meta(&chat_wire::fork_detected_key(CONVO_ID)))
            .unwrap(),
        None
    );

    // (b) Mismatched `attestation.sender_transport_public_key` (`rogue_signer != bob_signer`) with
    // matching `(BOB_DID, DEV_A1)` -> must reject with `Cryptography`, NOT `ForkDetected`.
    let rogue_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let fork_bad_key = make_signed_app_entry(
        "77777777-7777-4777-8777-777777777775",
        5,
        BOB_DID,
        DEV_A1,
        &bob_signer,
        &forked_prior,
        1,
        DEV_A1,
        &rogue_signer,
        &[0u8; 8],
    );
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(4, vec![fork_bad_key]);
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    let err_key = alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .unwrap_err();
    assert!(!matches!(err_key, MLSError::ForkDetected { .. }));
    assert!(
        err_key
            .to_string()
            .contains("fork evidence sender is not the signed current leaf"),
        "expected fork sender transport key check failure, got: {err_key}"
    );
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_account_meta(&chat_wire::fork_detected_key(CONVO_ID)))
            .unwrap(),
        None
    );

    // 4. Stale `sendCounter` on both a peer and an own sibling is evidence only. These two
    // malformed MLS bodies still fail at deserialization; no message is delivered.
    let bob_same_dev_key = chat_wire::peer_send_counter_key(CONVO_ID, 0, epoch, BOB_DID, DEV_A1);
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&bob_same_dev_key, "10", 100)?;
            tx.put_account_meta(&sib_counter_key, "10", 100)
        })
        .unwrap();

    let stale_bob = make_signed_app_entry(
        "77777777-7777-4777-8777-777777777776",
        5,
        BOB_DID,
        DEV_A1,
        &bob_signer,
        &coords,
        1,
        DEV_A1,
        &bob_signer,
        &[0u8; 8],
    );
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(4, vec![stale_bob]);
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    let err_stale_bob = alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .unwrap_err();
    assert!(
        err_stale_bob.to_string().contains("deserialize app msg"),
        "peer sharing device UUID string still rejects malformed MLS bytes: {err_stale_bob}"
    );

    let stale_sib = make_signed_app_entry(
        "77777777-7777-4777-8777-777777777777",
        5,
        ALICE_DID,
        DEV_A2,
        &sib_signer,
        &coords,
        1,
        DEV_A2,
        &sib_signer,
        &[0u8; 8],
    );
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(4, vec![stale_sib]);
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    let err_stale_sib = alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .unwrap_err();
    assert!(
        err_stale_sib.to_string().contains("deserialize app msg"),
        "own sibling device still rejects malformed MLS bytes: {err_stale_sib}"
    );

    // 5. Re-delivery at `entry_seq == current.last_seq`:
    // Without a pending archive receipt at `seq == 4`, re-delivery at cursor is skipped (`Ok(())`).
    // With a pending archive receipt at `seq == 4`, `cursor_seq` rewinds to `3` and `peer_counter`
    // stays `None` (`entry_seq > current.last_seq` is false), reaching `deserialize app msg`.
    let redeliver_msg_id = "77777777-7777-4777-8777-777777777778";
    let redelivered_at_cursor = make_signed_app_entry(
        redeliver_msg_id,
        4,
        BOB_DID,
        DEV_A1,
        &bob_signer,
        &coords,
        10,
        DEV_A1,
        &bob_signer,
        &[0u8; 8],
    );
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(4, vec![redelivered_at_cursor.clone()]);
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    let repeated_page = alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .expect_err("an exclusive page repeating its cursor cannot advance the stream");
    assert!(repeated_page.to_string().contains("no sequence progress"));

    alice
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                NATIVE_ARCHIVE_RECEIPT_OP,
                redeliver_msg_id,
                &json!({
                    "conversation_id": CONVO_ID,
                    "seq": 4,
                    "entry_id": redeliver_msg_id,
                })
                .to_string(),
                100,
            )
        })
        .unwrap();
    {
        let mut st = state.lock().unwrap();
        st.entries_by_after.remove(&4);
        st.entries_by_after.insert(3, vec![redelivered_at_cursor]);
    }
    let mut pass = EntryPass {
        max_seq: convo_row.last_seq,
        ..EntryPass::default()
    };
    let err_redeliver = alice
        .apply_conversation_entries(
            DEV_A1,
            &alice_signer,
            &convo_row,
            &mut pass,
            &mut Vec::new(),
        )
        .unwrap_err();
    assert!(
        err_redeliver.to_string().contains("deserialize app msg"),
        "entry at current.last_seq must bypass fresh sendCounter monotonicity check: {err_redeliver}"
    );
}

#[test]
fn kicked_device_rejoins_same_conversation_via_welcome_and_decrypts_new_messages() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (alice, _) = open_unit_client(
        &tmp,
        "alice_rejoin",
        ALICE_DID,
        DEV_A1,
        transport.clone(),
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (bob, _) = open_unit_client(
        &tmp,
        "bob_rejoin",
        BOB_DID,
        DEV_B1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );

    let now_secs = alice.hooks.now_secs();
    let now_ms = alice.hooks.now_ms();
    let (bob_signer, bob_initial_kp, _) = build_kp_value_and_bundle(&bob, BOB_DID, DEV_B1);

    // Build Alice + Bob active group at generation 0, epoch 1, seq 1, stateVersion 1.
    let alice_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let group_id = vec![0x66; 32];
    let convo_uuid = uuid::Uuid::parse_str(CONVO_ID).unwrap();
    let (welcome_bytes_init, epoch1_coords, epoch1_snap) = alice
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = alice.hooks.openmls_provider(storage);
            alice_signer
                .store(provider.storage())
                .map_err(|e| MLSError::Internal(format!("store alice signer: {e:?}")))?;
            let caps = Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[CIPHERSUITE]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            );
            let create_cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(CIPHERSUITE)
                .capabilities(caps)
                .lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + 29 * 86_400,
                ))
                .use_ratchet_tree_extension(true)
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(5)
                .sender_ratchet_configuration(
                    crate::types::GroupConfig::default().sender_ratchet_configuration(),
                )
                .build();
            let mut group = MlsGroup::new_with_group_id(
                &provider,
                &alice_signer,
                &create_cfg,
                GroupId::from_slice(&group_id),
                CredentialWithKey {
                    credential: BasicCredential::new(format!("{ALICE_DID}#{DEV_A1}").into_bytes())
                        .into(),
                    signature_key: alice_signer.public().into(),
                },
            )
            .map_err(|e| MLSError::Cryptography(format!("new group: {e:?}")))?;
            let (_, welcome_out, _) = group
                .add_members(&provider, &alice_signer, &[bob_initial_kp])
                .map_err(|e| MLSError::Cryptography(format!("add bob: {e:?}")))?;
            group
                .merge_pending_commit(&provider)
                .map_err(|e| MLSError::Cryptography(format!("merge init: {e:?}")))?;
            let welcome_bytes = welcome_out
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize welcome: {e:?}")))?;
            let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            let meta_key = derive_metadata_key_from_group(
                &mut group,
                provider.crypto(),
                provider.storage(),
                &group_id,
                1,
            )
            .map_err(|e| MLSError::Cryptography(format!("meta key: {e:?}")))?;
            let meta = crate::metadata::GroupMetadataV1::new("Rejoin Group", "");
            let snap = chat_wire::build_encrypted_metadata_snapshot_json_for_metadata(
                &meta_key,
                &group_id,
                &convo_uuid,
                0,
                1,
                &gch,
                &ctag,
                "77777777-7777-4777-8777-777777777701",
                1,
                1,
                ALICE_DID,
                DEV_A1,
                1,
                alice_signer.public(),
                &meta,
                [0x41; 12],
            )?;
            let coords = chat_wire::canonicalize_wire_coordinate(
                &json!({
                    "conversationId": CONVO_ID,
                    "generation": 0,
                    "stateVersion": 1,
                    "groupId": { "$bytes": STANDARD.encode(&group_id) },
                    "epoch": 1,
                    "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                    "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
                    "lifecycle": "active",
                }),
                Some(CONVO_ID),
            )?;
            let init_roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "active" },
            });
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CONVO_ID.to_string(),
                group_id: group_id.clone(),
                generation: 0,
                epoch: 1,
                last_seq: 1,
                space_uri: None,
                sequencer_did: SEQUENCER_DID.to_string(),
                title: Some("Rejoin Group".to_string()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "group", now_ms)?;
            tx.put_account_meta(
                &format!("conversation_coords:{CONVO_ID}"),
                &coords.to_string(),
                now_ms,
            )?;
            tx.upsert_group_metadata(&chat_wire::group_metadata_row_from_v1(
                CONVO_ID, 1, 1, &meta, now_ms,
            )?)?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{CONVO_ID}"),
                &snap.to_string(),
                now_ms,
            )?;
            store_roster(tx, CONVO_ID, &init_roster, now_ms)?;
            Ok((welcome_bytes, coords, snap))
        })
        .unwrap();

    // Install initial Welcome on Bob at epoch 1, seq 1.
    bob.db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = bob.hooks.openmls_provider(storage);
            let msg_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes_init).unwrap();
            let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
                panic!("expected Welcome");
            };
            let staged = crate::sim_hooks::build_staged_welcome_at(
                &provider,
                &build_join_config(),
                welcome,
                None,
                now_secs,
            )
            .unwrap();
            let _group = staged.into_group(&provider).unwrap();
            let init_roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "active" },
            });
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CONVO_ID.to_string(),
                group_id: group_id.clone(),
                generation: 0,
                epoch: 1,
                last_seq: 1,
                space_uri: None,
                sequencer_did: SEQUENCER_DID.to_string(),
                title: Some("Rejoin Group".to_string()),
                unread_count: 3,
                updated_at_ms: now_ms,
            })?;
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "group", now_ms)?;
            tx.put_account_meta(
                &format!("conversation_coords:{CONVO_ID}"),
                &epoch1_coords.to_string(),
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{CONVO_ID}"),
                &epoch1_snap.to_string(),
                now_ms,
            )?;
            tx.put_account_meta(
                "enrolled_signer_json",
                &serde_json::to_string(&bob_signer).unwrap(),
                now_ms,
            )?;
            tx.put_account_meta("auth_generation", "1", now_ms)?;
            if let Some(raw_status) = tx.get_labyrinth_state("status_json")? {
                let mut status: crate::client::LabyrinthBackupStatus =
                    serde_json::from_slice(&raw_status)?;
                status.backup_enabled = false;
                tx.put_labyrinth_state("status_json", &serde_json::to_vec(&status)?, now_ms)?;
            }
            store_roster(tx, CONVO_ID, &init_roster, now_ms)?;
            Ok(())
        })
        .unwrap();

    // Register PDS keys for Alice and Bob.
    {
        let mut st = state.lock().unwrap();
        st.pds_devices.insert(
            ALICE_DID.to_string(),
            vec![(DEV_A1.to_string(), alice_signer.public().to_vec())],
        );
        st.pds_devices.insert(
            BOB_DID.to_string(),
            vec![(DEV_B1.to_string(), bob_signer.public().to_vec())],
        );
    }

    // Step 1: Alice kicks Bob's leaf (epoch 1 -> 2, stateVersion 1 -> 2, seq 2).
    let (kick_entry, epoch2_coords) = alice
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = alice.hooks.openmls_provider(storage);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
                .unwrap()
                .unwrap();
            let bob_leaf = group
                .members()
                .find(|m| {
                    m.credential.serialized_content() == format!("{BOB_DID}#{DEV_B1}").as_bytes()
                })
                .unwrap()
                .index;
            let transition_uuid =
                uuid::Uuid::parse_str("88888888-8888-4888-8888-888888888802").unwrap();
            let aad_prior = chat_wire::build_aad_prior_coordinate(
                &convo_uuid,
                &group_id,
                0,
                1,
                1,
                &chat_wire::json_bytes(&epoch1_coords["groupContextHash"])?,
                &chat_wire::json_bytes(&epoch1_coords["confirmationTag"])?,
            );
            let commit_aad_val = json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                "generation": 0,
                "transitionId": STANDARD.encode(transition_uuid.as_bytes()),
                "prior": aad_prior,
            });
            group
                .set_aad(crate::orchestrator::canonical_commit_aad_bytes(&commit_aad_val).unwrap());
            let (commit_out, _, _) = group
                .remove_members(&provider, &alice_signer, &[bob_leaf])
                .unwrap();
            group.merge_pending_commit(&provider).unwrap();
            group.set_aad(Vec::new());
            let commit_bytes = commit_out.tls_serialize_detached().unwrap();
            let commit_sha: [u8; 32] = Sha256::digest(&commit_bytes).into();
            let (gch2, ctag2) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            let meta_key2 = derive_metadata_key_from_group(
                &mut group,
                provider.crypto(),
                provider.storage(),
                &group_id,
                2,
            )
            .unwrap();
            let meta = crate::metadata::GroupMetadataV1::new("Rejoin Group", "");
            let snap2 = chat_wire::build_encrypted_metadata_snapshot_json_for_metadata(
                &meta_key2,
                &group_id,
                &convo_uuid,
                0,
                2,
                &gch2,
                &ctag2,
                "77777777-7777-4777-8777-777777777701",
                1,
                1,
                ALICE_DID,
                DEV_A1,
                1,
                alice_signer.public(),
                &meta,
                [0x42; 12],
            )?;
            let coords2 = chat_wire::canonicalize_wire_coordinate(
                &json!({
                    "conversationId": CONVO_ID,
                    "generation": 0,
                    "stateVersion": 2,
                    "groupId": { "$bytes": STANDARD.encode(&group_id) },
                    "epoch": 2,
                    "groupContextHash": { "$bytes": STANDARD.encode(gch2) },
                    "confirmationTag": { "$bytes": STANDARD.encode(&ctag2) },
                    "lifecycle": "active",
                }),
                Some(CONVO_ID),
            )?;
            let kick_body = json!({
                "$type": "blue.catbird.chat.defs#commitTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-COMMIT\0",
                "transitionId": transition_uuid.to_string(),
                "idempotencyKey": transition_uuid.to_string(),
                "actorDid": ALICE_DID,
                "actorDeviceId": DEV_A1,
                "keyId": derive_key_id(alice_signer.public()),
                "authGeneration": 1,
                "signedAt": "2026-11-13T00:01:00.000Z",
                "prior": epoch1_coords,
                "next": coords2,
                "aad": commit_aad_val,
                "manifest": {
                    "participantChanges": [],
                    "leafChanges": [{
                        "$type": "blue.catbird.chat.defs#removeLeaf",
                        "userDid": BOB_DID,
                        "deviceId": DEV_B1,
                    }],
                },
                "commit": {
                    "framing": "mlsMessage",
                    "contentType": "publicMessageCommit",
                    "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                    "sha256": STANDARD.encode(commit_sha),
                },
                "metadataSnapshot": snap2,
            });
            let prepared = sign_clean_chat_mutation(
                ALICE_DID,
                DEV_A1,
                Some(1),
                CanonicalOperation::SubmitTransition,
                &kick_body,
                &alice_signer,
            )?;
            let req: Value = serde_json::from_slice(prepared.body.as_deref().unwrap()).unwrap();
            let (_, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                &req["signedRequest"],
                SignedMutationKind::CommitTransition,
                alice_signer.public(),
            )?;
            let seq_sk = state.lock().unwrap().authority_keys[SEQUENCER_DID].clone();
            let entry = json!({
                "$type": "blue.catbird.chat.defs#commitEntry",
                "entryId": transition_uuid.to_string(),
                "conversationId": CONVO_ID,
                "seq": 2,
                "signedRequest": req["signedRequest"],
                "receivedAt": "2026-11-13T00:01:00.000Z",
                "sequencerReceipt": sign_control_receipt(
                    &seq_sk,
                    SEQUENCER_DID,
                    &kick_body,
                    &coords2,
                    &transition_uuid.to_string(),
                    2,
                    digest,
                ),
            });
            // Advance Alice's local state to epoch 2, seq 3 (after policy removal + invite re-admission).
            let mut coords_after_policy = coords2.clone();
            coords_after_policy["stateVersion"] = json!(3);
            let mut alice_convo = tx.get_conversation(CONVO_ID)?.unwrap();
            alice_convo.epoch = 2;
            alice_convo.last_seq = 3;
            tx.upsert_conversation(&alice_convo)?;
            tx.put_account_meta(
                &format!("conversation_coords:{CONVO_ID}"),
                &coords_after_policy.to_string(),
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{CONVO_ID}"),
                &snap2.to_string(),
                now_ms,
            )?;
            Ok((entry, coords_after_policy))
        })
        .unwrap();

    // Bob syncs seq 2 (the Commit removing his own leaf).
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(1, vec![kick_entry]);
    let bob_before_kick = bob
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    let applied = bob
        .sync_conversation_entries(DEV_B1, &bob_signer, &bob_before_kick)
        .unwrap();
    assert_eq!(applied, 1, "Bob must apply the Commit that removes him");

    // Confirm Bob still holds the ConversationRow and an INACTIVE MlsGroup in openmls_kv.
    let bob_after_kick = bob
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    assert_eq!((bob_after_kick.epoch, bob_after_kick.last_seq), (2, 2));
    assert!(
        !bob.is_joined_active_leaf(&bob_after_kick, DEV_B1).unwrap(),
        "Bob is no longer an active leaf after kick"
    );
    assert!(
        bob.is_retired(&bob_after_kick).unwrap(),
        "kicked device with inactive local MlsGroup must count as retired so rejoin Welcome is accepted"
    );

    // Step 2: Bob rejoins via invite link (same generation 0, fresh KeyPackage, seq 4, epoch 3).
    let bob_rejoin_kp_val = bob
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = bob.hooks.openmls_provider(storage);
            let caps = Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[CIPHERSUITE]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            );
            let cred = CredentialWithKey {
                credential: BasicCredential::new(format!("{BOB_DID}#{DEV_B1}").into_bytes()).into(),
                signature_key: bob_signer.public().into(),
            };
            let bundle = KeyPackage::builder()
                .key_package_lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + 86_400,
                ))
                .leaf_node_capabilities(caps)
                .build(CIPHERSUITE, &provider, &bob_signer, cred)
                .unwrap();
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap();
            let kp_ref = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .unwrap()
                .as_slice()
                .to_vec();
            Ok(json!({
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                "sha256": STANDARD.encode(Sha256::digest(&kp_bytes)),
                "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
            }))
        })
        .unwrap();

    let bob_prior_signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    let (bob_rejoin_proof, bob_ep0_head, _) = seed_recovery_chain_proof(
        &state,
        BOB_DID,
        "bob-prior-dev-0",
        &bob_prior_signer,
        DEV_B1,
        &bob_signer,
    );
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::partridge_epoch_anchor_key(BOB_DID),
                &chat_wire::encode_partridge_epoch_anchor(0, &bob_ep0_head),
                now_ms,
            )
        })
        .unwrap();
    let req_id = "99999999-9999-4999-8999-999999999904";
    let req_body = chat_wire::leaf_recovery_request_body_with_admission_proof(
        req_id,
        BOB_DID,
        DEV_B1,
        &derive_key_id(bob_signer.public()),
        1,
        &epoch2_coords,
        "add",
        "2026-11-13T00:02:00.000Z",
        Some(&bob_rejoin_proof),
    )
    .unwrap();
    let req_prep = sign_clean_chat_mutation(
        BOB_DID,
        DEV_B1,
        Some(1),
        CanonicalOperation::RequestLeafRecovery,
        &req_body,
        &bob_signer,
    )
    .unwrap();
    let req_json: Value = serde_json::from_slice(req_prep.body.as_deref().unwrap()).unwrap();
    let recovery_view = json!({
        "conversationId": CONVO_ID,
        "recoveryRequestId": req_id,
        "requesterDid": BOB_DID,
        "requesterDeviceId": DEV_B1,
        "boundCoordinate": epoch2_coords,
        "recoveryKind": "add",
        "status": "open",
        "requestedAt": "2026-11-13T00:02:00.000Z",
        "expiresAt": "2099-01-01T00:00:00.000Z",
        "signedRequest": req_json["signedRequest"],
        "reservation": {
            "conversationId": CONVO_ID,
            "recoveryRequestId": req_id,
            "boundCoordinate": epoch2_coords,
            "requesterDid": BOB_DID,
            "requesterDeviceId": DEV_B1,
            "requesterKeyId": derive_key_id(bob_signer.public()),
            "requesterAuthGeneration": 1,
            "keyPackageRef": bob_rejoin_kp_val["keyPackageRef"],
            "cipherSuite": crate::CLEAN_CHAT_CIPHERSUITE_NAME,
            "purpose": "leafRecovery",
            "status": "active",
            "expiresAt": "2099-01-01T00:00:00.000Z",
            "keyPackage": bob_rejoin_kp_val,
        }
    });
    {
        let mut st = state.lock().unwrap();
        st.conversation_state = Some(json!({
            "conversationKind": "group",
            "sequencerDid": SEQUENCER_DID,
            "coordinates": epoch2_coords,
        }));
        st.next_transition_seq = Some(4);
        st.pending_leaf_recoveries = vec![recovery_view];
    }

    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        1,
        "Alice must fulfill Bob's rejoin add recovery"
    );

    let mut fulfillment = state
        .lock()
        .unwrap()
        .submitted_transitions
        .pop()
        .expect("rejoin fulfillment transition");
    let f_body = fulfillment["signedRequest"]["body"].clone();
    let epoch3_coords = f_body["next"].clone();
    let (_, f_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &fulfillment["signedRequest"],
        SignedMutationKind::LeafRecoveryFulfillment,
        alice_signer.public(),
    )
    .unwrap();
    let seq_sk = state.lock().unwrap().authority_keys[SEQUENCER_DID].clone();
    fulfillment["seq"] = json!(4);
    fulfillment["sequencerReceipt"] = sign_control_receipt(
        &seq_sk,
        SEQUENCER_DID,
        &f_body,
        &epoch3_coords,
        f_body["transitionId"].as_str().unwrap(),
        4,
        f_digest,
    );
    let rejoin_welcome = f_body["manifest"]["welcomeBundle"]["opaqueWelcome"].clone();
    {
        let mut st = state.lock().unwrap();
        st.entries_by_after.insert(3, vec![fulfillment]);
        st.conversation_state = Some(json!({
            "conversationKind": "group",
            "sequencerDid": SEQUENCER_DID,
            "coordinates": epoch3_coords,
        }));
    }

    let w_env = json!({
        "welcomeId": "66666666-6666-4666-8666-666666666699",
        "transitionSeq": 4,
        "coordinates": epoch3_coords,
        "opaqueWelcome": rejoin_welcome,
    });
    assert!(
        bob.join_pending_welcome(DEV_B1, &bob_signer, 1, &w_env, CONVO_ID)
            .unwrap(),
        "Bob must accept the rejoin Welcome rather than discarding it as already joined"
    );

    let bob_rejoined = bob
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    assert_eq!((bob_rejoined.epoch, bob_rejoined.last_seq), (3, 4));
    assert_eq!(
        bob_rejoined.unread_count, 3,
        "pre-kick unread count preserved"
    );
    assert!(
        bob.is_joined_active_leaf(&bob_rejoined, DEV_B1).unwrap(),
        "Bob holds an active MLS leaf after rejoin"
    );
    assert!(
        !bob.is_retired(&bob_rejoined).unwrap(),
        "rejoined Bob is no longer retired"
    );

    // Step 3: Alice encrypts a new message at epoch 3 (seq 5), and Bob syncs and decrypts it!
    let msg_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa05";
    let app_entry = alice
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = alice.hooks.openmls_provider(storage);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
                .unwrap()
                .unwrap();
            let frame_json =
                serde_json::to_string(&MLSMessagePayload::text("welcome back bob!")).unwrap();
            let msg_uuid = uuid::Uuid::parse_str(msg_id).unwrap();
            let frame_nonce = [0x55u8; 32];
            let archive_commitment =
                compute_archive_commitment(&frame_nonce, frame_json.as_bytes());
            let sender_pk: [u8; 32] = alice_signer.public().try_into().unwrap();
            let attestation_transcript =
                labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                    ALICE_DID,
                    DEV_A1,
                    &sender_pk,
                    CONVO_ID,
                    msg_id,
                    &archive_commitment,
                );
            let original_sender_attestation = OriginalSenderArchiveAttestationEnvelope {
                sender_did: ALICE_DID.to_string(),
                sender_device_id: DEV_A1.to_string(),
                sender_transport_public_key: alice_signer.public().to_vec(),
                signature: alice_signer.sign(&attestation_transcript).unwrap(),
            };
            let inner_plaintext = crate::messaging::receive::PrivateMessagePlaintextEnvelope {
                frame_nonce,
                canonical_payload_bytes: frame_json.as_bytes().to_vec(),
                original_sender_attestation: Some(original_sender_attestation.clone()),
            }
            .to_padded_bytes()
            .unwrap();
            let aad_prior = chat_wire::build_aad_prior_coordinate(
                &convo_uuid,
                &group_id,
                0,
                epoch3_coords["stateVersion"].as_i64().unwrap(),
                3,
                &chat_wire::json_bytes(&epoch3_coords["groupContextHash"])?,
                &chat_wire::json_bytes(&epoch3_coords["confirmationTag"])?,
            );
            let aad_val = json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                "generation": 0,
                "messageId": STANDARD.encode(msg_uuid.as_bytes()),
                "prior": aad_prior,
                "archiveCommitment": { "$bytes": STANDARD.encode(archive_commitment) },
                "originalSenderAttestation": original_sender_attestation.to_aad_json(),
            });
            let aad_bytes = crate::orchestrator::canonical_application_aad_bytes(&aad_val).unwrap();
            group.set_aad(aad_bytes);
            let ct = group
                .create_message(&provider, &alice_signer, &inner_plaintext)
                .unwrap()
                .tls_serialize_detached()
                .unwrap();
            group.set_aad(Vec::new());
            let ct_sha: [u8; 32] = Sha256::digest(&ct).into();
            let app_body = json!({
                "$type": "blue.catbird.chat.defs#applicationSendBody",
                "signatureDomain": "CATBIRD-CHAT-MESSAGE\0",
                "messageId": msg_uuid.to_string(),
                "actorDid": ALICE_DID,
                "actorDeviceId": DEV_A1,
                "keyId": derive_key_id(alice_signer.public()),
                "authGeneration": 1,
                "sendCounter": 1,
                "signedAt": "2026-11-13T00:03:00.000Z",
                "prior": epoch3_coords,
                "aad": aad_val,
                "applicationMessage": {
                    "framing": "mlsMessage",
                    "contentType": "privateMessageApplication",
                    "bytes": { "$bytes": STANDARD.encode(&ct) },
                    "sha256": { "$bytes": STANDARD.encode(ct_sha) },
                },
                "blobBindings": [],
            });
            let prep = sign_clean_chat_mutation(
                ALICE_DID,
                DEV_A1,
                Some(1),
                CanonicalOperation::SendMessage,
                &app_body,
                &alice_signer,
            )?;
            let req: Value = serde_json::from_slice(prep.body.as_deref().unwrap()).unwrap();
            let _ = chat_wire::verify_signed_mutation_body_and_digest(
                &req["signedRequest"],
                SignedMutationKind::ApplicationSend,
                alice_signer.public(),
            )?;
            let seq_sk = state.lock().unwrap().authority_keys[SEQUENCER_DID].clone();
            Ok(json!({
                "$type": "blue.catbird.chat.defs#applicationEntry",
                "entryId": msg_id,
                "conversationId": CONVO_ID,
                "seq": 5,
                "signedRequest": req["signedRequest"],
                "receivedAt": "2026-11-13T00:03:00.000Z",
                "sequencerReceipt": sign_app_receipt(
                    &seq_sk,
                    SEQUENCER_DID,
                    CONVO_ID,
                    0,
                    &group_id,
                    3,
                    ALICE_DID,
                    DEV_A1,
                    msg_id,
                    5,
                    archive_commitment,
                ),
            }))
        })
        .unwrap();
    state
        .lock()
        .unwrap()
        .entries_by_after
        .insert(4, vec![app_entry]);
    let post_rejoin_applied = bob
        .sync_conversation_entries(DEV_B1, &bob_signer, &bob_rejoined)
        .unwrap();
    assert_eq!(
        post_rejoin_applied, 1,
        "Bob must decrypt new post-rejoin message"
    );
    let msgs = bob.list_messages(CONVO_ID, None, 20).unwrap();
    assert!(
        msgs.iter()
            .any(|m| m.plaintext_json.contains("welcome back bob!")),
        "Bob decrypted Alice's post-rejoin message: {msgs:?}"
    );
}

#[test]
fn s2b_malicious_pds_fabricated_recovery_chain_fails_closed_for_peers_and_own_siblings() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (alice, _) = open_unit_client(
        &tmp,
        "alice_s2b_anchor",
        ALICE_DID,
        DEV_A1,
        transport.clone(),
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let (bob, _) = open_unit_client(
        &tmp,
        "bob_s2b_anchor",
        BOB_DID,
        DEV_B1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );

    const DEV_B_ROGUE: &str = "11111111-1111-4111-8111-1111111111b9";
    const DEV_A_ROGUE: &str = "11111111-1111-4111-8111-1111111111a9";
    const DEV_B2: &str = "11111111-1111-4111-8111-1111111111b2";

    let (bob_signer, bob_init_kp, _) = build_kp_value_and_bundle(&bob, BOB_DID, DEV_B1);
    let (rogue_bob_signer, _, rogue_bob_kp) = build_kp_value_and_bundle(&bob, BOB_DID, DEV_B_ROGUE);
    let (rogue_alice_signer, _, rogue_alice_kp) =
        build_kp_value_and_bundle(&alice, ALICE_DID, DEV_A_ROGUE);
    let (legit_bob_d2_signer, _, legit_bob_d2_kp) =
        build_kp_value_and_bundle(&bob, BOB_DID, DEV_B2);

    // Seed an active 2-member group containing BOTH `(ALICE_DID, DEV_A1)` and `(BOB_DID, DEV_B1)`.
    let (alice_signer, _, prior_coords) =
        seed_active_group(&alice, CONVO_ID, SEQUENCER_DID, 0, 1, &[bob_init_kp]);
    let now_ms = alice.hooks.now_ms();
    alice
        .db
        .write_tx(|tx| {
            let roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "active" },
            });
            store_roster(tx, CONVO_ID, &roster, now_ms)
        })
        .unwrap();

    {
        let mut st = state.lock().unwrap();
        st.pds_devices.insert(
            ALICE_DID.to_string(),
            vec![
                (DEV_A1.to_string(), alice_signer.public().to_vec()),
                (
                    DEV_A_ROGUE.to_string(),
                    rogue_alice_signer.public().to_vec(),
                ),
            ],
        );
        st.pds_devices.insert(
            BOB_DID.to_string(),
            vec![
                (DEV_B1.to_string(), bob_signer.public().to_vec()),
                (DEV_B_ROGUE.to_string(), rogue_bob_signer.public().to_vec()),
                (DEV_B2.to_string(), legit_bob_d2_signer.public().to_vec()),
            ],
        );
        st.conversation_state = Some(json!({
            "conversationKind": "group",
            "sequencerDid": SEQUENCER_DID,
            "coordinates": prior_coords,
        }));
    }

    let make_recovery_view = |req_id: &str,
                              did: &str,
                              dev: &str,
                              signer: &SignatureKeyPair,
                              kp_val: &Value,
                              proof: &Value| {
        let req_body = chat_wire::leaf_recovery_request_body_with_admission_proof(
            req_id,
            did,
            dev,
            &derive_key_id(signer.public()),
            1,
            &prior_coords,
            "add",
            "2026-11-13T00:00:00.000Z",
            Some(proof),
        )
        .unwrap();
        let prep = sign_clean_chat_mutation(
            did,
            dev,
            Some(1),
            CanonicalOperation::RequestLeafRecovery,
            &req_body,
            signer,
        )
        .unwrap();
        let req_json: Value = serde_json::from_slice(prep.body.as_deref().unwrap()).unwrap();
        json!({
            "conversationId": CONVO_ID,
            "recoveryRequestId": req_id,
            "requesterDid": did,
            "requesterDeviceId": dev,
            "requesterKeyId": derive_key_id(signer.public()),
            "requesterAuthGeneration": 1,
            "boundCoordinate": prior_coords,
            "recoveryKind": "add",
            "status": "open",
            "createdAt": "2026-11-13T00:00:00.000Z",
            "admissionProof": proof,
            "signedRequest": req_json["signedRequest"],
            "reservation": {
                "conversationId": CONVO_ID,
                "recoveryRequestId": req_id,
                "boundCoordinate": prior_coords,
                "requesterDid": did,
                "requesterDeviceId": dev,
                "requesterKeyId": derive_key_id(signer.public()),
                "requesterAuthGeneration": 1,
                "keyPackageRef": kp_val["keyPackageRef"],
                "cipherSuite": crate::CLEAN_CHAT_CIPHERSUITE_NAME,
                "purpose": "leafRecovery",
                "status": "active",
                "expiresAt": "2099-01-01T00:00:00.000Z",
                "keyPackage": kp_val,
            }
        })
    };

    // Attack 1 (Peer DID): compromised PDS registers rogue `DEV_B_ROGUE` and fabricates a brand-new
    // `0 -> 1` mailboxKeys chain attested solely by `DEV_B_ROGUE` (neither attested by live MLS
    // leaf `DEV_B1` nor anchored to any pinned Partridge head). Alice MUST reject it (`Ok(0)`)
    // and MUST NOT persist any `partridge_epoch_anchor:BOB_DID`.
    let (rogue_bob_proof, _, _) = seed_recovery_chain_proof(
        &state,
        BOB_DID,
        DEV_B_ROGUE,
        &rogue_bob_signer,
        DEV_B_ROGUE,
        &rogue_bob_signer,
    );
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "77777777-7777-4777-8777-777777777701",
        BOB_DID,
        DEV_B_ROGUE,
        &rogue_bob_signer,
        &rogue_bob_kp,
        &rogue_bob_proof,
    )];
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        0,
        "S2b: compromised-PDS fabricated peer chain attested solely by rogue E1 MUST be rejected"
    );
    assert!(
        alice
            .db
            .read_tx(|tx| tx.get_account_meta(&chat_wire::partridge_epoch_anchor_key(BOB_DID)))
            .unwrap()
            .is_none(),
        "rejected rogue peer chain must not poison local Partridge anchor"
    );

    // Attack 2 (Own DID sibling, unpinned): compromised PDS registers rogue `DEV_A_ROGUE` under
    // Alice's DID and fabricates a brand-new `0 -> 1` chain attested solely by `DEV_A_ROGUE`.
    // `alice_d1` MUST reject it (`Ok(0)`) and MUST NOT persist `partridge_epoch_anchor:ALICE_DID`.
    let (rogue_alice_proof, _, _) = seed_recovery_chain_proof(
        &state,
        ALICE_DID,
        DEV_A_ROGUE,
        &rogue_alice_signer,
        DEV_A_ROGUE,
        &rogue_alice_signer,
    );
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "77777777-7777-4777-8777-777777777702",
        ALICE_DID,
        DEV_A_ROGUE,
        &rogue_alice_signer,
        &rogue_alice_kp,
        &rogue_alice_proof,
    )];
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        0,
        "S2b: compromised-PDS fabricated own-DID chain attested solely by rogue E1 MUST be rejected"
    );
    assert!(
        alice
            .db
            .read_tx(|tx| tx.get_account_meta(&chat_wire::partridge_epoch_anchor_key(ALICE_DID)))
            .unwrap()
            .is_none(),
        "rejected rogue own-DID chain must not poison local Partridge anchor"
    );

    // Attack 3 (Own DID sibling, pinned): even when Alice has her own genuine Partridge epoch 0
    // pinned, the rogue chain does not descend from it and MUST be rejected.
    let legit_alice_anchor = [0xAA; 32];
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::partridge_epoch_anchor_key(ALICE_DID),
                &chat_wire::encode_partridge_epoch_anchor(0, &legit_alice_anchor),
                now_ms,
            )
        })
        .unwrap();
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        0,
        "S2b: rogue own-DID chain not descending from pinned local head MUST be rejected"
    );

    // Positive anchored path (Peer DID, unpinned): `DEV_B2` legitimately chains `ep0` (attested by
    // live MLS leaf `DEV_B1` already in the group) -> `ep1` (attested by `DEV_B2`). Alice has no
    // prior anchor for Bob, accepts the anchored recovery proof, and persists `(1, ep1.head)`.
    let (legit_bob_d2_proof, _, legit_bob_ep1_head) = seed_recovery_chain_proof(
        &state,
        BOB_DID,
        DEV_B1,
        &bob_signer,
        DEV_B2,
        &legit_bob_d2_signer,
    );
    state.lock().unwrap().pending_leaf_recoveries = vec![make_recovery_view(
        "77777777-7777-4777-8777-777777777703",
        BOB_DID,
        DEV_B2,
        &legit_bob_d2_signer,
        &legit_bob_d2_kp,
        &legit_bob_d2_proof,
    )];
    assert_eq!(
        alice
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &alice_signer, 1)
            .unwrap(),
        1,
        "S2b: genuine recoveryChainProof whose ancestor ep0 is attested by live MLS leaf DEV_B1 must be accepted"
    );
    let persisted_bob_anchor = alice
        .db
        .read_tx(|tx| tx.get_account_meta(&chat_wire::partridge_epoch_anchor_key(BOB_DID)))
        .unwrap()
        .as_deref()
        .and_then(chat_wire::decode_partridge_epoch_anchor);
    assert_eq!(
        persisted_bob_anchor,
        Some((1, legit_bob_ep1_head)),
        "accepted recoveryChainProof must advance monotonic local Partridge anchor for peer"
    );
}

#[test]
fn apply_reset_activation_clears_fork_detected_marker() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, _state) = SyncMockTransport::new();
    let (client, _) = open_unit_client(
        &tmp,
        "alice-reset-fork",
        ALICE_DID,
        DEV_A1,
        transport,
        crate::sim_hooks::SimClientHooks::default(),
    );

    let old_group_id = vec![0x11u8; 32];
    let new_group_id = vec![0x22u8; 32];
    let fork_marker = json!({
        "entrySeq": 7,
        "generation": 0,
        "epoch": 3,
        "localGroupContextHash": STANDARD.encode([0xAAu8; 32]),
        "localConfirmationTag": STANDARD.encode([0xBBu8; 32]),
    })
    .to_string();

    client
        .db
        .write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CONVO_ID.to_string(),
                group_id: old_group_id.clone(),
                generation: 0,
                epoch: 3,
                last_seq: 7,
                sequencer_did: SEQUENCER_DID.to_string(),
                space_uri: Some(conversation_space_uri(SEQUENCER_DID, CONVO_ID, 0)),
                title: Some("Forked Room".into()),
                unread_count: 0,
                updated_at_ms: 100,
            })?;
            tx.put_account_meta(&chat_wire::fork_detected_key(CONVO_ID), &fork_marker, 100)?;
            tx.put_account_meta(
                &chat_wire::verified_reset_request_key(CONVO_ID),
                r#"{"resetRequestId":"req-1"}"#,
                100,
            )?;
            tx.put_account_meta(
                &chat_wire::leaf_recovery_authorization_key(CONVO_ID),
                r#"{"recoveryRequestId":"rec-1"}"#,
                100,
            )
        })
        .unwrap();

    assert!(client
        .db
        .read_tx(|tx| tx.get_account_meta(&chat_wire::fork_detected_key(CONVO_ID)))
        .unwrap()
        .is_some());

    let successor = json!({
        "conversationId": CONVO_ID,
        "generation": 1,
        "groupId": { "$bytes": STANDARD.encode(&new_group_id) },
        "epoch": 0,
        "stateVersion": 0,
        "groupContextHash": { "$bytes": STANDARD.encode([0x33u8; 32]) },
        "confirmationTag": { "$bytes": STANDARD.encode([0x44u8; 32]) },
        "lifecycle": "active",
    });
    let roster = json!({
        ALICE_DID: { "role": "admin", "status": "active" },
        BOB_DID: { "role": "member", "status": "active" },
    });

    client
        .apply_reset_activation(CONVO_ID, &successor, &roster, Some(10), None)
        .unwrap();

    client
        .db
        .read_tx(|tx| {
            assert!(
                tx.get_account_meta(&chat_wire::fork_detected_key(CONVO_ID))?
                    .is_none(),
                "apply_reset_activation must clear fork_detected_key(cid)"
            );
            assert!(tx
                .get_account_meta(&chat_wire::verified_reset_request_key(CONVO_ID))?
                .is_none());
            assert!(tx
                .get_account_meta(&chat_wire::leaf_recovery_authorization_key(CONVO_ID))?
                .is_none());
            let convo = tx.get_conversation(CONVO_ID)?.unwrap();
            assert_eq!(convo.generation, 1);
            assert_eq!(convo.epoch, 0);
            assert_eq!(convo.last_seq, 10);
            assert_eq!(convo.group_id, new_group_id);
            Ok(())
        })
        .unwrap();
}

#[path = "live_integrity_unit_tests.rs"]
mod live_integrity_unit_tests;

/// A device restored with the recovery code is admitted by an existing device of the same
/// account. The existing device reports the new device once, not once per conversation and not
/// again later; the restored device records which sibling admitted it, does not treat that
/// sibling as recognized (which would widen automatic admission), and does not raise an
/// unexpected-own-leaf alert for it.
///
/// Fail-before: no `OwnDeviceAddedWithRecoveryCode` event existed, no admitter marker was
/// written, and the Welcome join alerted `UnexpectedOwnLeafAdded` for the admitting sibling.
#[test]
fn recovery_admitted_sibling_is_reported_once_and_marked_as_admitter_without_recognition() {
    #[derive(Default)]
    struct Events(Mutex<Vec<PlatformChangeEvent>>);
    impl crate::client::traits::PlatformChangeObserver for Events {
        fn on_change(&self, event: PlatformChangeEvent) {
            self.0.lock().unwrap().push(event);
        }
    }
    let open_observed = |tmp: &tempfile::TempDir,
                         label: &str,
                         device_id: &str,
                         transport: Arc<dyn PlatformTransport>,
                         events: Arc<Events>| {
        CatbirdMlsClient::open_with_hooks(
            CatbirdMlsClientConfig {
                storage_root: tmp.path().join(label).to_string_lossy().into_owned(),
                account_did: ALICE_DID.to_string(),
                device_id: device_id.to_string(),
                home_ds_did: SEQUENCER_DID.to_string(),
                home_ds_endpoint: DS_URL.to_string(),
                pds_endpoint: PDS_URL.to_string(),
            },
            Arc::new(UnitMemKeyStore::new()),
            transport,
            Some(events),
            crate::sim_hooks::SimClientHooks::system_default(),
        )
        .expect("open unit client")
    };

    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let existing_events = Arc::new(Events::default());
    let restored_events = Arc::new(Events::default());
    let existing = open_observed(
        &tmp,
        "alice_existing",
        DEV_A1,
        transport.clone(),
        existing_events.clone(),
    );
    let restored = open_observed(
        &tmp,
        "alice_restored",
        DEV_A2,
        transport,
        restored_events.clone(),
    );

    let (existing_signer, _, prior_coords) =
        seed_active_group(&existing, CONVO_ID, SEQUENCER_DID, 0, 1, &[]);
    let (restored_signer, _, restored_kp_val) =
        build_kp_value_and_bundle(&restored, ALICE_DID, DEV_A2);
    {
        let mut st = state.lock().unwrap();
        st.pds_devices.insert(
            ALICE_DID.to_string(),
            vec![
                (DEV_A1.to_string(), existing_signer.public().to_vec()),
                (DEV_A2.to_string(), restored_signer.public().to_vec()),
            ],
        );
        st.conversation_state = Some(json!({
            "conversationKind": "group",
            "sequencerDid": SEQUENCER_DID,
            "coordinates": prior_coords,
        }));
    }
    existing
        .db
        .write_tx(|tx| {
            store_roster(
                tx,
                CONVO_ID,
                &json!({ ALICE_DID: { "role": "admin", "status": "active" } }),
                100,
            )
        })
        .unwrap();

    // The restored device proves continuity with the account's Partridge chain (the recovery
    // code), anchored on the existing device's pinned epoch head for this account.
    let prior_signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    let (recovery_proof, ep0_head, _) = seed_recovery_chain_proof(
        &state,
        ALICE_DID,
        "alice-prior-dev-0",
        &prior_signer,
        DEV_A2,
        &restored_signer,
    );
    existing
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::partridge_epoch_anchor_key(ALICE_DID),
                &chat_wire::encode_partridge_epoch_anchor(0, &ep0_head),
                100,
            )
        })
        .unwrap();

    let req_id = "77777777-7777-4777-8777-777777777771";
    let body = chat_wire::leaf_recovery_request_body_with_admission_proof(
        req_id,
        ALICE_DID,
        DEV_A2,
        &derive_key_id(restored_signer.public()),
        1,
        &prior_coords,
        "add",
        "2026-12-20T00:00:00.000Z",
        Some(&recovery_proof),
    )
    .unwrap();
    let prepared = sign_clean_chat_mutation(
        ALICE_DID,
        DEV_A2,
        Some(1),
        CanonicalOperation::RequestLeafRecovery,
        &body,
        &restored_signer,
    )
    .unwrap();
    let req_json: Value = serde_json::from_slice(prepared.body.as_deref().unwrap()).unwrap();
    state.lock().unwrap().pending_leaf_recoveries = vec![json!({
        "conversationId": CONVO_ID,
        "recoveryRequestId": req_id,
        "requesterDid": ALICE_DID,
        "requesterDeviceId": DEV_A2,
        "recoveryKind": "add",
        "boundCoordinate": prior_coords,
        "status": "open",
        "requestedAt": "2026-12-20T00:00:00.000Z",
        "expiresAt": "2099-01-01T00:00:00.000Z",
        "signedRequest": req_json["signedRequest"],
        "reservation": {
            "conversationId": CONVO_ID,
            "recoveryRequestId": req_id,
            "boundCoordinate": prior_coords,
            "requesterDid": ALICE_DID,
            "requesterDeviceId": DEV_A2,
            "requesterKeyId": derive_key_id(restored_signer.public()),
            "requesterAuthGeneration": 1,
            "keyPackageRef": restored_kp_val["keyPackageRef"],
            "cipherSuite": crate::CLEAN_CHAT_CIPHERSUITE_NAME,
            "purpose": "leafRecovery",
            "status": "active",
            "expiresAt": "2099-01-01T00:00:00.000Z",
            "keyPackage": restored_kp_val,
        }
    })];

    assert_eq!(
        existing
            .fulfill_leaf_recovery(CONVO_ID, DEV_A1, &existing_signer, 1)
            .unwrap(),
        1,
        "the recovery-code proof admits the restored device"
    );
    // The same device joining further conversations is not reported again, even once the
    // in-memory session state is gone (the notice is persisted).
    existing.notify_own_device_added_with_recovery_code(DEV_A2, restored_signer.public());
    let recovery_notices = |events: &Events| {
        events
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    PlatformChangeEvent::OwnDeviceAddedWithRecoveryCode { device_id }
                        if device_id == DEV_A2
                )
            })
            .count()
    };
    assert_eq!(recovery_notices(&existing_events), 1);

    // The restored device joins through the existing device's verified fulfillment.
    let mut fulfillment = state
        .lock()
        .unwrap()
        .submitted_transitions
        .pop()
        .expect("fulfillment transition");
    let (_, f_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &fulfillment["signedRequest"],
        SignedMutationKind::LeafRecoveryFulfillment,
        existing_signer.public(),
    )
    .unwrap();
    let sequencer_sk = state
        .lock()
        .unwrap()
        .authority_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();
    let f_body = fulfillment["signedRequest"]["body"].clone();
    let next_coords = f_body["next"].clone();
    fulfillment["sequencerReceipt"] = sign_control_receipt(
        &sequencer_sk,
        SEQUENCER_DID,
        &f_body,
        &next_coords,
        f_body["transitionId"].as_str().unwrap(),
        2,
        f_digest,
    );
    let welcome_bytes_val = f_body["manifest"]["welcomeBundle"]["opaqueWelcome"].clone();
    {
        let mut st = state.lock().unwrap();
        st.entries_by_after.insert(1, vec![fulfillment]);
        st.conversation_state = Some(json!({
            "conversationKind": "group",
            "sequencerDid": SEQUENCER_DID,
            "coordinates": next_coords,
        }));
    }
    let w_env = json!({
        "welcomeId": "77777777-7777-4777-8777-777777777772",
        "transitionSeq": 2,
        "coordinates": next_coords,
        "opaqueWelcome": welcome_bytes_val,
    });
    assert!(restored
        .join_pending_welcome(DEV_A2, &restored_signer, 1, &w_env, CONVO_ID)
        .unwrap());

    let (admitter, recognized) = restored
        .db
        .read_tx(|tx| {
            Ok((
                tx.get_account_meta(&format!("admitted_this_device:{DEV_A1}"))?,
                tx.get_account_meta(&format!("recognized_own_device:{DEV_A1}"))?,
            ))
        })
        .unwrap();
    assert_eq!(
        admitter.as_deref(),
        Some(hex::encode(existing_signer.public()).as_str()),
        "the admitting sibling and its exact key are recorded"
    );
    assert_eq!(
        recognized, None,
        "admission alone never makes the sibling recognized (that would widen auto-admission)"
    );
    assert!(
        !restored_events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(
                event,
                PlatformChangeEvent::UnexpectedOwnLeafAdded { device_id, .. } if device_id == DEV_A1
            )),
        "the sibling that admitted this device is not an unexpected leaf"
    );
}

#[test]
fn ensure_own_leaf_recovery_falls_through_to_replace_when_superseded_join_add_holds_leaf() {
    let tmp = tempfile::tempdir().unwrap();
    let (transport, state) = SyncMockTransport::new();
    let (bob, _) = open_unit_client(
        &tmp,
        "bob_burst_join",
        BOB_DID,
        DEV_B1,
        transport,
        crate::sim_hooks::SimClientHooks::system_default(),
    );
    let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    let now_ms = bob.hooks.now_ms();
    let coord = |sv: i64, epoch: i64| {
        json!({
            "conversationId": CONVO_ID,
            "generation": 0,
            "stateVersion": sv,
            "groupId": { "$bytes": STANDARD.encode([0x11u8; 32]) },
            "epoch": epoch,
            "groupContextHash": { "$bytes": STANDARD.encode([0x22u8; 32]) },
            "confirmationTag": { "$bytes": STANDARD.encode([0x33u8; 32]) },
            "lifecycle": "active",
        })
    };
    let sv0 = chat_wire::canonicalize_wire_coordinate(&coord(0, 0), Some(CONVO_ID)).unwrap();
    let sv2 = coord(2, 2);
    let join_add_record = json!({
        "recoveryRequestId": "99999999-9999-4999-8999-999999999901",
        "recoveryKind": "joinAdd",
        "boundCoordinate": sv0,
        "boundGeneration": 0,
        "expiresAtMs": now_ms + 3_600_000,
    });
    bob.db
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::own_leaf_recovery_key(CONVO_ID),
                &join_add_record.to_string(),
                now_ms,
            )
        })
        .unwrap();

    // 1. Before Bob's leaf is in `state["leaves"]` (`holds_leaf == false`), the generation-scoped
    //    `joinAdd` record remains open at sv2 and must NOT submit a duplicate recovery request.
    let state_without_bob_leaf = json!({
        "coordinates": sv2,
        "participants": [
            { "userDid": ALICE_DID, "role": "admin", "status": "active" },
            { "userDid": BOB_DID, "role": "member", "status": "active" },
        ],
        "leaves": [
            { "userDid": ALICE_DID, "deviceId": DEV_A1 },
            { "userDid": CAROL_DID, "deviceId": DEV_C1 },
        ],
    });
    bob.ensure_own_leaf_recovery(DEV_B1, &signer, 1, CONVO_ID, &state_without_bob_leaf)
        .expect("joinAdd still open when holds_leaf is false");
    assert!(
        state.lock().unwrap().submitted_leaf_recoveries.is_empty(),
        "must not submit a duplicate request while holds_leaf == false"
    );

    // 2. Burst-join stranding scenario: Alice fulfilled Bob (sv0->sv1) then Charlie (sv1->sv2),
    //    superseding Bob's Welcome. Now Bob holds a leaf in `state["leaves"]` (`holds_leaf == true`)
    //    with no local group and no pending Welcome. `ensure_own_leaf_recovery` must NOT early-return
    //    on the open `joinAdd` record and must submit `recoveryKind == "replace"` at sv2.
    let state_with_bob_leaf = json!({
        "coordinates": sv2,
        "participants": [
            { "userDid": ALICE_DID, "role": "admin", "status": "active" },
            { "userDid": BOB_DID, "role": "member", "status": "active" },
        ],
        "leaves": [
            { "userDid": ALICE_DID, "deviceId": DEV_A1 },
            { "userDid": BOB_DID, "deviceId": DEV_B1 },
            { "userDid": CAROL_DID, "deviceId": DEV_C1 },
        ],
    });
    bob.ensure_own_leaf_recovery(DEV_B1, &signer, 1, CONVO_ID, &state_with_bob_leaf)
        .expect("must fall through to replace when holds_leaf is true");
    {
        let st = state.lock().unwrap();
        assert_eq!(st.submitted_leaf_recoveries.len(), 1);
        assert_eq!(
            st.submitted_leaf_recoveries[0]["recoveryKind"].as_str(),
            Some("replace")
        );
        assert_eq!(
            st.submitted_leaf_recoveries[0]["prior"]["stateVersion"].as_i64(),
            Some(2)
        );
    }

    // 3. The newly recorded `replace` request at sv2 IS NOT superseded by `holds_leaf == true`,
    //    so a subsequent sync at sv2 must NOT submit a second `replace` request.
    bob.ensure_own_leaf_recovery(DEV_B1, &signer, 1, CONVO_ID, &state_with_bob_leaf)
        .expect("open replace request remains open at same coordinate");
    assert_eq!(
        state.lock().unwrap().submitted_leaf_recoveries.len(),
        1,
        "open replace request must suppress duplicates at sv2"
    );

    // 4. If `requestLeafRecovery` returns `LeafRecoveryAlreadyOpen` on a `replace` request, the
    //    synthetic backoff record preserves `"recoveryKind": "replace"`, so the next sync at sv3
    //    with `holds_leaf == true` also suppresses duplicates instead of looping.
    let sv3 = coord(3, 3);
    let state_sv3_with_bob_leaf = json!({
        "coordinates": sv3,
        "participants": [
            { "userDid": ALICE_DID, "role": "admin", "status": "active" },
            { "userDid": BOB_DID, "role": "member", "status": "active" },
        ],
        "leaves": [
            { "userDid": ALICE_DID, "deviceId": DEV_A1 },
            { "userDid": BOB_DID, "deviceId": DEV_B1 },
        ],
    });
    state.lock().unwrap().return_leaf_recovery_already_open = true;
    bob.ensure_own_leaf_recovery(DEV_B1, &signer, 1, CONVO_ID, &state_sv3_with_bob_leaf)
        .expect("LeafRecoveryAlreadyOpen backoff on replace");
    assert_eq!(state.lock().unwrap().submitted_leaf_recoveries.len(), 2);
    bob.ensure_own_leaf_recovery(DEV_B1, &signer, 1, CONVO_ID, &state_sv3_with_bob_leaf)
        .expect("synthetic replace backoff must suppress duplicate requests");
    assert_eq!(
        state.lock().unwrap().submitted_leaf_recoveries.len(),
        2,
        "synthetic LeafRecoveryAlreadyOpen fallback for replace must preserve recoveryKind"
    );
}

#[test]
fn unit_workspace_host_hint_expires_after_15_minutes_and_rejects_future_skew() {
    use crate::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks, SimClock};
    struct NoopTransport;
    impl PlatformTransport for NoopTransport {
        fn execute_http(
            &self,
            _req: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, MLSError> {
            Err(MLSError::Internal("unexpected HTTP call".into()))
        }
        fn connect_realtime_stream(
            &self,
            _home_ds_endpoint: String,
            _cursor_seq: Option<i64>,
        ) -> Result<(), MLSError> {
            Ok(())
        }
        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }
    let clock = Arc::new(FixedStepClock::new(1_767_000_000_000, 0));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let tmp = tempfile::tempdir().unwrap();
    let (client, _) = open_unit_client(
        &tmp,
        "hint-ttl",
        ALICE_DID,
        DEV_A1,
        Arc::new(NoopTransport),
        hooks,
    );
    let group_did = "did:plc:hintgroup00000000000000000";
    client
        .cache_workspace_host_hint(
            group_did,
            "https://groups.example.test",
            "did:web:groups.example.test",
        )
        .expect("cache valid origin");

    // Valid at +5m
    clock.advance_ms(5 * 60 * 1_000);
    assert_eq!(
        client.load_workspace_host_hint(group_did).unwrap(),
        Some((
            "https://groups.example.test".to_owned(),
            "did:web:groups.example.test".to_owned()
        ))
    );

    // Expired at +15m + 1ms
    clock.advance_ms(10 * 60 * 1_000 + 1);
    assert_eq!(client.load_workspace_host_hint(group_did).unwrap(), None);

    // Rejected on >60s future clock skew
    clock.advance_ms(-(15 * 60 * 1_000 + 1 + 61_000));
    assert_eq!(client.load_workspace_host_hint(group_did).unwrap(), None);
}

#[test]
fn unit_pending_invite_link_rotation_marker_persists_until_cleared() {
    use crate::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks, SimClock};
    struct NoopTransport;
    impl PlatformTransport for NoopTransport {
        fn execute_http(
            &self,
            _req: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, MLSError> {
            Err(MLSError::Internal("unexpected HTTP call".into()))
        }
        fn connect_realtime_stream(
            &self,
            _home_ds_endpoint: String,
            _cursor_seq: Option<i64>,
        ) -> Result<(), MLSError> {
            Ok(())
        }
        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }
    let clock = Arc::new(FixedStepClock::new(1_767_000_000_000, 0));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let tmp = tempfile::tempdir().unwrap();
    let (client, _) = open_unit_client(
        &tmp,
        "pending-rot",
        ALICE_DID,
        DEV_A1,
        Arc::new(NoopTransport),
        hooks,
    );
    let cid = "11111111-1111-4111-8111-111111111993";
    assert!(!client.is_invite_link_rotation_pending(cid).unwrap());
    client.mark_invite_link_rotation_pending(cid).unwrap();
    assert!(client.is_invite_link_rotation_pending(cid).unwrap());
    client.clear_invite_link_rotation_pending(cid).unwrap();
    assert!(!client.is_invite_link_rotation_pending(cid).unwrap());

    // Admission: only a conversation known not to be a channel may skip the workspace check.
    seed_admission_conversation(&client, cid);
    assert!(client.channel_admission_binding(cid).unwrap().is_none());
    client
        .db()
        .write_tx(|tx| tx.put_account_meta(&format!("conversation_kind:{cid}"), "channel", 1))
        .unwrap();
    assert!(matches!(
        client.channel_admission_binding(cid),
        Err(MLSError::NotAuthorized { .. })
    ));
    client
        .db()
        .write_tx(|tx| {
            tx.put_account_meta(
                &crate::workspaces::channel_workspace_binding_meta_key(cid),
                "{not json",
                1,
            )
        })
        .unwrap();
    assert!(client.channel_admission_binding(cid).is_err());
    assert!(client
        .channel_admission_binding("11111111-1111-4111-8111-111111111994")
        .is_err());
}

fn seed_admission_conversation(client: &CatbirdMlsClient, cid: &str) {
    client
        .db()
        .write_tx(|tx| {
            tx.upsert_conversation(&crate::storage::ConversationRow {
                conversation_id: cid.to_owned(),
                group_id: vec![7u8; 32],
                generation: 0,
                epoch: 1,
                last_seq: 1,
                sequencer_did: SEQUENCER_DID.to_owned(),
                space_uri: None,
                title: None,
                unread_count: 0,
                updated_at_ms: 1,
            })
        })
        .unwrap();
}

#[test]
fn unit_d1_prioritized_pending_dids_includes_failed_after_pending() {
    use crate::client::channel_scaling::{ChannelD1LeafStatus, ChannelD1VerificationState};
    let mut state = ChannelD1VerificationState::default();
    state.upsert_leaf(
        "did:plc:pending0",
        "11111111-1111-4111-8111-111111111111",
        &[0u8; 32],
        ChannelD1LeafStatus::Pending,
        1_000,
    );
    state.upsert_leaf(
        "did:plc:failed0",
        "22222222-2222-4222-8222-222222222222",
        &[1u8; 32],
        ChannelD1LeafStatus::Failed {
            reason: "transient".into(),
        },
        1_000,
    );
    state.upsert_leaf(
        "did:plc:verified0",
        "33333333-3333-4333-8333-333333333333",
        &[2u8; 32],
        ChannelD1LeafStatus::Verified,
        1_000,
    );
    let ordered = state.prioritized_pending_dids(&std::collections::BTreeMap::new(), 10);
    assert_eq!(
        ordered,
        vec!["did:plc:pending0".to_owned(), "did:plc:failed0".to_owned()],
        "Failed leaves must be scheduled for re-verification after Pending leaves"
    );
}

#[test]
fn unit_non_channel_group_never_omits_ratchet_tree_flag() {
    use crate::storage::{MlsAccountDb, OpenMode};
    let tmp = tempfile::tempdir().unwrap();
    let db =
        MlsAccountDb::open_native(tmp.path().join("kind.db"), &[0x33; 32], OpenMode::App).unwrap();
    let cid_ch = "11111111-1111-4111-8111-111111111991";
    let cid_gr = "11111111-1111-4111-8111-111111111992";
    let now_ms = 1_767_000_000_000_i64;
    db.write_tx(|tx| {
        tx.put_account_meta(&format!("conversation_kind:{cid_ch}"), "channel", now_ms)?;
        tx.put_account_meta(&format!("conversation_kind:{cid_gr}"), "group", now_ms)?;
        Ok(())
    })
    .unwrap();
    db.read_tx(|tx| {
        let ch_omit = tx
            .get_account_meta(&format!("conversation_kind:{cid_ch}"))?
            .as_deref()
            == Some("channel");
        let gr_omit = tx
            .get_account_meta(&format!("conversation_kind:{cid_gr}"))?
            .as_deref()
            == Some("channel");
        assert!(ch_omit);
        assert!(!gr_omit, "non-channel group must never omit ratchet tree");
        Ok(())
    })
    .unwrap();
}

#[test]
#[cfg(feature = "labyrinth")]
fn unit_corrupt_queued_archive_row_isolated_while_valid_flushes() {
    use crate::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks};
    use crate::storage::{LabyrinthQueueRow, MlsAccountDb, OpenMode};

    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let hooks = SimClientHooks::new(
        Arc::new(FixedStepClock::new(1_767_000_000_000, 0)),
        Arc::new(OsSimEntropy),
    );
    let db = MlsAccountDb::open_native(tmp.path().join("poison.db"), &[0x44; 32], OpenMode::App)
        .unwrap();
    let now_ms = hooks.now_ms();
    db.write_tx(|tx| {
        tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
            item_id: "poison-json-1".into(),
            conversation_id: cid.clone(),
            group_id_hex: "00".repeat(32),
            seq: 1,
            payload_bytes: b"{not-valid-json".to_vec(),
            created_at_ms: now_ms,
        })?;
        tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
            item_id: "poison-receipt-2".into(),
            conversation_id: cid.clone(),
            group_id_hex: "00".repeat(32),
            seq: 2,
            payload_bytes: serde_json::to_vec(&json!({
                "version": 1,
                "messageId": "m-bad",
                "conversationId": cid,
                "groupIdHex": "00".repeat(32),
                "epoch": 0,
                "expectedMemberDids": [],
                "seq": 2,
                "senderDid": "did:plc:aliceunit",
                "senderDeviceId": "11111111-1111-4111-8111-111111111111",
                "sequencerDid": "did:web:ds.catbird.blue",
                "plaintextJson": "{}",
                "frameNonceHex": "zz",
                "frameBytesHex": "zz",
                "receiptJson": {},
                "createdAtMs": now_ms,
            }))?,
            created_at_ms: now_ms,
        })?;
        let rows = tx.list_labyrinth_queue_after(&cid, None, 10)?;
        assert_eq!(rows.len(), 2);
        let mut poison = Vec::new();
        for row in &rows {
            match serde_json::from_slice::<crate::client::QueuedLabyrinthArchivePayload>(
                &row.payload_bytes,
            ) {
                Err(_) => poison.push(row.item_id.clone()),
                Ok(payload) => {
                    if crate::client::channel_archive::parse_archived_receipt_from_payload(
                        &payload, 0,
                    )
                    .is_err()
                    {
                        poison.push(row.item_id.clone());
                    }
                }
            }
        }
        assert_eq!(poison, vec!["poison-json-1", "poison-receipt-2"]);
        for id in &poison {
            tx.dequeue_conversation_item(&cid, id)?;
        }
        assert!(tx.list_labyrinth_queue_after(&cid, None, 10)?.is_empty());
        Ok(())
    })
    .unwrap();
}
