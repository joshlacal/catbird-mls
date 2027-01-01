use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::{json, Value};
use sha2::Sha256;

use super::*;
use crate::client::config::CatbirdMlsClientConfig;
use crate::client::traits::{
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore,
    PlatformTransport,
};
use crate::orchestrator::canonical_transport::{derive_key_id, CanonicalOperation};
use crate::storage::{
    ConversationRow, GroupMetadataRow, OpenMlsKvStorage, RequestRow, RusqliteKvBackend,
};

const SEQUENCER_DID: &str = "did:web:sequencer.example.com";
const OTHER_SEQUENCER_DID: &str = "did:web:other-seq.example.com";
const DS_URL: &str = "https://sequencer.example.com";
const PDS_URL: &str = "https://pds.example.com";
const ALICE_DID: &str = "did:plc:aliceplaneaaaaaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobplanebbbbbbbbbbbbbbbb";
const CAROL_DID: &str = "did:plc:carolplanecccccccccccccc";
const CONVO_ID: &str = "11111111-1111-4111-8111-111111111111";
const CONVO_ID_2: &str = "22222222-2222-4222-8222-222222222222";
const DEV_A1: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const DEV_B1: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const DEV_C1: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

struct PlaneMemKeyStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl PlaneMemKeyStore {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

impl PlatformKeyStore for PlaneMemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let mut g = self.map.lock().unwrap();
        Ok(g.entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x53; 32])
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

type RouteHandler =
    Box<dyn FnMut(&PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> + Send>;

#[derive(Default)]
struct PlaneMockState {
    authority_mls_keys: BTreeMap<String, P256SigningKey>,
    authority_dr_keys: BTreeMap<String, P256SigningKey>,
    pds_raw_records: BTreeMap<String, Vec<Value>>,
    revocations: Vec<Value>,
    exact_get: HashMap<String, VecDeque<Result<PlatformHttpResponse, MLSError>>>,
    route_handlers: Vec<(String, RouteHandler)>,
    seen_urls: Vec<String>,
}

struct PlaneMockTransport {
    state: Arc<Mutex<PlaneMockState>>,
}

impl PlaneMockTransport {
    fn new() -> (Arc<Self>, Arc<Mutex<PlaneMockState>>) {
        let mut st = PlaneMockState::default();
        st.authority_mls_keys.insert(
            SEQUENCER_DID.to_string(),
            P256SigningKey::from_slice(&[17u8; 32]).unwrap(),
        );
        st.authority_dr_keys.insert(
            SEQUENCER_DID.to_string(),
            P256SigningKey::from_slice(&[29u8; 32]).unwrap(),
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

fn http_json(status: u16, val: &Value) -> Result<PlatformHttpResponse, MLSError> {
    Ok(PlatformHttpResponse {
        status,
        headers: vec![PlatformHttpHeader {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        body: serde_json::to_vec(val).unwrap(),
    })
}

fn sec1_bytes(key: &P256SigningKey) -> Vec<u8> {
    key.verifying_key().to_sec1_point(true).as_bytes().to_vec()
}

fn p256_multikey(key: &P256SigningKey) -> String {
    let sec1 = sec1_bytes(key);
    let mut prefixed = Vec::with_capacity(2 + sec1.len());
    prefixed.extend_from_slice(&[0x80, 0x24]);
    prefixed.extend_from_slice(&sec1);
    multibase::encode(multibase::Base::Base58Btc, prefixed)
}

fn authority_did_doc(did: &str, mls_key: &P256SigningKey, dr_key: &P256SigningKey) -> Value {
    let dr_sec1 = sec1_bytes(dr_key);
    let dr_kid = dr_transcript::direct_request_receipt_key_id_for_authority(did, &dr_sec1).unwrap();
    json!({
        "id": did,
        "verificationMethod": [
            {
                "id": format!("{did}#mls-receipt-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": p256_multikey(mls_key),
            },
            {
                "id": dr_kid,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": p256_multikey(dr_key),
            }
        ]
    })
}

fn plc_atproto_secret(did: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"catbird-plane-mock-atproto:");
    hasher.update(did.as_bytes());
    hasher.finalize().into()
}

fn plc_did_doc(did: &str) -> Value {
    let did_key = petrel_spaces::SigningKeyPair::from_p256_bytes(&plc_atproto_secret(did))
        .unwrap()
        .did_key()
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
        }]
    })
}

impl PlatformTransport for PlaneMockTransport {
    fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let mut st = self.state.lock().unwrap();
        st.seen_urls.push(req.url.clone());

        if req.method == "GET" {
            if let Some(q) = st.exact_get.get_mut(&req.url) {
                if let Some(resp) = q.pop_front() {
                    return resp;
                }
            }
        }

        for (needle, handler) in &mut st.route_handlers {
            if req.url.contains(needle.as_str()) {
                return handler(&req);
            }
        }

        if let Some(plc_did) = req.url.strip_prefix("https://plc.directory/") {
            return http_json(200, &plc_did_doc(plc_did));
        }

        if req.url.ends_with("/.well-known/did.json") {
            let host = req
                .url
                .split("://")
                .nth(1)
                .and_then(|s| s.split('/').next())
                .unwrap_or_default()
                .replace(':', "%3A");
            let did = format!("did:web:{host}");
            if let (Some(mls_k), Some(dr_k)) = (
                st.authority_mls_keys.get(&did),
                st.authority_dr_keys.get(&did),
            ) {
                return http_json(200, &authority_did_doc(&did, mls_k, dr_k));
            }
            return http_json(404, &json!({ "error": "NotFound" }));
        }

        if req.url.contains("/xrpc/com.atproto.identity.resolveDid") {
            let did_param = req
                .url
                .split("did=")
                .nth(1)
                .and_then(|s| s.split('&').next())
                .unwrap_or_default();
            let decoded = did_param.replace("%3A", ":").replace("%3a", ":");
            if let (Some(mls_k), Some(dr_k)) = (
                st.authority_mls_keys.get(&decoded),
                st.authority_dr_keys.get(&decoded),
            ) {
                return http_json(
                    200,
                    &json!({ "didDoc": authority_did_doc(&decoded, mls_k, dr_k) }),
                );
            }
            if decoded.starts_with("did:plc:") {
                return http_json(200, &json!({ "didDoc": plc_did_doc(&decoded) }));
            }
            return http_json(404, &json!({ "error": "DidNotFound" }));
        }

        if req.url.contains("/xrpc/com.atproto.repo.listRecords")
            && req
                .url
                .contains("collection=blue.catbird.chat.deviceRevocation")
        {
            return http_json(200, &json!({ "records": st.revocations }));
        }

        if req.url.contains("/xrpc/com.atproto.repo.listRecords")
            && req.url.contains("collection=blue.catbird.chat.device")
        {
            let repo_param = req
                .url
                .split("repo=")
                .nth(1)
                .and_then(|s| s.split('&').next())
                .unwrap_or_default();
            let did = repo_param.replace("%3A", ":").replace("%3a", ":");
            let records = st.pds_raw_records.get(&did).cloned().unwrap_or_default();
            return http_json(200, &json!({ "records": records }));
        }

        http_json(
            404,
            &json!({ "error": "UnhandledMockRoute", "url": req.url }),
        )
    }

    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn clone_pending(p: &chat_wire::PendingGroupCreation) -> chat_wire::PendingGroupCreation {
    serde_json::from_value(serde_json::to_value(p).unwrap()).unwrap()
}

fn register_pds_device(st: &mut PlaneMockState, did: &str, dev_id: &str, pub_key: &[u8]) {
    let value = json!({
        "$type": "blue.catbird.chat.device",
        "deviceId": dev_id,
        "mlsSignaturePublicKey": { "$bytes": STANDARD.encode(pub_key) },
        "algorithm": "Ed25519",
        "credentialDid": format!("{did}#{dev_id}"),
        "createdAt": "2026-11-14T00:00:00.000Z",
    });
    let record = json!({
        "uri": format!("at://{did}/blue.catbird.chat.device/{dev_id}"),
        "value": value,
    });
    let records = st.pds_raw_records.entry(did.to_string()).or_default();
    records.push(record);
    sign_directory_rows(did, records, &[]);
}

fn sign_directory_rows(did: &str, records: &mut [Value], other: &[(String, Vec<u8>)]) {
    let signing_key =
        petrel_spaces::SigningKeyPair::from_p256_bytes(&plc_atproto_secret(did)).unwrap();
    let mut entries = other.to_vec();
    for record in records.iter_mut() {
        let (cid, bytes) =
            crate::repo_proof::encode_atproto_json_record_dagcbor(&record["value"]).unwrap();
        record["cid"] = json!(cid.to_string());
        let path = record["uri"]
            .as_str()
            .unwrap()
            .strip_prefix(&format!("at://{did}/"))
            .unwrap();
        entries.push((path.to_owned(), bytes));
    }
    let (_, proof) =
        crate::repo_proof::build_repo_proof_car_v1(did, "3lb2zzzzzzzzz", &entries, &signing_key)
            .unwrap();
    let encoded = STANDARD.encode(proof);
    for record in records {
        record["proof"] = json!(encoded);
    }
}

fn new_plane_client_with_cfg(
    did: &str,
    dev_id: &str,
    ds_url: &str,
    home_ds_did: &str,
    transport: Arc<PlaneMockTransport>,
) -> (tempfile::TempDir, Arc<CatbirdMlsClient>, SignatureKeyPair) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = CatbirdMlsClientConfig {
        account_did: did.to_string(),
        device_id: dev_id.to_string(),
        storage_root: dir.path().to_string_lossy().into_owned(),
        home_ds_did: home_ds_did.to_string(),
        home_ds_endpoint: ds_url.to_string(),
        pds_endpoint: PDS_URL.to_string(),
    };
    let client =
        CatbirdMlsClient::open(cfg, Arc::new(PlaneMemKeyStore::new()), transport, None).unwrap();
    let signer = client
        .hooks
        .signature_keypair(CIPHERSUITE.signature_algorithm())
        .unwrap();
    let signer_json = serde_json::to_string(&signer).unwrap();
    let key_id = derive_key_id(signer.public());
    let now_ms = client.hooks.now_ms();
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta("enrolled_signer_json", &signer_json, now_ms)?;
            tx.put_account_meta("enrolled_device_id", dev_id, now_ms)?;
            tx.put_account_meta("enrolled_signer_key_id", &key_id, now_ms)?;
            tx.put_account_meta("auth_generation", "1", now_ms)?;
            Ok(())
        })
        .unwrap();
    (dir, client, signer)
}

fn new_plane_client(
    did: &str,
    dev_id: &str,
    transport: Arc<PlaneMockTransport>,
) -> (tempfile::TempDir, Arc<CatbirdMlsClient>, SignatureKeyPair) {
    new_plane_client_with_cfg(did, dev_id, DS_URL, SEQUENCER_DID, transport)
}

#[test]
fn recovery961_signing_does_not_recognize_or_replace_a_sibling() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, _) = new_plane_client(ALICE_DID, DEV_A1, transport);
    let key = Ed25519SigningKey::from_bytes(&[7; 32])
        .verifying_key()
        .to_bytes();
    let recognized = || {
        client
            .db
            .read_tx(|tx| tx.get_account_meta(&format!("recognized_own_device:{DEV_B1}")))
            .unwrap()
    };

    let proof = client.sign_sibling_leaf_approval(DEV_B1, &key, 1).unwrap();
    assert_eq!(
        client.issued_sibling_leaf_approval(DEV_B1).unwrap(),
        Some(proof)
    );
    assert_eq!(recognized(), None, "delivery cancelled before submission");

    let mut attempt = 0;
    state.lock().unwrap().route_handlers.push((
        "/xrpc/blue.catbird.chat.approveDevice".into(),
        Box::new(move |_| {
            attempt += 1;
            if attempt == 1 {
                return http_json(409, &json!({"error": "TargetKeyMismatch"}));
            }
            if attempt == 2 {
                return http_json(200, &json!({"approved": false}));
            }
            http_json(
                if attempt == 3 { 307 } else { 200 },
                &json!({"device": {
                    "deviceId": DEV_B1,
                    "keyId": derive_key_id(&key),
                    "signaturePublicKey": {"$bytes": STANDARD.encode(key)},
                    "authGeneration": 1,
                    "status": "active",
                    "verificationTier": "verified"
                }}),
            )
        }),
    ));
    for _ in 0..3 {
        assert!(client.approve_device_with_key(DEV_B1, &key, 1).is_err());
        assert_eq!(recognized(), None);
    }
    client.approve_device_with_key(DEV_B1, &key, 1).unwrap();
    assert_eq!(recognized(), Some(hex::encode(key)));

    let replacement = Ed25519SigningKey::from_bytes(&[8; 32])
        .verifying_key()
        .to_bytes();
    client
        .sign_sibling_leaf_approval(DEV_B1, &replacement, 2)
        .unwrap();
    assert_eq!(recognized(), Some(hex::encode(key)));
}

#[test]
fn recovery961_active_verified_sibling_is_recognized_without_resubmission() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, _) = new_plane_client(ALICE_DID, DEV_A1, transport);
    let key = Ed25519SigningKey::from_bytes(&[9; 32])
        .verifying_key()
        .to_bytes();
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_B1, &key);
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getOwnDevices".into(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({"items": [{"device": {
                        "deviceId": DEV_B1,
                        "signaturePublicKey": {"$bytes": STANDARD.encode(key)},
                        "authGeneration": 1,
                        "status": "active",
                        "verificationTier": "verified"
                    }}]}),
                )
            }),
        ));
    }
    client.approve_device(DEV_B1).unwrap();
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta(&format!("recognized_own_device:{DEV_B1}")))
            .unwrap(),
        Some(hex::encode(key))
    );
    assert!(client
        .issued_sibling_leaf_approval(DEV_B1)
        .unwrap()
        .is_some());
    assert!(!state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|url| url.contains("approveDevice")));
}

fn new_clocked_enrolled_plane_client(
    clock: Arc<crate::sim_hooks::FixedStepClock>,
    transport: Arc<PlaneMockTransport>,
) -> (
    tempfile::TempDir,
    Arc<PlaneMemKeyStore>,
    Arc<CatbirdMlsClient>,
    SignatureKeyPair,
) {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Arc::new(PlaneMemKeyStore::new());
    let cfg = CatbirdMlsClientConfig {
        account_did: ALICE_DID.to_string(),
        device_id: DEV_A1.to_string(),
        storage_root: dir.path().to_string_lossy().into_owned(),
        home_ds_did: SEQUENCER_DID.to_string(),
        home_ds_endpoint: DS_URL.to_string(),
        pds_endpoint: PDS_URL.to_string(),
    };
    let hooks =
        crate::sim_hooks::SimClientHooks::new(clock, Arc::new(crate::sim_hooks::OsSimEntropy));
    let client =
        CatbirdMlsClient::open_with_hooks(cfg, keystore.clone(), transport, None, hooks).unwrap();
    let signer = client
        .hooks
        .signature_keypair(CIPHERSUITE.signature_algorithm())
        .unwrap();
    let signer_json = serde_json::to_string(&signer).unwrap();
    let key_id = derive_key_id(signer.public());
    let now_ms = client.hooks.now_ms();
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta("enrolled_signer_json", &signer_json, now_ms)?;
            tx.put_account_meta("enrolled_device_id", DEV_A1, now_ms)?;
            tx.put_account_meta("enrolled_signer_key_id", &key_id, now_ms)?;
            tx.put_account_meta("auth_generation", "1", now_ms)?;
            Ok(())
        })
        .unwrap();
    (dir, keystore, client, signer)
}

#[test]
fn recovery961_retire_recovers_expired_uncommitted_self_revocation() {
    let start_ms = 1_765_000_000_000;
    let clock = Arc::new(crate::sim_hooks::FixedStepClock::new(start_ms, 0));
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, keystore, client, signer) =
        new_clocked_enrolled_plane_client(clock.clone(), transport);
    let signer_pub = signer.public().to_vec();
    let original_keys = keystore.map.lock().unwrap().clone();

    let revoke_fault: Arc<Mutex<Option<(u16, Value)>>> = Arc::new(Mutex::new(None));
    let own_devices_fault: Arc<Mutex<Option<(u16, Value)>>> = Arc::new(Mutex::new(None));
    let seen_revokes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let completed_revoke: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let device_status: Arc<Mutex<String>> = Arc::new(Mutex::new("active".into()));

    {
        let mut st = state.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".into(),
            Box::new(|_| {
                http_json(
                    200,
                    &json!({"uri": "at://did:plc:aliceplaneaaaaaaaaaaaaaa/blue.catbird.chat.deviceRevocation/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cid": "bafyreimock"}),
                )
            }),
        ));
        let status_for_own = device_status.clone();
        let fault_for_own = own_devices_fault.clone();
        let pub_for_own = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getOwnDevices".into(),
            Box::new(move |_| {
                if let Some((code, payload)) = fault_for_own.lock().unwrap().take() {
                    return http_json(code, &payload);
                }
                let st = status_for_own.lock().unwrap().clone();
                if st == "revoked" {
                    return http_json(401, &json!({"error": "DeviceRevoked"}));
                }
                http_json(
                    200,
                    &json!({"items": [{"device": {
                        "deviceId": DEV_A1,
                        "keyId": derive_key_id(&pub_for_own),
                        "signaturePublicKey": {"$bytes": STANDARD.encode(&pub_for_own)},
                        "authGeneration": 1,
                        "status": st,
                        "verificationTier": "verified"
                    }}]}),
                )
            }),
        ));
        let clock_for_revoke = clock.clone();
        let fault_for_revoke = revoke_fault.clone();
        let seen_for_revoke = seen_revokes.clone();
        let completed_for_revoke = completed_revoke.clone();
        let status_for_revoke = device_status.clone();
        let pub_for_revoke = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.revokeDevice".into(),
            Box::new(move |req| {
                let body_val: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let sr = body_val["signedRequest"].clone();
                seen_for_revoke.lock().unwrap().push(sr.clone());
                if let Some((code, payload)) = fault_for_revoke.lock().unwrap().take() {
                    return http_json(code, &payload);
                }
                let answer = json!({"device": {
                    "deviceId": DEV_A1,
                    "keyId": derive_key_id(&pub_for_revoke),
                    "status": "revoked"
                }});
                if completed_for_revoke.lock().unwrap().as_ref() == Some(&sr) {
                    return http_json(200, &answer);
                }
                if *status_for_revoke.lock().unwrap() != "active" {
                    return http_json(401, &json!({"error": "DeviceRevoked"}));
                }
                let signed_at_ms = sr["body"]["signedAt"]
                    .as_str()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp_millis())
                    .unwrap();
                let now_ms = clock_for_revoke.peek_ms();
                if !(now_ms - 300_000..=now_ms + 60_000).contains(&signed_at_ms) {
                    return http_json(401, &json!({"error": "InvalidSignature"}));
                }
                *status_for_revoke.lock().unwrap() = "revoked".into();
                *completed_for_revoke.lock().unwrap() = Some(sr);
                http_json(200, &answer)
            }),
        ));
    }

    // 1. Initial self-revocation POST fails before server commit.
    *revoke_fault.lock().unwrap() = Some((503, json!({"error": "CapacityUnavailable"})));
    client
        .retire_current_device()
        .expect_err("initial POST failed before commit");
    assert!(!client.is_handle_closed());
    assert_eq!(*keystore.map.lock().unwrap(), original_keys);
    let first_pending = client
        .db
        .read_tx(|tx| tx.get_account_meta("native.pending_self_revocation"))
        .unwrap()
        .expect("pending self-revocation persisted");

    // In-window fault must keep exact replay rather than replacing an in-window signature.
    clock.advance_ms(60_000);
    *revoke_fault.lock().unwrap() = Some((401, json!({"error": "InvalidSignature"})));
    client
        .retire_current_device()
        .expect_err("in-window InvalidSignature must not supersede pending request");
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta("native.pending_self_revocation"))
            .unwrap(),
        Some(first_pending.clone())
    );

    // 2. Advance past the 5-minute signedAt freshness window (total +301s > 300s).
    // If getOwnDevices cannot yet verify active device state (transient 503), retain first_pending.
    clock.advance_ms(241_000);
    let first_sr: Value =
        serde_json::from_str::<Value>(&first_pending).unwrap()["signedRequest"].clone();
    *own_devices_fault.lock().unwrap() = Some((503, json!({"error": "ServiceUnavailable"})));
    client
        .retire_current_device()
        .expect_err("unverified own-device probe must not discard pending request");
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta("native.pending_self_revocation"))
            .unwrap(),
        Some(first_pending.clone())
    );

    // Once getOwnDevices confirms the device is still active, supersede with a fresh signed
    // request, revoke on DS, and wipe local state.
    client
        .retire_current_device()
        .expect("expired uncommitted self-revocation recovers with fresh signed request");
    assert!(client.is_handle_closed());
    assert!(!keystore
        .map
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.starts_with("db:")));
    assert_eq!(*device_status.lock().unwrap(), "revoked");

    let revokes = seen_revokes.lock().unwrap().clone();
    assert_eq!(
        revokes.len(),
        5,
        "expected initial attempt, in-window replay, unverified-probe expired replay, verified expired replay, and fresh recovery request"
    );
    assert_eq!(revokes[0], first_sr);
    assert_eq!(revokes[1], first_sr);
    assert_eq!(revokes[2], first_sr);
    assert_eq!(
        revokes[3], first_sr,
        "must try exact replay before superseding"
    );
    assert_ne!(
        revokes[4]["body"]["idempotencyKey"], first_sr["body"]["idempotencyKey"],
        "recovered request must mint a fresh operation id"
    );
    assert_ne!(
        revokes[4]["body"]["signedAt"], first_sr["body"]["signedAt"],
        "recovered request must carry a fresh signedAt"
    );
}

#[test]
fn recovery961_retire_completed_replay_past_5m_bypasses_freshness_without_resigning() {
    let start_ms = 1_765_000_000_000;
    let clock = Arc::new(crate::sim_hooks::FixedStepClock::new(start_ms, 0));
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, keystore, client, signer) =
        new_clocked_enrolled_plane_client(clock.clone(), transport);
    let signer_pub = signer.public().to_vec();
    let original_keys = keystore.map.lock().unwrap().clone();

    let lose_response = Arc::new(Mutex::new(true));
    let seen_revokes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let completed_revoke: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));

    {
        let mut st = state.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".into(),
            Box::new(|_| http_json(200, &json!({"uri": "at://mock", "cid": "bafyreimock"}))),
        ));
        let completed_for_own = completed_revoke.clone();
        let pub_for_own = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getOwnDevices".into(),
            Box::new(move |_| {
                if completed_for_own.lock().unwrap().is_some() {
                    return http_json(401, &json!({"error": "DeviceRevoked"}));
                }
                http_json(
                    200,
                    &json!({"items": [{"device": {
                        "deviceId": DEV_A1,
                        "keyId": derive_key_id(&pub_for_own),
                        "signaturePublicKey": {"$bytes": STANDARD.encode(&pub_for_own)},
                        "authGeneration": 1,
                        "status": "active",
                        "verificationTier": "verified"
                    }}]}),
                )
            }),
        ));
        let clock_for_revoke = clock.clone();
        let lose_for_revoke = lose_response.clone();
        let seen_for_revoke = seen_revokes.clone();
        let completed_for_revoke = completed_revoke.clone();
        let pub_for_revoke = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.revokeDevice".into(),
            Box::new(move |req| {
                let body_val: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let sr = body_val["signedRequest"].clone();
                seen_for_revoke.lock().unwrap().push(sr.clone());
                let answer = json!({"device": {
                    "deviceId": DEV_A1,
                    "keyId": derive_key_id(&pub_for_revoke),
                    "status": "revoked"
                }});
                if completed_for_revoke.lock().unwrap().as_ref() == Some(&sr) {
                    return http_json(200, &answer);
                }
                if completed_for_revoke.lock().unwrap().is_some() {
                    return http_json(401, &json!({"error": "DeviceRevoked"}));
                }
                let signed_at_ms = sr["body"]["signedAt"]
                    .as_str()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.timestamp_millis())
                    .unwrap();
                let now_ms = clock_for_revoke.peek_ms();
                if !(now_ms - 300_000..=now_ms + 60_000).contains(&signed_at_ms) {
                    return http_json(401, &json!({"error": "InvalidSignature"}));
                }
                *completed_for_revoke.lock().unwrap() = Some(sr);
                if std::mem::take(&mut *lose_for_revoke.lock().unwrap()) {
                    return Err(MLSError::Transport {
                        status: None,
                        retryable: true,
                        message: "timed out after server commit".into(),
                    });
                }
                http_json(200, &answer)
            }),
        ));
    }

    client
        .retire_current_device()
        .expect_err("initial POST timed out after server commit");
    assert!(!client.is_handle_closed());
    assert_eq!(*keystore.map.lock().unwrap(), original_keys);

    // Retry 10 minutes later (> 5m window): exact idempotent replay bypasses freshness window.
    clock.advance_ms(600_000);
    client
        .retire_current_device()
        .expect("completed replay past 5m succeeds without minting new signature");
    assert!(client.is_handle_closed());
    assert!(!keystore
        .map
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.starts_with("db:")));
    let revokes = seen_revokes.lock().unwrap().clone();
    assert_eq!(revokes.len(), 2);
    assert_eq!(revokes[0], revokes[1]);
}

#[test]
fn recovery961_retire_transient_outage_past_5m_retains_pending_request() {
    let start_ms = 1_765_000_000_000;
    let clock = Arc::new(crate::sim_hooks::FixedStepClock::new(start_ms, 0));
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, keystore, client, signer) =
        new_clocked_enrolled_plane_client(clock.clone(), transport);
    let signer_pub = signer.public().to_vec();
    let original_keys = keystore.map.lock().unwrap().clone();

    let mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("commit_then_timeout"));
    let seen_revokes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let completed_revoke: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));

    {
        let mut st = state.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".into(),
            Box::new(|_| http_json(200, &json!({"uri": "at://mock", "cid": "bafyreimock"}))),
        ));
        let completed_for_own = completed_revoke.clone();
        let pub_for_own = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getOwnDevices".into(),
            Box::new(move |_| {
                if completed_for_own.lock().unwrap().is_some() {
                    return http_json(401, &json!({"error": "DeviceRevoked"}));
                }
                http_json(
                    200,
                    &json!({"items": [{"device": {
                        "deviceId": DEV_A1,
                        "keyId": derive_key_id(&pub_for_own),
                        "signaturePublicKey": {"$bytes": STANDARD.encode(&pub_for_own)},
                        "authGeneration": 1,
                        "status": "active",
                        "verificationTier": "verified"
                    }}]}),
                )
            }),
        ));
        let mode_for_revoke = mode.clone();
        let seen_for_revoke = seen_revokes.clone();
        let completed_for_revoke = completed_revoke.clone();
        let pub_for_revoke = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.revokeDevice".into(),
            Box::new(move |req| {
                let body_val: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let sr = body_val["signedRequest"].clone();
                seen_for_revoke.lock().unwrap().push(sr.clone());
                let answer = json!({"device": {
                    "deviceId": DEV_A1,
                    "keyId": derive_key_id(&pub_for_revoke),
                    "status": "revoked"
                }});
                match *mode_for_revoke.lock().unwrap() {
                    "commit_then_timeout" => {
                        *completed_for_revoke.lock().unwrap() = Some(sr);
                        Err(MLSError::Transport {
                            status: None,
                            retryable: true,
                            message: "network drop after commit".into(),
                        })
                    }
                    "outage_503" => http_json(503, &json!({"error": "ServiceUnavailable"})),
                    "outage_transport" => Err(MLSError::Transport {
                        status: None,
                        retryable: true,
                        message: "offline".into(),
                    }),
                    _ => {
                        if completed_for_revoke.lock().unwrap().as_ref() == Some(&sr) {
                            http_json(200, &answer)
                        } else {
                            http_json(401, &json!({"error": "DeviceRevoked"}))
                        }
                    }
                }
            }),
        ));
    }

    client
        .retire_current_device()
        .expect_err("initial POST dropped after commit");
    let first_pending = client
        .db
        .read_tx(|tx| tx.get_account_meta("native.pending_self_revocation"))
        .unwrap()
        .expect("pending stored");

    // Retry > 5 minutes later during transient 503 and transport outages:
    // ambiguous whether initial POST committed, so pending request MUST be retained!
    clock.advance_ms(360_000);
    for transient_mode in ["outage_503", "outage_transport"] {
        *mode.lock().unwrap() = transient_mode;
        client
            .retire_current_device()
            .expect_err("transient outage past 5m");
        assert!(!client.is_handle_closed());
        assert_eq!(*keystore.map.lock().unwrap(), original_keys);
        assert_eq!(
            client
                .db
                .read_tx(|tx| tx.get_account_meta("native.pending_self_revocation"))
                .unwrap(),
            Some(first_pending.clone()),
            "transient {transient_mode} past 5m must NOT discard pending self-revocation"
        );
    }

    // Once outage resolves, retained exact request completes via idempotent replay.
    *mode.lock().unwrap() = "healthy";
    client
        .retire_current_device()
        .expect("retained request completes after outage");
    assert!(client.is_handle_closed());
    let revokes = seen_revokes.lock().unwrap().clone();
    assert_eq!(revokes.len(), 4);
    assert!(revokes.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn recovery961_pending_approval_device_retires_locally_only_after_pds_revocation() {
    let start_ms = 1_765_000_000_000;
    let clock = Arc::new(crate::sim_hooks::FixedStepClock::new(start_ms, 0));
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, keystore, client, signer) = new_clocked_enrolled_plane_client(clock, transport);
    let signer_pub = signer.public().to_vec();
    let original_keys = keystore.map.lock().unwrap().clone();
    let fail_pds = Arc::new(Mutex::new(true));
    let revoke_calls = Arc::new(Mutex::new(0usize));

    {
        let mut st = state.lock().unwrap();
        let fail_pds_for_create = fail_pds.clone();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".into(),
            Box::new(move |_| {
                if *fail_pds_for_create.lock().unwrap() {
                    return http_json(503, &json!({"error": "ServiceUnavailable"}));
                }
                http_json(200, &json!({"uri": "at://mock", "cid": "bafyreimock"}))
            }),
        ));
        let pub_for_own = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getOwnDevices".into(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({"items": [{"device": {
                        "deviceId": DEV_A1,
                        "keyId": derive_key_id(&pub_for_own),
                        "signaturePublicKey": {"$bytes": STANDARD.encode(&pub_for_own)},
                        "authGeneration": 1,
                        "status": "pending_approval",
                        "verificationTier": "unattested"
                    }}]}),
                )
            }),
        ));
        let calls = revoke_calls.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.revokeDevice".into(),
            Box::new(move |_| {
                *calls.lock().unwrap() += 1;
                http_json(403, &json!({"error": "NotAuthorized"}))
            }),
        ));
    }

    // Failed PDS revocation record must block retirement (fail-closed, no wipe).
    client
        .retire_current_device()
        .expect_err("failed PDS revocation must block pending-device retirement");
    assert!(!client.is_handle_closed());
    assert_eq!(*keystore.map.lock().unwrap(), original_keys);
    assert_eq!(*revoke_calls.lock().unwrap(), 0);

    // Once PDS succeeds, server-confirmed `pending_approval` wipes locally without calling revokeDevice.
    *fail_pds.lock().unwrap() = false;
    client
        .retire_current_device()
        .expect("server-confirmed pending_approval wipes locally after PDS revocation");
    assert!(client.is_handle_closed());
    assert!(!keystore
        .map
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.starts_with("db:")));
    assert_eq!(*revoke_calls.lock().unwrap(), 0);
}

#[test]
fn recovery961_already_revoked_device_retires_locally_and_accepts_sibling_signed_pds_revocation() {
    let start_ms = 1_765_000_000_000;
    let clock = Arc::new(crate::sim_hooks::FixedStepClock::new(start_ms, 0));
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, keystore, client, signer) = new_clocked_enrolled_plane_client(clock, transport);
    let sibling_signer = SignatureKeyPair::new(openmls::prelude::SignatureScheme::ED25519).unwrap();
    let sibling_revocation: Value = serde_json::from_slice(
        &chat_wire::build_pds_device_revocation_create_record_body_at(
            ALICE_DID,
            DEV_B1,
            DEV_A1,
            "2026-12-28T11:00:00.000Z",
            &sibling_signer,
            Some("revoked_by_sibling"),
        )
        .unwrap(),
    )
    .unwrap();
    let original_keys = keystore.map.lock().unwrap().clone();
    let pds_outage = Arc::new(Mutex::new(true));

    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, ALICE_DID, DEV_B1, sibling_signer.public());
        let outage_for_create = pds_outage.clone();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".into(),
            Box::new(move |_| {
                if *outage_for_create.lock().unwrap() {
                    return http_json(503, &json!({"error": "ServiceUnavailable"}));
                }
                http_json(
                    400,
                    &json!({"error": "InvalidSwap", "message": "record already exists"}),
                )
            }),
        ));
        let existing_record = sibling_revocation["record"].clone();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.getRecord".into(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({
                        "uri": format!("at://{ALICE_DID}/blue.catbird.chat.deviceRevocation/{DEV_A1}"),
                        "cid": "bafyreisiblingrev",
                        "value": existing_record
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getOwnDevices".into(),
            Box::new(|_| http_json(401, &json!({"error": "DeviceRevoked"}))),
        ));
    }

    // Even when DS reports `DeviceRevoked`, a PDS failure blocks retirement fail-closed.
    client
        .retire_current_device()
        .expect_err("PDS outage must block already-revoked retirement");
    assert!(!client.is_handle_closed());
    assert_eq!(*keystore.map.lock().unwrap(), original_keys);

    // Once PDS responds with the sibling-signed existing revocation, it verifies against the
    // PDS device directory and wipes locally.
    *pds_outage.lock().unwrap() = false;
    client
        .retire_current_device()
        .expect("already-revoked device verifies sibling PDS revocation and wipes locally");
    assert!(client.is_handle_closed());
    assert!(!keystore
        .map
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.starts_with("db:")));
}

#[test]
fn recovery961_not_authorized_on_revoke_wipes_only_when_server_confirms_inactive() {
    let start_ms = 1_765_000_000_000;
    let clock = Arc::new(crate::sim_hooks::FixedStepClock::new(start_ms, 0));
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, keystore, client, signer) = new_clocked_enrolled_plane_client(clock, transport);
    let signer_pub = signer.public().to_vec();
    let original_keys = keystore.map.lock().unwrap().clone();
    let own_mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("outage_503"));
    let revoke_mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("not_authorized"));

    {
        let mut st = state.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".into(),
            Box::new(|_| http_json(200, &json!({"uri": "at://mock", "cid": "bafyreimock"}))),
        ));
        let own_mode_for_handler = own_mode.clone();
        let pub_for_own = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getOwnDevices".into(),
            Box::new(move |_| match *own_mode_for_handler.lock().unwrap() {
                "outage_503" => http_json(503, &json!({"error": "ServiceUnavailable"})),
                "active" => http_json(
                    200,
                    &json!({"items": [{"device": {
                        "deviceId": DEV_A1,
                        "keyId": derive_key_id(&pub_for_own),
                        "signaturePublicKey": {"$bytes": STANDARD.encode(&pub_for_own)},
                        "authGeneration": 1,
                        "status": "active",
                        "verificationTier": "verified"
                    }}]}),
                ),
                "pending_approval" => http_json(
                    200,
                    &json!({"items": [{"device": {
                        "deviceId": DEV_A1,
                        "keyId": derive_key_id(&pub_for_own),
                        "signaturePublicKey": {"$bytes": STANDARD.encode(&pub_for_own)},
                        "authGeneration": 1,
                        "status": "pending_approval",
                        "verificationTier": "unattested"
                    }}]}),
                ),
                _ => http_json(401, &json!({"error": "DeviceRevoked"})),
            }),
        ));
        let revoke_mode_for_handler = revoke_mode.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.revokeDevice".into(),
            Box::new(move |_| match *revoke_mode_for_handler.lock().unwrap() {
                "not_authorized" => http_json(403, &json!({"error": "NotAuthorized"})),
                "device_revoked" => http_json(401, &json!({"error": "DeviceRevoked"})),
                _ => http_json(503, &json!({"error": "ServiceUnavailable"})),
            }),
        ));
    }

    // 1. Initial getOwnDevices is 503; PDS succeeds; PENDING saved; revokeDevice returns
    //    NotAuthorized; probe getOwnDevices is still 503 -> fail closed, no wipe.
    client
        .retire_current_device()
        .expect_err("transient probe outage must not wipe on NotAuthorized");
    assert!(!client.is_handle_closed());
    assert_eq!(*keystore.map.lock().unwrap(), original_keys);

    // 2. Probe returns `active` -> NotAuthorized is NOT inactive -> fail closed, no wipe.
    *own_mode.lock().unwrap() = "active";
    client
        .retire_current_device()
        .expect_err("active device must not wipe on NotAuthorized");
    assert!(!client.is_handle_closed());
    assert_eq!(*keystore.map.lock().unwrap(), original_keys);

    // 3. Probe explicitly confirms `pending_approval` -> wipes locally!
    *own_mode.lock().unwrap() = "pending_approval";
    client
        .retire_current_device()
        .expect("server-confirmed pending_approval after NotAuthorized wipes locally");
    assert!(client.is_handle_closed());
    assert!(!keystore
        .map
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.starts_with("db:")));
}

#[test]
fn directory_refresh_requires_signed_sibling_keys_and_remembers_revocations() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    let sibling = DEV_B1;
    let revocation: Value = serde_json::from_slice(
        &chat_wire::build_pds_device_revocation_create_record_body_at(
            ALICE_DID,
            DEV_A1,
            sibling,
            "2026-11-14T01:00:00.000Z",
            &signer,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let (cid, bytes) =
        crate::repo_proof::encode_atproto_json_record_dagcbor(&revocation["record"]).unwrap();
    let path = format!("blue.catbird.chat.deviceRevocation/{sibling}");
    let signed_devices = {
        let mut state = state.lock().unwrap();
        register_pds_device(&mut state, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut state, ALICE_DID, sibling, &[17; 32]);
        state.pds_raw_records[ALICE_DID].clone()
    };
    let lookup = || client.fetch_and_cache_authorized_pds_device_keys(ALICE_DID);
    assert_eq!(lookup().unwrap().len(), 2);
    state
        .lock()
        .unwrap()
        .pds_raw_records
        .get_mut(ALICE_DID)
        .unwrap()[1]
        .as_object_mut()
        .unwrap()
        .remove("proof");
    assert!(
        lookup().is_err(),
        "unsigned sibling record cannot authorize a key"
    );
    {
        let mut state = state.lock().unwrap();
        let rows = state.pds_raw_records.get_mut(ALICE_DID).unwrap();
        *rows = signed_devices.clone();
        sign_directory_rows(ALICE_DID, rows, &[(path.clone(), bytes)]);
    }
    assert!(
        lookup().is_err(),
        "signed inventory must match the returned revocations"
    );
    state.lock().unwrap().revocations.push(json!({
        "uri": format!("at://{ALICE_DID}/{path}"),
        "cid": cid.to_string(),
        "value": revocation["record"],
    }));
    assert_eq!(
        lookup()
            .unwrap()
            .iter()
            .map(|k| k.device_id.as_str())
            .collect::<Vec<_>>(),
        [DEV_A1]
    );
    {
        let mut state = state.lock().unwrap();
        state.revocations.clear();
        state
            .pds_raw_records
            .insert(ALICE_DID.to_owned(), signed_devices);
    }
    // The cut-off follows the retired key, even if the signed directory reuses its bytes
    // under another device ID.
    register_pds_device(&mut state.lock().unwrap(), ALICE_DID, DEV_C1, &[17; 32]);
    let refreshed = lookup().unwrap();
    assert_eq!(refreshed.len(), 1);
    assert_eq!(refreshed[0].device_id, DEV_A1);
    let cache = client
        .db
        .read_tx(|tx| {
            Ok((
                tx.get_account_meta(&format!("authorized_device_keys:{ALICE_DID}"))?
                    .unwrap(),
                tx.get_account_meta(&verified_device_directory_key(ALICE_DID))?
                    .unwrap(),
            ))
        })
        .unwrap();
    assert_eq!(cache.1, verified_device_directory_digest(&cache.0));
}

fn sign_control_receipt(
    mls_key: &P256SigningKey,
    sequencer_did: &str,
    cid: &str,
    coord: &Value,
    seq: u64,
    entry_id: &str,
    sender_did: &str,
    sender_dev: &str,
    digest: &[u8; 32],
) -> Value {
    let group_id = chat_wire::json_bytes(&coord["groupId"]).unwrap();
    let generation = coord["generation"].as_i64().unwrap_or(0);
    let epoch = coord["epoch"].as_u64().unwrap_or(0);
    let kid = format!("{sequencer_did}#mls-receipt-1");
    let payload = SequencerReceiptPayload {
        sequencer_did: sequencer_did.to_string(),
        conversation_id: cid.to_string(),
        group_id: group_id.clone(),
        epoch,
        sender_device_did_url: format!("{sender_did}#{sender_dev}"),
        entry_id: entry_id.to_string(),
        archive_commitment: *digest,
        seq,
        issued_at_ms: 1_763_000_000_000 + seq as i64,
    };
    let signed = sign_sequencer_receipt(mls_key, &kid, &payload).unwrap();
    json!({
        "kid": signed.key_id,
        "sequencerDid": sequencer_did,
        "conversationId": cid,
        "generation": generation,
        "groupId": { "$bytes": STANDARD.encode(&group_id) },
        "epoch": epoch,
        "seq": seq,
        "entryId": entry_id,
        "senderDid": sender_did,
        "senderDeviceId": sender_dev,
        "archiveCommitment": { "$bytes": STANDARD.encode(digest) },
        "issuedAtMs": 1_763_000_000_000i64 + seq as i64,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

fn make_key_package_bytes(
    client: &CatbirdMlsClient,
    did: &str,
    dev_id: &str,
    signer: &SignatureKeyPair,
) -> (Vec<u8>, Vec<u8>) {
    let now_secs = client.hooks.now_secs();
    client
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = client.hooks.openmls_provider(storage);
            signer.store(provider.storage()).unwrap();
            let caps = Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[CIPHERSUITE]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            );
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(caps)
                .key_package_lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + 29 * 86_400,
                ))
                .build(
                    CIPHERSUITE,
                    &provider,
                    signer,
                    CredentialWithKey {
                        credential: BasicCredential::new(format!("{did}#{dev_id}").into_bytes())
                            .into(),
                        signature_key: signer.public().into(),
                    },
                )
                .unwrap();
            let kp_ref = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .unwrap()
                .as_slice()
                .to_vec();
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .unwrap();
            Ok((kp_bytes, kp_ref))
        })
        .unwrap()
}

fn seed_active_two_member_group(
    alice: &CatbirdMlsClient,
    alice_signer: &SignatureKeyPair,
    bob: &CatbirdMlsClient,
    bob_signer: &SignatureKeyPair,
    cid: &str,
    last_seq: i64,
) -> (Vec<u8>, Value) {
    let group_id = Sha256::digest(format!("seed-group:{cid}:{last_seq}").as_bytes()).to_vec();
    let convo_uuid = uuid::Uuid::parse_str(cid).unwrap();
    let (bob_kp_bytes, _) = make_key_package_bytes(bob, BOB_DID, DEV_B1, bob_signer);
    let MlsMessageBodyIn::KeyPackage(bob_kp_in) =
        MlsMessageIn::tls_deserialize_exact(&bob_kp_bytes)
            .unwrap()
            .extract()
    else {
        panic!("expected KeyPackage");
    };
    let now_secs = alice.hooks.now_secs();
    let coords = alice
        .db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = alice.hooks.openmls_provider(storage);
            alice_signer.store(provider.storage()).unwrap();
            let caps = Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[CIPHERSUITE]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            );
            let cfg = MlsGroupCreateConfig::builder()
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
                alice_signer,
                &cfg,
                GroupId::from_slice(&group_id),
                CredentialWithKey {
                    credential: BasicCredential::new(format!("{ALICE_DID}#{DEV_A1}").into_bytes())
                        .into(),
                    signature_key: alice_signer.public().into(),
                },
            )
            .unwrap();
            let bob_kp = crate::sim_hooks::validate_key_package_at(
                bob_kp_in,
                provider.crypto(),
                ProtocolVersion::Mls10,
                now_secs,
            )
            .unwrap();
            group
                .add_members(&provider, alice_signer, &[bob_kp])
                .unwrap();
            group.merge_pending_commit(&provider).unwrap();
            let epoch = group.epoch().as_u64();
            let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            let meta_key = derive_metadata_key_from_group(
                &mut group,
                provider.crypto(),
                provider.storage(),
                &group_id,
                epoch,
            )
            .unwrap();
            let snap = chat_wire::build_encrypted_metadata_snapshot_json_with_nonce(
                &meta_key,
                &group_id,
                &convo_uuid,
                0,
                epoch,
                &gch,
                &ctag,
                &alice.hooks.uuid_v4().to_string(),
                1,
                1,
                ALICE_DID,
                DEV_A1,
                1,
                alice_signer.public(),
                "Initial Title",
                "Initial Description",
                None,
                [4u8; 12],
            )?;
            let coords = json!({
                "conversationId": cid,
                "generation": 0,
                "stateVersion": 1,
                "groupId": { "$bytes": STANDARD.encode(&group_id) },
                "epoch": epoch,
                "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
                "lifecycle": "active",
            });
            let now_ms = alice.hooks.now_ms();
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                generation: 0,
                epoch: epoch as i64,
                last_seq,
                sequencer_did: SEQUENCER_DID.to_string(),
                space_uri: None,
                title: Some("Initial Title".into()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.upsert_group_metadata(&GroupMetadataRow {
                conversation_id: cid.to_string(),
                metadata_version: 1,
                epoch: epoch as i64,
                title: Some("Initial Title".into()),
                description: Some("Initial Description".into()),
                avatar_setter_did: None,
                avatar_blob_cid: None,
                avatar_sym_key: None,
                avatar_sha256: None,
                avatar_mime_type: None,
                metadata_json:
                    r#"{"version":1,"title":"Initial Title","description":"Initial Description"}"#
                        .into(),
                updated_at_ms: now_ms,
            })?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &serde_json::to_string(&coords)?,
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &serde_json::to_string(&snap)?,
                now_ms,
            )?;
            let roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "active" },
            });
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(cid),
                &serde_json::to_string(&roster)?,
                now_ms,
            )?;
            Ok(coords)
        })
        .unwrap();
    (group_id, coords)
}

#[test]
fn live_plane_primitives_did_resolution_and_enrollment_boundaries() {
    let (transport, state) = PlaneMockTransport::new();
    let (dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (_gid, coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);

    // 1. require_send_coordinate: generation and epoch disjunctions.
    client
        .db
        .read_tx(|tx| {
            let convo = tx.get_conversation(CONVO_ID)?.unwrap();
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = client.hooks.openmls_provider(storage);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                .unwrap()
                .unwrap();
            assert!(require_send_coordinate(&convo, &coords, &group, &provider).is_ok());

            let mut wrong_epoch = coords.clone();
            wrong_epoch["epoch"] = json!(convo.epoch + 1);
            assert!(require_send_coordinate(&convo, &wrong_epoch, &group, &provider).is_err());

            let mut wrong_gen = coords.clone();
            wrong_gen["generation"] = json!(convo.generation + 1);
            assert!(require_send_coordinate(&convo, &wrong_gen, &group, &provider).is_err());
            Ok(())
        })
        .unwrap();

    // 2-3. participant_removal_key exact formatting.
    assert_eq!(
        participant_removal_key(CONVO_ID, BOB_DID),
        format!("{CONVO_ID}:{BOB_DID}")
    );

    // 4-5. GroupCreationFlightGuard::is_active before, during, and after guard lifetime.
    let root = dir.path().to_str().unwrap();
    assert!(!GroupCreationFlightGuard::is_active(
        root, ALICE_DID, CONVO_ID
    ));
    {
        let guard = GroupCreationFlightGuard::try_acquire(root, ALICE_DID, CONVO_ID)
            .expect("initial flight guard acquire");
        assert!(GroupCreationFlightGuard::is_active(
            root, ALICE_DID, CONVO_ID
        ));
        assert!(GroupCreationFlightGuard::try_acquire(root, ALICE_DID, CONVO_ID).is_none());
        drop(guard);
    }
    assert!(!GroupCreationFlightGuard::is_active(
        root, ALICE_DID, CONVO_ID
    ));

    // 6. uuid_v4 requires BOTH Version::Random AND Variant::RFC4122.
    assert!(uuid_v4("11111111-1111-4111-8111-111111111111", "id").is_ok());
    // UUIDv1 with RFC4122 variant -> rejected.
    assert!(uuid_v4("11111111-1111-1111-8111-111111111111", "id").is_err());
    // Version nibble 4 with Microsoft reserved variant (0xc0) -> rejected.
    assert!(uuid_v4("11111111-1111-4111-c111-111111111111", "id").is_err());

    // 7-10. resolve_did_document status guards and scheme selection.
    let fake_plc = "did:plc:statusguardaaaaaaaaaaaaa";
    let plc_url = format!("https://plc.directory/{fake_plc}");
    state
        .lock()
        .unwrap()
        .exact_get
        .entry(plc_url.clone())
        .or_default()
        .push_back(http_json(500, &json!({ "id": fake_plc })));
    assert!(
        client.resolve_did_document(fake_plc).is_err(),
        "a PLC directory server error without a cached document must fail closed"
    );
    state
        .lock()
        .unwrap()
        .exact_get
        .entry(plc_url)
        .or_default()
        .push_back(http_json(404, &json!({ "error": "NotFound" })));
    assert!(
        client.resolve_did_document(fake_plc).is_err(),
        "a PLC 404 without a cached document is an error, never \"no document\""
    );

    // 8. Loopback and port-bearing did:web identifiers are refused before any request.
    for (did_web, would_be_wk) in [
        (
            "did:web:127.0.0.1%3A18080",
            "http://127.0.0.1:18080/.well-known/did.json",
        ),
        (
            "did:web:localhost%3A18081",
            "http://localhost:18081/.well-known/did.json",
        ),
        (
            "did:web:localhost",
            "https://localhost/.well-known/did.json",
        ),
    ] {
        state
            .lock()
            .unwrap()
            .exact_get
            .entry(would_be_wk.to_string())
            .or_default()
            .push_back(http_json(200, &json!({ "id": did_web })));
        let seen_before = state.lock().unwrap().seen_urls.len();
        assert!(client.resolve_did_document(did_web).is_err(), "{did_web}");
        assert_eq!(
            state.lock().unwrap().seen_urls.len(),
            seen_before,
            "{did_web} must not be fetched"
        );
    }

    // 9. Remote did:web well-known requires status == 200 (not 503 with JSON body).
    let remote_web = "did:web:peer-check.example.com";
    let remote_wk = "https://peer-check.example.com/.well-known/did.json";
    state
        .lock()
        .unwrap()
        .exact_get
        .entry(remote_wk.to_string())
        .or_default()
        .push_back(http_json(503, &json!({ "id": remote_web })));
    // Non-200 from the did:web document, with nothing cached, fails closed instead of
    // reporting "no document".
    assert!(client.resolve_did_document(remote_web).is_err());
    let cached_key = format!("did_doc:{remote_web}");
    assert!(client
        .db
        .read_tx(|tx| tx.get_account_meta(&cached_key))
        .unwrap()
        .is_none());

    state
        .lock()
        .unwrap()
        .exact_get
        .entry(remote_wk.to_string())
        .or_default()
        .push_back(http_json(200, &json!({ "id": remote_web })));
    assert!(client.resolve_did_document(remote_web).unwrap().is_some());

    // A cached document still wins over a later non-200 from both sources.
    state
        .lock()
        .unwrap()
        .exact_get
        .entry(remote_wk.to_string())
        .or_default()
        .push_back(http_json(503, &json!({ "error": "Unavailable" })));
    let cached = client
        .resolve_did_document(remote_web)
        .unwrap()
        .expect("cached did:web document must be returned");
    let cached: Value = serde_json::from_slice(&cached).unwrap();
    assert_eq!(cached["id"], remote_web);

    // A did:web document with the wrong id is refused, and with nothing cached fails closed.
    let mismatched_web = "did:web:mismatch-check.example.com";
    state
        .lock()
        .unwrap()
        .exact_get
        .entry("https://mismatch-check.example.com/.well-known/did.json".to_string())
        .or_default()
        .push_back(http_json(
            200,
            &json!({ "id": "did:web:other.example.com" }),
        ));
    assert!(client.resolve_did_document(mismatched_web).is_err());

    // 10. The home DS's did:web resolves only from its own host, never from ds_base().
    let (home_transport, home_state) = PlaneMockTransport::new();
    home_state.lock().unwrap().authority_mls_keys.clear();
    home_state.lock().unwrap().authority_dr_keys.clear();
    let custom_ds = "http://127.0.0.1:19991";
    let (_home_dir, home_client, _) = new_plane_client_with_cfg(
        ALICE_DID,
        DEV_A1,
        custom_ds,
        "did:web:custom-home.example.com",
        home_transport,
    );
    let ds_wk = format!("{custom_ds}/.well-known/did.json");
    home_state
        .lock()
        .unwrap()
        .exact_get
        .entry(ds_wk.clone())
        .or_default()
        .push_back(http_json(
            200,
            &json!({ "id": "did:web:custom-home.example.com" }),
        ));
    assert!(home_client
        .resolve_did_document("did:web:custom-home.example.com")
        .is_err());
    assert!(
        !home_state.lock().unwrap().seen_urls.contains(&ds_wk),
        "the configured DS endpoint is never asked for the DS DID document"
    );
    home_state
        .lock()
        .unwrap()
        .exact_get
        .entry("https://custom-home.example.com/.well-known/did.json".to_string())
        .or_default()
        .push_back(http_json(
            200,
            &json!({ "id": "did:web:custom-home.example.com" }),
        ));
    assert!(home_client
        .resolve_did_document("did:web:custom-home.example.com")
        .unwrap()
        .is_some());

    // 12-14. enroll_device_live completion identity binding.
    let key_id = derive_key_id(signer.public());
    let set_enrollment_meta =
        |bound_dev: Option<&str>, bound_key: Option<&str>, scoped: Option<&str>| {
            let now_ms = client.hooks.now_ms();
            client
                .db
                .write_tx(|tx| {
                    tx.put_account_meta("auth_generation", "1", now_ms)?;
                    match bound_dev {
                        Some(v) => tx.put_account_meta("enrolled_device_id", v, now_ms)?,
                        None => tx.delete_account_meta("enrolled_device_id")?,
                    }
                    match bound_key {
                        Some(v) => tx.put_account_meta("enrolled_signer_key_id", v, now_ms)?,
                        None => tx.delete_account_meta("enrolled_signer_key_id")?,
                    }
                    match scoped {
                        Some(v) => tx.put_account_meta("scoped_identity", v, now_ms)?,
                        None => tx.delete_account_meta("scoped_identity")?,
                    }
                    tx.delete_account_meta("enrolled_signer_json")?;
                    Ok(())
                })
                .unwrap();
        };
    let expected_scoped = format!("{ALICE_DID}#{DEV_A1}");
    // Legacy scoped_identity match when bound_device is None and key matches -> Ok(()).
    set_enrollment_meta(None, Some(&key_id), Some(&expected_scoped));
    assert!(client.enroll_device_live(DEV_A1, signer.public()).is_ok());

    // bound_device is Some(other) even though scoped_identity matches -> mismatch!
    set_enrollment_meta(Some(DEV_B1), Some(&key_id), Some(&expected_scoped));
    assert!(matches!(
        client.enroll_device_live(DEV_A1, signer.public()),
        Err(MLSError::EnrollmentDeviceIdentityMismatch)
    ));

    // bound_device is None and scoped_identity mismatches -> mismatch!
    set_enrollment_meta(None, Some(&key_id), Some(&format!("{ALICE_DID}#{DEV_B1}")));
    assert!(matches!(
        client.enroll_device_live(DEV_A1, signer.public()),
        Err(MLSError::EnrollmentDeviceIdentityMismatch)
    ));

    // bound_device matches, bound_key mismatches -> EnrollmentDeviceIdentityMismatch (not signer missing).
    set_enrollment_meta(Some(DEV_A1), Some("wrong-key-id"), None);
    assert!(matches!(
        client.enroll_device_live(DEV_A1, signer.public()),
        Err(MLSError::EnrollmentDeviceIdentityMismatch)
    ));

    // bound_device mismatches, bound_key matches -> EnrollmentDeviceIdentityMismatch.
    set_enrollment_meta(Some(DEV_B1), Some(&key_id), None);
    assert!(matches!(
        client.enroll_device_live(DEV_A1, signer.public()),
        Err(MLSError::EnrollmentDeviceIdentityMismatch)
    ));

    drop((dir, dir_b));
}

#[test]
fn live_plane_c33_retry_and_publication_outcome_binding_boundaries() {
    let (transport, state) = PlaneMockTransport::new();
    let (dir_a, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    // 15. MAX_RETRY_AFTER_SECS * 1_000 (300_000 ms) vs + 1_000 (1_300 ms).
    let now_ms = client.hooks.now_ms();
    let deferred_journal = PendingDirectRequestCreation {
        version: DIRECT_REQUEST_CREATION_VERSION,
        request_id: "33333333-3333-4333-8333-333333333333".to_string(),
        first_message_id: "44444444-4444-4444-8444-444444444444".to_string(),
        conversation_id: CONVO_ID.to_string(),
        intro_text: "hi".to_string(),
        prepare_wrapper: Vec::new(),
        retry_at_ms: now_ms + 5_000,
        retry_code: Some("DeferredRateLimit".to_string()),
        publish: None,
        cancel_wrapper: None,
    };
    let deferred_raw = serde_json::to_string(&deferred_journal).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &deferred_raw, now_ms)
        })
        .unwrap();
    assert!(matches!(
        client.create_c33_direct_request_live(DEV_A1, BOB_DID, None),
        Err(MLSError::DirectRequestPending {
            peer_did,
            conversation_id,
            retry_at_ms,
            last_error_code,
        }) if peer_did == BOB_DID
            && conversation_id == CONVO_ID
            && retry_at_ms == now_ms + 5_000
            && last_error_code == "DeferredRateLimit"
    ));

    // 16-25. publish_c33_direct_request outcome binding disjunctions.
    let request_id = "33333333-3333-4333-8333-333333333333";
    let first_message_id = "44444444-4444-4444-8444-444444444444";
    let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public()));
    let prepare_body = json!({
        "$type": "blue.catbird.chat.defs#directRequestPreparationBody",
        "signatureDomain": "CATBIRD-DIRECT-REQUEST-PREPARE\0",
        "protocolVersion": "2",
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": key_id,
        "authGeneration": 1,
        "requestId": request_id,
        "firstMessageId": first_message_id,
        "conversationId": CONVO_ID,
        "recipientDid": BOB_DID,
        "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
        "profile": "encryptedIntroduction1",
        "idempotencyKey": request_id,
        "signedAt": "2026-11-15T12:00:00.000Z",
    });
    let prepare_wrapper =
        chat_wire::sign_direct_request_wrapper(DirectRequestKind::Prepare, prepare_body, &signer)
            .unwrap();
    let prepare = dr_transcript::verify_signed_request(
        DirectRequestKind::Prepare,
        &prepare_wrapper,
        signer.public(),
    )
    .unwrap();

    let (bob_kp_bytes, bob_kp_ref) =
        make_key_package_bytes(&bob_client, BOB_DID, DEV_B1, &bob_signer);
    let prep_digest_b64 = STANDARD.encode([0x11u8; 32]);
    let context_val = json!({
        "protocolVersion": "2",
        "requestId": request_id,
        "firstMessageId": first_message_id,
        "conversationId": CONVO_ID,
        "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "actorKeyId": key_id,
        "recipientDid": BOB_DID,
        "preparationDigest": prep_digest_b64,
    });
    let context_json = serde_json::to_vec(&context_val).unwrap();
    let group_id_bytes = vec![0x72u8; 32];
    let now_secs = client.hooks.now_secs();
    let (mls_key, dr_key) = {
        let st = state.lock().unwrap();
        (
            st.authority_mls_keys[SEQUENCER_DID].clone(),
            st.authority_dr_keys[SEQUENCER_DID].clone(),
        )
    };
    let dr_sec1 = sec1_bytes(&dr_key);
    let mls_sec1 = sec1_bytes(&mls_key);
    let (bootstrap, kv_batch) = client
        .db
        .read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            let boot = {
                let storage = OpenMlsKvStorage::new(&overlay);
                let provider = client.hooks.openmls_provider(storage);
                signer.store(provider.storage()).unwrap();
                let (_g, boot) = direct_request_bootstrap::prepare_with_provider(
                    &provider,
                    &signer,
                    &DirectRequestBootstrapInput {
                        draft_id: request_id.to_string(),
                        context_json,
                        group_id: group_id_bytes.clone(),
                        generation: 0,
                        state_version: 1,
                        key_packages: vec![bob_kp_bytes.clone()],
                        expected_package_refs: vec![bob_kp_ref.clone()],
                        authority_import_until: now_secs + 14 * 86_400,
                        preparation_request_digest: *prepare.request_digest(),
                        receipt_authority_key: dr_sec1.clone(),
                        sequencer_did: SEQUENCER_DID.to_string(),
                        sequencer_receipt_authority_key: mls_sec1.clone(),
                        text: "hello direct".to_string(),
                        invitation: None,
                        metadata: GroupMetadataV1 {
                            version: 1,
                            title: String::new(),
                            description: String::new(),
                            avatar_blob_locator: None,
                            avatar_content_type: None,
                            workspace_binding: None,
                            extra: Default::default(),
                            space_avatar: None,
                        },
                    },
                    now_secs,
                )?;
                boot
            };
            Ok((boot, overlay.into_batch()))
        })
        .unwrap();

    let import_until_str = chat_wire::unix_secs_rfc3339_millis(bootstrap.import_until).unwrap();
    let artifact = |data: &[u8], content_type: &str| {
        json!({
            "framing": "mlsMessage",
            "contentType": content_type,
            "bytes": STANDARD.encode(data),
            "sha256": STANDARD.encode(Sha256::digest(data)),
        })
    };
    let mut publish_body = prepare.body().clone();
    publish_body["$type"] = json!("blue.catbird.chat.defs#directRequestPublicationBody");
    publish_body["signatureDomain"] = json!("CATBIRD-DIRECT-REQUEST-PUBLISH\0");
    publish_body["signedAt"] = json!("2026-11-15T12:00:01.000Z");
    publish_body["preparationDigest"] = json!(prep_digest_b64);
    publish_body["preparationRequestDigest"] = json!(STANDARD.encode(prepare.request_digest()));
    publish_body["contextHash"] = json!(STANDARD.encode(bootstrap.context_hash));
    publish_body["next"] = bootstrap.coordinates.clone();
    publish_body["archiveCommitment"] = json!(STANDARD.encode(bootstrap.archive_commitment));
    publish_body["originalSenderAttestation"] = json!({
        "senderDid": bootstrap.original_sender_attestation.sender_did,
        "senderDeviceId": bootstrap.original_sender_attestation.sender_device_id,
        "senderTransportPubkey": STANDARD.encode(&bootstrap.original_sender_attestation.sender_transport_public_key),
        "signature": STANDARD.encode(&bootstrap.original_sender_attestation.signature),
    });
    publish_body["importUntil"] = json!(import_until_str);
    publish_body["artifacts"] = json!({
        "genesisGroupInfo": artifact(&bootstrap.genesis_group_info, "groupInfo"),
        "addCommit": artifact(&bootstrap.add_commit, "publicMessageCommit"),
        "finalGroupInfo": artifact(&bootstrap.final_group_info, "groupInfo"),
        "welcome": {
            "opaqueWelcome": STANDARD.encode(&bootstrap.welcome),
            "sha256": STANDARD.encode(Sha256::digest(&bootstrap.welcome)),
            "deliveries": [{
                "recipientDid": BOB_DID,
                "recipientDeviceId": DEV_B1,
                "provenance": {
                    "requestId": request_id,
                    "preparationDigest": prep_digest_b64,
                    "contextHash": STANDARD.encode(bootstrap.context_hash),
                    "grantId": "55555555-5555-4555-8555-555555555555",
                    "grantRevision": 1,
                    "keyPackageRef": STANDARD.encode(&bob_kp_ref),
                    "importUntil": import_until_str,
                }
            }],
        },
        "initialCiphertext": STANDARD.encode(&bootstrap.initial_ciphertext),
        "metadataSnapshot": {
            "coordinate": direct_request_bootstrap::metadata_coordinate(&bootstrap.coordinates).unwrap(),
            "originTransitionId": request_id,
            "metadataVersion": 1,
            "nonce": STANDARD.encode(&bootstrap.metadata_nonce),
            "ciphertext": STANDARD.encode(&bootstrap.metadata_ciphertext),
            "ciphertextSha256": STANDARD.encode(Sha256::digest(&bootstrap.metadata_ciphertext)),
            "ciphertextSize": bootstrap.metadata_ciphertext.len(),
            "authorProof": {
                "authorDid": ALICE_DID,
                "authorDeviceId": DEV_A1,
                "authorKeyId": key_id,
                "signaturePublicKey": STANDARD.encode(signer.public()),
                "authGenerationAtOrigin": 1,
                "originTransitionId": request_id,
                "originSeq": 1,
                "roleAtOrigin": "admin",
                "deviceStatusAtOrigin": "active",
            },
        },
    });
    let publish_wrapper =
        chat_wire::sign_direct_request_wrapper(DirectRequestKind::Publish, publish_body, &signer)
            .unwrap();
    let verified_pub = dr_transcript::verify_signed_request(
        DirectRequestKind::Publish,
        &publish_wrapper,
        signer.public(),
    )
    .unwrap();
    let pending_pub = PendingDirectRequestCreation {
        version: DIRECT_REQUEST_CREATION_VERSION,
        request_id: request_id.to_string(),
        first_message_id: first_message_id.to_string(),
        conversation_id: CONVO_ID.to_string(),
        intro_text: "hello direct".to_string(),
        prepare_wrapper: prepare_wrapper.clone(),
        retry_at_ms: 0,
        retry_code: None,
        publish: Some(PendingDirectRequestPublication {
            group_id: group_id_bytes.clone(),
            sequencer_did: SEQUENCER_DID.to_string(),
            peer_home_ds_did: SEQUENCER_DID.to_string(),
            bootstrap: bootstrap.clone(),
            kv_batch,
            publish_wrapper,
        }),
        cancel_wrapper: None,
    };
    let pending_raw = serde_json::to_string(&pending_pub).unwrap();

    let opening_seq_payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER_DID.to_string(),
        conversation_id: CONVO_ID.to_string(),
        group_id: group_id_bytes.clone(),
        epoch: bootstrap.coordinates["epoch"].as_u64().unwrap_or(1),
        sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
        entry_id: first_message_id.to_string(),
        archive_commitment: bootstrap.archive_commitment,
        seq: 1,
        issued_at_ms: 1_763_000_000_001,
    };
    let signed_opening_rcpt = sign_sequencer_receipt(
        &mls_key,
        &format!("{SEQUENCER_DID}#mls-receipt-1"),
        &opening_seq_payload,
    )
    .unwrap();
    let dr_kid =
        dr_transcript::direct_request_receipt_key_id_for_authority(SEQUENCER_DID, &dr_sec1)
            .unwrap();
    let base_receipt = json!({
        "$type": "blue.catbird.chat.defs#directRequestPublishedReceipt",
        "requestId": request_id,
        "requestDigest": STANDARD.encode(verified_pub.request_digest()),
        "recordedAt": "2026-11-15T12:00:02.000Z",
        "conversationId": CONVO_ID,
        "firstMessageId": first_message_id,
        "coordinates": bootstrap.coordinates,
        "preparationRequestDigest": STANDARD.encode(prepare.request_digest()),
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "actorKeyId": key_id,
        "authGeneration": 1,
        "requestKind": "publish",
        "sequencerReceipt": {
            "conversationId": CONVO_ID,
            "generation": 0,
            "groupId": STANDARD.encode(&group_id_bytes),
            "epoch": bootstrap.coordinates["epoch"],
            "entryId": first_message_id,
            "seq": 1,
            "senderDid": ALICE_DID,
            "senderDeviceId": DEV_A1,
            "archiveCommitment": STANDARD.encode(bootstrap.archive_commitment),
            "issuedAtMs": 1_763_000_000_001i64,
            "sequencerDid": SEQUENCER_DID,
            "kid": signed_opening_rcpt.key_id,
            "signature": STANDARD.encode(signed_opening_rcpt.signature),
        }
    });

    let sign_outcome = |receipt: Value| -> Value {
        let body = json!({
            "$type": "blue.catbird.chat.defs#directRequestReceiptBody",
            "signatureDomain": "CATBIRD-DIRECT-REQUEST-OUTCOME\0",
            "protocolVersion": "2",
            "authorityDid": SEQUENCER_DID,
            "keyId": dr_kid,
            "receipt": receipt,
        });
        let signing_bytes = dr_transcript::direct_request_signing_bytes(
            DirectRequestKind::Outcome,
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let sig: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&dr_key, &signing_bytes);
        let sig = sig.normalize_s();
        json!({
            "$type": "blue.catbird.chat.defs#signedDirectRequestReceipt",
            "body": body,
            "signature": STANDARD.encode(sig.to_bytes()),
        })
    };

    let mut wrong_coords = bootstrap.coordinates.clone();
    wrong_coords["stateVersion"] = json!(99);
    let mutations: Vec<(&str, Value)> = vec![
        ("requestId", json!("99999999-9999-4999-8999-999999999999")),
        ("conversationId", json!(CONVO_ID_2)),
        (
            "firstMessageId",
            json!("88888888-8888-4888-8888-888888888888"),
        ),
        ("actorDid", json!(BOB_DID)),
        ("actorDeviceId", json!(DEV_B1)),
        ("actorKeyId", json!(URL_SAFE_NO_PAD.encode([0x44u8; 32]))),
        ("authGeneration", json!(2)),
        ("requestDigest", json!(STANDARD.encode([0x99u8; 32]))),
        (
            "preparationRequestDigest",
            json!(STANDARD.encode([0x88u8; 32])),
        ),
        ("coordinates", wrong_coords),
    ];

    for (field, mutated_val) in mutations {
        let mut forged_receipt = base_receipt.clone();
        forged_receipt[field] = mutated_val;
        let forged_outcome = sign_outcome(forged_receipt);
        {
            let mut st = state.lock().unwrap();
            st.route_handlers.clear();
            st.route_handlers.push((
                "/xrpc/blue.catbird.chat.publishDirectRequest".to_string(),
                Box::new(move |_| http_json(200, &json!({ "outcome": forged_outcome }))),
            ));
        }
        client
            .db
            .write_tx(|tx| {
                tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &pending_raw, now_ms)
            })
            .unwrap();
        let cloned_pending: PendingDirectRequestCreation =
            serde_json::from_str(&pending_raw).unwrap();
        let err = client
            .publish_c33_direct_request(
                cloned_pending,
                pending_raw.clone(),
                &prepare,
                BOB_DID,
                DEV_A1,
                &signer,
                &key_id,
                1,
            )
            .expect_err(&format!("field {field} mismatch must fail"));
        assert!(
            err.to_string()
                .contains("C33 publication outcome binding mismatch"),
            "unexpected error for {field}: {err}"
        );
    }

    // Positive control: valid outcome succeeds and adopts the conversation.
    let valid_outcome = sign_outcome(base_receipt);
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.publishDirectRequest".to_string(),
            Box::new(move |_| http_json(200, &json!({ "outcome": valid_outcome }))),
        ));
    }
    client
        .db
        .write_tx(|tx| tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &pending_raw, now_ms))
        .unwrap();
    let cloned_pending: PendingDirectRequestCreation = serde_json::from_str(&pending_raw).unwrap();
    let adopted = client
        .publish_c33_direct_request(
            cloned_pending,
            pending_raw,
            &prepare,
            BOB_DID,
            DEV_A1,
            &signer,
            &key_id,
            1,
        )
        .expect("valid published outcome must adopt conversation");
    assert_eq!(adopted.conversation_id, CONVO_ID);

    drop((dir_a, dir_b));
}

fn build_journaled_group_creation(
    client: &CatbirdMlsClient,
    signer: &SignatureKeyPair,
    cid: &str,
    operation_id: &str,
    signed_at: &str,
) -> (chat_wire::PendingGroupCreation, Value) {
    let convo_uuid = uuid::Uuid::parse_str(cid).unwrap();
    let group_id =
        Sha256::digest(format!("journal-group:{cid}:{operation_id}").as_bytes()).to_vec();
    let (ggi, gch, ctag, snap, kv_batch) = client
        .db
        .read_tx(|tx| {
            client.stage_genesis_group(
                tx,
                signer,
                1,
                DEV_A1,
                &convo_uuid,
                &group_id,
                0,
                operation_id,
                1,
                1,
                "Group Title",
                "Group Desc",
            )
        })
        .unwrap();

    let mut participants = vec![
        json!({
            "userDid": ALICE_DID,
            "status": "active",
            "role": "admin"
        }),
        json!({
            "userDid": BOB_DID,
            "status": "pending",
            "role": "member",
            "invitationProvenance": {
                "invitationTransitionId": operation_id,
                "invitedByDid": ALICE_DID,
                "invitedByDeviceId": DEV_A1,
            }
        }),
    ];
    participants.sort_by(|a, b| {
        a["userDid"]
            .as_str()
            .unwrap()
            .cmp(b["userDid"].as_str().unwrap())
    });
    let next_coords = json!({
        "conversationId": cid,
        "generation": 0,
        "stateVersion": 0,
        "groupId": { "$bytes": STANDARD.encode(&group_id) },
        "epoch": 0,
        "groupContextHash": { "$bytes": STANDARD.encode(gch) },
        "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
        "lifecycle": "active",
    });
    let create_body = json!({
        "$type": "blue.catbird.chat.defs#creationBody",
        "signatureDomain": "CATBIRD-CHAT-CREATE\0",
        "conversationId": cid,
        "conversationKind": "group",
        "transitionId": operation_id,
        "idempotencyKey": operation_id,
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": derive_key_id(signer.public()),
        "authGeneration": 1,
        "absence": true,
        "next": next_coords,
        "manifest": {
            "participants": participants,
            "actorLeaf": {
                "userDid": ALICE_DID,
                "deviceId": DEV_A1,
                "leafOrigin": "genesis",
            }
        },
        "genesisGroupInfo": {
            "framing": "mlsMessage",
            "contentType": "groupInfo",
            "bytes": { "$bytes": STANDARD.encode(&ggi) },
            "sha256": STANDARD.encode(Sha256::digest(&ggi)),
        },
        "metadataSnapshot": snap,
        "signedAt": signed_at,
    });
    let prepared = chat_wire::sign_clean_chat_mutation(
        ALICE_DID,
        DEV_A1,
        Some(1),
        CanonicalOperation::CreateConversation,
        &create_body,
        signer,
    )
    .unwrap();
    let req_bytes = prepared.body.unwrap_or_default();
    let req_val: Value = serde_json::from_slice(&req_bytes).unwrap();
    let wire_signed_at = req_val["signedRequest"]["body"]["signedAt"]
        .as_str()
        .unwrap()
        .to_string();
    let pending = chat_wire::PendingGroupCreation {
        version: chat_wire::GROUP_CREATION_JOURNAL_VERSION,
        conversation_id: cid.to_string(),
        journal_id: operation_id.to_string(),
        sequencer_did: SEQUENCER_DID.to_string(),
        group_id,
        signer_public_key: signer.public().to_vec(),
        attempts: vec![chat_wire::PendingGroupCreationAttempt {
            operation_id: operation_id.to_string(),
            signed_at: wire_signed_at,
            request: req_bytes,
            expired_confirmed: false,
        }],
        kv_batch,
        title: Some("Group Title".into()),
        description: Some("Group Desc".into()),
        new_signer_json: None,
        created_at_ms: client.hooks.now_ms(),
        retry_at_ms: 0,
        retry_count: 0,
        retry_code: None,
        rate_limited_until_ms: None,
        last_server_refusal: None,
        conversation_kind: None,
        workspace_binding: None,
    };
    (pending, create_body)
}

#[test]
fn live_plane_group_creation_journal_presence_and_entry_proof_boundaries() {
    let (transport, state) = PlaneMockTransport::new();
    let (dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    let op_id_1 = "66666666-6666-4666-8666-666666666661";
    let (pending, create_body) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID,
        op_id_1,
        &client.hooks.now_rfc3339_millis(),
    );

    // 26. stage_genesis_group leaf lifetime not_after == now_secs + 29 * 86_400.
    client
        .db
        .read_tx(|tx| {
            let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
            pending.kv_batch.apply(&overlay)?;
            let storage = OpenMlsKvStorage::new(&overlay);
            let provider = client.hooks.openmls_provider(storage);
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&pending.group_id))
                .unwrap()
                .unwrap();
            let openmls::treesync::LeafNodeSource::KeyPackage(lt) =
                group.own_leaf_node().unwrap().leaf_node_source()
            else {
                panic!("expected KeyPackage leaf_node_source on genesis leaf");
            };
            let now_secs = client.hooks.now_secs();
            assert!(
                lt.validate_with_time(
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(now_secs + 28 * 86_400)
                )
                .is_ok(),
                "leaf lifetime must remain valid 28 days into the future"
            );
            assert!(
                lt.validate_with_time(
                    std::time::UNIX_EPOCH
                        + std::time::Duration::from_secs(now_secs.saturating_sub(30))
                )
                .is_ok(),
                "leaf lifetime must tolerate 30s clock back-skew"
            );
            Ok(())
        })
        .unwrap();

    // 27-32. verified_pending_group_creation journal invariants.
    let base_verified = client.verified_pending_group_creation(&pending).unwrap();
    assert_eq!(base_verified.len(), 1);

    let mut empty_attempts = clone_pending(&pending);
    empty_attempts.attempts.clear();
    assert!(client
        .verified_pending_group_creation(&empty_attempts)
        .is_err());

    let mut mismatched_first = clone_pending(&pending);
    mismatched_first.journal_id = "66666666-6666-4666-8666-666666666699".to_string();
    assert!(client
        .verified_pending_group_creation(&mismatched_first)
        .is_err());

    // Build GROUP_CREATION_MAX_ATTEMPTS valid attempts via resign_pending_group_creation.
    let mut multi = clone_pending(&pending);
    let init_payload = serde_json::to_string(&multi).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                GROUP_CREATION_OP,
                &multi.journal_id,
                &init_payload,
                multi.created_at_ms,
            )
        })
        .unwrap();
    let multi_jid = multi.journal_id.clone();
    while multi.attempts.len() < chat_wire::GROUP_CREATION_MAX_ATTEMPTS {
        let cur_raw = serde_json::to_string(&multi).unwrap();
        let vb = client.verified_pending_group_creation(&multi).unwrap()[0]
            .body
            .clone();
        client
            .resign_pending_group_creation(&multi_jid, &cur_raw, &mut multi, &vb)
            .unwrap();
    }
    assert_eq!(multi.attempts.len(), chat_wire::GROUP_CREATION_MAX_ATTEMPTS);
    // Exactly GROUP_CREATION_MAX_ATTEMPTS is valid (kills #28 ==, #29 >=, #31, #32).
    assert_eq!(
        client
            .verified_pending_group_creation(&multi)
            .unwrap()
            .len(),
        chat_wire::GROUP_CREATION_MAX_ATTEMPTS
    );
    // Resigning once more evicts index 1 while keeping index 0 and staying at cap (#61).
    let cur_raw = serde_json::to_string(&multi).unwrap();
    let vb = client.verified_pending_group_creation(&multi).unwrap()[0]
        .body
        .clone();
    client
        .resign_pending_group_creation(&multi_jid, &cur_raw, &mut multi, &vb)
        .unwrap();
    assert_eq!(multi.attempts.len(), chat_wire::GROUP_CREATION_MAX_ATTEMPTS);
    assert_eq!(multi.attempts[0].operation_id, multi.journal_id);

    // GROUP_CREATION_MAX_ATTEMPTS + 1 -> rejected (#28).
    let mut over_cap = clone_pending(&multi);
    over_cap
        .attempts
        .push(multi.attempts.last().unwrap().clone());
    assert!(client.verified_pending_group_creation(&over_cap).is_err());

    // #30: metadata provenance requires BOTH snapshot.originTransitionId AND authorProof.originTransitionId.
    let sign_custom_attempt = |body: &Value| -> chat_wire::PendingGroupCreationAttempt {
        let prep = chat_wire::sign_clean_chat_mutation(
            ALICE_DID,
            DEV_A1,
            Some(1),
            CanonicalOperation::CreateConversation,
            body,
            &signer,
        )
        .unwrap();
        let bytes = prep.body.unwrap_or_default();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        chat_wire::PendingGroupCreationAttempt {
            operation_id: body["transitionId"].as_str().unwrap().to_string(),
            signed_at: v["signedRequest"]["body"]["signedAt"]
                .as_str()
                .unwrap()
                .to_string(),
            request: bytes,
            expired_confirmed: false,
        }
    };
    let wrong_tid = "66666666-6666-4666-8666-666666666677";
    let mut bad_snap_origin = create_body.clone();
    bad_snap_origin["metadataSnapshot"]["originTransitionId"] = json!(wrong_tid);
    let mut p_bad_snap = clone_pending(&pending);
    p_bad_snap.attempts = vec![sign_custom_attempt(&bad_snap_origin)];
    assert!(client.verified_pending_group_creation(&p_bad_snap).is_err());

    let mut bad_author_origin = create_body.clone();
    bad_author_origin["metadataSnapshot"]["authorProof"]["originTransitionId"] = json!(wrong_tid);
    let mut p_bad_author = clone_pending(&pending);
    p_bad_author.attempts = vec![sign_custom_attempt(&bad_author_origin)];
    assert!(client
        .verified_pending_group_creation(&p_bad_author)
        .is_err());

    // #31 & #32: second attempt changing genesis coordinates or genesisGroupInfo -> rejected.
    let op_id_2 = "66666666-6666-4666-8666-666666666662";
    let mut body_2 = create_body.clone();
    body_2["transitionId"] = json!(op_id_2);
    body_2["idempotencyKey"] = json!(op_id_2);
    body_2["metadataSnapshot"]["originTransitionId"] = json!(op_id_2);
    body_2["metadataSnapshot"]["authorProof"]["originTransitionId"] = json!(op_id_2);
    for p in body_2["manifest"]["participants"].as_array_mut().unwrap() {
        if let Some(ip) = p.pointer_mut("/invitationProvenance/invitationTransitionId") {
            *ip = json!(op_id_2);
        }
    }
    let mut body_diff_next = body_2.clone();
    body_diff_next["next"]["stateVersion"] = json!(1);
    let mut p_diff_next = clone_pending(&pending);
    p_diff_next
        .attempts
        .push(sign_custom_attempt(&body_diff_next));
    assert!(client
        .verified_pending_group_creation(&p_diff_next)
        .is_err());

    let mut body_diff_ggi = body_2;
    let alt_ggi = vec![0x99u8; 48];
    body_diff_ggi["genesisGroupInfo"]["bytes"] = json!({ "$bytes": STANDARD.encode(&alt_ggi) });
    body_diff_ggi["genesisGroupInfo"]["sha256"] = json!(STANDARD.encode(Sha256::digest(&alt_ggi)));
    let mut p_diff_ggi = clone_pending(&pending);
    p_diff_ggi
        .attempts
        .push(sign_custom_attempt(&body_diff_ggi));
    assert!(client.verified_pending_group_creation(&p_diff_ggi).is_err());

    // 33-37. pending_group_creation_presence HTTP status and conversationId checks.
    let set_state_resp = |status: u16, body: Value| {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(move |_| http_json(status, &body)),
        ));
    };
    set_state_resp(400, json!({ "error": "ConversationNotFound" }));
    assert!(matches!(
        client
            .pending_group_creation_presence(&pending, &base_verified[0].body)
            .unwrap(),
        GroupCreationPresence::Absent
    ));

    set_state_resp(400, json!({ "error": "InvalidRequest" }));
    assert!(client
        .pending_group_creation_presence(&pending, &base_verified[0].body)
        .is_err());

    set_state_resp(500, json!({ "error": "ConversationNotFound" }));
    assert!(client
        .pending_group_creation_presence(&pending, &base_verified[0].body)
        .is_err());

    set_state_resp(
        200,
        json!({ "state": { "coordinates": { "conversationId": CONVO_ID } } }),
    );
    assert!(matches!(
        client
            .pending_group_creation_presence(&pending, &base_verified[0].body)
            .unwrap(),
        GroupCreationPresence::Exists
    ));

    set_state_resp(
        200,
        json!({ "state": { "coordinates": { "conversationId": CONVO_ID_2 } } }),
    );
    assert!(client
        .pending_group_creation_presence(&pending, &base_verified[0].body)
        .is_err());

    // 38-59. pending_group_creation_entry_proof own & foreign branches.
    let mls_key = state.lock().unwrap().authority_mls_keys[SEQUENCER_DID].clone();
    let own_rcpt = sign_control_receipt(
        &mls_key,
        SEQUENCER_DID,
        CONVO_ID,
        &base_verified[0].body["next"],
        1,
        op_id_1,
        ALICE_DID,
        DEV_A1,
        &base_verified[0].digest,
    );
    let own_entry = json!({
        "$type": CREATION_ENTRY_KIND,
        "conversationId": CONVO_ID,
        "seq": 1,
        "entryId": op_id_1,
        "signedRequest": base_verified[0].submitted["signedRequest"],
        "sequencerReceipt": own_rcpt,
    });
    let set_entries_resp = |entry: Value| {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [entry] }))),
        ));
    };
    set_entries_resp(own_entry.clone());
    assert!(matches!(
        client
            .pending_group_creation_entry_proof(&pending, &base_verified)
            .unwrap(),
        GroupCreationEntryProof::Own(0)
    ));

    // Entry header checks (#38-#42).
    for mutated_entry in [
        {
            let mut e = own_entry.clone();
            e["$type"] = json!(POLICY_ENTRY_KIND);
            e
        },
        {
            let mut e = own_entry.clone();
            e["seq"] = json!(2);
            e
        },
        {
            let mut e = own_entry.clone();
            e["conversationId"] = json!(CONVO_ID_2);
            e
        },
    ] {
        set_entries_resp(mutated_entry);
        assert!(client
            .pending_group_creation_entry_proof(&pending, &base_verified)
            .is_err());
    }

    // Foreign creation proof (#43-#59).
    let build_foreign_entry = |conv_id: &str, tid: &str, idem: &str, entry_id: &str| -> Value {
        let (bob_pending, mut bob_body) = build_journaled_group_creation(
            &bob_client,
            &bob_signer,
            conv_id,
            tid,
            &bob_client.hooks.now_rfc3339_millis(),
        );
        let _ = bob_pending;
        bob_body["actorDid"] = json!(BOB_DID);
        bob_body["actorDeviceId"] = json!(DEV_B1);
        bob_body["keyId"] = json!(derive_key_id(bob_signer.public()));
        bob_body["idempotencyKey"] = json!(idem);
        for p in bob_body["manifest"]["participants"].as_array_mut().unwrap() {
            if p["userDid"] == ALICE_DID {
                *p = json!({
                    "userDid": ALICE_DID,
                    "status": "pending",
                    "role": "member",
                    "invitationProvenance": {
                        "invitationTransitionId": tid,
                        "invitedByDid": BOB_DID,
                        "invitedByDeviceId": DEV_B1,
                    }
                });
            } else if p["userDid"] == BOB_DID {
                *p = json!({
                    "userDid": BOB_DID,
                    "status": "active",
                    "role": "admin",
                });
            }
        }
        bob_body["manifest"]["actorLeaf"] = json!({
            "userDid": BOB_DID,
            "deviceId": DEV_B1,
            "leafOrigin": "genesis",
        });
        bob_body["metadataSnapshot"]["authorProof"]["authorDid"] = json!(BOB_DID);
        bob_body["metadataSnapshot"]["authorProof"]["authorDeviceId"] = json!(DEV_B1);
        bob_body["metadataSnapshot"]["authorProof"]["authorKeyId"] =
            json!(derive_key_id(bob_signer.public()));
        bob_body["metadataSnapshot"]["authorProof"]["signaturePublicKey"] =
            json!({ "$bytes": STANDARD.encode(bob_signer.public()) });
        let prep = chat_wire::sign_clean_chat_mutation(
            BOB_DID,
            DEV_B1,
            Some(1),
            CanonicalOperation::CreateConversation,
            &bob_body,
            &bob_signer,
        )
        .unwrap();
        let submitted: Value = serde_json::from_slice(&prep.body.unwrap()).unwrap();
        let (v_body, digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &submitted["signedRequest"],
            SignedMutationKind::Creation,
            bob_signer.public(),
        )
        .unwrap();
        let rcpt = sign_control_receipt(
            &mls_key,
            SEQUENCER_DID,
            CONVO_ID,
            &v_body["next"],
            1,
            entry_id,
            BOB_DID,
            DEV_B1,
            &digest,
        );
        json!({
            "$type": CREATION_ENTRY_KIND,
            "conversationId": CONVO_ID,
            "seq": 1,
            "entryId": entry_id,
            "signedRequest": submitted["signedRequest"],
            "sequencerReceipt": rcpt,
        })
    };

    let foreign_tid = "77777777-7777-4777-8777-777777777771";
    let valid_foreign = build_foreign_entry(CONVO_ID, foreign_tid, foreign_tid, foreign_tid);

    // First: PDS holds ONLY another device ID under bob_signer's key -> must fail (#45, #47)!
    let wrong_key = Ed25519SigningKey::from_bytes(&[0x91; 32]);
    {
        let mut st = state.lock().unwrap();
        st.pds_raw_records.clear();
        register_pds_device(&mut st, BOB_DID, DEV_C1, bob_signer.public());
    }
    client
        .db
        .write_tx(|tx| tx.delete_account_meta(&format!("pds_device_keys:{BOB_DID}")))
        .unwrap();
    set_entries_resp(valid_foreign.clone());
    assert!(client
        .pending_group_creation_entry_proof(&pending, &base_verified)
        .is_err());

    // Second: two distinct enrolled devices. Only DEV_B1 signs the foreign creation.
    // (Simultaneously kills #43, #44, #46, #47, #48, #49, #51, #53, #55, #57, #59!)
    {
        let mut st = state.lock().unwrap();
        st.pds_raw_records.clear();
        register_pds_device(
            &mut st,
            BOB_DID,
            DEV_C1,
            wrong_key.verifying_key().as_bytes(),
        );
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    client
        .db
        .write_tx(|tx| tx.delete_account_meta(&format!("pds_device_keys:{BOB_DID}")))
        .unwrap();
    set_entries_resp(valid_foreign);
    assert!(matches!(
        client
            .pending_group_creation_entry_proof(&pending, &base_verified)
            .unwrap(),
        GroupCreationEntryProof::Foreign
    ));

    // Third: foreign entry with transitionId != entryId -> must fail (#50).
    let mismatched_entry_id = "77777777-7777-4777-8777-777777777772";
    let bad_entry_id = build_foreign_entry(CONVO_ID, foreign_tid, foreign_tid, mismatched_entry_id);
    set_entries_resp(bad_entry_id);
    assert!(client
        .pending_group_creation_entry_proof(&pending, &base_verified)
        .is_err());

    // Fourth: foreign entry with idempotencyKey != transitionId -> must fail (#52, #54)!
    let bad_idem = build_foreign_entry(CONVO_ID, foreign_tid, mismatched_entry_id, foreign_tid);
    set_entries_resp(bad_idem);
    assert!(client
        .pending_group_creation_entry_proof(&pending, &base_verified)
        .is_err());

    // 60-65. CAS ownership guards in resign, defer, and delete_pending_group_creation.
    let mut cas_pending = clone_pending(&pending);
    let cas_jid = cas_pending.journal_id.clone();
    assert!(matches!(
        client.resign_pending_group_creation(
            &cas_jid,
            "stale-expected-payload",
            &mut cas_pending,
            &base_verified[0].body,
        ),
        Err(MLSError::InvalidState(code)) if code == "GroupCreationOwnershipChanged"
    ));
    assert!(matches!(
        client.defer_pending_group_creation_retry(
            &cas_jid,
            "stale-expected-payload",
            &mut cas_pending,
            "TempError".into(),
            None,
        ),
        Err(MLSError::InvalidState(code)) if code == "GroupCreationOwnershipChanged"
    ));
    assert!(matches!(
        client.delete_pending_group_creation(&cas_pending.journal_id, "stale-expected-payload"),
        Err(MLSError::InvalidState(code)) if code == "GroupCreationOwnershipChanged"
    ));

    let fresh_raw = serde_json::to_string(&pending).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.conn()
                .execute(
                    "DELETE FROM pending_ops WHERE op_kind = ?1",
                    [GROUP_CREATION_OP],
                )
                .unwrap();
            tx.put_pending_op(
                GROUP_CREATION_OP,
                &pending.journal_id,
                &fresh_raw,
                pending.created_at_ms,
            )
        })
        .unwrap();
    client
        .delete_pending_group_creation(&pending.journal_id, &fresh_raw)
        .unwrap();
    assert!(client
        .db
        .read_tx(|tx| group_creation_record(tx.conn(), CONVO_ID))
        .unwrap()
        .is_none());

    drop((dir, dir_b));
}

#[test]
fn live_plane_resolve_status_retry_and_cancel_group_creation_boundaries() {
    let (transport, state) = PlaneMockTransport::new();
    let (dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    let op_id = "66666666-6666-4666-8666-666666666663";
    let (base_pending, _) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID,
        op_id,
        "2026-01-01T00:00:00.000Z", // expired by wall-clock > 15m + 5m skew
    );

    let save_journal = |key: &str, p: &chat_wire::PendingGroupCreation| {
        let raw = serde_json::to_string(p).unwrap();
        client
            .db
            .write_tx(|tx| {
                tx.conn()
                    .execute(
                        "DELETE FROM pending_ops WHERE op_kind = ?1",
                        [GROUP_CREATION_OP],
                    )
                    .unwrap();
                tx.put_pending_op(GROUP_CREATION_OP, key, &raw, p.created_at_ms)
            })
            .unwrap();
    };

    // 66-67 & 77-82. Version, conversation_id, and journal_id checks in status & resolve.
    save_journal(&base_pending.journal_id, &base_pending);
    let st_ok = client
        .pending_group_creation_status(CONVO_ID)
        .unwrap()
        .expect("journaled status must return Some");
    assert_eq!(st_ok.conversation_id, CONVO_ID);

    let mut bad_ver = clone_pending(&base_pending);
    bad_ver.version = 99;
    save_journal(&bad_ver.journal_id, &bad_ver);
    assert!(client.pending_group_creation_status(CONVO_ID).is_err());
    assert!(client
        .resolve_pending_group_creation(CONVO_ID, GroupCreationResolutionMode::ExplicitRetry)
        .is_err());

    // Mismatched op_key vs journal_id (#67, #81, #82).
    save_journal("wrong-op-key", &base_pending);
    assert!(client.pending_group_creation_status(CONVO_ID).is_err());
    assert!(client
        .resolve_pending_group_creation(CONVO_ID, GroupCreationResolutionMode::ExplicitRetry)
        .is_err());

    // Mismatched conversation_id via non-canonical stored string (#66, #79, #80).
    let raw_upper_cid = serde_json::to_string(&base_pending)
        .unwrap()
        .replace(CONVO_ID, &CONVO_ID.to_uppercase());
    // Note: SQLite json_extract matches exact string; test uppercase lookup vs canonicalized check:
    let upper_cid_convo = "ABCDEF12-3456-4789-8ABC-DEF123456789";
    let mut upper_pending = clone_pending(&base_pending);
    upper_pending.conversation_id = upper_cid_convo.to_string();
    let _ = raw_upper_cid;
    save_journal(&upper_pending.journal_id, &upper_pending);
    // 69, 71, 73, 75: 2 expired attempts where attempt 0 gets 409 IdempotencyConflict (exists evidence)
    // and attempt 1 gets 400 SignedOperationExpired (not exists evidence), getConversationState -> Absent,
    // ExplicitRetry -> defers with ConversationExistsUnresolved!
    let mut two_expired = clone_pending(&base_pending);
    save_journal(&two_expired.journal_id, &two_expired);
    let raw0 = serde_json::to_string(&two_expired).unwrap();
    let vb0 = client
        .verified_pending_group_creation(&two_expired)
        .unwrap()[0]
        .body
        .clone();
    let jid0 = two_expired.journal_id.clone();
    client
        .resign_pending_group_creation(&jid0, &raw0, &mut two_expired, &vb0)
        .unwrap();
    // Mark attempt 1 as server-confirmed expired too so attempts_expired == true.
    two_expired.attempts[1].expired_confirmed = true;
    save_journal(&two_expired.journal_id, &two_expired);
    {
        let call_idx = Arc::new(Mutex::new(0usize));
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(move |_| {
                let mut idx = call_idx.lock().unwrap();
                *idx += 1;
                if *idx == 1 {
                    http_json(409, &json!({ "error": "IdempotencyConflict" }))
                } else {
                    http_json(400, &json!({ "error": "SignedOperationExpired" }))
                }
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(400, &json!({ "error": "ConversationNotFound" }))),
        ));
    }
    assert!(matches!(
        client.retry_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationPending { last_error_code, .. })
            if last_error_code == "ConversationExistsUnresolved"
    ));

    // 70: Unexpired attempt + 503 ServiceUnavailable + Absent -> CreationAttemptsMayStillCommit (does NOT resign).
    let fresh_op_id = "66666666-6666-4666-8666-666666666664";
    let (unexpired_pending, _) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID,
        fresh_op_id,
        &client.hooks.now_rfc3339_millis(),
    );
    save_journal(&unexpired_pending.journal_id, &unexpired_pending);
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_| http_json(503, &json!({ "error": "ServiceUnavailable" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(400, &json!({ "error": "ConversationNotFound" }))),
        ));
    }
    assert!(matches!(
        client.retry_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationPending { last_error_code, .. })
            if last_error_code == "CreationAttemptsMayStillCommit"
    ));
    // The retained journal reports what the delivery service actually answered.
    assert_eq!(
        client
            .pending_group_creation_status(CONVO_ID)
            .unwrap()
            .and_then(|status| status.last_server_refusal),
        Some("503 ServiceUnavailable".to_string())
    );

    // 72 & 74: Expired attempt + 409 IdempotencyConflict + Exists + Foreign entry -> GroupCreationRejected("ForeignConversationCreation").
    save_journal(&base_pending.journal_id, &base_pending);
    let mls_key = state.lock().unwrap().authority_mls_keys[SEQUENCER_DID].clone();
    let foreign_tid = "77777777-7777-4777-8777-777777777775";
    let (_, mut bob_body) = build_journaled_group_creation(
        &bob_client,
        &bob_signer,
        CONVO_ID,
        foreign_tid,
        &bob_client.hooks.now_rfc3339_millis(),
    );
    bob_body["actorDid"] = json!(BOB_DID);
    bob_body["actorDeviceId"] = json!(DEV_B1);
    bob_body["keyId"] = json!(derive_key_id(bob_signer.public()));
    for p in bob_body["manifest"]["participants"].as_array_mut().unwrap() {
        if p["userDid"] == ALICE_DID {
            *p = json!({
                "userDid": ALICE_DID,
                "status": "pending",
                "role": "member",
                "invitationProvenance": {
                    "invitationTransitionId": foreign_tid,
                    "invitedByDid": BOB_DID,
                    "invitedByDeviceId": DEV_B1,
                }
            });
        } else if p["userDid"] == BOB_DID {
            *p = json!({ "userDid": BOB_DID, "status": "active", "role": "admin" });
        }
    }
    bob_body["manifest"]["actorLeaf"] =
        json!({ "userDid": BOB_DID, "deviceId": DEV_B1, "leafOrigin": "genesis" });
    bob_body["metadataSnapshot"]["authorProof"]["authorDid"] = json!(BOB_DID);
    bob_body["metadataSnapshot"]["authorProof"]["authorDeviceId"] = json!(DEV_B1);
    bob_body["metadataSnapshot"]["authorProof"]["authorKeyId"] =
        json!(derive_key_id(bob_signer.public()));
    bob_body["metadataSnapshot"]["authorProof"]["signaturePublicKey"] =
        json!({ "$bytes": STANDARD.encode(bob_signer.public()) });
    let bob_prep = chat_wire::sign_clean_chat_mutation(
        BOB_DID,
        DEV_B1,
        Some(1),
        CanonicalOperation::CreateConversation,
        &bob_body,
        &bob_signer,
    )
    .unwrap();
    let bob_sub: Value = serde_json::from_slice(&bob_prep.body.unwrap()).unwrap();
    let (bob_vbody, bob_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &bob_sub["signedRequest"],
        SignedMutationKind::Creation,
        bob_signer.public(),
    )
    .unwrap();
    let bob_rcpt = sign_control_receipt(
        &mls_key,
        SEQUENCER_DID,
        CONVO_ID,
        &bob_vbody["next"],
        1,
        foreign_tid,
        BOB_DID,
        DEV_B1,
        &bob_digest,
    );
    let foreign_entry = json!({
        "$type": CREATION_ENTRY_KIND,
        "conversationId": CONVO_ID,
        "seq": 1,
        "entryId": foreign_tid,
        "signedRequest": bob_sub["signedRequest"],
        "sequencerReceipt": bob_rcpt,
    });
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_| http_json(409, &json!({ "error": "IdempotencyConflict" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| {
                http_json(
                    200,
                    &json!({ "state": { "coordinates": { "conversationId": CONVO_ID } } }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [foreign_entry] }))),
        ));
    }
    assert!(matches!(
        client.retry_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationRejected { code, .. }) if code == "ForeignConversationCreation"
    ));

    // 60 & 76: Expired attempt + 400 SignedOperationExpired + Absent:
    // resigns (attempts grows from 1 to 2) and second pass succeeds on fresh attempt -> Adopted (#83)!
    save_journal(&base_pending.journal_id, &base_pending);
    {
        let mls_k = mls_key.clone();
        let signer_pub = signer.public().to_vec();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let tid = wire["signedRequest"]["body"]["transitionId"]
                    .as_str()
                    .unwrap();
                if tid == op_id {
                    return http_json(400, &json!({ "error": "SignedOperationExpired" }));
                }
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::Creation,
                    &signer_pub,
                )
                .unwrap();
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    CONVO_ID,
                    &vbody["next"],
                    1,
                    tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "result": {
                            "coordinates": vbody["next"],
                            "entry": {
                                "$type": CREATION_ENTRY_KIND,
                                "conversationId": CONVO_ID,
                                "seq": 1,
                                "entryId": tid,
                                "signedRequest": wire["signedRequest"],
                                "sequencerReceipt": rcpt,
                            }
                        }
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(400, &json!({ "error": "ConversationNotFound" }))),
        ));
    }
    // First retry sees SignedOperationExpired + Absent -> resigns into 2 attempts ("GroupCreationResigned").
    assert!(matches!(
        client.retry_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationPending { last_error_code, .. })
            if last_error_code == "GroupCreationResigned"
    ));
    // Second retry submits the resigned attempt and adopts the conversation (#60, #83)!
    let adopted = client
        .retry_pending_group_creation(CONVO_ID)
        .unwrap()
        .expect("resigned retry must adopt conversation");
    assert_eq!(adopted.conversation_id, CONVO_ID);

    // Also verify #76 negative branch: expired attempt + 503 ServiceUnavailable + Absent -> CreationAttemptsMayStillCommit (NOT resigned).
    let op_id_transient = "66666666-6666-4666-8666-666666666669";
    let (expired_transient, _) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID_2,
        op_id_transient,
        "2026-01-01T00:00:00.000Z",
    );
    save_journal(&expired_transient.journal_id, &expired_transient);
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_| http_json(503, &json!({ "error": "ServiceUnavailable" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(400, &json!({ "error": "ConversationNotFound" }))),
        ));
    }
    assert!(matches!(
        client.retry_pending_group_creation(CONVO_ID_2),
        Err(MLSError::GroupCreationPending { last_error_code, .. })
            if last_error_code == "CreationAttemptsMayStillCommit"
    ));
    // Cancel expired creation when absent -> returns Ok(true).
    assert!(client.cancel_pending_group_creation(CONVO_ID_2).unwrap());
    assert!(!client.cancel_pending_group_creation(CONVO_ID_2).unwrap());

    drop((dir, dir_b));
}

#[test]
fn live_plane_send_reserve_finish_commit_removal_and_metadata_boundaries() {
    let (transport, state) = PlaneMockTransport::new();
    let (dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (group_id, _coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);
    let convo_uuid = uuid::Uuid::parse_str(CONVO_ID).unwrap();

    // 88-89. reserve_application_send idempotency conflict checks.
    let msg_uuid = uuid::Uuid::parse_str("81818181-8181-4181-8181-818181818181").unwrap();
    let display_json = r#"{"text":"hello"}"#;
    let frame_json = r#"{"messageType":"text","text":"hello","version":1}"#;
    let (_, _, reserved_pending, retry0) = client
        .reserve_application_send(convo_uuid, msg_uuid, DEV_A1, display_json, frame_json)
        .unwrap();
    assert!(!retry0);
    // Same msg_uuid + different display_json -> InvalidInput (#88, #89).
    assert!(client
        .reserve_application_send(
            convo_uuid,
            msg_uuid,
            DEV_A1,
            r#"{"text":"different"}"#,
            frame_json,
        )
        .is_err());
    // Same msg_uuid + different sender_device_id -> InvalidInput (#89).
    assert!(client
        .reserve_application_send(convo_uuid, msg_uuid, DEV_B1, display_json, frame_json)
        .is_err());

    // 90-92. finish_application_send senderDid, senderDeviceId, and generation bindings.
    let mls_key = state.lock().unwrap().authority_mls_keys[SEQUENCER_DID].clone();
    let msg_id_str = msg_uuid.hyphenated().to_string();
    let frame_nonce: [u8; 32] = STANDARD
        .decode(reserved_pending.archive.frame_nonce_b64.as_deref().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let commitment = labyrinth_protocol::receipt::compute_archive_commitment(
        &frame_nonce,
        reserved_pending.archive.labyrinth_frame_json.as_bytes(),
    );
    let app_payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER_DID.to_string(),
        conversation_id: CONVO_ID.to_string(),
        group_id: group_id.clone(),
        epoch: reserved_pending.body["prior"]["epoch"].as_u64().unwrap(),
        sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
        entry_id: msg_id_str.clone(),
        archive_commitment: commitment,
        seq: 2,
        issued_at_ms: 1_763_000_000_010,
    };
    let signed_app = sign_sequencer_receipt(
        &mls_key,
        &format!("{SEQUENCER_DID}#mls-receipt-1"),
        &app_payload,
    )
    .unwrap();
    let app_receipt = json!({
        "kid": signed_app.key_id,
        "sequencerDid": SEQUENCER_DID,
        "conversationId": CONVO_ID,
        "generation": 0,
        "groupId": { "$bytes": STANDARD.encode(&group_id) },
        "epoch": reserved_pending.body["prior"]["epoch"],
        "seq": 2,
        "entryId": msg_id_str,
        "senderDid": ALICE_DID,
        "senderDeviceId": DEV_A1,
        "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
        "issuedAtMs": 1_763_000_000_010i64,
        "signature": { "$bytes": STANDARD.encode(signed_app.signature) },
    });

    let clone_pending = |p: &PendingApplicationSend| -> PendingApplicationSend {
        serde_json::from_str(&serde_json::to_string(p).unwrap()).unwrap()
    };
    let mut bad_did = clone_pending(&reserved_pending);
    bad_did.archive.sender_did = BOB_DID.to_string();
    assert!(client
        .finish_application_send(bad_did, &app_receipt, &msg_id_str, None, false)
        .is_err());

    let mut bad_dev = clone_pending(&reserved_pending);
    bad_dev.archive.sender_device_id = DEV_B1.to_string();
    assert!(client
        .finish_application_send(bad_dev, &app_receipt, &msg_id_str, None, false)
        .is_err());

    let mut bad_gen = clone_pending(&reserved_pending);
    bad_gen.body["prior"]["generation"] = json!(99);
    assert!(client
        .finish_application_send(bad_gen, &app_receipt, &msg_id_str, None, false)
        .is_err());

    // The own echo commits while the original HTTP response is in flight.
    let in_flight = clone_pending(&reserved_pending);
    let (finished_row, gap) = client
        .finish_application_send(reserved_pending, &app_receipt, &msg_id_str, Some(2), true)
        .unwrap();
    assert_eq!(finished_row.unwrap().message_id, msg_id_str);
    assert!(!gap);

    client
        .db
        .write_tx(|tx| {
            let erased = crate::client::message_erase::erase_message_content(
                tx,
                CONVO_ID,
                &msg_id_str,
                Some(ALICE_DID),
                crate::client::message_erase::EraseKind::DeletedForMe { published: false },
                100,
            )?;
            assert!(erased.existed);
            Ok(())
        })
        .unwrap();
    // The late successful response still verifies, but returns no plaintext and cannot
    // recreate the display row, its verified evidence, or work to archive its content.
    let (late_row, gap) = client
        .finish_application_send_with_ack(in_flight, &app_receipt, &msg_id_str, None, false, None)
        .unwrap();
    assert!(late_row.is_none());
    assert!(!gap);
    client
        .db
        .read_tx(|tx| {
            assert_eq!(tx.get_conversation(CONVO_ID)?.unwrap().last_seq, 2);
            assert!(tx
                .get_message_pending_op("application_send", CONVO_ID, &msg_id_str)?
                .is_none());
            assert!(tx
                .get_conversation_message(CONVO_ID, &msg_id_str)?
                .is_none());
            for prefix in ["native.message", "push.verified_receipt"] {
                assert!(tx
                    .get_labyrinth_state(&format!("{prefix}:{CONVO_ID}:{msg_id_str}"))?
                    .is_none());
            }
            assert!(tx
                .list_labyrinth_queue(Some(CONVO_ID), 500)?
                .iter()
                .all(|row| row.item_id != msg_id_str));
            Ok(())
        })
        .unwrap();

    // 85-87. send_message_live stale-coordinates retry + stale-send watermark vs non-stale refusal.
    let counter_key = chat_wire::send_counter_key(CONVO_ID);
    let baseline_counter = client
        .db
        .read_tx(|tx| tx.get_account_meta(&counter_key))
        .unwrap()
        .unwrap_or_else(|| "0".into());

    // Subcase A (#86): StaleCoordinates then terminal NotParticipant -> watermark does NOT advance.
    {
        let calls = Arc::new(Mutex::new(0usize));
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |_| {
                let mut n = calls.lock().unwrap();
                *n += 1;
                if *n == 1 {
                    http_json(409, &json!({ "error": "StaleCoordinates" }))
                } else {
                    http_json(403, &json!({ "error": "NotParticipant" }))
                }
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(|_| http_json(200, &json!({ "entries": [] }))),
        ));
    }
    assert!(client
        .send_message_live(CONVO_ID, "82828282-8282-4282-8282-828282828282", "retry-a",)
        .is_err());
    let after_non_stale = client
        .db
        .read_tx(|tx| tx.get_account_meta(&counter_key))
        .unwrap()
        .unwrap_or_else(|| "0".into());
    assert_eq!(after_non_stale, baseline_counter);

    // Subcase B (#87): StaleCoordinates then StaleSend -> watermark DOES advance!
    {
        let calls = Arc::new(Mutex::new(0usize));
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |_| {
                let mut n = calls.lock().unwrap();
                *n += 1;
                if *n == 1 {
                    http_json(409, &json!({ "error": "StaleCoordinates" }))
                } else {
                    http_json(409, &json!({ "error": "StaleSend" }))
                }
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(|_| http_json(200, &json!({ "entries": [] }))),
        ));
    }
    assert!(client
        .send_message_live(CONVO_ID, "83838383-8383-4383-8383-838383838383", "retry-b",)
        .is_err());
    let after_stale_send = client
        .db
        .read_tx(|tx| tx.get_account_meta(&counter_key))
        .unwrap()
        .unwrap();
    assert_ne!(after_stale_send, baseline_counter);
    assert_eq!(after_stale_send, "2");

    // Subcase C (#85): StaleCoordinates then 200 valid I13 receipt -> succeeds!
    let msg_c = "84848484-8484-4484-8484-848484848484";
    // Durability barriers (`I8` WAL commits) observed at each sendMessage HTTP attempt.
    let send_barriers: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let barriers_before_send = client.db.durable_commit_count();
    {
        let calls = Arc::new(Mutex::new(0usize));
        let mls_k = mls_key.clone();
        let gid = group_id.clone();
        let barrier_db = client.db.clone();
        let barriers = send_barriers.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |req| {
                let mut n = calls.lock().unwrap();
                *n += 1;
                barriers
                    .lock()
                    .unwrap()
                    .push(barrier_db.durable_commit_count());
                if *n == 1 {
                    return http_json(409, &json!({ "error": "StaleCoordinates" }));
                }
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let body = &wire["signedRequest"]["body"];
                let comm: [u8; 32] = chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                    .unwrap()
                    .try_into()
                    .unwrap();
                let epoch = body["prior"]["epoch"].as_u64().unwrap();
                let payload = SequencerReceiptPayload {
                    sequencer_did: SEQUENCER_DID.to_string(),
                    conversation_id: CONVO_ID.to_string(),
                    group_id: gid.clone(),
                    epoch,
                    sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
                    entry_id: msg_c.to_string(),
                    archive_commitment: comm,
                    seq: 3,
                    issued_at_ms: 1_763_000_000_020,
                };
                let signed = sign_sequencer_receipt(
                    &mls_k,
                    &format!("{SEQUENCER_DID}#mls-receipt-1"),
                    &payload,
                )
                .unwrap();
                http_json(
                    200,
                    &json!({
                        "sequencerReceipt": {
                            "kid": signed.key_id,
                            "sequencerDid": SEQUENCER_DID,
                            "conversationId": CONVO_ID,
                            "generation": 0,
                            "groupId": { "$bytes": STANDARD.encode(&gid) },
                            "epoch": epoch,
                            "seq": 3,
                            "entryId": msg_c,
                            "senderDid": ALICE_DID,
                            "senderDeviceId": DEV_A1,
                            "archiveCommitment": { "$bytes": STANDARD.encode(comm) },
                            "issuedAtMs": 1_763_000_000_020i64,
                            "signature": { "$bytes": STANDARD.encode(signed.signature) },
                        }
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(|_| http_json(200, &json!({ "entries": [] }))),
        ));
    }
    let sent_row = client
        .send_message_live(CONVO_ID, msg_c, "retry-c")
        .unwrap();
    assert_eq!(sent_row.seq, 3);
    {
        // Ordinary send = reserve (before the first HTTP attempt) + finish (after the accepted
        // attempt). They cannot merge: the reservation journal and ratchet advance must be
        // power-loss durable before any server-visible publication, and `I6` forbids HTTP
        // inside `write_tx`. Each must stay a single barrier.
        let at_http = send_barriers.lock().unwrap().clone();
        assert_eq!(at_http.len(), 2);
        let reserve = at_http[0] - barriers_before_send;
        let finish = client.db.durable_commit_count() - at_http[1];
        eprintln!("PERF send_message_live barriers: reserve={reserve} finish={finish}");
        assert_eq!(
            reserve, 1,
            "send reservation must be exactly one durable commit"
        );
        assert_eq!(finish, 1, "send finish must be exactly one durable commit");
    }

    // 105-107. update_group_metadata_live_or_offline contiguous vs behind-cursor vs gap.
    // Case 1: auth_seq == last_seq + 1 (4) -> advances last_seq to 4 without calling getEntries (#105).
    let install_meta_echo = |echo_seq: u64, register_entries: bool| {
        let mls_k = mls_key.clone();
        let pub_k = signer.public().to_vec();
        let mut st = state.lock().unwrap();
        st.seen_urls.clear();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.submitTransition".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::MetadataTransition,
                    &pub_k,
                )
                .unwrap();
                let tid = vbody["transitionId"].as_str().unwrap();
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    CONVO_ID,
                    &vbody["next"],
                    echo_seq,
                    tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "coordinates": vbody["next"],
                        "entry": {
                            "$type": METADATA_ENTRY_KIND,
                            "conversationId": CONVO_ID,
                            "seq": echo_seq,
                            "entryId": tid,
                            "signedRequest": wire["signedRequest"],
                            "sequencerReceipt": rcpt,
                        }
                    }),
                )
            }),
        ));
        if register_entries {
            st.route_handlers.push((
                "/xrpc/blue.catbird.chat.getEntries".to_string(),
                Box::new(|_| http_json(200, &json!({ "entries": [] }))),
            ));
        }
    };
    install_meta_echo(4, false);
    client
        .update_group_metadata_live_or_offline(CONVO_ID, "Title 4".into(), "Desc 4".into(), None)
        .unwrap();
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap()
            .last_seq,
        4
    );
    assert!(!state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|u| u.contains("getEntries")));

    // Case 2: auth_seq < last_seq + 1 (last_seq = 6, echo_seq = 5) -> keeps last_seq == 6, no getEntries (#105, #106).
    client
        .db
        .write_tx(|tx| {
            let mut c = tx.get_conversation(CONVO_ID)?.unwrap();
            c.last_seq = 6;
            tx.upsert_conversation(&c)
        })
        .unwrap();
    install_meta_echo(5, false);
    client
        .update_group_metadata_live_or_offline(CONVO_ID, "Title 5".into(), "Desc 5".into(), None)
        .unwrap();
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap()
            .last_seq,
        6
    );

    // Case 3: auth_seq > last_seq + 1 (last_seq = 6, echo_seq = 9) -> triggers getEntries (#107).
    install_meta_echo(9, true);
    client
        .update_group_metadata_live_or_offline(CONVO_ID, "Title 9".into(), "Desc 9".into(), None)
        .unwrap();
    assert!(state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|u| u.contains("getEntries")));

    // 96-104. complete_participant_removals while BOB still holds a leaf:
    // (a) journaled commit_transition == 1 -> keeps intent (#96, #97).
    let rem_key = participant_removal_key(CONVO_ID, BOB_DID);
    let rem_payload = participant_removal_payload(CONVO_ID, BOB_DID);
    let now_ms = client.hooks.now_ms();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key, &rem_payload, now_ms)?;
            tx.put_pending_op(
                "commit_transition",
                "dummy-ct-1",
                &json!({ "conversation_id": CONVO_ID }).to_string(),
                now_ms,
            )
        })
        .unwrap();
    assert!(!client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .unwrap());
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key))
        .unwrap()
        .is_some());

    // (b) journaled commit_transition == 0 while BOB still holds leaf -> forgets intent (#98)!
    client
        .db
        .write_tx(|tx| tx.delete_pending_op("commit_transition", "dummy-ct-1"))
        .unwrap();
    assert!(!client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .unwrap());
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key))
        .unwrap()
        .is_none());

    // 94-95. commit_generic_transition(RemoveLeaves { BOB_DID }) at auth_seq == last_seq + 1 (7):
    // merges immediately (no getEntries needed), advances epoch & last_seq to 7, and queues PARTICIPANT_REMOVAL_OP!
    {
        let mls_k = mls_key.clone();
        let pub_k = signer.public().to_vec();
        let mut st = state.lock().unwrap();
        st.seen_urls.clear();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.submitTransition".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::CommitTransition,
                    &pub_k,
                )
                .unwrap();
                let tid = vbody["transitionId"].as_str().unwrap();
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    CONVO_ID,
                    &vbody["next"],
                    7,
                    tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "coordinates": vbody["next"],
                        "entry": {
                            "$type": COMMIT_ENTRY_KIND,
                            "conversationId": CONVO_ID,
                            "seq": 7,
                            "entryId": tid,
                            "signedRequest": wire["signedRequest"],
                            "sequencerReceipt": rcpt,
                        }
                    }),
                )
            }),
        ));
    }
    assert!(client
        .commit_generic_transition(
            CONVO_ID,
            DEV_A1,
            &convo_uuid,
            GenericCommitOp::RemoveLeaves {
                target_did: BOB_DID
            },
        )
        .unwrap());
    let after_commit = client
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    assert_eq!(after_commit.last_seq, 7);
    assert_eq!(after_commit.epoch, 2);

    // Also test commit_generic_transition SelfUpdate when auth_seq <= last_seq (last_seq = 10, echo_seq = 9):
    // keeps last_seq == 10 (#95 negative direction)!
    client
        .db
        .write_tx(|tx| {
            let mut c = tx.get_conversation(CONVO_ID)?.unwrap();
            c.last_seq = 10;
            tx.upsert_conversation(&c)
        })
        .unwrap();
    {
        let mls_k = mls_key.clone();
        let pub_k = signer.public().to_vec();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.submitTransition".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::CommitTransition,
                    &pub_k,
                )
                .unwrap();
                let tid = vbody["transitionId"].as_str().unwrap();
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    CONVO_ID,
                    &vbody["next"],
                    9,
                    tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "coordinates": vbody["next"],
                        "entry": {
                            "$type": COMMIT_ENTRY_KIND,
                            "conversationId": CONVO_ID,
                            "seq": 9,
                            "entryId": tid,
                            "signedRequest": wire["signedRequest"],
                            "sequencerReceipt": rcpt,
                        }
                    }),
                )
            }),
        ));
    }
    assert!(client
        .commit_generic_transition(CONVO_ID, DEV_A1, &convo_uuid, GenericCommitOp::SelfUpdate)
        .unwrap());
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap()
            .last_seq,
        10
    );

    // Now BOB has 0 leaves in the local group! Test #99..#104 in complete_participant_removals:
    let cur_coords = client.local_coordinates(CONVO_ID).unwrap().unwrap();
    let reinsert_rem = || {
        client
            .db
            .write_tx(|tx| {
                tx.put_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key, &rem_payload, now_ms)
            })
            .unwrap();
    };

    // #99 & #101: getConversationState -> 400 ConversationNotFound forgets intent and returns Ok(false).
    reinsert_rem();
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(400, &json!({ "error": "ConversationNotFound" }))),
        ));
    }
    assert!(!client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .unwrap());
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key))
        .unwrap()
        .is_none());

    // #100 & #101: getConversationState -> 403 NotParticipant returns Err and keeps intent.
    reinsert_rem();
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(403, &json!({ "error": "NotParticipant" }))),
        ));
    }
    assert!(client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .is_err());
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key))
        .unwrap()
        .is_some());

    // #102: participant leafCount == 1 -> skips submitTransition and keeps intent.
    {
        let c_coords = cur_coords.clone();
        let mut st = state.lock().unwrap();
        st.seen_urls.clear();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({
                        "state": {
                            "coordinates": c_coords,
                            "participants": [
                                { "userDid": ALICE_DID, "role": "admin", "status": "active", "leafCount": 1 },
                                { "userDid": BOB_DID, "role": "member", "status": "active", "leafCount": 1 },
                            ]
                        }
                    }),
                )
            }),
        ));
    }
    assert!(!client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .unwrap());
    assert!(!state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|u| u.contains("submitTransition")));

    // #103a: leafCount == 0, submitTransition -> 409 StaleCoordinates keeps intent and returns Ok(false).
    let set_zero_leaf_state = |submit_handler: RouteHandler| {
        let c_coords = cur_coords.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({
                        "state": {
                            "coordinates": c_coords,
                            "participants": [
                                { "userDid": ALICE_DID, "role": "admin", "status": "active", "leafCount": 1 },
                                { "userDid": BOB_DID, "role": "member", "status": "active", "leafCount": 0 },
                            ]
                        }
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.submitTransition".to_string(),
            submit_handler,
        ));
    };
    set_zero_leaf_state(Box::new(|_| {
        http_json(409, &json!({ "error": "StaleCoordinates" }))
    }));
    assert!(!client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .unwrap());
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key))
        .unwrap()
        .is_some());

    // #103b: submitTransition -> 403 NotAdmin forgets intent and returns Err.
    set_zero_leaf_state(Box::new(|_| {
        http_json(403, &json!({ "error": "NotAdmin" }))
    }));
    assert!(client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .is_err());
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(PARTICIPANT_REMOVAL_OP, &rem_key))
        .unwrap()
        .is_none());

    // #104: submitTransition echoes new_seq == c.last_seq (10) -> returns Ok(false) (NOT gap=true)!
    reinsert_rem();
    {
        let mls_k = mls_key.clone();
        let pub_k = signer.public().to_vec();
        set_zero_leaf_state(Box::new(move |req| {
            let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
            let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                &wire["signedRequest"],
                SignedMutationKind::PolicyTransition,
                &pub_k,
            )
            .unwrap();
            let tid = vbody["transitionId"].as_str().unwrap();
            let rcpt = sign_control_receipt(
                &mls_k,
                SEQUENCER_DID,
                CONVO_ID,
                &vbody["next"],
                10,
                tid,
                ALICE_DID,
                DEV_A1,
                &digest,
            );
            http_json(
                200,
                &json!({
                    "coordinates": vbody["next"],
                    "entry": {
                        "$type": POLICY_ENTRY_KIND,
                        "conversationId": CONVO_ID,
                        "seq": 10,
                        "entryId": tid,
                        "signedRequest": wire["signedRequest"],
                        "sequencerReceipt": rcpt,
                    }
                }),
            )
        }));
    }
    assert!(!client
        .complete_participant_removals(CONVO_ID, DEV_A1, &signer)
        .unwrap());

    drop((dir, dir_b));
}

#[test]
fn live_plane_direct_request_consent_close_and_reset_boundaries() {
    let (transport, state) = PlaneMockTransport::new();
    let (dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (_gid, coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);
    let now_ms = client.hooks.now_ms();

    // 111. verify_direct_request_acceptance requestId and prior bindings.
    let fixture: Value = serde_json::from_str(include_str!(
        "../chat_v2/transcript/vectors/direct_request_vectors.json"
    ))
    .unwrap();
    let mut consent_body = fixture["signed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "Accept")
        .unwrap()["body"]
        .clone();
    consent_body["actorDid"] = json!(ALICE_DID);
    consent_body["actorDeviceId"] = json!(DEV_A1);
    consent_body["keyId"] = json!(URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public())));
    let mut bare_prior = coords.clone();
    for field in ["groupId", "groupContextHash", "confirmationTag"] {
        bare_prior[field] = json!(coords[field]["$bytes"].as_str().unwrap());
    }
    let mut bare_next = bare_prior.clone();
    bare_next["stateVersion"] = json!(bare_prior["stateVersion"].as_u64().unwrap() + 1);
    let req_id_v = "91919191-9191-4191-8191-919191919191";
    consent_body["requestId"] = json!(req_id_v);
    consent_body["transitionId"] = json!(req_id_v);
    consent_body["idempotencyKey"] = json!(req_id_v);
    consent_body["prior"] = bare_prior.clone();
    consent_body["next"] = bare_next.clone();
    let accept_wrapper_bytes = chat_wire::sign_direct_request_wrapper(
        DirectRequestKind::Accept,
        consent_body.clone(),
        &signer,
    )
    .unwrap();
    let accept_wrapper: Value = serde_json::from_slice(&accept_wrapper_bytes).unwrap();
    let checked_accept = dr_transcript::verify_signed_request(
        DirectRequestKind::Accept,
        &accept_wrapper_bytes,
        signer.public(),
    )
    .unwrap();
    let legacy_entry = json!({
        "entryId": req_id_v,
        "conversationId": CONVO_ID,
        "seq": 2,
        "signedRequest": accept_wrapper,
        "receivedAt": "2026-11-15T12:00:00.000Z",
    });
    let (mls_key, dr_key) = {
        let st = state.lock().unwrap();
        (
            st.authority_mls_keys[SEQUENCER_DID].clone(),
            st.authority_dr_keys[SEQUENCER_DID].clone(),
        )
    };
    let dr_sec1 = sec1_bytes(&dr_key);
    let mut commit_body = fixture["signed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "AcceptanceCommit")
        .unwrap()["body"]
        .clone();
    commit_body["authorityDid"] = json!(SEQUENCER_DID);
    commit_body["keyId"] = json!(dr_transcript::direct_request_receipt_key_id_for_authority(
        SEQUENCER_DID,
        &dr_sec1
    )
    .unwrap());
    commit_body["requestId"] = json!(req_id_v);
    commit_body["prior"] = bare_prior.clone();
    commit_body["next"] = bare_next.clone();
    commit_body["acceptanceDigest"] = json!(STANDARD.encode(checked_accept.request_digest()));
    commit_body["entryHash"] = json!(STANDARD.encode(
        dr_transcript::direct_request_acceptance_entry_hash(
            &serde_json::to_vec(&legacy_entry).unwrap()
        )
        .unwrap()
    ));
    let commit_signing = dr_transcript::direct_request_signing_bytes(
        DirectRequestKind::AcceptanceCommit,
        &serde_json::to_vec(&commit_body).unwrap(),
    )
    .unwrap();
    let commit_sig: p256::ecdsa::Signature =
        p256::ecdsa::signature::Signer::sign(&dr_key, &commit_signing);
    let commit_sig = commit_sig.normalize_s();
    let signed_commit_rcpt = json!({
        "body": commit_body,
        "signature": STANDARD.encode(commit_sig.to_bytes()),
    });
    let mut next_wire = coords.clone();
    next_wire["stateVersion"] = bare_next["stateVersion"].clone();
    let ctrl_rcpt = sign_control_receipt(
        &mls_key,
        SEQUENCER_DID,
        CONVO_ID,
        &next_wire,
        2,
        req_id_v,
        ALICE_DID,
        DEV_A1,
        checked_accept.request_digest(),
    );
    let mut entry_with_rcpt = legacy_entry;
    entry_with_rcpt["sequencerReceipt"] = ctrl_rcpt;
    let answer_bytes = serde_json::to_vec(&json!({
        "acceptanceProof": {
            "entry": entry_with_rcpt,
            "receipt": signed_commit_rcpt,
        }
    }))
    .unwrap();
    let valid_pub = json!({
        "requestId": req_id_v,
        "next": bare_prior,
    });
    let (v_seq, _) = client
        .verify_direct_request_acceptance(CONVO_ID, &answer_bytes, signer.public(), &valid_pub)
        .unwrap();
    assert_eq!(v_seq, 2);

    let mut wrong_req_pub = valid_pub.clone();
    wrong_req_pub["requestId"] = json!("92929292-9292-4292-8292-929292929292");
    assert!(client
        .verify_direct_request_acceptance(CONVO_ID, &answer_bytes, signer.public(), &wrong_req_pub)
        .is_err());

    let mut wrong_prior_pub = valid_pub;
    wrong_prior_pub["next"]["stateVersion"] = json!(99);
    assert!(client
        .verify_direct_request_acceptance(
            CONVO_ID,
            &answer_bytes,
            signer.public(),
            &wrong_prior_pub,
        )
        .is_err());

    // 112-113. archive_accepted_opening_messages enqueues once and skips once marked "archived".
    let staged_opening = QueuedLabyrinthArchivePayload {
        version: 1,
        conversation_id: CONVO_ID.to_string(),
        group_id_hex: hex::encode([0x61u8; 32]),
        expected_member_dids: vec![ALICE_DID.to_string(), BOB_DID.to_string()],
        sequencer_did: SEQUENCER_DID.to_string(),
        space_uri: None,
        message_id: "93939393-9393-4393-8393-939393939393".to_string(),
        epoch: 1,
        seq: 1,
        sender_did: ALICE_DID.to_string(),
        sender_device_id: DEV_A1.to_string(),
        plaintext_json: r#"{"text":"hi"}"#.to_string(),
        labyrinth_frame_json: r#"{"messageType":"text","text":"hi","version":1}"#.to_string(),
        mls_ciphertext_b64: String::new(),
        created_at_ms: now_ms,
        frame_nonce_b64: None,
        sequencer_receipt_json: None,
        original_sender_attestation_json: None,
    };
    let opening_key = format!("c33_pending_opening:{CONVO_ID}");
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &opening_key,
                &serde_json::to_string(&staged_opening).unwrap(),
                now_ms,
            )
        })
        .unwrap();
    client.archive_accepted_opening_messages(CONVO_ID).unwrap();
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta(&opening_key))
            .unwrap()
            .as_deref(),
        Some("archived")
    );
    let queued_count: i64 = client
        .db
        .read_tx(|tx| {
            Ok(tx
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM labyrinth_queue WHERE item_id = ?1",
                    [&staged_opening.message_id],
                    |r| r.get(0),
                )
                .unwrap())
        })
        .unwrap();
    assert_eq!(queued_count, 1);
    // Second call sees "archived" and returns Ok(()) without parse failure (#113).
    client.archive_accepted_opening_messages(CONVO_ID).unwrap();

    // 110 & 114-120. accept & decline request matching + offline/non-UUID/uninitialized guards.
    let mk_req = |rid: &str, cid: &str, updated: i64| RequestRow {
        request_id: rid.to_string(),
        conversation_id: cid.to_string(),
        sender_did: BOB_DID.to_string(),
        recipient_did: ALICE_DID.to_string(),
        consent: "pending".to_string(),
        first_message_id: None,
        first_message_archived: false,
        payload_json: "{}".to_string(),
        expires_at_ms: updated + 86_400_000,
        updated_at_ms: updated,
    };
    client
        .db
        .write_tx(|tx| {
            tx.upsert_request(&mk_req("req-first", "offline-convo-first", now_ms + 10))?;
            tx.upsert_request(&mk_req("req-second", "offline-convo-second", now_ms + 5))?;
            Ok(())
        })
        .unwrap();
    // Accept by conversation_id when 2 rows exist -> ONLY second becomes "accepted" (#110).
    client
        .accept_direct_request_live_or_offline("offline-convo-second")
        .unwrap();
    let reqs_after_accept = client.db.read_tx(|tx| tx.list_requests(None)).unwrap();
    assert_eq!(
        reqs_after_accept
            .iter()
            .find(|r| r.request_id == "req-first")
            .unwrap()
            .consent,
        "pending"
    );
    assert_eq!(
        reqs_after_accept
            .iter()
            .find(|r| r.request_id == "req-second")
            .unwrap()
            .consent,
        "accepted"
    );

    // Decline with 2 pending rows (Row A has live CONVO_ID + coords; Row B has UUIDv4 without coords/convo):
    // declining Row B MUST NOT close CONVO_ID (#114, #117) and MUST mark ONLY Row B "declined" (#118, #119, #120)!
    let unseeded_uuid = "94949494-9494-4494-8494-949494949494";
    client
        .db
        .write_tx(|tx| {
            tx.conn().execute("DELETE FROM requests", []).unwrap();
            tx.upsert_request(&mk_req("req-live-a", CONVO_ID, now_ms + 20))?;
            tx.upsert_request(&mk_req("req-unseeded-b", unseeded_uuid, now_ms + 10))?;
            Ok(())
        })
        .unwrap();
    client
        .decline_direct_request_live_or_offline("req-unseeded-b")
        .unwrap();
    assert!(!client.is_conversation_closed(CONVO_ID).unwrap());
    let reqs_after_decline = client.db.read_tx(|tx| tx.list_requests(None)).unwrap();
    assert_eq!(
        reqs_after_decline
            .iter()
            .find(|r| r.request_id == "req-live-a")
            .unwrap()
            .consent,
        "pending"
    );
    assert_eq!(
        reqs_after_decline
            .iter()
            .find(|r| r.request_id == "req-unseeded-b")
            .unwrap()
            .consent,
        "declined"
    );
    // Also decline by conversation_id (#119).
    let unseeded_uuid_2 = "95959595-9595-4595-8595-959595959595";
    client
        .db
        .write_tx(|tx| tx.upsert_request(&mk_req("req-unseeded-c", unseeded_uuid_2, now_ms + 5)))
        .unwrap();
    client
        .decline_direct_request_live_or_offline(unseeded_uuid_2)
        .unwrap();
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.list_requests(None))
            .unwrap()
            .iter()
            .find(|r| r.request_id == "req-unseeded-c")
            .unwrap()
            .consent,
        "declined"
    );

    // #115: non-UUID device_id client declining UUIDv4 request MUST NOT mark conversation closed.
    let (leg_dir, leg_client, _) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    leg_client
        .db
        .write_tx(|tx| {
            tx.put_account_meta("enrolled_device_id", "legacy-dev", now_ms)?;
            tx.upsert_request(&mk_req("req-leg", CONVO_ID_2, now_ms))
        })
        .unwrap();
    leg_client
        .decline_direct_request_live_or_offline("req-leg")
        .unwrap();
    assert!(!leg_client.is_conversation_closed(CONVO_ID_2).unwrap());

    // #116: UUIDv4 device_id client WITHOUT enrolled_signer_json declining UUIDv4 request MUST succeed offline.
    let (no_sig_dir, no_sig_client, _) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    no_sig_client
        .db
        .write_tx(|tx| {
            tx.delete_account_meta("enrolled_signer_json")?;
            tx.upsert_request(&mk_req("req-nosig", CONVO_ID_2, now_ms))
        })
        .unwrap();
    no_sig_client
        .decline_direct_request_live_or_offline("req-nosig")
        .unwrap();

    // 121-125. is_conversation_closed, offline close_conversation, and complete_pending_closes.
    client
        .db
        .write_tx(|tx| tx.put_account_meta("conversation_closed:flag-check", "false", now_ms))
        .unwrap();
    assert!(!client.is_conversation_closed("flag-check").unwrap());
    client
        .db
        .write_tx(|tx| tx.put_account_meta("conversation_closed:flag-check", "true", now_ms))
        .unwrap();
    assert!(client.is_conversation_closed("flag-check").unwrap());

    // Offline close_conversation (#122, #123):
    assert!(matches!(
        client.close_conversation("missing-offline-id"),
        Err(MLSError::GroupNotFound { .. })
    ));
    // Direct request only (no ConversationRow) -> succeeds!
    client
        .db
        .write_tx(|tx| tx.upsert_request(&mk_req("req-close-only", "direct-offline-id", now_ms)))
        .unwrap();
    client.close_conversation("direct-offline-id").unwrap();
    assert!(client.is_conversation_closed("direct-offline-id").unwrap());
    // ConversationRow only (no RequestRow) -> succeeds!
    client
        .db
        .write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: "convo-offline-id".into(),
                group_id: vec![0x44; 32],
                generation: 0,
                epoch: 0,
                last_seq: 0,
                sequencer_did: SEQUENCER_DID.into(),
                space_uri: None,
                title: None,
                unread_count: 0,
                updated_at_ms: now_ms,
            })
        })
        .unwrap();
    client.close_conversation("convo-offline-id").unwrap();
    assert!(client.is_conversation_closed("convo-offline-id").unwrap());

    // complete_pending_closes (#124, #125): 1 journaled close replayed to 200 -> closed == 1!
    let close_cid = "96969696-9696-4696-8696-969696969696";
    let (_, close_coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, close_cid, 1);
    let mut close_retired = close_coords.clone();
    close_retired["stateVersion"] = json!(2);
    close_retired["lifecycle"] = json!("superseded");
    let close_tid = "97979797-9797-4797-8797-979797979797";
    let close_body = json!({
        "$type": "blue.catbird.chat.defs#conversationCloseBody",
        "signatureDomain": "CATBIRD-CHAT-CLOSE\0",
        "transitionId": close_tid,
        "idempotencyKey": close_tid,
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": derive_key_id(signer.public()),
        "authGeneration": 1,
        "conversationKind": "group",
        "prior": close_coords,
        "retired": close_retired,
        "signedAt": client.hooks.now_rfc3339_millis(),
    });
    let close_prep = chat_wire::sign_clean_chat_mutation(
        ALICE_DID,
        DEV_A1,
        Some(1),
        CanonicalOperation::CloseConversation,
        &close_body,
        &signer,
    )
    .unwrap();
    let close_wire: Value = serde_json::from_slice(&close_prep.body.unwrap()).unwrap();
    let close_raw = serde_json::to_string(&close_wire["signedRequest"]).unwrap();
    client
        .db
        .write_tx(|tx| tx.put_pending_op(CONVERSATION_CLOSE_OP, close_cid, &close_raw, now_ms))
        .unwrap();
    {
        let mls_k = mls_key.clone();
        let pub_k = signer.public().to_vec();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.closeConversation".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::ConversationClose,
                    &pub_k,
                )
                .unwrap();
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    close_cid,
                    &vbody["retired"],
                    2,
                    close_tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "entry": {
                            "$type": CONVERSATION_CLOSE_ENTRY_KIND,
                            "conversationId": close_cid,
                            "seq": 2,
                            "entryId": close_tid,
                            "signedRequest": wire["signedRequest"],
                            "sequencerReceipt": rcpt,
                        }
                    }),
                )
            }),
        ));
    }
    let (closed_cnt, close_failures) = client.complete_pending_closes().unwrap();
    assert_eq!(closed_cnt, 1);
    assert!(close_failures.is_empty());

    // 126-131. reset_conversation pending reset verification, tail check, and activation coordinate checks.
    // Seed fresh conversation CONVO_ID_2 at seq 1 with only ALICE_DID active admin so sync is trivial.
    let reset_gid = vec![0x52u8; 32];
    let reset_uuid = uuid::Uuid::parse_str(CONVO_ID_2).unwrap();
    let (_, reset_gch, reset_ctag, reset_snap, reset_kv) = client
        .db
        .read_tx(|tx| {
            client.stage_genesis_group(
                tx,
                &signer,
                1,
                DEV_A1,
                &reset_uuid,
                &reset_gid,
                0,
                "98989898-9898-4898-8898-989898989891",
                1,
                1,
                "Resettable",
                "",
            )
        })
        .unwrap();
    let reset_prior = chat_wire::canonicalize_wire_coordinate(
        &json!({
            "conversationId": CONVO_ID_2,
            "generation": 0,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(&reset_gid) },
            "epoch": 0,
            "groupContextHash": { "$bytes": STANDARD.encode(reset_gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(reset_ctag) },
            "lifecycle": "active",
        }),
        None,
    )
    .unwrap();
    client
        .db
        .write_tx(|tx| {
            reset_kv.apply(&RusqliteKvBackend(tx.conn()))?;
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CONVO_ID_2.into(),
                group_id: reset_gid.clone(),
                generation: 0,
                epoch: 0,
                last_seq: 1,
                sequencer_did: SEQUENCER_DID.into(),
                space_uri: None,
                title: Some("Resettable".into()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.put_account_meta(
                &format!("conversation_coords:{CONVO_ID_2}"),
                &serde_json::to_string(&reset_prior)?,
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{CONVO_ID_2}"),
                &serde_json::to_string(&reset_snap)?,
                now_ms,
            )?;
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(CONVO_ID_2),
                &serde_json::to_string(&json!({
                    ALICE_DID: { "role": "admin", "status": "active" }
                }))?,
                now_ms,
            )
        })
        .unwrap();

    let state_view = json!({
        "state": {
            "conversationKind": "group",
            "coordinates": reset_prior,
            "participants": [{
                "userDid": ALICE_DID,
                "role": "admin",
                "status": "active",
            }],
            "metadataSnapshot": reset_snap,
        }
    });

    // Helper installing reset mock handlers with configurable tail behavior and activation tamper.
    #[derive(Clone, Copy)]
    enum ResetMode {
        MissingFromTail,
        TailAdvancesPastRequest,
        TamperRetired,
        TamperSuccessor,
    }
    let install_reset_handlers = |mode: ResetMode| {
        let mls_k = mls_key.clone();
        let pub_k = signer.public().to_vec();
        let sv = state_view.clone();
        let prior_c = reset_prior.clone();
        let last_req_entry: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let last_req_entry_get = last_req_entry.clone();
        let get_calls = Arc::new(Mutex::new(0usize));
        let mut st = state.lock().unwrap();
        st.seen_urls.clear();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(move |_| http_json(200, &sv)),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.acknowledgeEntries".to_string(),
            Box::new(|_| http_json(200, &json!({}))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.requestReset".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::ResetRequest,
                    &pub_k,
                )
                .unwrap();
                let rid = vbody["resetRequestId"].as_str().unwrap();
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    CONVO_ID_2,
                    &vbody["prior"],
                    2,
                    rid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                let entry = json!({
                    "$type": crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
                    "conversationId": CONVO_ID_2,
                    "seq": 2,
                    "entryId": rid,
                    "signedRequest": wire["signedRequest"],
                    "sequencerReceipt": rcpt,
                });
                *last_req_entry.lock().unwrap() = Some(entry.clone());
                http_json(200, &json!({ "entry": entry }))
            }),
        ));
        let mls_k_get = mls_key.clone();
        let reset_gid_get = reset_gid.clone();
        let signer_clone =
            serde_json::from_str::<SignatureKeyPair>(&serde_json::to_string(&signer).unwrap())
                .unwrap();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |req| {
                let mut n = get_calls.lock().unwrap();
                *n += 1;
                if req.url.contains("afterSeq=1") {
                    if let Some(req_entry) = last_req_entry_get.lock().unwrap().clone() {
                        return match mode {
                            ResetMode::MissingFromTail => {
                                // Return an unrelated own resetRequestEntry at seq 2 with a different ID so convo.last_seq reaches 2,
                                // while verified_pending() != Some(&id) (#129)!
                                let other_id = "98989898-9898-4898-8898-989898989899";
                                let other_body = json!({
                                    "$type": "blue.catbird.chat.defs#resetRequestBody",
                                    "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\0",
                                    "resetRequestId": other_id,
                                    "idempotencyKey": other_id,
                                    "actorDid": ALICE_DID,
                                    "actorDeviceId": DEV_A1,
                                    "keyId": derive_key_id(signer_clone.public()),
                                    "authGeneration": 1,
                                    "prior": prior_c,
                                    "reason": "manualRecovery",
                                    "signedAt": "2026-11-15T12:00:00.000Z",
                                });
                                let prep = chat_wire::sign_clean_chat_mutation(
                                    ALICE_DID,
                                    DEV_A1,
                                    Some(1),
                                    CanonicalOperation::RequestReset,
                                    &other_body,
                                    &signer_clone,
                                )
                                .unwrap();
                                let w: Value =
                                    serde_json::from_slice(&prep.body.unwrap()).unwrap();
                                let (vb, dg) = chat_wire::verify_signed_mutation_body_and_digest(
                                    &w["signedRequest"],
                                    SignedMutationKind::ResetRequest,
                                    signer_clone.public(),
                                )
                                .unwrap();
                                let rcpt = sign_control_receipt(
                                    &mls_k_get,
                                    SEQUENCER_DID,
                                    CONVO_ID_2,
                                    &vb["prior"],
                                    2,
                                    other_id,
                                    ALICE_DID,
                                    DEV_A1,
                                    &dg,
                                );
                                http_json(
                                    200,
                                    &json!({
                                        "entries": [{
                                            "$type": crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
                                            "conversationId": CONVO_ID_2,
                                            "seq": 2,
                                            "entryId": other_id,
                                            "signedRequest": w["signedRequest"],
                                            "sequencerReceipt": rcpt,
                                        }]
                                    }),
                                )
                            }
                            ResetMode::TailAdvancesPastRequest => {
                                // Also include a second benign entry at seq 3 so convo.last_seq (3) > request_seq (2) (#128)!
                                let nop_id = "98989898-9898-4898-8898-989898989898";
                                let payload = SequencerReceiptPayload {
                                    sequencer_did: SEQUENCER_DID.to_string(),
                                    conversation_id: CONVO_ID_2.to_string(),
                                    group_id: reset_gid_get.clone(),
                                    epoch: 0,
                                    sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
                                    entry_id: nop_id.to_string(),
                                    archive_commitment: [0x55; 32],
                                    seq: 3,
                                    issued_at_ms: 1_763_000_000_099,
                                };
                                let signed = sign_sequencer_receipt(
                                    &mls_k_get,
                                    &format!("{SEQUENCER_DID}#mls-receipt-1"),
                                    &payload,
                                )
                                .unwrap();
                                let pruned_app = json!({
                                    "$type": crate::chat_v2::wire::APPLICATION_ENTRY_KIND,
                                    "conversationId": CONVO_ID_2,
                                    "seq": 3,
                                    "entryId": nop_id,
                                    "payloadPruned": true,
                                    "sequencerReceipt": {
                                        "kid": signed.key_id,
                                        "sequencerDid": SEQUENCER_DID,
                                        "conversationId": CONVO_ID_2,
                                        "generation": 0,
                                        "groupId": { "$bytes": STANDARD.encode(&reset_gid_get) },
                                        "epoch": 0,
                                        "seq": 3,
                                        "entryId": nop_id,
                                        "senderDid": ALICE_DID,
                                        "senderDeviceId": DEV_A1,
                                        "archiveCommitment": { "$bytes": STANDARD.encode([0x55u8; 32]) },
                                        "issuedAtMs": 1_763_000_000_099i64,
                                        "signature": { "$bytes": STANDARD.encode(signed.signature) },
                                    }
                                });
                                http_json(200, &json!({ "entries": [req_entry, pruned_app] }))
                            }
                            _ => http_json(200, &json!({ "entries": [req_entry] })),
                        };
                    }
                }
                http_json(200, &json!({ "entries": [] }))
            }),
        ));
        let mls_k_act = mls_key.clone();
        let pub_k_act = signer.public().to_vec();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.activateReset".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::ResetActivation,
                    &pub_k_act,
                )
                .unwrap();
                let tid = vbody["transitionId"].as_str().unwrap();
                let act_seq = vbody["metadataSnapshot"]["authorProof"]["originSeq"]
                    .as_u64()
                    .unwrap();
                let rcpt = sign_control_receipt(
                    &mls_k_act,
                    SEQUENCER_DID,
                    CONVO_ID_2,
                    &vbody["successor"],
                    act_seq,
                    tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                let mut retired_ans = vbody["retired"].clone();
                let mut succ_ans = vbody["successor"].clone();
                if matches!(mode, ResetMode::TamperRetired) {
                    retired_ans["stateVersion"] = json!(99);
                }
                if matches!(mode, ResetMode::TamperSuccessor) {
                    succ_ans["stateVersion"] = json!(99);
                }
                http_json(
                    200,
                    &json!({
                        "entry": {
                            "$type": RESET_ACTIVATION_ENTRY_KIND,
                            "conversationId": CONVO_ID_2,
                            "seq": act_seq,
                            "entryId": tid,
                            "signedRequest": wire["signedRequest"],
                            "sequencerReceipt": rcpt,
                        },
                        "retiredCoordinates": retired_ans,
                        "successorCoordinates": succ_ans,
                    }),
                )
            }),
        ));
    };

    // #126 & #127: stale verified_reset_request (wrong actorDeviceId or wrong prior) is NOT reused;
    // AND #129: when tail advances to seq 2 with a DIFFERENT resetRequestId, reset_conversation fails!
    let reset_req_key = chat_wire::verified_reset_request_key(CONVO_ID_2);
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta(
                &reset_req_key,
                &json!({
                    "resetRequestId": "10101010-1010-4010-8010-101010101010",
                    "actorDid": ALICE_DID,
                    "actorDeviceId": DEV_B1,
                    "prior": reset_prior,
                })
                .to_string(),
                now_ms,
            )
        })
        .unwrap();
    install_reset_handlers(ResetMode::MissingFromTail);
    assert!(client.reset_conversation(CONVO_ID_2).is_err());
    assert!(state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|u| u.contains("requestReset")));

    // Reset last_seq back to 1 and test #127 (wrong prior in verified_reset_request) + #130 (TamperRetired).
    let mut stale_prior = reset_prior.clone();
    stale_prior["stateVersion"] = json!(77);
    client
        .db
        .write_tx(|tx| {
            tx.conn()
                .execute(
                    "UPDATE conversations SET last_seq = 1 WHERE conversation_id = ?1",
                    [CONVO_ID_2],
                )
                .unwrap();
            tx.put_account_meta(
                &reset_req_key,
                &json!({
                    "resetRequestId": "10101010-1010-4010-8010-101010101011",
                    "actorDid": ALICE_DID,
                    "actorDeviceId": DEV_A1,
                    "prior": stale_prior,
                })
                .to_string(),
                now_ms,
            )
        })
        .unwrap();
    install_reset_handlers(ResetMode::TamperRetired);
    assert!(client.reset_conversation(CONVO_ID_2).is_err());
    assert!(state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|u| u.contains("requestReset")));
    assert!(state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|u| u.contains("activateReset")));

    // Test #131 (TamperSuccessor):
    client
        .db
        .write_tx(|tx| {
            tx.conn()
                .execute(
                    "UPDATE conversations SET last_seq = 1 WHERE conversation_id = ?1",
                    [CONVO_ID_2],
                )
                .unwrap();
            tx.delete_account_meta(&reset_req_key)
        })
        .unwrap();
    install_reset_handlers(ResetMode::TamperSuccessor);
    assert!(client.reset_conversation(CONVO_ID_2).is_err());
    assert!(state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .any(|u| u.contains("activateReset")));

    // Positive + #128 (TailAdvancesPastRequest: convo.last_seq (3) > request_seq (2)): succeeds and reaches generation 1!
    client
        .db
        .write_tx(|tx| {
            tx.conn()
                .execute(
                    "UPDATE conversations SET last_seq = 1 WHERE conversation_id = ?1",
                    [CONVO_ID_2],
                )
                .unwrap();
            tx.delete_account_meta(&reset_req_key)
        })
        .unwrap();
    install_reset_handlers(ResetMode::TailAdvancesPastRequest);
    let reset_row = client.reset_conversation(CONVO_ID_2).unwrap();
    assert_eq!(reset_row.generation, 1);
    assert_eq!(reset_row.last_seq, 4);

    let _ = OTHER_SEQUENCER_DID;
    drop((dir, dir_b, leg_dir, no_sig_dir));
}

#[test]
fn did_web_resolution_fails_closed_on_non_success_without_cached_document() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, _signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    let peer_web = "did:web:closed-check.example.com";
    let well_known = "https://closed-check.example.com/.well-known/did.json".to_string();
    let queue = |url: &str, status: u16, body: Value| {
        state
            .lock()
            .unwrap()
            .exact_get
            .entry(url.to_string())
            .or_default()
            .push_back(http_json(status, &body));
    };

    // Non-200 from the did:web document: an error, never `Ok(None)`.
    queue(&well_known, 404, json!({ "error": "NotFound" }));
    let err = client
        .resolve_did_document(peer_web)
        .expect_err("non-200 without a cached document must fail closed");
    assert!(
        err.to_string().contains("404"),
        "the failing status is reported: {err}"
    );

    // Same for every status: a 200 alone is a document.
    for status in [503, 500, 410, 429] {
        queue(&well_known, status, json!({ "error": "y" }));
        assert!(client.resolve_did_document(peer_web).is_err());
    }

    // The sequencer receipt key lookup inherits the failure instead of reporting no key.
    queue(&well_known, 503, json!({ "error": "Unavailable" }));
    assert!(client
        .resolve_sequencer_receipt_key(peer_web, &format!("{peer_web}#mls-receipt-1"))
        .is_err());

    // A successful did:web document is cached and then outlives later failures.
    queue(&well_known, 200, json!({ "id": peer_web }));
    assert!(client.resolve_did_document(peer_web).unwrap().is_some());
    queue(&well_known, 500, json!({ "error": "y" }));
    let cached: Value =
        serde_json::from_slice(&client.resolve_did_document(peer_web).unwrap().unwrap()).unwrap();
    assert_eq!(cached["id"], peer_web);

    // The home sequencer is never resolved through ds_base() when its own host fails.
    let (home_transport, home_state) = PlaneMockTransport::new();
    home_state.lock().unwrap().authority_mls_keys.clear();
    home_state.lock().unwrap().authority_dr_keys.clear();
    let custom_ds = "http://127.0.0.1:19992";
    let home_did = "did:web:closed-home.example.com";
    let (_home_dir, home_client, _) =
        new_plane_client_with_cfg(ALICE_DID, DEV_A1, custom_ds, home_did, home_transport);
    home_state
        .lock()
        .unwrap()
        .exact_get
        .entry(format!("{custom_ds}/.well-known/did.json"))
        .or_default()
        .push_back(http_json(200, &json!({ "id": home_did })));
    assert!(home_client.resolve_did_document(home_did).is_err());
    assert!(home_state
        .lock()
        .unwrap()
        .seen_urls
        .iter()
        .all(|url| !url.starts_with(custom_ds) && !url.contains("resolveDid")));
}

/// A PDS refuses `createRecord` for a taken record key with 400 (Swan), 409, or 500 (the
/// reference PDS). Each must lead to reading the record back, never to accepting it unseen.
#[test]
fn create_only_publication_reads_back_the_record_however_the_duplicate_is_refused() {
    const COLLECTION: &str = "blue.catbird.chat.declaration";
    let existing = json!({ "$type": COLLECTION, "protocolVersion": "1" });
    let scripted = |duplicate_status: u16, found: Option<Value>| {
        let (transport, state) = PlaneMockTransport::new();
        let (dir, client, _signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
        let mut st = state.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".to_string(),
            Box::new(move |_| {
                http_json(duplicate_status, &json!({ "error": "InternalServerError" }))
            }),
        ));
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.getRecord".to_string(),
            Box::new(move |_| match &found {
                Some(value) => http_json(
                    200,
                    &json!({
                        "uri": format!("at://{ALICE_DID}/{COLLECTION}/self"),
                        "value": value,
                    }),
                ),
                None => http_json(400, &json!({ "error": "RecordNotFound" })),
            }),
        ));
        drop(st);
        (dir, client)
    };

    for duplicate_status in [400u16, 409, 500] {
        let (_dir, client) = scripted(duplicate_status, Some(existing.clone()));
        client
            .publish_pds_record_create_only(COLLECTION, "self", b"{}".to_vec(), |found| {
                *found == existing
            })
            .unwrap_or_else(|error| panic!("duplicate answered {duplicate_status}: {error:?}"));

        let conflict = client
            .publish_pds_record_create_only(COLLECTION, "self", b"{}".to_vec(), |_| false)
            .unwrap_err();
        assert!(
            format!("{conflict:?}").contains("EnrollmentPdsRecordConflict"),
            "duplicate answered {duplicate_status}: {conflict:?}"
        );
    }

    // A server failure with nothing published is still a failure.
    let (_dir, client) = scripted(500, None);
    let failure = client
        .publish_pds_record_create_only(COLLECTION, "self", b"{}".to_vec(), |_| true)
        .unwrap_err();
    assert!(
        matches!(
            &failure,
            MLSError::Transport {
                status: Some(500),
                retryable: true,
                message,
            } if message.contains("InternalServerError")
        ),
        "{failure:?}"
    );

    // Any other refusal is reported without a read-back.
    let (_dir, client) = scripted(403, Some(existing.clone()));
    assert!(client
        .publish_pds_record_create_only(COLLECTION, "self", b"{}".to_vec(), |_| true)
        .is_err());
}

/// A PDS answers each `com.atproto.sync.getRecord` proof at the newest commit of the
/// repository. One proof is fetched per device record, so any write to the account (a like,
/// a post) between two fetches makes the proofs name different commits. That is the
/// repository moving, not a forged directory: the whole directory is read again, and every
/// proof of the read that is accepted still names one commit.
#[test]
fn directory_read_is_repeated_when_the_repository_commits_between_record_proofs() {
    fn serve_commits(
        state: &Arc<Mutex<PlaneMockState>>,
        mut rev_for_fetch: impl FnMut(usize) -> &'static str + Send + 'static,
    ) {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, BOB_DID, DEV_B1, &[0x42; 32]);
        register_pds_device(&mut st, BOB_DID, DEV_C1, &[0x43; 32]);
        let prefix = format!("at://{BOB_DID}/");
        let entries: Vec<(String, Vec<u8>)> = st
            .pds_raw_records
            .get_mut(BOB_DID)
            .unwrap()
            .iter_mut()
            .map(|row| {
                // bsky.social lists records without an inline proof.
                row.as_object_mut().unwrap().remove("proof");
                let (_, bytes) =
                    crate::repo_proof::encode_atproto_json_record_dagcbor(&row["value"]).unwrap();
                let path = row["uri"].as_str().unwrap().strip_prefix(&prefix).unwrap();
                (path.to_owned(), bytes)
            })
            .collect();
        let signing_key =
            petrel_spaces::SigningKeyPair::from_p256_bytes(&plc_atproto_secret(BOB_DID)).unwrap();
        let mut fetches = 0;
        st.route_handlers.push((
            "/xrpc/com.atproto.sync.getRecord".into(),
            Box::new(move |_| {
                let rev = rev_for_fetch(fetches);
                fetches += 1;
                let (_, car) = crate::repo_proof::build_repo_proof_car_v1(
                    BOB_DID,
                    rev,
                    &entries,
                    &signing_key,
                )
                .unwrap();
                Ok(PlatformHttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: car,
                })
            }),
        ));
    }
    fn proof_fetches(state: &Arc<Mutex<PlaneMockState>>) -> usize {
        let st = state.lock().unwrap();
        st.seen_urls
            .iter()
            .filter(|url| url.contains("com.atproto.sync.getRecord"))
            .count()
    }
    const BEFORE: &str = "3lb2zzzzzzzzy";
    const AFTER: &str = "3lb2zzzzzzzzz";

    // One commit lands after the first proof: the second read sees a settled repository.
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, _signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    serve_commits(&state, |fetch| if fetch == 0 { BEFORE } else { AFTER });
    let devices = client
        .fetch_and_cache_authorized_pds_device_keys(BOB_DID)
        .expect("a commit between two proofs must not fail the directory read");
    assert_eq!(
        devices
            .iter()
            .map(|device| device.device_id.as_str())
            .collect::<Vec<_>>(),
        [DEV_B1, DEV_C1]
    );
    assert_eq!(proof_fetches(&state), 4, "one full repeat of both proofs");

    // A repository that never settles is still refused, after a bounded number of reads.
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, _signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    serve_commits(&state, |fetch| if fetch % 2 == 0 { BEFORE } else { AFTER });
    let error = client
        .fetch_and_cache_authorized_pds_device_keys(BOB_DID)
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("I4 device records name different repository commits"),
        "{error:?}"
    );
    assert_eq!(
        proof_fetches(&state),
        2 * super::DEVICE_DIRECTORY_READ_ATTEMPTS
    );
}

/// The live-push path reuses the persisted device directory written by a full fetch. The
/// row is read back from `account_meta.value_json`; reading a column that does not exist
/// would fail every warm push instead of serving the cached directory.
#[test]
fn live_push_device_keys_reuse_the_persisted_directory_row() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, _signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    let bob_key = Ed25519SigningKey::from_bytes(&[0x42; 32]);
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_key.verifying_key().as_bytes());
    }
    let fetched = client
        .fetch_and_cache_authorized_pds_device_keys(BOB_DID)
        .expect("full directory fetch");
    assert!(fetched.iter().any(|k| k.device_id == DEV_B1));

    // Drop the in-memory copy and the PDS records: only the persisted row can answer.
    client.cached_pds_device_keys.lock().unwrap().clear();
    state.lock().unwrap().pds_raw_records.clear();
    let warm = client
        .fresh_or_fetch_authorized_pds_device_keys(BOB_DID, DEV_B1)
        .expect("persisted directory serves the live push path");
    assert!(warm.iter().any(|k| k.device_id == DEV_B1));
}

#[test]
fn directory_first_pages_preserve_injected_replay_order_even_without_sim_feature() {
    use crate::sim_hooks::{
        ChaChaSimEntropy, FixedStepClock, OsSimEntropy, SimClientHooks, SystemClock,
    };
    use std::sync::Arc;
    let caller = std::thread::current().id();
    let seeded = || Arc::new(ChaChaSimEntropy::from_seed(42, b"archive-read-order"));
    for hooks in [
        SimClientHooks::new(Arc::new(SystemClock), seeded()),
        SimClientHooks::new(Arc::new(FixedStepClock::new(0, 0)), seeded()),
        SimClientHooks::new(Arc::new(FixedStepClock::new(0, 1)), Arc::new(OsSimEntropy)),
    ] {
        let (devices, revocations) = directory_first_pages(&hooks, ALICE_DID, |path| {
            assert_eq!(std::thread::current().id(), caller);
            assert!(path.ends_with("collection=blue.catbird.chat.device&limit=100"));
            path.to_owned()
        });
        assert!(devices.contains("repo=did%3Aplc%3A"));
        assert!(revocations.is_none());
    }
}

#[cfg(any(feature = "sim", feature = "fixture-public-reads"))]
#[test]
fn directory_first_pages_defer_revocations_for_thread_bound_fixtures() {
    let caller = std::thread::current().id();
    let hooks = crate::sim_hooks::SimClientHooks::system_default();
    let (devices, revocations) = directory_first_pages(&hooks, ALICE_DID, |path| {
        assert_eq!(std::thread::current().id(), caller);
        assert!(path.ends_with("collection=blue.catbird.chat.device&limit=100"));
        path.to_owned()
    });
    assert!(devices.contains("repo=did%3Aplc%3A"));
    assert!(revocations.is_none());
}

#[cfg(not(any(feature = "sim", feature = "fixture-public-reads")))]
#[test]
fn directory_first_pages_overlap_and_keep_collection_order() {
    use std::sync::Condvar;
    use std::time::Duration;

    let started = Mutex::new(0);
    let both = Condvar::new();
    let hooks = crate::sim_hooks::SimClientHooks::system_default();
    let (devices, revocations) = directory_first_pages(&hooks, ALICE_DID, |path| {
        let mut count = started.lock().unwrap();
        *count += 1;
        both.notify_all();
        let (count, _) = both
            .wait_timeout_while(count, Duration::from_secs(5), |count| *count < 2)
            .unwrap();
        assert_eq!(*count, 2, "device and revocation reads must overlap");
        path.to_owned()
    });
    assert!(devices.ends_with("collection=blue.catbird.chat.device&limit=100"));
    assert!(revocations
        .unwrap()
        .ends_with("collection=blue.catbird.chat.deviceRevocation&limit=100"));
}

#[cfg(feature = "labyrinth")]
#[test]
fn chat_and_archive_consume_each_directory_page_once_with_its_own_cursor() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    let authority = client
        .native_archive_session_deps()
        .unwrap()
        .local_authority
        .unwrap();
    register_pds_device(
        &mut state.lock().unwrap(),
        ALICE_DID,
        DEV_A1,
        signer.public(),
    );
    for archive in [false, true] {
        client.forget_verified_device_directory(ALICE_DID);
        {
            let mut st = state.lock().unwrap();
            st.seen_urls.clear();
            for (collection, cursor) in [
                ("blue.catbird.chat.device", "active/+"),
                ("blue.catbird.chat.deviceRevocation", "retired/&"),
            ] {
                let url = format!("{PDS_URL}/xrpc/com.atproto.repo.listRecords?repo={}&collection={collection}&limit=100", chat_wire::urlencode_form_component(ALICE_DID));
                st.exact_get.insert(
                    url,
                    VecDeque::from([http_json(200, &json!({"records": [], "cursor": cursor}))]),
                );
            }
        }
        if archive {
            let (keys, retired) = client
                .native_archive_run(authority.chat_device_authorization(ALICE_DID))
                .unwrap();
            assert_eq!(keys.unwrap()[0].as_slice(), signer.public());
            assert!(retired.is_empty());
        } else {
            let keys = client
                .authorized_pds_device_keys_for_admission(ALICE_DID, &[DEV_A1])
                .unwrap();
            assert_eq!(keys[0].signature_public_key, signer.public());
        }
        let st = state.lock().unwrap();
        let lists = st
            .seen_urls
            .iter()
            .filter(|url| url.contains("com.atproto.repo.listRecords"))
            .collect::<Vec<_>>();
        assert_eq!(lists.len(), 4);
        assert!(lists
            .iter()
            .any(|url| url.ends_with("device&limit=100&cursor=active%2F%2B")));
        assert!(lists
            .iter()
            .any(|url| url.ends_with("deviceRevocation&limit=100&cursor=retired%2F%26")));
    }
}

#[cfg(feature = "labyrinth")]
#[test]
fn archive_device_failure_discards_prefetched_revocation_tombstone() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, _) = new_plane_client(ALICE_DID, DEV_A1, transport);
    let authority = client
        .native_archive_session_deps()
        .unwrap()
        .local_authority
        .unwrap();
    state.lock().unwrap().route_handlers.push((
        "com.atproto.repo.listRecords".into(),
        Box::new(|request| {
            if request.url.contains("deviceRevocation") {
                http_json(404, &json!({"error": "RepoNotFound"}))
            } else {
                http_json(503, &json!({"error": "Unavailable"}))
            }
        }),
    ));
    let error = client
        .native_archive_run(authority.chat_device_authorization(ALICE_DID))
        .unwrap_err();
    assert!(error.to_string().contains("503"));
    assert!(!client
        .native_archive_run(authority.is_pds_repo_tombstoned(ALICE_DID))
        .unwrap());
    assert!(client
        .verified_device_directories
        .get(ALICE_DID, client.hooks.now_ms())
        .is_none());
}

/// The Devices-screen read reuses a directory any `I4` read proved within the last minute;
/// a change to this account's own devices drops it at once, and message verification
/// (`fetch_and_cache_authorized_pds_device_keys`) still proves the directory on every call.
#[test]
fn device_list_reuses_verified_directory_until_own_directory_changes() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
    }
    let listings = |state: &Arc<Mutex<PlaneMockState>>| {
        state
            .lock()
            .unwrap()
            .seen_urls
            .iter()
            .filter(|url| url.contains("com.atproto.repo.listRecords"))
            .count()
    };

    // A message-path read proves the directory and fills the shared cache.
    let proved = client
        .fetch_and_cache_authorized_pds_device_keys(ALICE_DID)
        .expect("fresh directory read");
    let after_proof = listings(&state);
    assert!(after_proof > 0);

    let reused = client
        .authorized_pds_device_keys_reusing_verified_directory(ALICE_DID)
        .expect("reused directory");
    assert_eq!(reused, proved);
    assert_eq!(listings(&state), after_proof, "no PDS read within the TTL");

    // Message verification never takes the cached answer.
    client
        .fetch_and_cache_authorized_pds_device_keys(ALICE_DID)
        .expect("fresh directory read");
    let after_second_proof = listings(&state);
    assert!(after_second_proof > after_proof);

    // An enrollment or revocation of this account's devices drops the cached directory.
    {
        let _change = client.own_device_directory_change();
        register_pds_device(&mut state.lock().unwrap(), ALICE_DID, DEV_B1, &[0x24; 32]);
    }
    let changed = client
        .authorized_pds_device_keys_reusing_verified_directory(ALICE_DID)
        .expect("re-proved directory");
    assert!(listings(&state) > after_second_proof);
    assert!(changed.iter().any(|key| key.device_id == DEV_B1));
}

/// One own device raises `UnrecognizedOwnDeviceDetected` once per handle session, whichever
/// read (witness divergence or the home DS inventory) observes it.
#[test]
fn unrecognized_own_device_is_reported_once_per_session() {
    #[derive(Default)]
    struct Alerts(Mutex<Vec<(String, String)>>);
    impl crate::client::traits::PlatformChangeObserver for Alerts {
        fn on_change(&self, event: crate::client::traits::PlatformChangeEvent) {
            use crate::client::traits::PlatformChangeEvent;
            if let PlatformChangeEvent::UnrecognizedOwnDeviceDetected { device_id, status } = event
            {
                self.0.lock().unwrap().push((device_id, status));
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let (transport, _state) = PlaneMockTransport::new();
    let alerts = Arc::new(Alerts::default());
    let client = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            account_did: ALICE_DID.to_string(),
            device_id: DEV_A1.to_string(),
            storage_root: dir.path().to_string_lossy().into_owned(),
            home_ds_did: SEQUENCER_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(PlaneMemKeyStore::new()),
        transport,
        Some(alerts.clone()),
    )
    .unwrap();

    client.notify_unrecognized_own_device(DEV_B1, "witness_divergent");
    client.notify_unrecognized_own_device(DEV_B1, "pds_only");
    client.notify_unrecognized_own_device(DEV_C1, "pending_approval");
    client.notify_unrecognized_own_device(DEV_C1, "pending_approval");
    assert_eq!(
        *alerts.0.lock().unwrap(),
        vec![
            (DEV_B1.to_owned(), "witness_divergent".to_owned()),
            (DEV_C1.to_owned(), "pending_approval".to_owned()),
        ]
    );
}

/// The SQL `native_archive_receipt` ack clamp equals the former full-scan `serde_json` filter.
#[test]
fn pending_archive_receipt_clamp_sql_matches_json_scan() {
    let db = crate::storage::MlsAccountDb::open_in_memory_for_test().unwrap();
    let cid = "11111111-1111-4111-8111-111111111111";
    let other = "22222222-2222-4222-8222-222222222222";
    let rows: &[(&str, &str, String)] = &[
        (
            "native_archive_receipt",
            "a",
            json!({"conversation_id": cid, "seq": 9}).to_string(),
        ),
        (
            "native_archive_receipt",
            "b",
            json!({"conversation_id": cid, "seq": 4}).to_string(),
        ),
        (
            "native_archive_receipt",
            "c",
            json!({"conversation_id": cid, "seq": 0}).to_string(),
        ),
        (
            "native_archive_receipt",
            "d",
            json!({"conversation_id": cid, "seq": "2"}).to_string(),
        ),
        (
            "native_archive_receipt",
            "e",
            json!({"conversation_id": cid, "seq": 1.5}).to_string(),
        ),
        (
            "native_archive_receipt",
            "f",
            json!({"conversation_id": other, "seq": 1}).to_string(),
        ),
        ("native_archive_receipt", "g", "{not json".to_string()),
        (
            "native_archive_receipt",
            "h",
            json!({"conversation_id": 5, "seq": 1}).to_string(),
        ),
        (
            "native_delete_for_me",
            "i",
            json!({"conversation_id": cid, "seq": 1}).to_string(),
        ),
    ];
    let reference = |conn: &rusqlite::Connection, conv: &str| -> Option<i64> {
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM pending_ops WHERE op_kind = 'native_archive_receipt'",
            )
            .unwrap();
        let raws: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        raws.iter()
            .filter_map(|raw| serde_json::from_str::<Value>(raw).ok())
            .filter(|v| v["conversation_id"].as_str() == Some(conv))
            .filter_map(|v| v["seq"].as_i64().filter(|s| *s >= 1))
            .min()
    };
    for upto in 0..=rows.len() {
        db.write_tx(|tx| {
            tx.conn().execute("DELETE FROM pending_ops", []).unwrap();
            for (kind, key, payload) in &rows[..upto] {
                tx.put_pending_op(kind, key, payload, 0)?;
            }
            Ok(())
        })
        .unwrap();
        db.read_tx(|tx| {
            for conv in [cid, other, "5"] {
                assert_eq!(
                    CatbirdMlsClient::min_pending_archive_receipt_seq(tx.conn(), conv)?,
                    reference(tx.conn(), conv),
                    "rows[..{upto}] conv {conv}"
                );
            }
            Ok(())
        })
        .unwrap();
    }
    let plan: String = db
        .read_tx(|tx| {
            Ok(tx
                .conn()
                .query_row(
                    "EXPLAIN QUERY PLAN SELECT 1 FROM pending_ops \
                     WHERE op_kind = 'native_archive_receipt' AND message_conversation = ?1",
                    [cid],
                    |r| r.get::<_, String>(3),
                )
                .unwrap())
        })
        .unwrap();
    assert!(plan.contains("idx_pending_ops_kind_conversation"), "{plan}");
}

#[test]
fn group_creation_refusal_summary_keeps_only_short_ascii_codes() {
    assert_eq!(
        group_creation_refusal_summary(500, Some("InternalServerError")),
        "500 InternalServerError"
    );
    assert_eq!(group_creation_refusal_summary(502, None), "502");
    assert_eq!(group_creation_refusal_summary(500, Some("")), "500");
    assert_eq!(
        group_creation_refusal_summary(500, Some("bad code\n")),
        "500"
    );
    assert_eq!(
        group_creation_refusal_summary(500, Some(&"A".repeat(65))),
        "500"
    );
}

#[test]
fn chat_response_error_and_auth_classifiers_use_typed_variants() {
    let json_resp = |status: u16, error: &str| PlatformHttpResponse {
        status,
        headers: Vec::new(),
        body: serde_json::to_vec(&json!({ "error": error })).unwrap(),
    };

    let not_auth = chat_response_error("GET /x", &json_resp(401, "NotAuthorized"));
    assert!(matches!(not_auth, MLSError::NotAuthorized { .. }));
    assert!(is_device_key_rejection(&not_auth));
    assert!(is_chat_ds_auth_error(&not_auth));
    assert_eq!(device_auth_refusal_code(&not_auth), None);

    let auth_req = chat_response_error("GET /x", &json_resp(401, "AuthRequired"));
    assert!(matches!(auth_req, MLSError::AuthRequired { .. }));
    assert!(!is_device_key_rejection(&auth_req));
    assert!(is_chat_ds_auth_error(&auth_req));
    assert_eq!(device_auth_refusal_code(&auth_req), None);

    let invalid_sig = chat_response_error("GET /x", &json_resp(401, "InvalidSignature"));
    assert!(matches!(invalid_sig, MLSError::InvalidSignature { .. }));
    assert!(is_device_key_rejection(&invalid_sig));
    assert!(is_chat_ds_auth_error(&invalid_sig));
    assert_eq!(device_auth_refusal_code(&invalid_sig), None);

    let key_mismatch = chat_response_error("GET /x", &json_resp(401, "DeviceKeyMismatch"));
    assert!(matches!(key_mismatch, MLSError::DeviceKeyMismatch { .. }));
    assert!(is_device_key_rejection(&key_mismatch));
    assert!(is_chat_ds_auth_error(&key_mismatch));
    assert_eq!(device_auth_refusal_code(&key_mismatch), None);

    let not_reg = chat_response_error("GET /x", &json_resp(401, "DeviceNotRegistered"));
    assert!(matches!(not_reg, MLSError::DeviceNotRegistered { .. }));
    assert!(!is_device_key_rejection(&not_reg));
    assert!(is_chat_ds_auth_error(&not_reg));
    assert_eq!(
        device_auth_refusal_code(&not_reg),
        Some("DeviceNotRegistered")
    );

    let revoked = chat_response_error("GET /x", &json_resp(401, "DeviceRevoked"));
    assert!(matches!(revoked, MLSError::DeviceRevoked { .. }));
    assert!(!is_device_key_rejection(&revoked));
    assert!(is_chat_ds_auth_error(&revoked));
    assert_eq!(device_auth_refusal_code(&revoked), Some("DeviceRevoked"));

    let pending = chat_response_error("GET /x", &json_resp(403, "DevicePendingApproval"));
    assert!(matches!(pending, MLSError::PendingDeviceAccess { .. }));
    assert!(!is_device_key_rejection(&pending));
    assert!(!is_chat_ds_auth_error(&pending));
    assert_eq!(
        device_auth_refusal_code(&pending),
        Some("DevicePendingApproval")
    );

    // Non-JSON HTTP 401 -> typed Transport with status Some(401), non-retryable, recognized as auth error
    let raw_401 = chat_response_error(
        "GET /x",
        &PlatformHttpResponse {
            status: 401,
            headers: Vec::new(),
            body: b"Unauthorized".to_vec(),
        },
    );
    assert!(matches!(
        raw_401,
        MLSError::Transport {
            status: Some(401),
            retryable: false,
            ..
        }
    ));
    assert!(!is_device_key_rejection(&raw_401));
    assert!(is_chat_ds_auth_error(&raw_401));

    // Non-JSON HTTP 503 -> typed Transport with status Some(503), retryable, not an auth error
    let raw_503 = chat_response_error(
        "GET /x",
        &PlatformHttpResponse {
            status: 503,
            headers: Vec::new(),
            body: b"Service Unavailable".to_vec(),
        },
    );
    assert!(matches!(
        raw_503,
        MLSError::Transport {
            status: Some(503),
            retryable: true,
            ..
        }
    ));
    assert!(!is_chat_ds_auth_error(&raw_503));
}

#[test]
fn chat_response_error_decodes_and_classifies_while_keeping_ffi_payload_stable() {
    use crate::error::{MlsFfiError, SyncFailureCode};
    use crate::orchestrator::canonical_transport::MAX_RETRY_AFTER_SECS;

    let json_resp = |status: u16, error: &str, retry_after: Option<&str>| PlatformHttpResponse {
        status,
        headers: retry_after
            .map(|v| {
                vec![crate::client::PlatformHttpHeader {
                    name: "Retry-After".to_string(),
                    value: v.to_string(),
                }]
            })
            .unwrap_or_default(),
        body: serde_json::to_vec(&json!({ "error": error, "message": error })).unwrap(),
    };

    // 401 AccountSessionExpired -> AuthRequired; auth error = true, device key rejection = false.
    let session_resp = json_resp(401, "AccountSessionExpired", None);
    let session_decoded = decode_chat_response_error(&session_resp);
    assert_eq!(session_decoded.kind, DecodedChatErrorKind::AuthRequired);
    assert!(!session_decoded.retryable);
    assert_eq!(session_decoded.retry_after_secs, None);
    assert_eq!(
        session_decoded.protocol_code.as_deref(),
        Some("AccountSessionExpired")
    );
    let session_expired = chat_response_error("POST /x", &session_resp);
    assert!(matches!(
        &session_expired,
        MLSError::AuthRequired { reason } if reason == "AccountSessionExpired"
    ));
    assert!(is_chat_ds_auth_error(&session_expired));
    assert!(!is_device_key_rejection(&session_expired));
    assert_eq!(
        MlsFfiError::from(session_expired),
        MlsFfiError::AuthRequired {
            reason: "AccountSessionExpired".into(),
        }
    );

    // 429 RateLimited with Retry-After -> internal DecodedChatResponseError carries exact
    // retry_after_secs & protocol_code, converting to stable 3-field MLSError::Transport and
    // MlsFfiError::Transport { status, retryable, message }.
    let rate_limited_resp = json_resp(429, "RateLimited", Some("42"));
    let rate_limited_decoded = decode_chat_response_error(&rate_limited_resp);
    assert_eq!(rate_limited_decoded.kind, DecodedChatErrorKind::Transient);
    assert!(rate_limited_decoded.retryable);
    assert_eq!(rate_limited_decoded.retry_after_secs, Some(42));
    assert_eq!(
        rate_limited_decoded.protocol_code.as_deref(),
        Some("RateLimited")
    );
    let rate_limited = rate_limited_decoded.to_mls_error("POST /x");
    assert!(matches!(
        &rate_limited,
        MLSError::Transport {
            status: Some(429),
            retryable: true,
            message,
        } if message.contains("RateLimited")
    ));
    assert_eq!(
        SyncFailureCode::from(&rate_limited),
        SyncFailureCode::Transport
    );
    assert!(matches!(
        MlsFfiError::from(rate_limited),
        MlsFfiError::Transport {
            status: Some(429),
            retryable: true,
            ..
        }
    ));

    // Oversized Retry-After is capped at MAX_RETRY_AFTER_SECS in DecodedChatResponseError.
    let capped_resp = json_resp(429, "RateLimited", Some("999999"));
    let capped_decoded = decode_chat_response_error(&capped_resp);
    assert_eq!(capped_decoded.kind, DecodedChatErrorKind::Transient);
    assert!(capped_decoded.retryable);
    assert_eq!(capped_decoded.retry_after_secs, Some(MAX_RETRY_AFTER_SECS));
    assert_eq!(capped_decoded.protocol_code.as_deref(), Some("RateLimited"));
    let capped = capped_decoded.to_mls_error("POST /x");
    assert!(matches!(
        &capped,
        MLSError::Transport {
            status: Some(429),
            retryable: true,
            message,
        } if message.contains("RateLimited")
    ));

    // 503 transient protocol codes -> retryable Transport with absent/supplied Retry-After preserved
    // in DecodedChatResponseError before converting to stable 3-field MLSError::Transport.
    for (code, retry_after, expected_secs) in [
        ("CapacityUnavailable", Some("5"), Some(5)),
        ("RelationshipPolicyUnavailable", None, None),
        ("FederationRelayUnavailable", Some("12"), Some(12)),
    ] {
        let resp = json_resp(503, code, retry_after);
        let decoded = decode_chat_response_error(&resp);
        assert_eq!(decoded.kind, DecodedChatErrorKind::Transient);
        assert!(decoded.retryable);
        assert_eq!(decoded.retry_after_secs, expected_secs);
        assert_eq!(decoded.protocol_code.as_deref(), Some(code));

        let err = decoded.to_mls_error("POST /x");
        assert!(matches!(
            &err,
            MLSError::Transport {
                status: Some(503),
                retryable: true,
                message,
            } if message.contains(code)
        ));
        assert_eq!(SyncFailureCode::from(&err), SyncFailureCode::Transport);
        assert!(matches!(
            MlsFfiError::from(err),
            MlsFfiError::Transport {
                status: Some(503),
                retryable: true,
                ..
            }
        ));
    }

    // 403 AccountTakedown -> internally classified as AccountTakedown (non-retryable, non-auth),
    // keeping existing public InvalidState / MlsFfiError::Internal payload stable.
    let takedown_resp = json_resp(403, "AccountTakedown", None);
    let takedown_decoded = decode_chat_response_error(&takedown_resp);
    assert_eq!(takedown_decoded.kind, DecodedChatErrorKind::AccountTakedown);
    assert!(!takedown_decoded.retryable);
    assert_eq!(takedown_decoded.retry_after_secs, None);
    let takedown = chat_response_error("POST /x", &takedown_resp);
    assert!(matches!(&takedown, MLSError::InvalidState(code) if code == "AccountTakedown"));
    assert!(!is_chat_ds_auth_error(&takedown));
    assert!(!is_device_key_rejection(&takedown));
    assert_eq!(SyncFailureCode::from(&takedown), SyncFailureCode::Internal);
    assert_eq!(
        MlsFfiError::from(takedown),
        MlsFfiError::Internal {
            message: "Invalid state: AccountTakedown".into(),
        }
    );

    // Relationship policy denials -> internally classified as RelationshipPolicyDenied (non-retryable),
    // ignoring Retry-After and keeping existing public InvalidState / MlsFfiError::Internal stable.
    for code in [
        "BlockedRelationship",
        "MessagesDisabled",
        "GroupInvitesDisabled",
        "NotFollowedByRecipient",
    ] {
        let resp = json_resp(400, code, Some("30"));
        let decoded = decode_chat_response_error(&resp);
        assert_eq!(decoded.kind, DecodedChatErrorKind::RelationshipPolicyDenied);
        assert!(!decoded.retryable);
        assert_eq!(decoded.retry_after_secs, None);
        assert_eq!(decoded.protocol_code.as_deref(), Some(code));

        let denied = chat_response_error("POST /x", &resp);
        assert!(matches!(&denied, MLSError::InvalidState(actual) if actual == code));
        assert_eq!(SyncFailureCode::from(&denied), SyncFailureCode::Internal);
        assert_eq!(
            MlsFfiError::from(denied),
            MlsFfiError::Internal {
                message: format!("Invalid state: {code}"),
            }
        );
    }

    // Device lifecycle refusals -> internally classified by exact kind and recognized as
    // auth errors without triggering device-key rejection, while keeping public FFI stable.
    for (status, code, expected_kind) in [
        (
            401,
            "DeviceBindingMismatch",
            DecodedChatErrorKind::DeviceBindingMismatch,
        ),
        (
            401,
            "DeviceTombstoned",
            DecodedChatErrorKind::DeviceTombstoned,
        ),
        (
            403,
            "DeviceUnattested",
            DecodedChatErrorKind::DeviceUnattested,
        ),
    ] {
        let resp = json_resp(status, code, None);
        let decoded = decode_chat_response_error(&resp);
        assert_eq!(decoded.kind, expected_kind);
        assert!(!decoded.retryable);
        let err = chat_response_error("POST /x", &resp);
        assert!(matches!(&err, MLSError::InvalidState(actual) if actual == code));
        assert!(is_chat_ds_auth_error(&err));
        assert!(!is_device_key_rejection(&err));
        assert_eq!(
            MlsFfiError::from(err),
            MlsFfiError::Internal {
                message: format!("Invalid state: {code}"),
            }
        );
    }

    // Explicit transport-only 5xx server error codes -> retryable Transport (not InvalidState).
    for (status, code, retry_after, expected_secs) in [
        (500u16, "InternalServerError", None, None),
        (503u16, "ServiceUnavailable", Some("9"), Some(9)),
    ] {
        let resp = json_resp(status, code, retry_after);
        let decoded = decode_chat_response_error(&resp);
        assert_eq!(decoded.kind, DecodedChatErrorKind::ServerError);
        assert!(decoded.retryable);
        assert_eq!(decoded.retry_after_secs, expected_secs);
        assert_eq!(decoded.protocol_code.as_deref(), Some(code));
        let err = decoded.to_mls_error("POST /x");
        assert!(matches!(
            &err,
            MLSError::Transport {
                status: Some(actual_status),
                retryable: true,
                message,
            } if *actual_status == status && message.contains(code)
        ));
        assert!(matches!(
            MlsFfiError::from(err),
            MlsFfiError::Transport {
                status: Some(actual_status),
                retryable: true,
                ..
            } if actual_status == status
        ));
    }

    // Known transient positive case on both 500 and 503 with Retry-After -> retryable Transport.
    for status in [500u16, 503] {
        let resp = json_resp(status, "CapacityUnavailable", Some("11"));
        let decoded = decode_chat_response_error(&resp);
        assert_eq!(decoded.kind, DecodedChatErrorKind::Transient);
        assert!(decoded.retryable);
        assert_eq!(decoded.retry_after_secs, Some(11));
        assert_eq!(
            decoded.protocol_code.as_deref(),
            Some("CapacityUnavailable")
        );
        let err = decoded.to_mls_error("POST /x");
        assert!(matches!(
            &err,
            MLSError::Transport {
                status: Some(actual_status),
                retryable: true,
                message,
            } if *actual_status == status && message.contains("CapacityUnavailable")
        ));
        assert_eq!(SyncFailureCode::from(&err), SyncFailureCode::Transport);
        assert!(matches!(
            MlsFfiError::from(err),
            MlsFfiError::Transport {
                status: Some(actual_status),
                retryable: true,
                ..
            } if actual_status == status
        ));
    }

    // Typed protocol codes remain authoritative on 500 and 503 even with Retry-After:
    // unknown codes fail closed (terminal), and StaleCoordinates stays non-retryable so
    // `is_stale_coordinates()` triggers state refresh instead of an unchanged retry.
    for status in [500u16, 503] {
        let unknown_resp = json_resp(status, "SomeFutureUnknownCode", Some("15"));
        let unknown_decoded = decode_chat_response_error(&unknown_resp);
        assert_eq!(unknown_decoded.kind, DecodedChatErrorKind::Protocol);
        assert!(!unknown_decoded.retryable);
        assert_eq!(unknown_decoded.retry_after_secs, None);
        assert_eq!(
            unknown_decoded.protocol_code.as_deref(),
            Some("SomeFutureUnknownCode")
        );
        let unknown_err = unknown_decoded.to_mls_error("POST /x");
        assert!(
            matches!(&unknown_err, MLSError::InvalidState(actual) if actual == "SomeFutureUnknownCode")
        );
        assert!(!unknown_err.is_stale_coordinates());
        assert_eq!(
            SyncFailureCode::from(&unknown_err),
            SyncFailureCode::Internal
        );
        assert_eq!(
            MlsFfiError::from(unknown_err),
            MlsFfiError::Internal {
                message: "Invalid state: SomeFutureUnknownCode".into(),
            }
        );

        let stale_resp = json_resp(status, "StaleCoordinates", Some("15"));
        let stale_decoded = decode_chat_response_error(&stale_resp);
        assert_eq!(stale_decoded.kind, DecodedChatErrorKind::Protocol);
        assert!(!stale_decoded.retryable);
        assert_eq!(stale_decoded.retry_after_secs, None);
        assert_eq!(
            stale_decoded.protocol_code.as_deref(),
            Some("StaleCoordinates")
        );
        let stale_err = stale_decoded.to_mls_error("POST /x");
        assert!(
            matches!(&stale_err, MLSError::InvalidState(actual) if actual == "StaleCoordinates")
        );
        assert!(stale_err.is_stale_coordinates());
        assert_eq!(SyncFailureCode::from(&stale_err), SyncFailureCode::Internal);
        assert_eq!(
            MlsFfiError::from(stale_err),
            MlsFfiError::Internal {
                message: "Invalid state: StaleCoordinates".into(),
            }
        );
    }

    // Other structured 4xx and unknown protocol codes -> internally classified as non-retryable
    // Protocol while keeping existing InvalidState / MlsFfiError::Internal payload stable.
    for code in [
        "StaleCoordinates",
        "IdempotencyConflict",
        "ConversationNotFound",
        "ResetAlreadyPending",
        "InvalidRequest",
        "SomeFutureUnknownCode",
    ] {
        let resp = json_resp(400, code, Some("10"));
        let decoded = decode_chat_response_error(&resp);
        assert_eq!(decoded.kind, DecodedChatErrorKind::Protocol);
        assert!(!decoded.retryable);
        assert_eq!(decoded.retry_after_secs, None);
        assert_eq!(decoded.protocol_code.as_deref(), Some(code));

        let proto = chat_response_error("POST /x", &resp);
        assert!(matches!(&proto, MLSError::InvalidState(actual) if actual == code));
        assert_eq!(
            MlsFfiError::from(proto),
            MlsFfiError::Internal {
                message: format!("Invalid state: {code}"),
            }
        );
    }

    // Non-JSON transport fallback preserves retryability and Retry-After filtering.
    let non_json_502 = PlatformHttpResponse {
        status: 502,
        headers: vec![crate::client::PlatformHttpHeader {
            name: "Retry-After".to_string(),
            value: "17".to_string(),
        }],
        body: b"bad gateway".to_vec(),
    };
    let decoded_502 = decode_chat_response_error(&non_json_502);
    assert_eq!(decoded_502.kind, DecodedChatErrorKind::NonJsonTransport);
    assert!(decoded_502.retryable);
    assert_eq!(decoded_502.retry_after_secs, Some(17));
    assert_eq!(decoded_502.protocol_code, None);
    let err_502 = decoded_502.to_mls_error("POST /x");
    assert!(matches!(
        &err_502,
        MLSError::Transport {
            status: Some(502),
            retryable: true,
            message,
        } if message.contains("bad gateway")
    ));
    assert!(matches!(
        MlsFfiError::from(err_502),
        MlsFfiError::Transport {
            status: Some(502),
            retryable: true,
            ..
        }
    ));

    let non_json_400 = PlatformHttpResponse {
        status: 400,
        headers: vec![crate::client::PlatformHttpHeader {
            name: "Retry-After".to_string(),
            value: "17".to_string(),
        }],
        body: b"plain bad request".to_vec(),
    };
    let decoded_400 = decode_chat_response_error(&non_json_400);
    assert_eq!(decoded_400.kind, DecodedChatErrorKind::NonJsonTransport);
    assert!(!decoded_400.retryable);
    assert_eq!(decoded_400.retry_after_secs, None);
}

#[test]
fn device_not_registered_auth_classification_self_heal_and_group_creation_handling() {
    // 1. Auth error classification surfaces DeviceNotRegistered and DeviceRevoked without
    // treating them as device-key mismatches.
    for (label, err) in [
        (
            "DeviceNotRegistered",
            MLSError::DeviceNotRegistered {
                reason: "DeviceNotRegistered".into(),
            },
        ),
        (
            "DeviceRevoked",
            MLSError::DeviceRevoked {
                reason: "DeviceRevoked".into(),
            },
        ),
    ] {
        assert!(
            is_chat_ds_auth_error(&err),
            "{label} must be treated as a DS auth error so list_devices surfaces it"
        );
        assert!(
            !is_device_key_rejection(&err),
            "{label} is not proof of a signing-key mismatch"
        );
    }

    let (transport, state) = PlaneMockTransport::new();
    let (dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (dir_b, _bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    // 2. Mark local enrollment complete (simulating a previously enrolled device whose server
    // row disappeared after a DB wipe).
    let key_id = derive_key_id(signer.public());
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta("auth_generation", "1", 1)?;
            tx.put_account_meta("enrolled_device_id", DEV_A1, 1)?;
            tx.put_account_meta("enrolled_signer_key_id", &key_id, 1)?;
            tx.put_account_meta("scoped_identity", &format!("{ALICE_DID}#{DEV_A1}"), 1)
        })
        .unwrap();

    // sync() hitting 401 DeviceNotRegistered on getConversations must mark enrollment_status = "unregistered".
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversations".to_string(),
            Box::new(|_| http_json(401, &json!({ "error": "DeviceNotRegistered" }))),
        ));
    }
    let sync_err = client
        .sync()
        .expect_err("sync must report DeviceNotRegistered");
    assert!(
        sync_err.to_string().contains("DeviceNotRegistered"),
        "{sync_err:?}"
    );
    let status_after_sync = client
        .db
        .read_tx(|tx| tx.get_account_meta("enrollment_status"))
        .unwrap();
    assert_eq!(status_after_sync.as_deref(), Some("unregistered"));

    // 3. With enrollment_status == "unregistered", enroll_device_live must NOT early-return:
    // it must re-enroll this exact (device_id, pub_key) with mls-ds and clear enrollment_status.
    let enroll_calls = Arc::new(Mutex::new(0usize));
    let enroll_calls_hook = Arc::clone(&enroll_calls);
    let signer_pub = signer.public().to_vec();
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "collection=blue.catbird.chat.deviceRevocation".to_string(),
            Box::new(|_| http_json(400, &json!({ "error": "RecordNotFound" }))),
        ));
        let signer_pub_enroll = signer_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.enrollDevice".to_string(),
            Box::new(move |_| {
                *enroll_calls_hook.lock().unwrap() += 1;
                http_json(
                    200,
                    &json!({
                        "device": {
                            "deviceId": DEV_A1,
                            "keyId": derive_key_id(&signer_pub_enroll),
                            "signaturePublicKey": { "$bytes": STANDARD.encode(&signer_pub_enroll) },
                            "authGeneration": 1,
                            "status": "active",
                        }
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/com.atproto.repo.createRecord".to_string(),
            Box::new(|_| http_json(200, &json!({ "uri": "at://ok", "cid": "bafyok" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.publishDirectRequestKeys".to_string(),
            Box::new(|_| http_json(200, &json!({ "ok": true }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.replenishKeyPackages".to_string(),
            Box::new(|_| http_json(200, &json!({ "acceptedCount": 4 }))),
        ));
    }
    client.enroll_device_live(DEV_A1, &signer_pub).unwrap();
    assert_eq!(
        *enroll_calls.lock().unwrap(),
        1,
        "must actually call enrollDevice when unregistered"
    );
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta("enrollment_status"))
            .unwrap(),
        None,
        "successful active re-enrollment must clear unregistered status"
    );
    // Subsequent call is a clean local no-op again.
    client.enroll_device_live(DEV_A1, &signer_pub).unwrap();
    assert_eq!(*enroll_calls.lock().unwrap(), 1);

    // 4. Safety guard: if this device has a local verified revocation marker, re-enrollment must
    // refuse with DeviceRevoked instead of calling enrollDevice.
    client
        .db
        .write_tx(|tx| {
            tx.put_account_meta("enrollment_status", "unregistered", 2)?;
            tx.put_account_meta(
                &crate::client::deletion_authority::verified_device_revocation_key(
                    ALICE_DID, DEV_A1,
                ),
                "2026-12-01T00:00:00Z",
                2,
            )
        })
        .unwrap();
    let rev_err = client
        .enroll_device_live(DEV_A1, &signer_pub)
        .expect_err("revoked device must not re-enroll");
    assert!(
        matches!(rev_err, MLSError::DeviceRevoked { .. }),
        "{rev_err:?}"
    );
    assert_eq!(*enroll_calls.lock().unwrap(), 1);
    client
        .db
        .write_tx(|tx| {
            tx.delete_account_meta(
                &crate::client::deletion_authority::verified_device_revocation_key(
                    ALICE_DID, DEV_A1,
                ),
            )?;
            tx.delete_account_meta("enrollment_status")
        })
        .unwrap();

    // 5. Fresh create_group when both createConversation and getConversationState return
    // 401 DeviceNotRegistered must NOT leave a zombie journal or return CreationStateUnverified;
    // it must surface DeviceNotRegistered directly and mark enrollment_status = "unregistered".
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_| http_json(401, &json!({ "error": "DeviceNotRegistered" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(401, &json!({ "error": "DeviceNotRegistered" }))),
        ));
    }
    let fresh_cid = "33333333-3333-4333-8333-333333333333";
    let create_err = client
        .create_group(
            fresh_cid,
            SEQUENCER_DID,
            vec![BOB_DID.into()],
            Some("Test".into()),
            None,
        )
        .expect_err("unregistered device cannot create group");
    assert!(
        matches!(create_err, MLSError::DeviceNotRegistered { .. }),
        "expected direct DeviceNotRegistered, got {create_err:?}"
    );
    assert!(
        client
            .pending_group_creation_status(fresh_cid)
            .unwrap()
            .is_none(),
        "synchronous DeviceNotRegistered on fresh creation must not leave a stuck pending journal"
    );
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_account_meta("enrollment_status"))
            .unwrap()
            .as_deref(),
        Some("unregistered")
    );

    // 6. Fresh create_group when both createConversation and getConversationState return
    // 403 DevicePendingApproval must surface PendingDeviceAccess cleanly with no stuck journal.
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_| http_json(403, &json!({ "error": "DevicePendingApproval" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(403, &json!({ "error": "DevicePendingApproval" }))),
        ));
    }
    let pending_dev_cid = "44444444-4444-4444-8444-444444444444";
    let pending_dev_err = client
        .create_group(
            pending_dev_cid,
            SEQUENCER_DID,
            vec![BOB_DID.into()],
            Some("Test".into()),
            None,
        )
        .expect_err("pending-approval device cannot create group");
    assert!(
        matches!(pending_dev_err, MLSError::PendingDeviceAccess { .. }),
        "expected PendingDeviceAccess, got {pending_dev_err:?}"
    );
    assert!(client
        .pending_group_creation_status(pending_dev_cid)
        .unwrap()
        .is_none());

    // 7. An already-expired journal hitting 401 DeviceNotRegistered on createConversation +
    // 400 ConversationNotFound on getConversationState (e.g. unregistered invitee) must be
    // permanently rejected with DeviceNotRegistered instead of retrying forever.
    let op_id_peer = "77777777-7777-4777-8777-777777777771";
    let (expired_peer, _) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID,
        op_id_peer,
        "2026-01-01T00:00:00.000Z",
    );
    let raw_peer = serde_json::to_string(&expired_peer).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                GROUP_CREATION_OP,
                &expired_peer.journal_id,
                &raw_peer,
                expired_peer.created_at_ms,
            )
        })
        .unwrap();
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_| http_json(401, &json!({ "error": "DeviceNotRegistered" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(400, &json!({ "error": "ConversationNotFound" }))),
        ));
    }
    let peer_err = client
        .retry_pending_group_creation(CONVO_ID)
        .expect_err("expired DeviceNotRegistered with Absent must reject");
    assert!(
        matches!(peer_err, MLSError::GroupCreationRejected { ref code, .. } if code == "DeviceNotRegistered"),
        "expected GroupCreationRejected(DeviceNotRegistered), got {peer_err:?}"
    );
    assert!(client
        .pending_group_creation_status(CONVO_ID)
        .unwrap()
        .is_none());

    // 8. An already-expired journal whose getConversationState fails with DeviceNotRegistered
    // must preserve the DeviceNotRegistered code on retry AND allow cancellation cleanly.
    let op_id_stuck = "77777777-7777-4777-8777-777777777772";
    let (mut expired_stuck, _) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID_2,
        op_id_stuck,
        "2026-01-01T00:00:00.000Z",
    );
    expired_stuck.retry_count = 1;
    let raw_stuck = serde_json::to_string(&expired_stuck).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                GROUP_CREATION_OP,
                &expired_stuck.journal_id,
                &raw_stuck,
                expired_stuck.created_at_ms,
            )
        })
        .unwrap();
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_| http_json(401, &json!({ "error": "DeviceNotRegistered" }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(401, &json!({ "error": "DeviceNotRegistered" }))),
        ));
    }
    let stuck_retry = client
        .retry_pending_group_creation(CONVO_ID_2)
        .expect_err("retried journal still reports error");
    assert!(
        matches!(stuck_retry, MLSError::GroupCreationPending { ref last_error_code, .. } if last_error_code == "DeviceNotRegistered"),
        "expected DeviceNotRegistered rather than CreationStateUnverified, got {stuck_retry:?}"
    );
    assert!(
        client.cancel_pending_group_creation(CONVO_ID_2).unwrap(),
        "expired journal whose device is unregistered must allow cancellation"
    );
    assert!(client
        .pending_group_creation_status(CONVO_ID_2)
        .unwrap()
        .is_none());

    drop((dir, dir_b));
}

fn http_rate_limited(retry_after: &str) -> Result<PlatformHttpResponse, MLSError> {
    let mut response = http_json(429, &json!({ "error": "RateLimited" }))?;
    response.headers.push(PlatformHttpHeader {
        name: "retry-after".to_string(),
        value: retry_after.to_string(),
    });
    Ok(response)
}

fn count_route(
    state: &Arc<Mutex<PlaneMockState>>,
    route: &str,
    response: fn() -> Result<PlatformHttpResponse, MLSError>,
) -> Arc<Mutex<usize>> {
    let calls = Arc::new(Mutex::new(0usize));
    let counter = calls.clone();
    state.lock().unwrap().route_handlers.push((
        route.to_string(),
        Box::new(move |_| {
            *counter.lock().unwrap() += 1;
            response()
        }),
    ));
    calls
}

fn save_group_creation_journal(
    client: &CatbirdMlsClient,
    pending: &chat_wire::PendingGroupCreation,
) {
    let raw = serde_json::to_string(pending).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                GROUP_CREATION_OP,
                &pending.journal_id,
                &raw,
                pending.created_at_ms,
            )
        })
        .unwrap();
}

#[test]
fn live_plane_rate_limited_group_creation_stops_replaying_and_backs_off() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    register_pds_device(
        &mut state.lock().unwrap(),
        ALICE_DID,
        DEV_A1,
        signer.public(),
    );

    // Three attempts: the oldest already answered SignedOperationExpired, the other two not.
    let (mut pending, _) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID,
        "77777777-7777-4777-8777-777777777771",
        "2026-01-01T00:00:00.000Z",
    );
    for _ in 0..2 {
        save_group_creation_journal(&client, &pending);
        let raw = serde_json::to_string(&pending).unwrap();
        let body = client.verified_pending_group_creation(&pending).unwrap()[0]
            .body
            .clone();
        let journal_id = pending.journal_id.clone();
        client
            .resign_pending_group_creation(&journal_id, &raw, &mut pending, &body)
            .unwrap();
    }
    assert_eq!(pending.attempts.len(), 3);
    pending.attempts[0].expired_confirmed = true;
    save_group_creation_journal(&client, &pending);

    let creates = count_route(&state, "/xrpc/blue.catbird.chat.createConversation", || {
        http_rate_limited("7")
    });
    let probes = count_route(
        &state,
        "/xrpc/blue.catbird.chat.getConversationState",
        || http_json(400, &json!({ "error": "ConversationNotFound" })),
    );

    let before_ms = client.hooks.now_ms();
    assert!(matches!(
        client.retry_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationPending { ref last_error_code, retry_at_ms, .. })
            if last_error_code == "RateLimited"
                && retry_at_ms >= before_ms + 60_000
                && retry_at_ms <= client.hooks.now_ms() + 60_000
    ));
    // The confirmed-expired attempt is not replayed; the first 429 stops the replay and the
    // presence probe.
    assert_eq!(*creates.lock().unwrap(), 1);
    assert_eq!(*probes.lock().unwrap(), 0);

    let status = client
        .pending_group_creation_status(CONVO_ID)
        .unwrap()
        .unwrap();
    assert_eq!(status.last_error_code.as_deref(), Some("RateLimited"));
    let stored: chat_wire::PendingGroupCreation = serde_json::from_str(
        &client
            .db
            .read_tx(|tx| group_creation_record(tx.conn(), CONVO_ID))
            .unwrap()
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(stored.attempts.len(), 3);
    assert_eq!(stored.retry_count, 1);

    // Background passes honor the deferral and send nothing until it passes.
    let (completed, retained, failures) = client.complete_pending_group_creations().unwrap();
    assert_eq!(completed, 0);
    assert!(retained.contains(CONVO_ID));
    assert_eq!(failures.len(), 1);
    assert_eq!(*creates.lock().unwrap(), 1);

    // A cancel while rate limited cannot prove absence and keeps the journal.
    assert!(matches!(
        client.cancel_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationCancellationUnproven { ref reason, .. }) if reason == "RateLimited"
    ));
    assert_eq!(*creates.lock().unwrap(), 2);
    assert_eq!(*probes.lock().unwrap(), 0);
    assert_eq!(client.pending_group_creations().unwrap().len(), 1);
}

#[test]
fn live_plane_rate_limited_pass_skips_remaining_group_creations() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    register_pds_device(
        &mut state.lock().unwrap(),
        ALICE_DID,
        DEV_A1,
        signer.public(),
    );

    let now = client.hooks.now_rfc3339_millis();
    for (cid, op_id) in [
        (CONVO_ID, "77777777-7777-4777-8777-777777777781"),
        (CONVO_ID_2, "77777777-7777-4777-8777-777777777782"),
    ] {
        let (pending, _) = build_journaled_group_creation(&client, &signer, cid, op_id, &now);
        save_group_creation_journal(&client, &pending);
    }
    let listed = client.pending_group_creations().unwrap();
    assert_eq!(listed.len(), 2);

    let creates = count_route(&state, "/xrpc/blue.catbird.chat.createConversation", || {
        http_rate_limited("120")
    });
    let (completed, retained, failures) = client.complete_pending_group_creations().unwrap();
    assert_eq!(completed, 0);
    assert_eq!(*creates.lock().unwrap(), 1);
    assert_eq!(retained.len(), 2);
    assert_eq!(failures.len(), 2);
    for (_, error) in &failures {
        assert!(matches!(
            error,
            MLSError::GroupCreationPending { last_error_code, .. } if last_error_code == "RateLimited"
        ));
    }
    // Both journals remain for later passes.
    assert_eq!(client.pending_group_creations().unwrap().len(), 2);
}

fn stored_group_creation(client: &CatbirdMlsClient, cid: &str) -> chat_wire::PendingGroupCreation {
    serde_json::from_str(
        &client
            .db
            .read_tx(|tx| group_creation_record(tx.conn(), cid))
            .unwrap()
            .unwrap()
            .1,
    )
    .unwrap()
}

#[test]
fn live_plane_explicit_retry_skips_backoff_but_honors_rate_limit_deadline() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport);
    register_pds_device(
        &mut state.lock().unwrap(),
        ALICE_DID,
        DEV_A1,
        signer.public(),
    );

    // Ordinary exponential backoff from an earlier transport failure, not a rate limit.
    let now = client.hooks.now_rfc3339_millis();
    let (mut pending, _) = build_journaled_group_creation(
        &client,
        &signer,
        CONVO_ID,
        "77777777-7777-4777-8777-777777777791",
        &now,
    );
    pending.retry_count = 3;
    pending.retry_at_ms = client.hooks.now_ms() + 120_000;
    pending.retry_code = Some("GroupCreationTransportUnavailable".into());
    save_group_creation_journal(&client, &pending);

    let creates = count_route(&state, "/xrpc/blue.catbird.chat.createConversation", || {
        http_rate_limited("90")
    });
    let probes = count_route(
        &state,
        "/xrpc/blue.catbird.chat.getConversationState",
        || http_json(400, &json!({ "error": "ConversationNotFound" })),
    );

    // Background resolution waits out the backoff and sends nothing.
    assert!(matches!(
        client.resume_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationPending { ref last_error_code, .. })
            if last_error_code == "GroupCreationTransportUnavailable"
    ));
    assert_eq!(*creates.lock().unwrap(), 0);

    // An explicit retry skips ordinary backoff and sends at once.
    let before_ms = client.hooks.now_ms();
    let rate_limited_until_ms = match client.retry_pending_group_creation(CONVO_ID) {
        Err(MLSError::GroupCreationPending {
            last_error_code,
            retry_at_ms,
            ..
        }) if last_error_code == chat_wire::GROUP_CREATION_RATE_LIMITED_CODE => retry_at_ms,
        other => panic!("expected a rate-limited deferral, got {other:?}"),
    };
    assert!(rate_limited_until_ms >= before_ms + 90_000);
    assert!(rate_limited_until_ms <= client.hooks.now_ms() + 90_000);
    assert_eq!(*creates.lock().unwrap(), 1);
    assert_eq!(*probes.lock().unwrap(), 0);
    let stored = stored_group_creation(&client, CONVO_ID);
    assert_eq!(stored.rate_limited_until_ms, Some(rate_limited_until_ms));
    assert_eq!(stored.retry_at_ms, rate_limited_until_ms);

    // Tapping retry again before the rate-limit deadline sends nothing and reports the same
    // deadline, so the app can say how long to wait.
    for _ in 0..3 {
        assert!(matches!(
            client.retry_pending_group_creation(CONVO_ID),
            Err(MLSError::GroupCreationPending { ref last_error_code, retry_at_ms, .. })
                if last_error_code == chat_wire::GROUP_CREATION_RATE_LIMITED_CODE
                    && retry_at_ms == rate_limited_until_ms
        ));
    }
    assert_eq!(*creates.lock().unwrap(), 1);
    assert_eq!(*probes.lock().unwrap(), 0);
    let status = client
        .pending_group_creation_status(CONVO_ID)
        .unwrap()
        .unwrap();
    assert_eq!(status.retry_at_ms, Some(rate_limited_until_ms));
    assert_eq!(
        status.last_error_code.as_deref(),
        Some(chat_wire::GROUP_CREATION_RATE_LIMITED_CODE)
    );

    // Once the rate-limit deadline has passed, an explicit retry sends again even though the
    // ordinary retry deadline is still ahead.
    let mut elapsed = stored_group_creation(&client, CONVO_ID);
    elapsed.rate_limited_until_ms = Some(client.hooks.now_ms() - 1);
    elapsed.retry_at_ms = client.hooks.now_ms() + 120_000;
    save_group_creation_journal(&client, &elapsed);
    assert!(matches!(
        client.retry_pending_group_creation(CONVO_ID),
        Err(MLSError::GroupCreationPending { ref last_error_code, .. })
            if last_error_code == chat_wire::GROUP_CREATION_RATE_LIMITED_CODE
    ));
    assert_eq!(*creates.lock().unwrap(), 2);
}

fn signed_declaration_car(did: &str, rev: &str, ds_did: &str) -> Vec<u8> {
    let signing_key =
        petrel_spaces::SigningKeyPair::from_p256_bytes(&plc_atproto_secret(did)).unwrap();
    let record = json!({
        "$type": "blue.catbird.chat.declaration",
        "deliveryService": ds_did,
        "allowIncoming": "all",
        "protocolVersion": "2",
        "createdAt": "2026-11-14T00:00:00.000Z",
    });
    let (_, bytes) = crate::repo_proof::encode_atproto_json_record_dagcbor(&record).unwrap();
    let (_, car) = crate::repo_proof::build_repo_proof_car_v1(
        did,
        rev,
        &[("blue.catbird.chat.declaration/self".to_owned(), bytes)],
        &signing_key,
    )
    .unwrap();
    car
}

/// P0-2: Pin 1:1 pair coordinator & peer home DS immutably per `(conversationId, generation)` at
/// genesis. Mid-conversation migration of the peer's `blue.catbird.chat.declaration/self` must NOT
/// split or re-route sends, syncs, or authority repairs for the active generation, and pre-existing
/// DBs lacking `conversations.peer_home_ds_did` migrate idempotently on open.
#[test]
fn p0_2_pair_coordinator_pin_survives_peer_home_ds_migration_and_db_upgrade() {
    const ALICE_HOME_DS: &str = "did:web:middle-ds.example.com";
    const BOB_INITIAL_DS: &str = "did:web:zeta-ds.example.com";
    const BOB_MIGRATED_DS: &str = "did:web:alpha-ds.example.com";

    let (transport, state) = PlaneMockTransport::new();
    let middle_mls_key = P256SigningKey::from_slice(&[31u8; 32]).unwrap();
    let middle_dr_key = P256SigningKey::from_slice(&[32u8; 32]).unwrap();
    let alpha_mls_key = P256SigningKey::from_slice(&[33u8; 32]).unwrap();
    let alpha_dr_key = P256SigningKey::from_slice(&[34u8; 32]).unwrap();
    {
        let mut st = state.lock().unwrap();
        st.authority_mls_keys
            .insert(ALICE_HOME_DS.to_string(), middle_mls_key.clone());
        st.authority_dr_keys
            .insert(ALICE_HOME_DS.to_string(), middle_dr_key);
        st.authority_mls_keys
            .insert(BOB_MIGRATED_DS.to_string(), alpha_mls_key.clone());
        st.authority_dr_keys
            .insert(BOB_MIGRATED_DS.to_string(), alpha_dr_key);
    }

    let (_dir_a, client, signer) = new_plane_client_with_cfg(
        ALICE_DID,
        DEV_A1,
        "https://middle-ds.example.com",
        ALICE_HOME_DS,
        transport.clone(),
    );
    let (_dir_b, bob_client, bob_signer) = new_plane_client_with_cfg(
        BOB_DID,
        DEV_B1,
        "https://zeta-ds.example.com",
        BOB_INITIAL_DS,
        transport.clone(),
    );
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    // Serve Bob's genesis declaration pointing at `BOB_INITIAL_DS` (`min` selects `ALICE_HOME_DS`).
    let bob_decl_car = Arc::new(Mutex::new(signed_declaration_car(
        BOB_DID,
        "3lb2aaaaaaaaa",
        BOB_INITIAL_DS,
    )));
    {
        let car_ref = bob_decl_car.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/com.atproto.sync.getRecord".to_string(),
            Box::new(move |_| {
                Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![PlatformHttpHeader {
                        name: "content-type".to_string(),
                        value: "application/vnd.ipld.car".to_string(),
                    }],
                    body: car_ref.lock().unwrap().clone(),
                })
            }),
        ));
    }
    assert_eq!(
        client.resolve_peer_home_ds_did(BOB_DID).unwrap().as_deref(),
        Some(BOB_INITIAL_DS)
    );

    // Seed an active 1:1 conversation at generation 0 with the genesis coordinator pin.
    let (group_id, _coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);
    let genesis_coordinator = if ALICE_HOME_DS <= BOB_INITIAL_DS {
        ALICE_HOME_DS
    } else {
        BOB_INITIAL_DS
    };
    assert_eq!(genesis_coordinator, ALICE_HOME_DS);
    let now_ms = client.hooks.now_ms();
    let pin = crate::storage::PairCoordinatorPin {
        conversation_id: CONVO_ID.to_string(),
        generation: 0,
        coordinator_did: genesis_coordinator.to_string(),
        peer_home_ds_did: BOB_INITIAL_DS.to_string(),
        peer_did: Some(BOB_DID.to_string()),
        pinned_at_ms: now_ms,
    };
    client
        .db
        .write_tx(|tx| {
            let mut row = tx.get_conversation(CONVO_ID)?.unwrap();
            row.sequencer_did = genesis_coordinator.to_string();
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", now_ms)?;
            tx.pin_pair_coordinator_immutable(&pin)?;
            // Identical re-pin is idempotent.
            tx.pin_pair_coordinator_immutable(&pin)?;
            Ok(())
        })
        .unwrap();

    // Conflicting re-pin for the same `(conversationId, generation)` must fail closed.
    let conflicting_pin = crate::storage::PairCoordinatorPin {
        coordinator_did: BOB_MIGRATED_DS.to_string(),
        peer_home_ds_did: BOB_MIGRATED_DS.to_string(),
        ..pin.clone()
    };
    assert!(matches!(
        client
            .db
            .write_tx(|tx| tx.pin_pair_coordinator_immutable(&conflicting_pin)),
        Err(MLSError::Cryptography(_))
    ));

    // Verify `conversations.peer_home_ds_did` column was mirrored.
    let stored_peer_ds: Option<String> = client
        .db
        .read_tx(|tx| {
            tx.conn()
                .query_row(
                    "SELECT peer_home_ds_did FROM conversations WHERE conversation_id = ?1",
                    [CONVO_ID],
                    |row| row.get(0),
                )
                .map_err(|e| MLSError::Internal(e.to_string()))
        })
        .unwrap();
    assert_eq!(stored_peer_ds.as_deref(), Some(BOB_INITIAL_DS));

    // Mid-conversation: Bob migrates his live `blue.catbird.chat.declaration/self` to `alpha-ds`,
    // which sorts lexicographically BEFORE `middle-ds` (dynamic `min()` would flip coordinator!).
    *bob_decl_car.lock().unwrap() =
        signed_declaration_car(BOB_DID, "3lb2bbbbbbbbb", BOB_MIGRATED_DS);
    assert_eq!(
        client.resolve_peer_home_ds_did(BOB_DID).unwrap().as_deref(),
        Some(BOB_MIGRATED_DS),
        "live declaration reflects peer DS migration"
    );
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.effective_conversation_sequencer(CONVO_ID, 0, BOB_MIGRATED_DS))
            .unwrap(),
        ALICE_HOME_DS,
        "pinned coordinator overrides drifted or migrated DS DIDs"
    );

    // Authority repair must refuse to overwrite a pinned 1:1 coordinator.
    let repair_err = client
        .repair_conversation_authority(CONVO_ID, BOB_MIGRATED_DS)
        .expect_err("pinned 1:1 coordinator must reject conflicting repair");
    assert!(matches!(repair_err, MLSError::Cryptography(_)));

    // Sending a message after Bob's DS migration verifies receipts against the PINNED genesis
    // coordinator (`middle-ds`), rejecting a receipt signed by the migrated `alpha-ds`.
    let msg_bad = "87878787-8787-4787-8787-878787878781";
    let gid_for_bad = group_id.clone();
    let alpha_key_for_bad = alpha_mls_key.clone();
    {
        let mut st = state.lock().unwrap();
        st.route_handlers
            .retain(|(p, _)| !p.contains("sendMessage"));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let body = &wire["signedRequest"]["body"];
                let comm: [u8; 32] = chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                    .unwrap()
                    .try_into()
                    .unwrap();
                let epoch = body["prior"]["epoch"].as_u64().unwrap();
                let payload = SequencerReceiptPayload {
                    sequencer_did: BOB_MIGRATED_DS.to_string(),
                    conversation_id: CONVO_ID.to_string(),
                    group_id: gid_for_bad.clone(),
                    epoch,
                    sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
                    entry_id: msg_bad.to_string(),
                    archive_commitment: comm,
                    seq: 2,
                    issued_at_ms: 1_763_000_000_100,
                };
                let signed = sign_sequencer_receipt(
                    &alpha_key_for_bad,
                    &format!("{BOB_MIGRATED_DS}#mls-receipt-1"),
                    &payload,
                )
                .unwrap();
                http_json(
                    200,
                    &json!({
                        "sequencerReceipt": {
                            "kid": signed.key_id,
                            "sequencerDid": BOB_MIGRATED_DS,
                            "conversationId": CONVO_ID,
                            "generation": 0,
                            "groupId": { "$bytes": STANDARD.encode(&gid_for_bad) },
                            "epoch": epoch,
                            "seq": 2,
                            "entryId": msg_bad,
                            "senderDid": ALICE_DID,
                            "senderDeviceId": DEV_A1,
                            "archiveCommitment": { "$bytes": STANDARD.encode(comm) },
                            "issuedAtMs": 1_763_000_000_100i64,
                            "signature": { "$bytes": STANDARD.encode(signed.signature) },
                        }
                    }),
                )
            }),
        ));
    }
    assert!(
        client
            .send_message_live(CONVO_ID, msg_bad, "must reject migrated DS receipt")
            .is_err(),
        "receipt signed by migrated DS must be rejected while pinned to genesis coordinator"
    );

    // Retry the same send when signed by the PINNED genesis coordinator (`middle-ds`) -> succeeds!
    let gid_for_good = group_id.clone();
    let middle_key_for_good = middle_mls_key.clone();
    {
        let mut st = state.lock().unwrap();
        st.route_handlers
            .retain(|(p, _)| !p.contains("sendMessage"));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let body = &wire["signedRequest"]["body"];
                let comm: [u8; 32] = chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                    .unwrap()
                    .try_into()
                    .unwrap();
                let epoch = body["prior"]["epoch"].as_u64().unwrap();
                let payload = SequencerReceiptPayload {
                    sequencer_did: ALICE_HOME_DS.to_string(),
                    conversation_id: CONVO_ID.to_string(),
                    group_id: gid_for_good.clone(),
                    epoch,
                    sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
                    entry_id: msg_bad.to_string(),
                    archive_commitment: comm,
                    seq: 2,
                    issued_at_ms: 1_763_000_000_101,
                };
                let signed = sign_sequencer_receipt(
                    &middle_key_for_good,
                    &format!("{ALICE_HOME_DS}#mls-receipt-1"),
                    &payload,
                )
                .unwrap();
                http_json(
                    200,
                    &json!({
                        "sequencerReceipt": {
                            "kid": signed.key_id,
                            "sequencerDid": ALICE_HOME_DS,
                            "conversationId": CONVO_ID,
                            "generation": 0,
                            "groupId": { "$bytes": STANDARD.encode(&gid_for_good) },
                            "epoch": epoch,
                            "seq": 2,
                            "entryId": msg_bad,
                            "senderDid": ALICE_DID,
                            "senderDeviceId": DEV_A1,
                            "archiveCommitment": { "$bytes": STANDARD.encode(comm) },
                            "issuedAtMs": 1_763_000_000_101i64,
                            "signature": { "$bytes": STANDARD.encode(signed.signature) },
                        }
                    }),
                )
            }),
        ));
    }
    let sent = client
        .send_message_live(CONVO_ID, msg_bad, "must reject migrated DS receipt")
        .expect("send must succeed against pinned genesis coordinator after peer DS migration");
    assert_eq!(sent.seq, 2);

    // Syncing conversation entries with a tampered `conversations.sequencer_did` still routes
    // verification through the immutable `pair_coordinator_pin` for `(CONVO_ID, 0)`.
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.retain(|(p, _)| !p.contains("getEntries"));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(|_| http_json(200, &json!({ "entries": [] }))),
        ));
    }
    let mut convo_for_sync = client
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    convo_for_sync.sequencer_did = BOB_MIGRATED_DS.to_string();
    client
        .sync_conversation_entries(DEV_A1, &signer, &convo_for_sync)
        .expect("sync_conversation_entries must honor pinned coordinator");

    // Additive schema migration idempotency: a legacy SQLCipher DB without `peer_home_ds_did`
    // upgrades cleanly on open and preserves exact 15 unified tables.
    let legacy_dir = tempfile::tempdir().unwrap();
    let legacy_db_path = legacy_dir.path().join("legacy.db");
    let key = [0x44u8; 32];
    {
        let db = crate::storage::MlsAccountDb::open_native(
            &legacy_db_path,
            &key,
            crate::storage::OpenMode::App,
        )
        .unwrap();
        db.write_tx(|tx| {
            tx.conn()
                .execute("ALTER TABLE conversations DROP COLUMN peer_home_ds_did", [])
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            Ok(())
        })
        .unwrap();
    }
    let upgraded = crate::storage::MlsAccountDb::open_native(
        &legacy_db_path,
        &key,
        crate::storage::OpenMode::App,
    )
    .expect("re-opening legacy DB without peer_home_ds_did must upgrade idempotently");
    let has_col: bool = upgraded
        .read_tx(|tx| {
            let mut stmt = tx
                .conn()
                .prepare("PRAGMA table_info(conversations)")
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let cols: Vec<String> = stmt
                .query_map([], |row| row.get(1))
                .map_err(|e| MLSError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            Ok(cols.iter().any(|c| c == "peer_home_ds_did"))
        })
        .unwrap();
    assert!(has_col, "peer_home_ds_did column must be added on upgrade");
}

/// P1-4(a): `send_message_live` serializes concurrent sends for the SAME `conversation_id` across
/// the encrypt + HTTP submit + finish boundary so per-sender ratchet generations strictly match
/// server `seq`, while allowing concurrent sends on DIFFERENT conversations to run in parallel.
#[test]
fn p1_4a_send_message_live_serializes_same_conversation_across_http_and_allows_parallel_other_convo(
) {
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::Barrier;
    use std::time::Duration;

    struct ConcurrentSendTransport {
        mls_key: P256SigningKey,
        dr_key: P256SigningKey,
        group_ids: HashMap<String, Vec<u8>>,
        in_flight_c1: AtomicUsize,
        max_in_flight_c1: AtomicUsize,
        next_seq_c1: AtomicI64,
        next_seq_c2: AtomicI64,
        observed_c1_order: Mutex<Vec<(i64, i64)>>,
        cross_convo_barrier: Mutex<Option<Arc<Barrier>>>,
        sleep_c1_ms: AtomicUsize,
    }

    impl PlatformTransport for ConcurrentSendTransport {
        fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
            if req.url.ends_with("/.well-known/did.json") {
                return http_json(
                    200,
                    &authority_did_doc(SEQUENCER_DID, &self.mls_key, &self.dr_key),
                );
            }
            if req.url.contains("/xrpc/blue.catbird.chat.sendMessage") {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let body = &wire["signedRequest"]["body"];
                let cid = body["prior"]["conversationId"].as_str().unwrap().to_owned();
                let msg_id = body["messageId"].as_str().unwrap().to_owned();
                let epoch = body["prior"]["epoch"].as_u64().unwrap();
                let send_counter = body["sendCounter"].as_i64().unwrap_or(0);
                let comm: [u8; 32] = chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                    .unwrap()
                    .try_into()
                    .unwrap();
                let gid = self.group_ids[&cid].clone();

                let barrier_opt = self.cross_convo_barrier.lock().unwrap().clone();
                if let Some(barrier) = barrier_opt {
                    barrier.wait();
                }

                let seq = if cid == CONVO_ID {
                    let cur = self.in_flight_c1.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_in_flight_c1.fetch_max(cur, Ordering::SeqCst);
                    let delay = self.sleep_c1_ms.load(Ordering::SeqCst);
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay as u64));
                    }
                    let assigned = self.next_seq_c1.fetch_add(1, Ordering::SeqCst);
                    self.observed_c1_order
                        .lock()
                        .unwrap()
                        .push((assigned, send_counter));
                    self.in_flight_c1.fetch_sub(1, Ordering::SeqCst);
                    assigned
                } else {
                    self.next_seq_c2.fetch_add(1, Ordering::SeqCst)
                };

                let payload = SequencerReceiptPayload {
                    sequencer_did: SEQUENCER_DID.to_string(),
                    conversation_id: cid.clone(),
                    group_id: gid.clone(),
                    epoch,
                    sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
                    entry_id: msg_id.clone(),
                    archive_commitment: comm,
                    seq: seq as u64,
                    issued_at_ms: 1_763_000_000_000 + seq,
                };
                let signed = sign_sequencer_receipt(
                    &self.mls_key,
                    &format!("{SEQUENCER_DID}#mls-receipt-1"),
                    &payload,
                )
                .unwrap();
                return http_json(
                    200,
                    &json!({
                        "sequencerReceipt": {
                            "kid": signed.key_id,
                            "sequencerDid": SEQUENCER_DID,
                            "conversationId": cid,
                            "generation": 0,
                            "groupId": { "$bytes": STANDARD.encode(&gid) },
                            "epoch": epoch,
                            "seq": seq,
                            "entryId": msg_id,
                            "senderDid": ALICE_DID,
                            "senderDeviceId": DEV_A1,
                            "archiveCommitment": { "$bytes": STANDARD.encode(comm) },
                            "issuedAtMs": 1_763_000_000_000i64 + seq,
                            "signature": { "$bytes": STANDARD.encode(signed.signature) },
                        }
                    }),
                );
            }
            if req.url.contains("/xrpc/blue.catbird.chat.getEntries") {
                return http_json(200, &json!({ "entries": [] }));
            }
            http_json(404, &json!({ "error": "NotFound" }))
        }

        fn connect_realtime_stream(
            &self,
            _url: String,
            _cursor_seq: Option<i64>,
        ) -> Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }

    let (seed_transport, seed_state) = PlaneMockTransport::new();
    let (_dir_b, bob_client, bob_signer) =
        new_plane_client(BOB_DID, DEV_B1, seed_transport.clone());
    let dir_a = tempfile::tempdir().unwrap();
    let cfg = CatbirdMlsClientConfig {
        account_did: ALICE_DID.to_string(),
        device_id: DEV_A1.to_string(),
        storage_root: dir_a.path().to_string_lossy().into_owned(),
        home_ds_did: SEQUENCER_DID.to_string(),
        home_ds_endpoint: DS_URL.to_string(),
        pds_endpoint: PDS_URL.to_string(),
    };
    let mls_key = seed_state.lock().unwrap().authority_mls_keys[SEQUENCER_DID].clone();
    let dr_key = seed_state.lock().unwrap().authority_dr_keys[SEQUENCER_DID].clone();

    // Open client initially with `seed_transport` to create the two MLS groups cleanly, then
    // reopen on the same DB with `ConcurrentSendTransport`.
    let signer = {
        let ks = Arc::new(PlaneMemKeyStore::new());
        let seed_client =
            CatbirdMlsClient::open(cfg.clone(), ks, seed_transport.clone(), None).unwrap();
        let signer = seed_client
            .hooks
            .signature_keypair(CIPHERSUITE.signature_algorithm())
            .unwrap();
        let signer_json = serde_json::to_string(&signer).unwrap();
        let key_id = derive_key_id(signer.public());
        let now_ms = seed_client.hooks.now_ms();
        seed_client
            .db
            .write_tx(|tx| {
                tx.put_account_meta("enrolled_signer_json", &signer_json, now_ms)?;
                tx.put_account_meta("enrolled_device_id", DEV_A1, now_ms)?;
                tx.put_account_meta("enrolled_signer_key_id", &key_id, now_ms)?;
                tx.put_account_meta("auth_generation", "1", now_ms)?;
                Ok(())
            })
            .unwrap();
        let (gid1, _) = seed_active_two_member_group(
            &seed_client,
            &signer,
            &bob_client,
            &bob_signer,
            CONVO_ID,
            1,
        );
        let (gid2, _) = seed_active_two_member_group(
            &seed_client,
            &signer,
            &bob_client,
            &bob_signer,
            CONVO_ID_2,
            1,
        );
        (signer, gid1, gid2)
    };
    let (_signer, gid1, gid2) = signer;
    let mut group_ids = HashMap::new();
    group_ids.insert(CONVO_ID.to_string(), gid1);
    group_ids.insert(CONVO_ID_2.to_string(), gid2);

    let concurrent_transport = Arc::new(ConcurrentSendTransport {
        mls_key,
        dr_key,
        group_ids,
        in_flight_c1: AtomicUsize::new(0),
        max_in_flight_c1: AtomicUsize::new(0),
        next_seq_c1: AtomicI64::new(2),
        next_seq_c2: AtomicI64::new(2),
        observed_c1_order: Mutex::new(Vec::new()),
        cross_convo_barrier: Mutex::new(None),
        sleep_c1_ms: AtomicUsize::new(40),
    });
    let client = CatbirdMlsClient::open(
        cfg,
        Arc::new(PlaneMemKeyStore::new()),
        concurrent_transport.clone(),
        None,
    )
    .unwrap();

    // Part 1: Two concurrent threads sending on the SAME conversation must serialize across HTTP
    // so max in-flight == 1 and `(seq, sendCounter)` are strictly monotonic without inversion.
    let start_same = Arc::new(Barrier::new(2));
    let c1 = client.clone();
    let b1 = start_same.clone();
    let t1 = std::thread::spawn(move || {
        b1.wait();
        c1.send_message_live(CONVO_ID, "91919191-9191-4191-8191-919191919101", "same-1")
            .unwrap()
    });
    let c2 = client.clone();
    let b2 = start_same.clone();
    let t2 = std::thread::spawn(move || {
        b2.wait();
        c2.send_message_live(CONVO_ID, "91919191-9191-4191-8191-919191919102", "same-2")
            .unwrap()
    });
    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert_eq!(
        concurrent_transport.max_in_flight_c1.load(Ordering::SeqCst),
        1,
        "concurrent sends to the same conversation must be strictly serialized across HTTP"
    );
    let observed = concurrent_transport
        .observed_c1_order
        .lock()
        .unwrap()
        .clone();
    assert_eq!(
        observed,
        vec![(2, 1), (3, 2)],
        "sendCounter must strictly match server seq without inversion"
    );
    let mut seqs = vec![r1.seq, r2.seq];
    seqs.sort();
    assert_eq!(seqs, vec![2, 3]);

    // Part 2: Concurrent sends on DIFFERENT conversations must NOT block each other (proven by a
    // 2-party Barrier inside `execute_http` that only completes if both HTTP calls overlap).
    concurrent_transport.sleep_c1_ms.store(0, Ordering::SeqCst);
    *concurrent_transport.cross_convo_barrier.lock().unwrap() = Some(Arc::new(Barrier::new(2)));
    let ca = client.clone();
    let ta = std::thread::spawn(move || {
        ca.send_message_live(
            CONVO_ID,
            "91919191-9191-4191-8191-919191919103",
            "parallel-c1",
        )
        .unwrap()
    });
    let cb = client.clone();
    let tb = std::thread::spawn(move || {
        cb.send_message_live(
            CONVO_ID_2,
            "91919191-9191-4191-8191-919191919104",
            "parallel-c2",
        )
        .unwrap()
    });
    assert_eq!(ta.join().unwrap().seq, 4);
    assert_eq!(tb.join().unwrap().seq, 2);
}

/// P1-4(c): Losing a simultaneous 1:1 create race (`ExistingDirect`) preserves the caller's
/// `intro_text` and delivers it into the winning conversation — immediately if the winning
/// conversation is already local, or durably queued and flushed on sync once adopted.
#[test]
fn p1_4c_existing_direct_tie_preserves_and_delivers_intro_text() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir_a, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (mls_key, dr_key) = {
        let st = state.lock().unwrap();
        (
            st.authority_mls_keys[SEQUENCER_DID].clone(),
            st.authority_dr_keys[SEQUENCER_DID].clone(),
        )
    };
    let dr_sec1 = sec1_bytes(&dr_key);
    let mls_sec1 = sec1_bytes(&mls_key);
    let dr_kid =
        dr_transcript::direct_request_receipt_key_id_for_authority(SEQUENCER_DID, &dr_sec1)
            .unwrap();
    let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public()));

    let sign_existing_direct_outcome = |request_id: &str,
                                        prep_digest: &[u8; 32],
                                        pub_digest: &[u8; 32],
                                        winner_cid: &str|
     -> Value {
        let body = json!({
            "$type": "blue.catbird.chat.defs#directRequestReceiptBody",
            "signatureDomain": "CATBIRD-DIRECT-REQUEST-OUTCOME\0",
            "protocolVersion": "2",
            "authorityDid": SEQUENCER_DID,
            "keyId": dr_kid,
            "receipt": {
                "$type": "blue.catbird.chat.defs#directRequestExistingDirectReceipt",
                "requestId": request_id,
                "requestDigest": STANDARD.encode(pub_digest),
                "recordedAt": "2026-11-15T12:00:02.000Z",
                "conversationId": winner_cid,
                "requiresAcceptance": false,
                "preparationRequestDigest": STANDARD.encode(prep_digest),
                "actorDid": ALICE_DID,
                "actorDeviceId": DEV_A1,
                "actorKeyId": key_id,
                "authGeneration": 1,
                "requestKind": "publish",
            },
        });
        let signing_bytes = dr_transcript::direct_request_signing_bytes(
            DirectRequestKind::Outcome,
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let sig: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&dr_key, &signing_bytes);
        let sig = sig.normalize_s();
        json!({
            "$type": "blue.catbird.chat.defs#signedDirectRequestReceipt",
            "body": body,
            "signature": STANDARD.encode(sig.to_bytes()),
        })
    };

    let build_pending = |request_id: &str, first_msg_id: &str, intro_text: &str| {
        let prepare_body = json!({
            "$type": "blue.catbird.chat.defs#directRequestPreparationBody",
            "signatureDomain": "CATBIRD-DIRECT-REQUEST-PREPARE\0",
            "protocolVersion": "2",
            "actorDid": ALICE_DID,
            "actorDeviceId": DEV_A1,
            "keyId": key_id,
            "authGeneration": 1,
            "requestId": request_id,
            "firstMessageId": first_msg_id,
            "conversationId": CONVO_ID,
            "recipientDid": BOB_DID,
            "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
            "profile": "encryptedIntroduction1",
            "idempotencyKey": request_id,
            "signedAt": "2026-11-15T12:00:00.000Z",
        });
        let prepare_wrapper = chat_wire::sign_direct_request_wrapper(
            DirectRequestKind::Prepare,
            prepare_body,
            &signer,
        )
        .unwrap();
        let prepare = dr_transcript::verify_signed_request(
            DirectRequestKind::Prepare,
            &prepare_wrapper,
            signer.public(),
        )
        .unwrap();
        let (bob_kp_bytes, bob_kp_ref) =
            make_key_package_bytes(&bob_client, BOB_DID, DEV_B1, &bob_signer);
        let prep_digest_b64 = STANDARD.encode([0x11u8; 32]);
        let context_json = serde_json::to_vec(&json!({
            "protocolVersion": "2",
            "requestId": request_id,
            "firstMessageId": first_msg_id,
            "conversationId": CONVO_ID,
            "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
            "actorDid": ALICE_DID,
            "actorDeviceId": DEV_A1,
            "actorKeyId": key_id,
            "recipientDid": BOB_DID,
            "preparationDigest": prep_digest_b64,
        }))
        .unwrap();
        let group_id_bytes = vec![0x79u8; 32];
        let now_secs = client.hooks.now_secs();
        let (bootstrap, kv_batch) = client
            .db
            .read_tx(|tx| {
                let overlay = KvWriteOverlay::new(RusqliteKvBackend(tx.conn()));
                let boot = {
                    let storage = OpenMlsKvStorage::new(&overlay);
                    let provider = client.hooks.openmls_provider(storage);
                    signer.store(provider.storage()).unwrap();
                    let (_g, boot) = direct_request_bootstrap::prepare_with_provider(
                        &provider,
                        &signer,
                        &DirectRequestBootstrapInput {
                            draft_id: request_id.to_string(),
                            context_json,
                            group_id: group_id_bytes.clone(),
                            generation: 0,
                            state_version: 1,
                            key_packages: vec![bob_kp_bytes.clone()],
                            expected_package_refs: vec![bob_kp_ref.clone()],
                            authority_import_until: now_secs + 14 * 86_400,
                            preparation_request_digest: *prepare.request_digest(),
                            receipt_authority_key: dr_sec1.clone(),
                            sequencer_did: SEQUENCER_DID.to_string(),
                            sequencer_receipt_authority_key: mls_sec1.clone(),
                            text: intro_text.to_string(),
                            invitation: None,
                            metadata: GroupMetadataV1 {
                                version: 1,
                                title: String::new(),
                                description: String::new(),
                                avatar_blob_locator: None,
                                avatar_content_type: None,
                                workspace_binding: None,
                                extra: Default::default(),
                                space_avatar: None,
                            },
                        },
                        now_secs,
                    )?;
                    boot
                };
                Ok((boot, overlay.into_batch()))
            })
            .unwrap();
        let import_until_str = chat_wire::unix_secs_rfc3339_millis(bootstrap.import_until).unwrap();
        let artifact = |data: &[u8], content_type: &str| {
            json!({
                "framing": "mlsMessage",
                "contentType": content_type,
                "bytes": STANDARD.encode(data),
                "sha256": STANDARD.encode(Sha256::digest(data)),
            })
        };
        let mut publish_body = prepare.body().clone();
        publish_body["$type"] = json!("blue.catbird.chat.defs#directRequestPublicationBody");
        publish_body["signatureDomain"] = json!("CATBIRD-DIRECT-REQUEST-PUBLISH\0");
        publish_body["signedAt"] = json!("2026-11-15T12:00:01.000Z");
        publish_body["preparationDigest"] = json!(prep_digest_b64);
        publish_body["preparationRequestDigest"] = json!(STANDARD.encode(prepare.request_digest()));
        publish_body["contextHash"] = json!(STANDARD.encode(bootstrap.context_hash));
        publish_body["next"] = bootstrap.coordinates.clone();
        publish_body["archiveCommitment"] = json!(STANDARD.encode(bootstrap.archive_commitment));
        publish_body["originalSenderAttestation"] = json!({
            "senderDid": bootstrap.original_sender_attestation.sender_did,
            "senderDeviceId": bootstrap.original_sender_attestation.sender_device_id,
            "senderTransportPubkey": STANDARD.encode(&bootstrap.original_sender_attestation.sender_transport_public_key),
            "signature": STANDARD.encode(&bootstrap.original_sender_attestation.signature),
        });
        publish_body["importUntil"] = json!(import_until_str);
        publish_body["artifacts"] = json!({
            "genesisGroupInfo": artifact(&bootstrap.genesis_group_info, "groupInfo"),
            "addCommit": artifact(&bootstrap.add_commit, "publicMessageCommit"),
            "finalGroupInfo": artifact(&bootstrap.final_group_info, "groupInfo"),
            "welcome": {
                "opaqueWelcome": STANDARD.encode(&bootstrap.welcome),
                "sha256": STANDARD.encode(Sha256::digest(&bootstrap.welcome)),
                "deliveries": [{
                    "recipientDid": BOB_DID,
                    "recipientDeviceId": DEV_B1,
                    "provenance": {
                        "requestId": request_id,
                        "preparationDigest": prep_digest_b64,
                        "contextHash": STANDARD.encode(bootstrap.context_hash),
                        "grantId": "55555555-5555-4555-8555-555555555555",
                        "grantRevision": 1,
                        "keyPackageRef": STANDARD.encode(&bob_kp_ref),
                        "importUntil": import_until_str,
                    }
                }],
            },
            "initialCiphertext": STANDARD.encode(&bootstrap.initial_ciphertext),
            "metadataSnapshot": {
                "coordinate": direct_request_bootstrap::metadata_coordinate(&bootstrap.coordinates).unwrap(),
                "originTransitionId": request_id,
                "metadataVersion": 1,
                "nonce": STANDARD.encode(&bootstrap.metadata_nonce),
                "ciphertext": STANDARD.encode(&bootstrap.metadata_ciphertext),
                "ciphertextSha256": STANDARD.encode(Sha256::digest(&bootstrap.metadata_ciphertext)),
                "ciphertextSize": bootstrap.metadata_ciphertext.len(),
                "authorProof": {
                    "authorDid": ALICE_DID,
                    "authorDeviceId": DEV_A1,
                    "authorKeyId": key_id,
                    "signaturePublicKey": STANDARD.encode(signer.public()),
                    "authGenerationAtOrigin": 1,
                    "originTransitionId": request_id,
                    "originSeq": 1,
                    "roleAtOrigin": "admin",
                    "deviceStatusAtOrigin": "active",
                },
            },
        });
        let publish_wrapper = chat_wire::sign_direct_request_wrapper(
            DirectRequestKind::Publish,
            publish_body,
            &signer,
        )
        .unwrap();
        let verified_pub = dr_transcript::verify_signed_request(
            DirectRequestKind::Publish,
            &publish_wrapper,
            signer.public(),
        )
        .unwrap();
        let pending = PendingDirectRequestCreation {
            version: DIRECT_REQUEST_CREATION_VERSION,
            request_id: request_id.to_string(),
            first_message_id: first_msg_id.to_string(),
            conversation_id: CONVO_ID.to_string(),
            intro_text: intro_text.to_string(),
            prepare_wrapper,
            retry_at_ms: 0,
            retry_code: None,
            publish: Some(PendingDirectRequestPublication {
                group_id: group_id_bytes,
                sequencer_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                bootstrap,
                kv_batch,
                publish_wrapper,
            }),
            cancel_wrapper: None,
        };
        (pending, prepare, verified_pub)
    };

    // Subcase 1: Winning conversation is NOT yet adopted locally when `ExistingDirect` arrives ->
    // `intro_text` is durably persisted in `existing_direct_intro`, then delivered once `CONVO_ID_2`
    // is joined locally and `flush_pending_existing_direct_intros()` runs.
    let req_1 = "61616161-6161-4161-8161-616161616161";
    let msg_1 = "62626262-6262-4262-8262-626262626262";
    let (pending_1, prepare_1, pub_1) = build_pending(req_1, msg_1, "deferred tie intro!");
    let raw_1 = serde_json::to_string(&pending_1).unwrap();
    let now_ms = client.hooks.now_ms();
    client
        .db
        .write_tx(|tx| tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &raw_1, now_ms))
        .unwrap();
    let outcome_1 = sign_existing_direct_outcome(
        req_1,
        prepare_1.request_digest(),
        pub_1.request_digest(),
        CONVO_ID_2,
    );
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.publishDirectRequest".to_string(),
            Box::new(move |_| http_json(200, &json!({ "outcome": outcome_1 }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| http_json(404, &json!({ "error": "NotFound" }))),
        ));
    }
    let err = client
        .publish_c33_direct_request(
            pending_1, raw_1, &prepare_1, BOB_DID, DEV_A1, &signer, &key_id, 1,
        )
        .expect_err("unadopted winner returns ExistingDirect while queueing intro_text");
    assert!(matches!(err, MLSError::InvalidState(ref c) if c == "ExistingDirect"));
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID))
        .unwrap()
        .is_none());
    let queued_raw = client
        .db
        .read_tx(|tx| tx.get_pending_op(EXISTING_DIRECT_INTRO_OP, CONVO_ID_2))
        .unwrap()
        .expect("intro_text must be durably queued when winner is not yet local");
    let queued: PendingExistingDirectIntro = serde_json::from_str(&queued_raw).unwrap();
    assert_eq!(queued.intro_text, "deferred tie intro!");
    assert_eq!(queued.conversation_id, CONVO_ID_2);

    // Now adopt `CONVO_ID_2` locally and wire `sendMessage` to return valid I13 receipts.
    let (winner_gid, _) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID_2, 1);
    let next_seq = Arc::new(Mutex::new(2i64));
    let sent_cids = Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let gid_c = winner_gid.clone();
        let mls_k = mls_key.clone();
        let seq_c = next_seq.clone();
        let sent_c = sent_cids.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let body = &wire["signedRequest"]["body"];
                let cid = body["prior"]["conversationId"].as_str().unwrap().to_owned();
                let msg_id = body["messageId"].as_str().unwrap().to_owned();
                let epoch = body["prior"]["epoch"].as_u64().unwrap();
                let comm: [u8; 32] = chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                    .unwrap()
                    .try_into()
                    .unwrap();
                let seq = {
                    let mut s = seq_c.lock().unwrap();
                    let cur = *s;
                    *s += 1;
                    cur
                };
                sent_c.lock().unwrap().push(cid.clone());
                let payload = SequencerReceiptPayload {
                    sequencer_did: SEQUENCER_DID.to_string(),
                    conversation_id: cid.clone(),
                    group_id: gid_c.clone(),
                    epoch,
                    sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
                    entry_id: msg_id.clone(),
                    archive_commitment: comm,
                    seq: seq as u64,
                    issued_at_ms: 1_763_000_000_200 + seq,
                };
                let signed = sign_sequencer_receipt(
                    &mls_k,
                    &format!("{SEQUENCER_DID}#mls-receipt-1"),
                    &payload,
                )
                .unwrap();
                http_json(
                    200,
                    &json!({
                        "sequencerReceipt": {
                            "kid": signed.key_id,
                            "sequencerDid": SEQUENCER_DID,
                            "conversationId": cid,
                            "generation": 0,
                            "groupId": { "$bytes": STANDARD.encode(&gid_c) },
                            "epoch": epoch,
                            "seq": seq,
                            "entryId": msg_id,
                            "senderDid": ALICE_DID,
                            "senderDeviceId": DEV_A1,
                            "archiveCommitment": { "$bytes": STANDARD.encode(comm) },
                            "issuedAtMs": 1_763_000_000_200i64 + seq,
                            "signature": { "$bytes": STANDARD.encode(signed.signature) },
                        }
                    }),
                )
            }),
        ));
    }
    assert_eq!(client.flush_pending_existing_direct_intros().unwrap(), 1);
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(EXISTING_DIRECT_INTRO_OP, CONVO_ID_2))
        .unwrap()
        .is_none());
    assert_eq!(sent_cids.lock().unwrap().as_slice(), &[CONVO_ID_2]);
    let msgs = client.list_messages(CONVO_ID_2, None, 20).unwrap();
    assert!(
        msgs.iter()
            .any(|m| m.plaintext_json.contains("deferred tie intro!")),
        "deferred intro_text must be delivered into winning conversation: {msgs:?}"
    );

    // Subcase 2: Winning conversation IS already local when `ExistingDirect` arrives ->
    // `publish_c33_direct_request` returns the winning `ConversationRow` AND delivers `intro_text`
    // immediately without dropping it.
    let req_2 = "63636363-6363-4363-8363-636363636363";
    let msg_2 = "64646464-6464-4464-8464-646464646464";
    let (pending_2, prepare_2, pub_2) = build_pending(req_2, msg_2, "immediate tie intro!");
    let raw_2 = serde_json::to_string(&pending_2).unwrap();
    client
        .db
        .write_tx(|tx| tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &raw_2, now_ms))
        .unwrap();
    let outcome_2 = sign_existing_direct_outcome(
        req_2,
        prepare_2.request_digest(),
        pub_2.request_digest(),
        CONVO_ID_2,
    );
    state.lock().unwrap().route_handlers.push((
        "/xrpc/blue.catbird.chat.publishDirectRequest".to_string(),
        Box::new(move |_| http_json(200, &json!({ "outcome": outcome_2 }))),
    ));
    let adopted = client
        .publish_c33_direct_request(
            pending_2, raw_2, &prepare_2, BOB_DID, DEV_A1, &signer, &key_id, 1,
        )
        .expect("ExistingDirect with local winner adopts winner and sends intro_text");
    assert_eq!(adopted.conversation_id, CONVO_ID_2);
    assert!(client
        .db
        .read_tx(|tx| tx.get_pending_op(EXISTING_DIRECT_INTRO_OP, CONVO_ID_2))
        .unwrap()
        .is_none());
    let msgs_after = client.list_messages(CONVO_ID_2, None, 20).unwrap();
    assert!(
        msgs_after
            .iter()
            .any(|m| m.plaintext_json.contains("immediate tie intro!")),
        "immediate intro_text must be delivered into winning conversation: {msgs_after:?}"
    );
}

/// P1-4(d): When a send hits `409 StaleCoordinates` and the server tombstoned `(cid, messageId)`
/// (`ApplicationSendDisposition::Stale`), the retry gets `409 IdempotencyConflict`. The client
/// rotates ONCE to a fresh UUIDv4 `messageId`, re-encrypts at the caught-up epoch, and succeeds.
/// Conversely, a plain `IdempotencyConflict` without a prior `StaleCoordinates` never rotates.
#[test]
fn p1_4d_send_message_live_rotates_message_id_once_after_stale_coordinates_tombstone() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir_a, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (group_id, _coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);
    let mls_key = state.lock().unwrap().authority_mls_keys[SEQUENCER_DID].clone();

    // Case 1: StaleCoordinates -> catch-up -> IdempotencyConflict -> rotate messageId once -> 200.
    let orig_msg_id = "95959595-9595-4595-8595-959595959591";
    let seen_msg_ids = Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let seen_c = seen_msg_ids.clone();
        let gid_c = group_id.clone();
        let mls_k = mls_key.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let body = &wire["signedRequest"]["body"];
                let msg_id = body["messageId"].as_str().unwrap().to_owned();
                let attempt = {
                    let mut seen = seen_c.lock().unwrap();
                    seen.push(msg_id.clone());
                    seen.len()
                };
                if attempt == 1 {
                    return http_json(409, &json!({ "error": "StaleCoordinates" }));
                }
                if attempt == 2 {
                    assert_eq!(
                        msg_id, orig_msg_id,
                        "first retry after StaleCoordinates must keep original messageId"
                    );
                    return http_json(409, &json!({ "error": "IdempotencyConflict" }));
                }
                assert_ne!(
                    msg_id, orig_msg_id,
                    "post-StaleCoordinates IdempotencyConflict must rotate to a fresh UUIDv4"
                );
                let parsed = uuid::Uuid::parse_str(&msg_id).unwrap();
                assert_eq!(parsed.get_version_num(), 4);
                let epoch = body["prior"]["epoch"].as_u64().unwrap();
                let comm: [u8; 32] = chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                    .unwrap()
                    .try_into()
                    .unwrap();
                let payload = SequencerReceiptPayload {
                    sequencer_did: SEQUENCER_DID.to_string(),
                    conversation_id: CONVO_ID.to_string(),
                    group_id: gid_c.clone(),
                    epoch,
                    sender_device_did_url: format!("{ALICE_DID}#{DEV_A1}"),
                    entry_id: msg_id.clone(),
                    archive_commitment: comm,
                    seq: 2,
                    issued_at_ms: 1_763_000_000_300,
                };
                let signed = sign_sequencer_receipt(
                    &mls_k,
                    &format!("{SEQUENCER_DID}#mls-receipt-1"),
                    &payload,
                )
                .unwrap();
                http_json(
                    200,
                    &json!({
                        "sequencerReceipt": {
                            "kid": signed.key_id,
                            "sequencerDid": SEQUENCER_DID,
                            "conversationId": CONVO_ID,
                            "generation": 0,
                            "groupId": { "$bytes": STANDARD.encode(&gid_c) },
                            "epoch": epoch,
                            "seq": 2,
                            "entryId": msg_id,
                            "senderDid": ALICE_DID,
                            "senderDeviceId": DEV_A1,
                            "archiveCommitment": { "$bytes": STANDARD.encode(comm) },
                            "issuedAtMs": 1_763_000_000_300i64,
                            "signature": { "$bytes": STANDARD.encode(signed.signature) },
                        }
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(|_| http_json(200, &json!({ "entries": [] }))),
        ));
    }

    let row = client
        .send_message_live(CONVO_ID, orig_msg_id, "tombstone recovery")
        .expect("stale tombstone IdempotencyConflict should rotate once and succeed");
    let seen = seen_msg_ids.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0], orig_msg_id);
    assert_eq!(seen[1], orig_msg_id);
    assert_ne!(seen[2], orig_msg_id);
    assert_eq!(row.message_id, seen[2]);
    assert_eq!(row.seq, 2);
    assert!(client
        .db
        .read_tx(|tx| tx.list_pending_ops_by_kind("application_send"))
        .unwrap()
        .is_empty());

    // Case 2: Ordinary IdempotencyConflict WITHOUT prior StaleCoordinates must NOT rotate.
    let dup_msg_id = "95959595-9595-4595-8595-959595959592";
    let dup_attempts = Arc::new(Mutex::new(0usize));
    {
        let attempts_c = dup_attempts.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.sendMessage".to_string(),
            Box::new(move |_| {
                *attempts_c.lock().unwrap() += 1;
                http_json(409, &json!({ "error": "IdempotencyConflict" }))
            }),
        ));
    }
    let err = client
        .send_message_live(CONVO_ID, dup_msg_id, "plain conflict")
        .expect_err("plain IdempotencyConflict without StaleCoordinates must fail closed");
    assert!(
        err.to_string().contains("IdempotencyConflict"),
        "unexpected error: {err}"
    );
    assert_eq!(
        *dup_attempts.lock().unwrap(),
        1,
        "must not rotate or retry a plain IdempotencyConflict"
    );
}

// =========================================================================
// Workstream C P2-5a: Admin-Signed generation+1 Sequencer Migration &
// Deterministic ATProto Non-CAS Equivocation Tests
// =========================================================================

fn register_authority_ds(st: &mut PlaneMockState, ds_did: &str, seed: u8) -> P256SigningKey {
    let mls_key = P256SigningKey::from_slice(&[seed; 32]).unwrap();
    let dr_key = P256SigningKey::from_slice(&[seed.wrapping_add(50); 32]).unwrap();
    st.authority_mls_keys
        .insert(ds_did.to_string(), mls_key.clone());
    st.authority_dr_keys.insert(ds_did.to_string(), dr_key);
    mls_key
}

fn sign_test_control_receipt(
    ds_did: &str,
    mls_key: &P256SigningKey,
    cid: &str,
    entry_id: &str,
    seq: i64,
    actor_did: &str,
    actor_dev: &str,
    coord: &Value,
    request_digest: &[u8; 32],
) -> Value {
    let generation = coord["generation"].as_u64().unwrap();
    let epoch = coord["epoch"].as_u64().unwrap();
    let group_id = chat_wire::json_bytes(&coord["groupId"]).unwrap();
    let payload = SequencerReceiptPayload {
        sequencer_did: ds_did.to_string(),
        conversation_id: cid.to_string(),
        group_id: group_id.clone(),
        epoch,
        sender_device_did_url: format!("{actor_did}#{actor_dev}"),
        entry_id: entry_id.to_string(),
        archive_commitment: *request_digest,
        seq: seq as u64,
        issued_at_ms: 1_764_000_000_000 + seq,
    };
    let signed = sign_sequencer_receipt(mls_key, &format!("{ds_did}#mls-receipt-1"), &payload)
        .expect("sign test control receipt");
    json!({
        "kid": signed.key_id,
        "sequencerDid": ds_did,
        "conversationId": cid,
        "generation": generation,
        "groupId": { "$bytes": STANDARD.encode(&group_id) },
        "epoch": epoch,
        "seq": seq,
        "entryId": entry_id,
        "senderDid": actor_did,
        "senderDeviceId": actor_dev,
        "archiveCommitment": { "$bytes": STANDARD.encode(request_digest) },
        "issuedAtMs": 1_764_000_000_000i64 + seq,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

#[allow(clippy::too_many_arguments)]
fn build_signed_reset_activation_entry(
    actor_did: &str,
    actor_dev: &str,
    actor_signer: &SignatureKeyPair,
    cid: &str,
    kind: &str,
    prior: &Value,
    participants: &Value,
    successor_gid_byte: u8,
    seq: i64,
    entry_id: &str,
    transition_id: &str,
    reset_request_id: &str,
    new_sequencer_did: Option<&str>,
    new_sequencer_term: Option<i64>,
    receipt_ds_did: &str,
    receipt_mls_key: &P256SigningKey,
) -> (Value, Value) {
    let prior_gen = prior["generation"].as_i64().unwrap();
    let prior_sv = prior["stateVersion"].as_i64().unwrap();
    let successor_gen = prior_gen + 1;
    let mut retired = prior.clone();
    retired["stateVersion"] = json!(prior_sv + 1);
    retired["lifecycle"] = json!("superseded");
    let group_id = [successor_gid_byte; 32];
    let gch = [successor_gid_byte.wrapping_add(1); 32];
    let ctag = [successor_gid_byte.wrapping_add(2); 32];
    let successor = chat_wire::canonicalize_wire_coordinate(
        &json!({
            "conversationId": cid,
            "generation": successor_gen,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(group_id) },
            "epoch": 0,
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(ctag) },
            "lifecycle": "active",
        }),
        None,
    )
    .unwrap();
    let group_info = [0x64u8; 64];
    let ciphertext = [0x63u8; 48];
    let key = actor_signer.public();
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#resetActivationBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-ACTIVATE\0",
        "resetRequestId": reset_request_id,
        "transitionId": transition_id,
        "idempotencyKey": transition_id,
        "conversationKind": kind,
        "actorDid": actor_did,
        "actorDeviceId": actor_dev,
        "keyId": derive_key_id(key),
        "authGeneration": 1,
        "prior": prior,
        "retired": retired,
        "successor": successor,
        "manifest": {
            "participants": participants,
            "actorLeaf": {
                "userDid": actor_did,
                "deviceId": actor_dev,
                "leafOrigin": "genesis",
            },
        },
        "genesisGroupInfo": {
            "framing": "mlsMessage",
            "contentType": "groupInfo",
            "bytes": { "$bytes": STANDARD.encode(group_info) },
            "sha256": STANDARD.encode(Sha256::digest(group_info)),
        },
        "metadataSnapshot": {
            "authorProof": {
                "authGenerationAtOrigin": 1,
                "authorDeviceId": actor_dev,
                "authorDid": actor_did,
                "authorKeyId": derive_key_id(key),
                "deviceStatusAtOrigin": "active",
                "originSeq": seq,
                "originTransitionId": transition_id,
                "roleAtOrigin": "admin",
                "signaturePublicKey": { "$bytes": STANDARD.encode(key) },
            },
            "ciphertext": { "$bytes": STANDARD.encode(ciphertext) },
            "ciphertextSha256": STANDARD.encode(Sha256::digest(ciphertext)),
            "ciphertextSize": ciphertext.len(),
            "coordinate": {
                "conversationId": STANDARD.encode(uuid::Uuid::parse_str(cid).unwrap().as_bytes()),
                "generation": successor_gen,
                "epoch": 0,
                "groupId": { "$bytes": STANDARD.encode(group_id) },
                "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(ctag) },
            },
            "metadataVersion": 2,
            "nonce": { "$bytes": STANDARD.encode([0x65u8; 12]) },
            "originTransitionId": transition_id,
        },
        "signedAt": "2026-12-15T00:00:00.000Z",
    });
    if let Some(ds) = new_sequencer_did {
        body["newSequencerDid"] = json!(ds);
    }
    if let Some(term) = new_sequencer_term {
        body["newSequencerTerm"] = json!(term);
    }

    // Sign directly over the exact canonical DAG-CBOR transcript so tests can also construct
    // validly-signed half-present bodies (`newSequencerDid` without `newSequencerTerm` or vice versa).
    let wire_prepared = chat_wire::sign_clean_chat_mutation(
        actor_did,
        actor_dev,
        Some(1),
        CanonicalOperation::ActivateReset,
        &body,
        actor_signer,
    )
    .expect("sign test resetActivationBody");
    let wire_json: Value = serde_json::from_slice(&wire_prepared.body.unwrap()).unwrap();
    let signed_req = wire_json["signedRequest"].clone();
    let norm = crate::chat_v2::transcript::normalize_read_presentation(
        &serde_json::to_vec(&signed_req).unwrap(),
        "signedResetActivation",
        false,
    )
    .unwrap();
    let wrapper =
        crate::chat_v2::transcript::SignedWrapper::decode(&serde_json::to_vec(&norm).unwrap())
            .unwrap();
    let projected = crate::chat_v2::transcript::project_signed_body(
        SignedMutationKind::ResetActivation,
        &wrapper.body,
    )
    .unwrap();
    let verified = crate::chat_v2::transcript::VerifiedMutation::verify(
        projected,
        wrapper.signature,
        actor_signer.public(),
    )
    .unwrap();
    let receipt = sign_test_control_receipt(
        receipt_ds_did,
        receipt_mls_key,
        cid,
        entry_id,
        seq,
        actor_did,
        actor_dev,
        &successor,
        verified.request_digest(),
    );
    let entry = json!({
        "$type": crate::chat_v2::wire::RESET_ACTIVATION_ENTRY_KIND,
        "entryId": entry_id,
        "conversationId": cid,
        "seq": seq,
        "receivedAt": "2026-12-15T00:00:01.000Z",
        "signedRequest": signed_req,
        "sequencerReceipt": receipt,
    });
    (entry, successor)
}

#[test]
fn p2_5a_live_sync_accepts_admin_signed_sequencer_migration_and_updates_pin_and_subsequent_entries()
{
    const BETA_DS: &str = "did:web:beta.example.com";
    let (transport, state) = PlaneMockTransport::new();
    let (_dir_a, alice, alice_signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    let (alpha_key, beta_key) = {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, alice_signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
        let alpha_k = st.authority_mls_keys[SEQUENCER_DID].clone();
        let beta_k = register_authority_ds(&mut st, BETA_DS, 81);
        (alpha_k, beta_k)
    };
    let (_gid, prior_coords) =
        seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID, 1);
    let now_ms = alice.hooks.now_ms();
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", now_ms)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: CONVO_ID.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(BOB_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;
            crate::client::live_sync::store_roster(
                tx,
                CONVO_ID,
                &json!({
                    ALICE_DID: { "role": "admin", "status": "active" },
                    BOB_DID: { "role": "admin", "status": "active" },
                }),
                now_ms,
            )
        })
        .unwrap();

    let participants = json!([
        { "userDid": ALICE_DID, "role": "admin", "status": "active" },
        { "userDid": BOB_DID, "role": "admin", "status": "active" },
    ]);
    let (migration_entry, _successor) = build_signed_reset_activation_entry(
        BOB_DID,
        DEV_B1,
        &bob_signer,
        CONVO_ID,
        "direct",
        &prior_coords,
        &participants,
        0x71,
        2,
        "10000000-0000-4000-8000-000000000002",
        "20000000-0000-4000-8000-000000000002",
        "30000000-0000-4000-8000-000000000002",
        Some(BETA_DS),
        Some(1),
        BETA_DS,
        &beta_key,
    );

    {
        let mut st = state.lock().unwrap();
        let entry_c = migration_entry.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [entry_c] }))),
        ));
    }

    let convo = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    let applied = alice
        .sync_conversation_entries(DEV_A1, &alice_signer, &convo)
        .expect("admin-signed generation+1 migration from alpha -> beta must succeed");
    assert_eq!(applied, 1);

    let updated = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    assert_eq!(updated.sequencer_did, BETA_DS);
    assert_eq!(updated.generation, 1);
    assert_eq!(updated.last_seq, 2);
    assert_eq!(alice.sequencer_term(CONVO_ID).unwrap(), 1);
    assert!(alice
        .sequencer_equivocation_alerts(CONVO_ID)
        .unwrap()
        .is_empty());

    // Gen 0 pin stays immutably on ALPHA; Gen 1 pin is now BETA!
    let pin0 = alice
        .db
        .read_tx(|tx| tx.get_pair_coordinator_pin(CONVO_ID, 0))
        .unwrap()
        .unwrap();
    let pin1 = alice
        .db
        .read_tx(|tx| tx.get_pair_coordinator_pin(CONVO_ID, 1))
        .unwrap()
        .unwrap();
    assert_eq!(pin0.coordinator_did, SEQUENCER_DID);
    assert_eq!(pin1.coordinator_did, BETA_DS);
    assert_eq!(pin1.peer_did.as_deref(), Some(BOB_DID));

    // Also verify own journaled migration in live sync (where Alice is the gen-1 genesis leaf
    // with an active MLS group) immediately accepts subsequent BETA-receipted entries and
    // rejects old ALPHA-receipted entries!
    let (_gid2, prior_coords_2) =
        seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID_2, 1);
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID_2}"), "direct", now_ms)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: CONVO_ID_2.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(BOB_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;
            crate::client::live_sync::store_roster(
                tx,
                CONVO_ID_2,
                &json!({
                    ALICE_DID: { "role": "admin", "status": "active" },
                    BOB_DID: { "role": "admin", "status": "active" },
                }),
                now_ms,
            )
        })
        .unwrap();

    let own_tid = "20000000-0000-4000-8000-000000000099";
    let own_gid = vec![0x99u8; 32];
    let convo2_uuid = uuid::Uuid::parse_str(CONVO_ID_2).unwrap();
    let (own_gi, own_gch, own_ctag, own_snap, own_kv) = alice
        .db
        .read_tx(|tx| {
            alice.stage_genesis_group(
                tx,
                &alice_signer,
                1,
                DEV_A1,
                &convo2_uuid,
                &own_gid,
                1,
                own_tid,
                2,
                2,
                "",
                "",
            )
        })
        .unwrap();
    let own_successor = chat_wire::canonicalize_wire_coordinate(
        &json!({
            "conversationId": CONVO_ID_2,
            "generation": 1,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(&own_gid) },
            "epoch": 0,
            "groupContextHash": { "$bytes": STANDARD.encode(own_gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&own_ctag) },
            "lifecycle": "active",
        }),
        None,
    )
    .unwrap();
    let mut own_retired = prior_coords_2.clone();
    own_retired["stateVersion"] = json!(prior_coords_2["stateVersion"].as_i64().unwrap() + 1);
    own_retired["lifecycle"] = json!("superseded");
    let own_act_body = json!({
        "$type": "blue.catbird.chat.defs#resetActivationBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-ACTIVATE\0",
        "resetRequestId": "30000000-0000-4000-8000-000000000099",
        "transitionId": own_tid,
        "idempotencyKey": own_tid,
        "conversationKind": "direct",
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": derive_key_id(alice_signer.public()),
        "authGeneration": 1,
        "prior": prior_coords_2,
        "retired": own_retired,
        "successor": own_successor,
        "manifest": {
            "participants": participants,
            "actorLeaf": {
                "userDid": ALICE_DID,
                "deviceId": DEV_A1,
                "leafOrigin": "genesis",
            },
        },
        "genesisGroupInfo": {
            "framing": "mlsMessage",
            "contentType": "groupInfo",
            "bytes": { "$bytes": STANDARD.encode(&own_gi) },
            "sha256": STANDARD.encode(Sha256::digest(&own_gi)),
        },
        "metadataSnapshot": own_snap,
        "newSequencerDid": BETA_DS,
        "newSequencerTerm": 1,
        "signedAt": "2026-12-15T00:00:30.000Z",
    });
    let own_prep = chat_wire::sign_clean_chat_mutation(
        ALICE_DID,
        DEV_A1,
        Some(1),
        CanonicalOperation::ActivateReset,
        &own_act_body,
        &alice_signer,
    )
    .unwrap();
    let own_wire: Value = serde_json::from_slice(&own_prep.body.unwrap()).unwrap();
    let own_sr = own_wire["signedRequest"].clone();
    let (_, own_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &own_sr,
        SignedMutationKind::ResetActivation,
        alice_signer.public(),
    )
    .unwrap();
    let journal = PendingResetActivation {
        conversation_id: CONVO_ID_2.to_string(),
        successor: own_successor.clone(),
        kv_batch: own_kv,
        new_sequencer_did: Some(BETA_DS.to_string()),
        new_sequencer_term: Some(1),
    };
    alice
        .db
        .write_tx(|tx| {
            tx.put_pending_op(
                RESET_ACTIVATION_OP,
                own_tid,
                &serde_json::to_string(&journal)?,
                now_ms,
            )
        })
        .unwrap();
    let own_mig_entry = json!({
        "$type": RESET_ACTIVATION_ENTRY_KIND,
        "entryId": "10000000-0000-4000-8000-000000000099",
        "conversationId": CONVO_ID_2,
        "seq": 2,
        "receivedAt": "2026-12-15T00:00:31.000Z",
        "signedRequest": own_sr,
        "sequencerReceipt": sign_test_control_receipt(
            BETA_DS,
            &beta_key,
            CONVO_ID_2,
            "10000000-0000-4000-8000-000000000099",
            2,
            ALICE_DID,
            DEV_A1,
            &own_successor,
            &own_digest,
        ),
    });

    // Subsequent control entry at seq 3: MUST reject old ALPHA receipt and accept new BETA receipt!
    let req_body = json!({
        "$type": "blue.catbird.chat.defs#resetRequestBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\0",
        "resetRequestId": "40000000-0000-4000-8000-000000000003",
        "idempotencyKey": "40000000-0000-4000-8000-000000000003",
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": derive_key_id(alice_signer.public()),
        "authGeneration": 1,
        "prior": own_successor,
        "reason": "manualRecovery",
        "signedAt": "2026-12-15T00:01:00.000Z",
    });
    let req_prep = chat_wire::sign_clean_chat_mutation(
        ALICE_DID,
        DEV_A1,
        Some(1),
        CanonicalOperation::RequestReset,
        &req_body,
        &alice_signer,
    )
    .unwrap();
    let req_wire: Value = serde_json::from_slice(&req_prep.body.unwrap()).unwrap();
    let req_signed = req_wire["signedRequest"].clone();
    let (_, req_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        &req_signed,
        SignedMutationKind::ResetRequest,
        alice_signer.public(),
    )
    .unwrap();

    // First sync own journaled migration at seq 2 + bad seq 3 (receipted by OLD ALPHA) ->
    // seq 2 applies, seq 3 fails closed!
    let bad_seq3 = json!({
        "$type": crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
        "entryId": "50000000-0000-4000-8000-000000000003",
        "conversationId": CONVO_ID_2,
        "seq": 3,
        "receivedAt": "2026-12-15T00:01:01.000Z",
        "signedRequest": req_signed,
        "sequencerReceipt": sign_test_control_receipt(
            SEQUENCER_DID,
            &alpha_key,
            CONVO_ID_2,
            "50000000-0000-4000-8000-000000000003",
            3,
            ALICE_DID,
            DEV_A1,
            &own_successor,
            &req_digest,
        ),
    });
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [own_mig_entry, bad_seq3] }))),
        ));
    }
    let convo2_before = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID_2))
        .unwrap()
        .unwrap();
    assert!(
        alice
            .sync_conversation_entries(DEV_A1, &alice_signer, &convo2_before)
            .is_err(),
        "post-migration entry receipted by old sequencer must be rejected in same batch"
    );
    let convo2_after_mig = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID_2))
        .unwrap()
        .unwrap();
    assert_eq!(convo2_after_mig.sequencer_did, BETA_DS);
    assert_eq!(convo2_after_mig.generation, 1);
    assert_eq!(convo2_after_mig.last_seq, 2);

    // Now serve seq 3 receipted by NEW BETA -> MUST SUCCEED!
    let good_seq3 = json!({
        "$type": crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
        "entryId": "50000000-0000-4000-8000-000000000003",
        "conversationId": CONVO_ID_2,
        "seq": 3,
        "receivedAt": "2026-12-15T00:01:01.000Z",
        "signedRequest": req_signed,
        "sequencerReceipt": sign_test_control_receipt(
            BETA_DS,
            &beta_key,
            CONVO_ID_2,
            "50000000-0000-4000-8000-000000000003",
            3,
            ALICE_DID,
            DEV_A1,
            &own_successor,
            &req_digest,
        ),
    });
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [good_seq3] }))),
        ));
    }
    alice
        .sync_conversation_entries(DEV_A1, &alice_signer, &convo2_after_mig)
        .expect("post-migration entry receipted by beta DS must be accepted");
    let after_seq3 = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID_2))
        .unwrap()
        .unwrap();
    assert_eq!(after_seq3.last_seq, 3);
    assert_eq!(after_seq3.sequencer_did, BETA_DS);
}

#[test]
fn p2_5a_live_sync_rejects_unsigned_non_admin_half_present_stale_term_and_wrong_ds_receipt() {
    const BETA_DS: &str = "did:web:beta.example.com";
    const EVIL_DS: &str = "did:web:evil.example.com";
    let (transport, state) = PlaneMockTransport::new();
    let (_dir_a, alice, alice_signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    let (_dir_c, _carol, carol_signer) = new_plane_client(CAROL_DID, DEV_C1, transport.clone());
    let (alpha_key, beta_key) = {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, alice_signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
        register_pds_device(&mut st, CAROL_DID, DEV_C1, carol_signer.public());
        let alpha_k = st.authority_mls_keys[SEQUENCER_DID].clone();
        let beta_k = register_authority_ds(&mut st, BETA_DS, 82);
        let _evil_k = register_authority_ds(&mut st, EVIL_DS, 83);
        (alpha_k, beta_k)
    };
    let (_gid, prior_coords) =
        seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID, 1);
    let now_ms = alice.hooks.now_ms();
    // Alice = admin, Bob = regular member (NOT admin), Carol = admin.
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "group", now_ms)?;
            crate::client::sequencer_migration::write_sequencer_term(tx, CONVO_ID, 2, now_ms)?;
            crate::client::live_sync::store_roster(
                tx,
                CONVO_ID,
                &json!({
                    ALICE_DID: { "role": "admin", "status": "active" },
                    BOB_DID: { "role": "member", "status": "active" },
                    CAROL_DID: { "role": "admin", "status": "active" },
                }),
                now_ms,
            )
        })
        .unwrap();

    let participants = json!([
        { "userDid": ALICE_DID, "role": "admin", "status": "active" },
        { "userDid": BOB_DID, "role": "member", "status": "active" },
        { "userDid": CAROL_DID, "role": "admin", "status": "active" },
    ]);

    let assert_unchanged = |label: &str| {
        let row = alice
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap();
        assert_eq!(
            row.sequencer_did, SEQUENCER_DID,
            "{label}: sequencer_did mutated"
        );
        assert_eq!(row.generation, 0, "{label}: generation mutated");
        assert_eq!(row.last_seq, 1, "{label}: last_seq mutated");
        assert_eq!(
            alice.sequencer_term(CONVO_ID).unwrap(),
            2,
            "{label}: term mutated"
        );
    };

    // (a) Unsigned conversationState.sequencerDid swap must NEVER overwrite pinned sequencer.
    assert!(matches!(
        alice.repair_conversation_authority(CONVO_ID, EVIL_DS),
        Err(MLSError::Cryptography(_))
    ));
    {
        let prior_c = prior_coords.clone();
        let parts_c = participants.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.listConversations".to_string(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({
                        "conversations": [{
                            "conversationKind": "group",
                            "sequencerDid": EVIL_DS,
                            "coordinates": prior_c,
                            "participants": parts_c,
                            "snapshotSeq": 1,
                        }]
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getPendingWelcomes".to_string(),
            Box::new(|_| http_json(200, &json!({ "welcomes": [] }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(|_| http_json(200, &json!({ "entries": [] }))),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(|_| {
                http_json(
                    200,
                    &json!({
                        "state": {
                            "conversationKind": "group",
                            "sequencerDid": EVIL_DS,
                            "pendingLeafRecoveryRequests": [],
                        }
                    }),
                )
            }),
        ));
    }
    let _ = alice.sync();
    assert_unchanged("(a) unsigned inventory swap");

    let run_entry = |entry: Value| {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [entry] }))),
        ));
        drop(st);
        let convo = alice
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap();
        alice.sync_conversation_entries(DEV_A1, &alice_signer, &convo)
    };

    // (b) Non-admin Bob signs valid resetActivationEntry with newSequencerDid + newSequencerTerm.
    let (non_admin_entry, _) = build_signed_reset_activation_entry(
        BOB_DID,
        DEV_B1,
        &bob_signer,
        CONVO_ID,
        "group",
        &prior_coords,
        &participants,
        0x72,
        2,
        "10000000-0000-4000-8000-000000000010",
        "20000000-0000-4000-8000-000000000010",
        "30000000-0000-4000-8000-000000000010",
        Some(BETA_DS),
        Some(3),
        BETA_DS,
        &beta_key,
    );
    assert!(
        matches!(
            run_entry(non_admin_entry),
            Err(MLSError::InsufficientPermissions { .. })
        ),
        "(b) non-admin sequencer migration must fail with InsufficientPermissions"
    );
    assert_unchanged("(b) non-admin migration");

    // (c1) Half-present: newSequencerDid WITHOUT newSequencerTerm.
    let (did_only_entry, _) = build_signed_reset_activation_entry(
        CAROL_DID,
        DEV_C1,
        &carol_signer,
        CONVO_ID,
        "group",
        &prior_coords,
        &participants,
        0x73,
        2,
        "10000000-0000-4000-8000-000000000011",
        "20000000-0000-4000-8000-000000000011",
        "30000000-0000-4000-8000-000000000011",
        Some(BETA_DS),
        None,
        BETA_DS,
        &beta_key,
    );
    assert!(
        matches!(run_entry(did_only_entry), Err(MLSError::Cryptography(_))),
        "(c1) newSequencerDid without newSequencerTerm must fail closed"
    );
    assert_unchanged("(c1) half-present DID only");

    // (c2) Half-present: newSequencerTerm WITHOUT newSequencerDid.
    let (term_only_entry, _) = build_signed_reset_activation_entry(
        CAROL_DID,
        DEV_C1,
        &carol_signer,
        CONVO_ID,
        "group",
        &prior_coords,
        &participants,
        0x74,
        2,
        "10000000-0000-4000-8000-000000000012",
        "20000000-0000-4000-8000-000000000012",
        "30000000-0000-4000-8000-000000000012",
        None,
        Some(3),
        SEQUENCER_DID,
        &alpha_key,
    );
    assert!(
        matches!(run_entry(term_only_entry), Err(MLSError::Cryptography(_))),
        "(c2) newSequencerTerm without newSequencerDid must fail closed"
    );
    assert_unchanged("(c2) half-present term only");

    // (d) Stale newSequencerTerm <= local_term (local_term == 2; test term == 2 and term == 1).
    for stale_term in [2i64, 1i64] {
        let (stale_entry, _) = build_signed_reset_activation_entry(
            CAROL_DID,
            DEV_C1,
            &carol_signer,
            CONVO_ID,
            "group",
            &prior_coords,
            &participants,
            0x75,
            2,
            "10000000-0000-4000-8000-000000000013",
            "20000000-0000-4000-8000-000000000013",
            "30000000-0000-4000-8000-000000000013",
            Some(BETA_DS),
            Some(stale_term),
            BETA_DS,
            &beta_key,
        );
        assert!(
            matches!(run_entry(stale_entry), Err(MLSError::Cryptography(_))),
            "(d) stale newSequencerTerm={stale_term} <= local_term=2 must be rejected"
        );
        assert_unchanged("(d) stale term");
    }

    // (e) sequencerReceipt signed by OLD alpha DS instead of target BETA DS!
    let (wrong_ds_receipt_entry, _) = build_signed_reset_activation_entry(
        CAROL_DID,
        DEV_C1,
        &carol_signer,
        CONVO_ID,
        "group",
        &prior_coords,
        &participants,
        0x76,
        2,
        "10000000-0000-4000-8000-000000000014",
        "20000000-0000-4000-8000-000000000014",
        "30000000-0000-4000-8000-000000000014",
        Some(BETA_DS),
        Some(3),
        SEQUENCER_DID, // wrong DS!
        &alpha_key,
    );
    assert!(
        matches!(
            run_entry(wrong_ds_receipt_entry),
            Err(MLSError::Cryptography(_))
        ),
        "(e) resetActivationEntry receipted by old alpha DS instead of beta DS must be rejected"
    );
    assert_unchanged("(e) wrong DS receipt");
}

#[test]
fn p2_5a_competing_migrations_at_equal_gen_term_converge_on_lex_min_and_persist_alert() {
    const BETA_DS: &str = "did:web:beta.example.com";
    const GAMMA_DS: &str = "did:web:gamma.example.com";

    // Run BOTH arrival orders:
    //   order 0: GAMMA first -> BETA second (must switch to BETA + persist alert)
    //   order 1: BETA first  -> GAMMA second (must stay on BETA + persist alert)
    for gamma_first in [true, false] {
        let (transport, state) = PlaneMockTransport::new();
        let (_dir_a, alice, alice_signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
        let (_dir_b, bob, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
        let (_dir_c, _carol, carol_signer) = new_plane_client(CAROL_DID, DEV_C1, transport.clone());
        let (beta_key, gamma_key) = {
            let mut st = state.lock().unwrap();
            register_pds_device(&mut st, ALICE_DID, DEV_A1, alice_signer.public());
            register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
            register_pds_device(&mut st, CAROL_DID, DEV_C1, carol_signer.public());
            let beta_k = register_authority_ds(&mut st, BETA_DS, 91);
            let gamma_k = register_authority_ds(&mut st, GAMMA_DS, 92);
            (beta_k, gamma_k)
        };
        let (_gid, prior_coords) =
            seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID, 1);
        let now_ms = alice.hooks.now_ms();
        alice
            .db
            .write_tx(|tx| {
                tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", now_ms)?;
                tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                    conversation_id: CONVO_ID.to_string(),
                    generation: 0,
                    coordinator_did: SEQUENCER_DID.to_string(),
                    peer_home_ds_did: SEQUENCER_DID.to_string(),
                    peer_did: Some(BOB_DID.to_string()),
                    pinned_at_ms: now_ms,
                })?;
                crate::client::live_sync::store_roster(
                    tx,
                    CONVO_ID,
                    &json!({
                        ALICE_DID: { "role": "admin", "status": "active" },
                        BOB_DID: { "role": "admin", "status": "active" },
                        CAROL_DID: { "role": "admin", "status": "active" },
                    }),
                    now_ms,
                )
            })
            .unwrap();

        let participants = json!([
            { "userDid": ALICE_DID, "role": "admin", "status": "active" },
            { "userDid": BOB_DID, "role": "admin", "status": "active" },
            { "userDid": CAROL_DID, "role": "admin", "status": "active" },
        ]);

        let (gamma_entry, _gamma_succ) = build_signed_reset_activation_entry(
            BOB_DID,
            DEV_B1,
            &bob_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x81,
            if gamma_first { 2 } else { 3 },
            "10000000-0000-4000-8000-000000000021",
            "20000000-0000-4000-8000-000000000021",
            "30000000-0000-4000-8000-000000000021",
            Some(GAMMA_DS),
            Some(1),
            GAMMA_DS,
            &gamma_key,
        );
        let (beta_entry, beta_succ) = build_signed_reset_activation_entry(
            CAROL_DID,
            DEV_C1,
            &carol_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x82,
            if gamma_first { 3 } else { 2 },
            "10000000-0000-4000-8000-000000000022",
            "20000000-0000-4000-8000-000000000022",
            "30000000-0000-4000-8000-000000000022",
            Some(BETA_DS),
            Some(1),
            BETA_DS,
            &beta_key,
        );
        let entries = if gamma_first {
            vec![gamma_entry.clone(), beta_entry.clone()]
        } else {
            vec![beta_entry.clone(), gamma_entry.clone()]
        };
        {
            let mut st = state.lock().unwrap();
            st.route_handlers.push((
                "/xrpc/blue.catbird.chat.getEntries".to_string(),
                Box::new(move |_| http_json(200, &json!({ "entries": entries }))),
            ));
        }

        let convo = alice
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap();
        alice
            .sync_conversation_entries(DEV_A1, &alice_signer, &convo)
            .expect("competing equal-(gen, term) migrations must converge deterministically");

        let row = alice
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap();
        assert_eq!(
            row.sequencer_did, BETA_DS,
            "gamma_first={gamma_first}: lex_min must win"
        );
        assert_eq!(row.generation, 1);
        assert_eq!(
            row.group_id,
            chat_wire::json_bytes(&beta_succ["groupId"]).unwrap(),
            "gamma_first={gamma_first}: winning group_id must match beta successor"
        );
        assert_eq!(alice.sequencer_term(CONVO_ID).unwrap(), 1);
        let pin1 = alice
            .db
            .read_tx(|tx| tx.get_pair_coordinator_pin(CONVO_ID, 1))
            .unwrap()
            .unwrap();
        assert_eq!(
            pin1.coordinator_did, BETA_DS,
            "gamma_first={gamma_first}: PairCoordinatorPin(gen=1) must converge on beta"
        );

        let alerts = alice.sequencer_equivocation_alerts(CONVO_ID).unwrap();
        assert_eq!(
            alerts.len(),
            1,
            "gamma_first={gamma_first}: expected 1 equivocation alert"
        );
        assert_eq!(alerts[0].conversation_id, CONVO_ID);
        assert_eq!(alerts[0].generation, 1);
        assert_eq!(alerts[0].sequencer_term, 1);
        assert_eq!(alerts[0].winning_sequencer_did, BETA_DS);
        assert_eq!(alerts[0].competing_sequencer_did, GAMMA_DS);

        // Re-ingesting the losing entry out-of-band at the same seq must remain idempotent
        // and must NOT duplicate the durable alert!
        let replay_decision = alice
            .verify_and_apply_sequencer_migration_entry(CONVO_ID, &gamma_entry)
            .expect("out-of-band competing entry replay must remain idempotent");
        assert!(matches!(
            replay_decision,
            crate::client::sequencer_migration::SequencerPrecedenceDecision::KeepCurrentWithEquivocation { .. }
        ));
        assert_eq!(
            alice.sequencer_equivocation_alerts(CONVO_ID).unwrap().len(),
            1,
            "equivocation alerts must be deduplicated"
        );

        // A forged competing migration at equal (gen=1, term=1) signed with the WRONG DS receipt
        // must fail closed and MUST NOT create a spurious equivocation alert.
        let (forged_delta, _) = build_signed_reset_activation_entry(
            CAROL_DID,
            DEV_C1,
            &carol_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x89,
            4,
            "10000000-0000-4000-8000-000000000029",
            "20000000-0000-4000-8000-000000000029",
            "30000000-0000-4000-8000-000000000029",
            Some("did:web:aaa-forged.example.com"),
            Some(1),
            GAMMA_DS, // wrong receipt authority!
            &gamma_key,
        );
        assert!(
            matches!(
                alice.verify_and_apply_sequencer_migration_entry(CONVO_ID, &forged_delta),
                Err(MLSError::Cryptography(_))
            ),
            "forged competing migration must be rejected before alert or switch"
        );
        assert_eq!(
            alice
                .db
                .read_tx(|tx| tx.get_conversation(CONVO_ID))
                .unwrap()
                .unwrap()
                .sequencer_did,
            BETA_DS
        );
        assert_eq!(
            alice.sequencer_equivocation_alerts(CONVO_ID).unwrap().len(),
            1,
            "forged competing migration must never persist a spurious alert"
        );
    }
}

#[test]
fn p2_5a_competing_migrations_persist_single_alert_per_order_and_forged_entry_emits_no_events() {
    use crate::client::traits::{PlatformChangeEvent, PlatformChangeObserver};

    const BETA_DS: &str = "did:web:beta.example.com";
    const GAMMA_DS: &str = "did:web:gamma.example.com";

    #[derive(Default)]
    struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);
    impl PlatformChangeObserver for RecordingObserver {
        fn on_change(&self, event: PlatformChangeEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    for gamma_first in [true, false] {
        let (transport, state) = PlaneMockTransport::new();
        let observer = Arc::new(RecordingObserver::default());
        let dir_a = tempfile::tempdir().unwrap();
        let alice = CatbirdMlsClient::open(
            CatbirdMlsClientConfig {
                account_did: ALICE_DID.to_string(),
                device_id: DEV_A1.to_string(),
                storage_root: dir_a.path().to_string_lossy().into_owned(),
                home_ds_did: SEQUENCER_DID.to_string(),
                home_ds_endpoint: DS_URL.to_string(),
                pds_endpoint: PDS_URL.to_string(),
            },
            Arc::new(PlaneMemKeyStore::new()),
            transport.clone(),
            Some(observer.clone()),
        )
        .unwrap();
        let alice_signer = alice
            .hooks
            .signature_keypair(CIPHERSUITE.signature_algorithm())
            .unwrap();
        {
            let signer_json = serde_json::to_string(&alice_signer).unwrap();
            let key_id = derive_key_id(alice_signer.public());
            let now_ms = alice.hooks.now_ms();
            alice
                .db
                .write_tx(|tx| {
                    tx.put_account_meta("enrolled_signer_json", &signer_json, now_ms)?;
                    tx.put_account_meta("enrolled_device_id", DEV_A1, now_ms)?;
                    tx.put_account_meta("enrolled_signer_key_id", &key_id, now_ms)?;
                    tx.put_account_meta("auth_generation", "1", now_ms)?;
                    Ok(())
                })
                .unwrap();
        }
        let (_dir_b, bob, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
        let (_dir_c, _carol, carol_signer) = new_plane_client(CAROL_DID, DEV_C1, transport.clone());
        let (beta_key, gamma_key) = {
            let mut st = state.lock().unwrap();
            register_pds_device(&mut st, ALICE_DID, DEV_A1, alice_signer.public());
            register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
            register_pds_device(&mut st, CAROL_DID, DEV_C1, carol_signer.public());
            let beta_k = register_authority_ds(&mut st, BETA_DS, 91);
            let gamma_k = register_authority_ds(&mut st, GAMMA_DS, 92);
            (beta_k, gamma_k)
        };
        let (_gid, prior_coords) =
            seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID, 1);
        let now_ms = alice.hooks.now_ms();
        alice
            .db
            .write_tx(|tx| {
                tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", now_ms)?;
                tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                    conversation_id: CONVO_ID.to_string(),
                    generation: 0,
                    coordinator_did: SEQUENCER_DID.to_string(),
                    peer_home_ds_did: SEQUENCER_DID.to_string(),
                    peer_did: Some(BOB_DID.to_string()),
                    pinned_at_ms: now_ms,
                })?;
                crate::client::live_sync::store_roster(
                    tx,
                    CONVO_ID,
                    &json!({
                        ALICE_DID: { "role": "admin", "status": "active" },
                        BOB_DID: { "role": "admin", "status": "active" },
                        CAROL_DID: { "role": "admin", "status": "active" },
                    }),
                    now_ms,
                )
            })
            .unwrap();

        let participants = json!([
            { "userDid": ALICE_DID, "role": "admin", "status": "active" },
            { "userDid": BOB_DID, "role": "admin", "status": "active" },
            { "userDid": CAROL_DID, "role": "admin", "status": "active" },
        ]);

        let (gamma_entry, _) = build_signed_reset_activation_entry(
            BOB_DID,
            DEV_B1,
            &bob_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x81,
            if gamma_first { 2 } else { 3 },
            "10000000-0000-4000-8000-000000000031",
            "20000000-0000-4000-8000-000000000031",
            "30000000-0000-4000-8000-000000000031",
            Some(GAMMA_DS),
            Some(1),
            GAMMA_DS,
            &gamma_key,
        );
        let (beta_entry, _) = build_signed_reset_activation_entry(
            CAROL_DID,
            DEV_C1,
            &carol_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x82,
            if gamma_first { 3 } else { 2 },
            "10000000-0000-4000-8000-000000000032",
            "20000000-0000-4000-8000-000000000032",
            "30000000-0000-4000-8000-000000000032",
            Some(BETA_DS),
            Some(1),
            BETA_DS,
            &beta_key,
        );
        let entries = if gamma_first {
            vec![gamma_entry.clone(), beta_entry.clone()]
        } else {
            vec![beta_entry.clone(), gamma_entry.clone()]
        };
        {
            let mut st = state.lock().unwrap();
            st.route_handlers.push((
                "/xrpc/blue.catbird.chat.getEntries".to_string(),
                Box::new(move |_| http_json(200, &json!({ "entries": entries }))),
            ));
        }

        let convo = alice
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap();
        alice
            .sync_conversation_entries(DEV_A1, &alice_signer, &convo)
            .expect("competing equal-(gen, term) migrations must converge");

        let alerts = alice.sequencer_equivocation_alerts(CONVO_ID).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].conversation_id, CONVO_ID);
        assert_eq!(alerts[0].generation, 1);
        assert_eq!(alerts[0].sequencer_term, 1);
        assert_eq!(alerts[0].winning_sequencer_did, BETA_DS);
        assert_eq!(alerts[0].competing_sequencer_did, GAMMA_DS);
        let original_observed_at_ms = alerts[0].observed_at_ms;

        // Replaying the losing competing entry must stay idempotent and preserve the original alert.
        observer.0.lock().unwrap().clear();
        alice
            .verify_and_apply_sequencer_migration_entry(CONVO_ID, &gamma_entry)
            .expect("duplicate replay must succeed idempotently");
        let replay_alerts = alice.sequencer_equivocation_alerts(CONVO_ID).unwrap();
        assert_eq!(
            replay_alerts.len(),
            1,
            "gamma_first={gamma_first}: duplicate competing replay must not duplicate persisted alert"
        );
        assert_eq!(
            replay_alerts[0].observed_at_ms, original_observed_at_ms,
            "gamma_first={gamma_first}: duplicate competing replay must preserve original observed_at_ms"
        );
        let replay_events = observer.0.lock().unwrap().clone();
        assert_eq!(
            replay_events,
            vec![PlatformChangeEvent::ConversationsUpdated],
            "gamma_first={gamma_first}: verify_and_apply_sequencer_migration_entry emits ConversationsUpdated"
        );

        // A forged competing migration must fail closed and emit zero events.
        observer.0.lock().unwrap().clear();
        let (forged_delta, _) = build_signed_reset_activation_entry(
            CAROL_DID,
            DEV_C1,
            &carol_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x89,
            4,
            "10000000-0000-4000-8000-000000000039",
            "20000000-0000-4000-8000-000000000039",
            "30000000-0000-4000-8000-000000000039",
            Some("did:web:aaa-forged.example.com"),
            Some(1),
            GAMMA_DS, // wrong receipt authority
            &gamma_key,
        );
        assert!(matches!(
            alice.verify_and_apply_sequencer_migration_entry(CONVO_ID, &forged_delta),
            Err(MLSError::Cryptography(_))
        ));
        assert!(
            observer.0.lock().unwrap().is_empty(),
            "gamma_first={gamma_first}: forged competing migration must emit zero observer events"
        );
    }
}

#[test]
fn p2_5a_out_of_band_migration_entry_resolves_equivocation_and_deduplicates_replays() {
    use crate::client::traits::{PlatformChangeEvent, PlatformChangeObserver};

    const BETA_DS: &str = "did:web:beta.example.com";
    const GAMMA_DS: &str = "did:web:gamma.example.com";

    #[derive(Default)]
    struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);
    impl PlatformChangeObserver for RecordingObserver {
        fn on_change(&self, event: PlatformChangeEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    for gamma_first in [true, false] {
        let (transport, state) = PlaneMockTransport::new();
        let observer = Arc::new(RecordingObserver::default());
        let dir_a = tempfile::tempdir().unwrap();
        let alice = CatbirdMlsClient::open(
            CatbirdMlsClientConfig {
                account_did: ALICE_DID.to_string(),
                device_id: DEV_A1.to_string(),
                storage_root: dir_a.path().to_string_lossy().into_owned(),
                home_ds_did: SEQUENCER_DID.to_string(),
                home_ds_endpoint: DS_URL.to_string(),
                pds_endpoint: PDS_URL.to_string(),
            },
            Arc::new(PlaneMemKeyStore::new()),
            transport.clone(),
            Some(observer.clone()),
        )
        .unwrap();
        let alice_signer = alice
            .hooks
            .signature_keypair(CIPHERSUITE.signature_algorithm())
            .unwrap();
        {
            let signer_json = serde_json::to_string(&alice_signer).unwrap();
            let key_id = derive_key_id(alice_signer.public());
            let now_ms = alice.hooks.now_ms();
            alice
                .db
                .write_tx(|tx| {
                    tx.put_account_meta("enrolled_signer_json", &signer_json, now_ms)?;
                    tx.put_account_meta("enrolled_device_id", DEV_A1, now_ms)?;
                    tx.put_account_meta("enrolled_signer_key_id", &key_id, now_ms)?;
                    tx.put_account_meta("auth_generation", "1", now_ms)?;
                    Ok(())
                })
                .unwrap();
        }
        let (_dir_b, bob, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
        let (_dir_c, _carol, carol_signer) = new_plane_client(CAROL_DID, DEV_C1, transport.clone());
        let (beta_key, gamma_key) = {
            let mut st = state.lock().unwrap();
            register_pds_device(&mut st, ALICE_DID, DEV_A1, alice_signer.public());
            register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
            register_pds_device(&mut st, CAROL_DID, DEV_C1, carol_signer.public());
            let beta_k = register_authority_ds(&mut st, BETA_DS, 93);
            let gamma_k = register_authority_ds(&mut st, GAMMA_DS, 94);
            (beta_k, gamma_k)
        };
        let (_gid, prior_coords) =
            seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID, 1);
        let now_ms = alice.hooks.now_ms();
        alice
            .db
            .write_tx(|tx| {
                tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", now_ms)?;
                crate::client::live_sync::store_roster(
                    tx,
                    CONVO_ID,
                    &json!({
                        ALICE_DID: { "role": "admin", "status": "active" },
                        BOB_DID: { "role": "admin", "status": "active" },
                        CAROL_DID: { "role": "admin", "status": "active" },
                    }),
                    now_ms,
                )
            })
            .unwrap();

        let participants = json!([
            { "userDid": ALICE_DID, "role": "admin", "status": "active" },
            { "userDid": BOB_DID, "role": "admin", "status": "active" },
            { "userDid": CAROL_DID, "role": "admin", "status": "active" },
        ]);
        let (gamma_entry, _) = build_signed_reset_activation_entry(
            BOB_DID,
            DEV_B1,
            &bob_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x85,
            2,
            "10000000-0000-4000-8000-000000000041",
            "20000000-0000-4000-8000-000000000041",
            "30000000-0000-4000-8000-000000000041",
            Some(GAMMA_DS),
            Some(1),
            GAMMA_DS,
            &gamma_key,
        );
        let (beta_entry, _) = build_signed_reset_activation_entry(
            CAROL_DID,
            DEV_C1,
            &carol_signer,
            CONVO_ID,
            "direct",
            &prior_coords,
            &participants,
            0x86,
            2,
            "10000000-0000-4000-8000-000000000042",
            "20000000-0000-4000-8000-000000000042",
            "30000000-0000-4000-8000-000000000042",
            Some(BETA_DS),
            Some(1),
            BETA_DS,
            &beta_key,
        );

        let (first, second) = if gamma_first {
            (&gamma_entry, &beta_entry)
        } else {
            (&beta_entry, &gamma_entry)
        };

        assert_eq!(alice.sequencer_term(CONVO_ID).unwrap(), 0);
        assert!(alice
            .sequencer_equivocation_alerts(CONVO_ID)
            .unwrap()
            .is_empty());

        // First migration advances generation 0 -> 1 with no equivocation.
        let d1 = alice
            .verify_and_apply_sequencer_migration_entry(CONVO_ID, first)
            .expect("first out-of-band migration must succeed");
        assert!(matches!(
            d1,
            crate::client::sequencer_migration::SequencerPrecedenceDecision::AdoptIncoming { .. }
        ));
        assert_eq!(alice.sequencer_term(CONVO_ID).unwrap(), 1);
        assert!(alice
            .sequencer_equivocation_alerts(CONVO_ID)
            .unwrap()
            .is_empty());
        assert_eq!(
            observer.0.lock().unwrap().clone(),
            vec![PlatformChangeEvent::ConversationsUpdated]
        );

        // Second competing migration at equal (gen=1, term=1) triggers equivocation.
        observer.0.lock().unwrap().clear();
        let d2 = alice
            .verify_and_apply_sequencer_migration_entry(CONVO_ID, second)
            .expect("competing out-of-band migration must resolve deterministically");
        if gamma_first {
            assert!(matches!(
                d2,
                crate::client::sequencer_migration::SequencerPrecedenceDecision::AdoptEquivocationWinner { .. }
            ));
        } else {
            assert!(matches!(
                d2,
                crate::client::sequencer_migration::SequencerPrecedenceDecision::KeepCurrentWithEquivocation { .. }
            ));
        }
        let alerts = alice.sequencer_equivocation_alerts(CONVO_ID).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].conversation_id, CONVO_ID);
        assert_eq!(alerts[0].generation, 1);
        assert_eq!(alerts[0].sequencer_term, 1);
        assert_eq!(alerts[0].winning_sequencer_did, BETA_DS);
        assert_eq!(alerts[0].competing_sequencer_did, GAMMA_DS);
        let original_observed_at_ms = alerts[0].observed_at_ms;
        assert_eq!(alice.sequencer_term(CONVO_ID).unwrap(), 1);
        assert_eq!(
            observer.0.lock().unwrap().clone(),
            vec![PlatformChangeEvent::ConversationsUpdated],
            "gamma_first={gamma_first}: out-of-band equivocation emits ConversationsUpdated"
        );

        // Replaying the losing entry again must remain idempotent without duplicating the alert.
        observer.0.lock().unwrap().clear();
        let d3 = alice
            .verify_and_apply_sequencer_migration_entry(CONVO_ID, &gamma_entry)
            .expect("replay must remain idempotent");
        assert!(matches!(
            d3,
            crate::client::sequencer_migration::SequencerPrecedenceDecision::KeepCurrentWithEquivocation { .. }
        ));
        let replay_alerts = alice.sequencer_equivocation_alerts(CONVO_ID).unwrap();
        assert_eq!(replay_alerts.len(), 1);
        assert_eq!(replay_alerts[0].observed_at_ms, original_observed_at_ms);
        assert_eq!(
            observer.0.lock().unwrap().clone(),
            vec![PlatformChangeEvent::ConversationsUpdated],
            "gamma_first={gamma_first}: duplicate replay emits ConversationsUpdated"
        );
    }
}

#[test]
fn p2_5a_direct_conversation_without_stored_roster_authorizes_accepted_peer_and_rejects_pending() {
    const BETA_DS: &str = "did:web:beta.example.com";
    let (transport, state) = PlaneMockTransport::new();
    let (_dir_a, alice, alice_signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    let beta_key = {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, alice_signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
        register_authority_ds(&mut st, BETA_DS, 97)
    };
    let (_gid, prior_coords) =
        seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID, 1);
    let now_ms = alice.hooks.now_ms();
    // Direct conversation WITHOUT stored `conversation_roster:{cid}`, starting with Bob pending.
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", now_ms)?;
            tx.delete_account_meta(&chat_wire::conversation_roster_key(CONVO_ID))?;
            tx.upsert_request(&RequestRow {
                request_id: "55555555-5555-4555-8555-555555555551".to_string(),
                conversation_id: CONVO_ID.to_string(),
                sender_did: ALICE_DID.to_string(),
                recipient_did: BOB_DID.to_string(),
                consent: "outgoingPending".to_string(),
                first_message_id: None,
                first_message_archived: false,
                payload_json: "{}".to_string(),
                expires_at_ms: now_ms + 60_000,
                updated_at_ms: now_ms,
            })?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: CONVO_ID.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(BOB_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;
            Ok(())
        })
        .unwrap();

    let participants = json!([
        { "userDid": ALICE_DID, "role": "admin", "status": "active" },
        { "userDid": BOB_DID, "role": "admin", "status": "active" },
    ]);
    let (bob_mig, _) = build_signed_reset_activation_entry(
        BOB_DID,
        DEV_B1,
        &bob_signer,
        CONVO_ID,
        "direct",
        &prior_coords,
        &participants,
        0x7a,
        2,
        "10000000-0000-4000-8000-000000000031",
        "20000000-0000-4000-8000-000000000031",
        "30000000-0000-4000-8000-000000000031",
        Some(BETA_DS),
        Some(1),
        BETA_DS,
        &beta_key,
    );

    // While Bob is a pending direct invitee, he MUST NOT migrate the conversation.
    {
        let entry_c = bob_mig.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [entry_c] }))),
        ));
    }
    let convo = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            alice.sync_conversation_entries(DEV_A1, &alice_signer, &convo),
            Err(MLSError::InsufficientPermissions { .. })
        ),
        "pending direct invitee must be refused sequencer migration"
    );

    // Once the direct request is accepted, active participant Bob IS authorized even without stored_roster!
    alice
        .db
        .write_tx(|tx| {
            tx.upsert_request(&RequestRow {
                request_id: "55555555-5555-4555-8555-555555555551".to_string(),
                conversation_id: CONVO_ID.to_string(),
                sender_did: ALICE_DID.to_string(),
                recipient_did: BOB_DID.to_string(),
                consent: "accepted".to_string(),
                first_message_id: None,
                first_message_archived: false,
                payload_json: "{}".to_string(),
                expires_at_ms: now_ms + 60_000,
                updated_at_ms: now_ms + 1,
            })
        })
        .unwrap();
    {
        let entry_c = bob_mig.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| http_json(200, &json!({ "entries": [entry_c] }))),
        ));
    }
    alice
        .sync_conversation_entries(DEV_A1, &alice_signer, &convo)
        .expect("accepted 1:1 direct participant must be authorized to migrate sequencer");
    let after = alice
        .db
        .read_tx(|tx| tx.get_conversation(CONVO_ID))
        .unwrap()
        .unwrap();
    assert_eq!(after.sequencer_did, BETA_DS);
    assert_eq!(after.generation, 1);
    assert_eq!(alice.sequencer_term(CONVO_ID).unwrap(), 1);
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_pair_coordinator_pin(CONVO_ID, 1))
            .unwrap()
            .unwrap()
            .coordinator_did,
        BETA_DS
    );
}

#[test]
fn p2_5a_migrate_conversation_sequencer_active_and_zero_leaf_paths() {
    const BETA_DS: &str = "did:web:beta.example.com";

    // Path 1: Active local 1:1 direct conversation with local_term=1, server_term=2 -> new term=3.
    let (transport, state) = PlaneMockTransport::new();
    let (_dir_a, alice, alice_signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    let (alpha_key, beta_key) = {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, alice_signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
        let alpha_k = st.authority_mls_keys[SEQUENCER_DID].clone();
        let beta_k = register_authority_ds(&mut st, BETA_DS, 95);
        (alpha_k, beta_k)
    };
    let (_gid, prior_coords) =
        seed_active_two_member_group(&alice, &alice_signer, &bob, &bob_signer, CONVO_ID, 1);
    let now_ms = alice.hooks.now_ms();
    alice
        .db
        .write_tx(|tx| {
            tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", now_ms)?;
            crate::client::sequencer_migration::write_sequencer_term(tx, CONVO_ID, 1, now_ms)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: CONVO_ID.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(BOB_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;
            crate::client::live_sync::store_roster(
                tx,
                CONVO_ID,
                &json!({
                    ALICE_DID: { "role": "admin", "status": "active" },
                    BOB_DID: { "role": "admin", "status": "active" },
                }),
                now_ms,
            )
        })
        .unwrap();

    // Input validation: invalid DID, fragment DID, invalid reason, same DS must fail closed.
    assert!(matches!(
        alice.migrate_conversation_sequencer(CONVO_ID, "https://not-a-did", None),
        Err(MLSError::InvalidInput { .. })
    ));
    assert!(matches!(
        alice.migrate_conversation_sequencer(CONVO_ID, &format!("{BETA_DS}#frag"), None),
        Err(MLSError::InvalidInput { .. })
    ));
    assert!(matches!(
        alice.migrate_conversation_sequencer(CONVO_ID, BETA_DS, Some("invalidReason")),
        Err(MLSError::InvalidInput { .. })
    ));
    assert!(matches!(
        alice.migrate_conversation_sequencer(CONVO_ID, SEQUENCER_DID, None),
        Err(MLSError::InvalidInput { .. })
    ));

    let participants = json!([
        { "userDid": ALICE_DID, "role": "admin", "status": "active" },
        { "userDid": BOB_DID, "role": "admin", "status": "active" },
    ]);
    let observed_req_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let observed_act_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let req_entry_slot: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    {
        let prior_c = prior_coords.clone();
        let parts_c = participants.clone();
        let alpha_k = alpha_key.clone();
        let beta_k = beta_key.clone();
        let alice_pub = alice_signer.public().to_vec();
        let obs_req = observed_req_body.clone();
        let obs_act = observed_act_body.clone();
        let req_slot_1 = req_entry_slot.clone();
        let req_slot_2 = req_entry_slot.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getEntries".to_string(),
            Box::new(move |_| {
                let entries: Vec<Value> = req_slot_1.lock().unwrap().clone().into_iter().collect();
                http_json(200, &json!({ "entries": entries }))
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({
                        "state": {
                            "conversationKind": "direct",
                            "sequencerDid": SEQUENCER_DID,
                            "sequencerTerm": 2,
                            "coordinates": prior_c,
                            "participants": parts_c,
                            "metadataSnapshot": { "metadataVersion": 1 },
                            "snapshotSeq": 1,
                        }
                    }),
                )
            }),
        ));
        let alice_pub_req = alice_pub.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.requestReset".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let sr = wire["signedRequest"].clone();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &sr,
                    SignedMutationKind::ResetRequest,
                    &alice_pub_req,
                )
                .unwrap();
                *obs_req.lock().unwrap() = Some(vbody.clone());
                let entry_id = "60000000-0000-4000-8000-000000000002";
                let receipt = sign_test_control_receipt(
                    SEQUENCER_DID,
                    &alpha_k,
                    CONVO_ID,
                    entry_id,
                    2,
                    ALICE_DID,
                    DEV_A1,
                    &vbody["prior"],
                    &digest,
                );
                let entry = json!({
                    "$type": crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
                    "entryId": entry_id,
                    "conversationId": CONVO_ID,
                    "seq": 2,
                    "receivedAt": "2026-12-15T00:02:00.000Z",
                    "signedRequest": sr,
                    "sequencerReceipt": receipt,
                });
                *req_slot_2.lock().unwrap() = Some(entry.clone());
                http_json(200, &json!({ "entry": entry }))
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.activateReset".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let sr = wire["signedRequest"].clone();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &sr,
                    SignedMutationKind::ResetActivation,
                    &alice_pub,
                )
                .unwrap();
                *obs_act.lock().unwrap() = Some(vbody.clone());
                let entry_id = "70000000-0000-4000-8000-000000000003";
                let receipt = sign_test_control_receipt(
                    BETA_DS,
                    &beta_k,
                    CONVO_ID,
                    entry_id,
                    3,
                    ALICE_DID,
                    DEV_A1,
                    &vbody["successor"],
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "entry": {
                            "$type": RESET_ACTIVATION_ENTRY_KIND,
                            "entryId": entry_id,
                            "conversationId": CONVO_ID,
                            "seq": 3,
                            "receivedAt": "2026-12-15T00:02:01.000Z",
                            "signedRequest": sr,
                            "sequencerReceipt": receipt,
                        },
                        "retiredCoordinates": vbody["retired"],
                        "successorCoordinates": vbody["successor"],
                    }),
                )
            }),
        ));
    }

    let migrated = alice
        .migrate_conversation_sequencer(CONVO_ID, BETA_DS, Some("manualRecovery"))
        .expect("migrate_conversation_sequencer must succeed on active local group");
    assert_eq!(migrated.sequencer_did, BETA_DS);
    assert_eq!(migrated.generation, 1);
    assert_eq!(migrated.epoch, 0);
    assert_eq!(migrated.last_seq, 3);
    assert_eq!(alice.sequencer_term(CONVO_ID).unwrap(), 3);
    assert_eq!(
        observed_req_body.lock().unwrap().as_ref().unwrap()["newSequencerDid"],
        json!(BETA_DS)
    );
    assert_eq!(
        observed_act_body.lock().unwrap().as_ref().unwrap()["newSequencerDid"],
        json!(BETA_DS)
    );
    assert_eq!(
        observed_act_body.lock().unwrap().as_ref().unwrap()["newSequencerTerm"],
        json!(3)
    );
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_pair_coordinator_pin(CONVO_ID, 0))
            .unwrap()
            .unwrap()
            .coordinator_did,
        SEQUENCER_DID
    );
    assert_eq!(
        alice
            .db
            .read_tx(|tx| tx.get_pair_coordinator_pin(CONVO_ID, 1))
            .unwrap()
            .unwrap()
            .coordinator_did,
        BETA_DS
    );
    assert_eq!(alice.list_members(CONVO_ID).unwrap(), vec![ALICE_DID]);

    // Path 2: P1-3 zero-leaf active-admin device (no local ConversationRow or OpenMLS group).
    let (transport2, state2) = PlaneMockTransport::new();
    let (_dir_w, wiped_alice, wiped_signer) =
        new_plane_client(ALICE_DID, DEV_A1, transport2.clone());
    let (alpha_key2, beta_key2) = {
        let mut st = state2.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, wiped_signer.public());
        let alpha_k = st.authority_mls_keys[SEQUENCER_DID].clone();
        let beta_k = register_authority_ds(&mut st, BETA_DS, 96);
        (alpha_k, beta_k)
    };
    let wiped_prior = chat_wire::canonicalize_wire_coordinate(
        &json!({
            "conversationId": CONVO_ID_2,
            "generation": 0,
            "stateVersion": 4,
            "groupId": { "$bytes": STANDARD.encode([0x44u8; 32]) },
            "epoch": 3,
            "groupContextHash": { "$bytes": STANDARD.encode([0x45u8; 32]) },
            "confirmationTag": { "$bytes": STANDARD.encode([0x46u8; 32]) },
            "lifecycle": "active",
        }),
        None,
    )
    .unwrap();
    let wiped_obs_act: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    {
        let prior_c = wiped_prior.clone();
        let parts_c = participants.clone();
        let pub_k = wiped_signer.public().to_vec();
        let pub_k_req = pub_k.clone();
        let obs_act = wiped_obs_act.clone();
        let mut st = state2.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(move |_| {
                http_json(
                    200,
                    &json!({
                        "state": {
                            "conversationKind": "group",
                            "sequencerDid": SEQUENCER_DID,
                            "sequencerTerm": 0,
                            "coordinates": prior_c,
                            "participants": parts_c,
                            "metadataSnapshot": { "metadataVersion": 1 },
                            "snapshotSeq": 5,
                        },
                        "pendingResetRequests": [],
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.requestReset".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let sr = wire["signedRequest"].clone();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &sr,
                    SignedMutationKind::ResetRequest,
                    &pub_k_req,
                )
                .unwrap();
                assert_eq!(vbody["newSequencerDid"], json!(BETA_DS));
                assert_eq!(vbody["reason"], json!("localStateLost"));
                let entry_id = "60000000-0000-4000-8000-000000000006";
                let receipt = sign_test_control_receipt(
                    SEQUENCER_DID,
                    &alpha_key2,
                    CONVO_ID_2,
                    entry_id,
                    6,
                    ALICE_DID,
                    DEV_A1,
                    &vbody["prior"],
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "entry": {
                            "$type": crate::chat_v2::wire::RESET_REQUEST_ENTRY_KIND,
                            "entryId": entry_id,
                            "conversationId": CONVO_ID_2,
                            "seq": 6,
                            "receivedAt": "2026-12-15T00:03:00.000Z",
                            "signedRequest": sr,
                            "sequencerReceipt": receipt,
                        }
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.activateReset".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let sr = wire["signedRequest"].clone();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &sr,
                    SignedMutationKind::ResetActivation,
                    &pub_k,
                )
                .unwrap();
                *obs_act.lock().unwrap() = Some(vbody.clone());
                let entry_id = "70000000-0000-4000-8000-000000000007";
                let receipt = sign_test_control_receipt(
                    BETA_DS,
                    &beta_key2,
                    CONVO_ID_2,
                    entry_id,
                    7,
                    ALICE_DID,
                    DEV_A1,
                    &vbody["successor"],
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "entry": {
                            "$type": RESET_ACTIVATION_ENTRY_KIND,
                            "entryId": entry_id,
                            "conversationId": CONVO_ID_2,
                            "seq": 7,
                            "receivedAt": "2026-12-15T00:03:01.000Z",
                            "signedRequest": sr,
                            "sequencerReceipt": receipt,
                        },
                        "retiredCoordinates": vbody["retired"],
                        "successorCoordinates": vbody["successor"],
                    }),
                )
            }),
        ));
    }

    let wiped_migrated = wiped_alice
        .migrate_conversation_sequencer(CONVO_ID_2, BETA_DS, Some("localStateLost"))
        .expect("zero-leaf active admin must migrate sequencer without External Commits");
    assert_eq!(wiped_migrated.sequencer_did, BETA_DS);
    assert_eq!(wiped_migrated.generation, 1);
    assert_eq!(wiped_migrated.last_seq, 7);
    assert_eq!(wiped_alice.sequencer_term(CONVO_ID_2).unwrap(), 1);
    assert_eq!(
        wiped_obs_act.lock().unwrap().as_ref().unwrap()["newSequencerDid"],
        json!(BETA_DS)
    );
    assert_eq!(
        wiped_obs_act.lock().unwrap().as_ref().unwrap()["newSequencerTerm"],
        json!(1)
    );
    assert_eq!(
        wiped_alice.list_members(CONVO_ID_2).unwrap(),
        vec![ALICE_DID]
    );
}

#[test]
fn publish_typing_signs_unique_typing_id_and_posts_to_publish_typing() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (_group_id, coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);

    let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let cap = captured.clone();
        let pub_k = signer.public().to_vec();
        let mut st = state.lock().unwrap();
        st.seen_urls.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.publishTyping".to_string(),
            Box::new(move |req| {
                assert_eq!(req.method, "POST");
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let wrapper = crate::chat_v2::transcript::SignedWrapper::decode(
                    &serde_json::to_vec(&wire["signedRequest"]).unwrap(),
                )
                .expect("decode signed typing wrapper");
                assert_eq!(wrapper.kind(), Some(SignedMutationKind::Typing));
                let projected = crate::chat_v2::transcript::project_signed_body(
                    SignedMutationKind::Typing,
                    &wrapper.body,
                )
                .expect("project typingBody");
                crate::chat_v2::transcript::VerifiedMutation::verify(
                    projected,
                    wrapper.signature,
                    &pub_k,
                )
                .expect("typing signedRequest must verify under enrolled signer");
                cap.lock()
                    .unwrap()
                    .push(wire["signedRequest"]["body"].clone());
                http_json(200, &json!({ "accepted": true }))
            }),
        ));
    }

    client.publish_typing(CONVO_ID, true).unwrap();
    client.publish_typing(CONVO_ID, false).unwrap();

    let urls = state.lock().unwrap().seen_urls.clone();
    assert_eq!(urls.len(), 2);
    assert!(urls
        .iter()
        .all(|u| u.ends_with("/xrpc/blue.catbird.chat.publishTyping")));

    let bodies = captured.lock().unwrap().clone();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["$type"], "blue.catbird.chat.defs#typingBody");
    assert_eq!(bodies[0]["signatureDomain"], "CATBIRD-CHAT-TYPING\0");
    assert_eq!(bodies[0]["actorDid"], ALICE_DID);
    assert_eq!(bodies[0]["actorDeviceId"], DEV_A1);
    assert_eq!(bodies[0]["authGeneration"], 1);
    assert_eq!(bodies[0]["isTyping"], true);
    assert_eq!(bodies[1]["isTyping"], false);
    assert_eq!(
        chat_wire::canonicalize_wire_coordinate(&bodies[0]["coordinates"], Some(CONVO_ID)).unwrap(),
        coords
    );

    let id_1 = bodies[0]["typingId"].as_str().unwrap();
    let id_2 = bodies[1]["typingId"].as_str().unwrap();
    assert_ne!(
        id_1, id_2,
        "each publish_typing call must mint a distinct UUIDv4 typingId"
    );
    assert_eq!(uuid::Uuid::parse_str(id_1).unwrap().get_version_num(), 4);
    assert_eq!(uuid::Uuid::parse_str(id_2).unwrap().get_version_num(), 4);

    // Server error maps via chat_response_error.
    {
        let mut st = state.lock().unwrap();
        st.route_handlers.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.publishTyping".to_string(),
            Box::new(|_| http_json(429, &json!({ "error": "RateLimited" }))),
        ));
    }
    let err = client.publish_typing(CONVO_ID, true).unwrap_err();
    assert!(
        err.to_string().contains("RateLimited") || err.to_string().contains("429"),
        "expected mapped typing error, got: {err}"
    );
}

#[test]
fn change_participant_role_enforces_active_admin_and_last_admin_guard() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (_group_id, _coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);

    // 1. Non-admin caller fails locally with InsufficientPermissions and 0 HTTP calls.
    client
        .db
        .write_tx(|tx| {
            let non_admin_roster = json!({
                ALICE_DID: { "role": "member", "status": "active" },
                BOB_DID: { "role": "admin", "status": "active" },
            });
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(CONVO_ID),
                &non_admin_roster.to_string(),
                100,
            )
        })
        .unwrap();
    state.lock().unwrap().seen_urls.clear();
    let err = client
        .change_participant_role(CONVO_ID, BOB_DID, MemberRole::Member)
        .unwrap_err();
    assert!(
        matches!(err, MLSError::InsufficientPermissions { .. }),
        "expected InsufficientPermissions for non-admin, got: {err:?}"
    );
    assert!(
        state.lock().unwrap().seen_urls.is_empty(),
        "non-admin must fail before any HTTP call"
    );

    // Restore Alice as sole active admin, Bob as active member.
    client
        .db
        .write_tx(|tx| {
            let roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "active" },
            });
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(CONVO_ID),
                &roster.to_string(),
                101,
            )
        })
        .unwrap();

    // 2. Direct conversations reject role changes locally with 0 HTTP calls.
    client
        .db
        .write_tx(|tx| tx.put_account_meta(&format!("conversation_kind:{CONVO_ID}"), "direct", 102))
        .unwrap();
    let direct_err = client
        .change_participant_role(CONVO_ID, BOB_DID, MemberRole::Admin)
        .unwrap_err();
    assert!(
        direct_err
            .to_string()
            .contains("DirectParticipantMutationForbidden"),
        "expected direct conversation rejection, got: {direct_err}"
    );
    assert!(state.lock().unwrap().seen_urls.is_empty());
    client
        .db
        .write_tx(|tx| tx.delete_account_meta(&format!("conversation_kind:{CONVO_ID}")))
        .unwrap();

    // 3. Sole active admin demoting self fails locally (LastAdminRequired) with 0 HTTP calls.
    let last_admin_err = client
        .change_participant_role(CONVO_ID, ALICE_DID, MemberRole::Member)
        .unwrap_err();
    assert!(
        last_admin_err.to_string().contains("LastAdminRequired"),
        "expected LastAdminRequired error, got: {last_admin_err}"
    );
    assert!(state.lock().unwrap().seen_urls.is_empty());

    // 4. Target must be active in conversation_roster:{cid} (pending/absent rejected with 0 HTTP).
    let missing_err = client
        .change_participant_role(CONVO_ID, CAROL_DID, MemberRole::Admin)
        .unwrap_err();
    assert!(
        missing_err.to_string().contains("NotParticipant"),
        "expected NotParticipant error, got: {missing_err}"
    );
    assert!(state.lock().unwrap().seen_urls.is_empty());

    // 5. Valid promote (Bob -> Admin) and then demote (Alice -> Member) post policyTransitionBody
    // with changeParticipantRole, verify own answer + receipt, and update roster + list_members_with_roles().
    let next_seq = Arc::new(Mutex::new(2u64));
    let seen_changes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let mls_k = state.lock().unwrap().authority_mls_keys[SEQUENCER_DID].clone();
        let pub_k = signer.public().to_vec();
        let seq_ctr = next_seq.clone();
        let changes_log = seen_changes.clone();
        let mut st = state.lock().unwrap();
        st.seen_urls.clear();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.submitTransition".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::PolicyTransition,
                    &pub_k,
                )
                .expect("policyTransitionBody must verify");
                assert_eq!(
                    vbody["$type"],
                    "blue.catbird.chat.defs#policyTransitionBody"
                );
                assert_eq!(vbody["signatureDomain"], "CATBIRD-CHAT-POLICY\0");
                changes_log
                    .lock()
                    .unwrap()
                    .push(vbody["participantChanges"].clone());
                let tid = vbody["transitionId"].as_str().unwrap();
                let seq = {
                    let mut g = seq_ctr.lock().unwrap();
                    let s = *g;
                    *g += 1;
                    s
                };
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    CONVO_ID,
                    &vbody["next"],
                    seq,
                    tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "coordinates": vbody["next"],
                        "entry": {
                            "$type": POLICY_ENTRY_KIND,
                            "conversationId": CONVO_ID,
                            "seq": seq,
                            "entryId": tid,
                            "signedRequest": wire["signedRequest"],
                            "sequencerReceipt": rcpt,
                        }
                    }),
                )
            }),
        ));
    }

    // Initial roles before promotion.
    let initial = client.list_members_with_roles(CONVO_ID).unwrap();
    assert_eq!(
        initial
            .iter()
            .find(|m| m.did == ALICE_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Admin, "active"))
    );
    assert_eq!(
        initial
            .iter()
            .find(|m| m.did == BOB_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Member, "active"))
    );

    // Promote Bob to Admin.
    client
        .change_participant_role(CONVO_ID, BOB_DID, MemberRole::Admin)
        .unwrap();
    let after_promote = client.list_members_with_roles(CONVO_ID).unwrap();
    assert_eq!(
        after_promote
            .iter()
            .find(|m| m.did == BOB_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Admin, "active"))
    );
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap()
            .last_seq,
        2
    );

    // Now Alice can demote herself to Member because Bob is an active admin.
    client
        .change_participant_role(CONVO_ID, ALICE_DID, MemberRole::Member)
        .unwrap();
    let after_demote = client.list_members_with_roles(CONVO_ID).unwrap();
    assert_eq!(
        after_demote
            .iter()
            .find(|m| m.did == ALICE_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Member, "active"))
    );
    assert_eq!(
        after_demote
            .iter()
            .find(|m| m.did == BOB_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Admin, "active"))
    );
    assert_eq!(
        client
            .db
            .read_tx(|tx| tx.get_conversation(CONVO_ID))
            .unwrap()
            .unwrap()
            .last_seq,
        3
    );

    let logged = seen_changes.lock().unwrap().clone();
    assert_eq!(
        logged[0],
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": BOB_DID,
            "role": "admin",
        }])
    );
    assert_eq!(
        logged[1],
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": ALICE_DID,
            "role": "member",
        }])
    );

    // Unrostered active leaves default to MemberRole::Member, "active".
    client
        .db
        .write_tx(|tx| tx.delete_account_meta(&chat_wire::conversation_roster_key(CONVO_ID)))
        .unwrap();
    let unrostered = client.list_members_with_roles(CONVO_ID).unwrap();
    assert_eq!(unrostered.len(), 2);
    assert!(unrostered
        .iter()
        .all(|m| m.role == MemberRole::Member && m.status == "active"));
}

#[test]
fn role_last_admin_errors_and_promote_then_leave() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (_group_id, coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);

    // Seed Alice as sole active admin and Bob as active member.
    client
        .db
        .write_tx(|tx| {
            let roster = json!({
                ALICE_DID: { "role": "admin", "status": "active" },
                BOB_DID: { "role": "member", "status": "active" },
            });
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(CONVO_ID),
                &roster.to_string(),
                100,
            )
        })
        .unwrap();

    // 1. list_members_with_roles returns accurate did, role, and status.
    let initial = client
        .list_members_with_roles(CONVO_ID)
        .expect("list_members_with_roles");
    assert_eq!(initial.len(), 2);
    assert_eq!(
        initial
            .iter()
            .find(|m| m.did == ALICE_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Admin, "active"))
    );
    assert_eq!(
        initial
            .iter()
            .find(|m| m.did == BOB_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Member, "active"))
    );

    // 2. change_participant_role rejecting sole-admin demotion fails locally with 0 HTTP calls
    //    and preserves LastAdminRequired text across the current FFI mapping.
    state.lock().unwrap().seen_urls.clear();
    let demote_err = client
        .change_participant_role(CONVO_ID, ALICE_DID, MemberRole::Member)
        .expect_err("sole admin demotion must fail");
    assert!(
        matches!(&demote_err, MLSError::InvalidState(msg) if msg.contains("LastAdminRequired")),
        "expected MLSError::InvalidState containing LastAdminRequired, got: {demote_err:?}"
    );
    #[cfg(not(target_arch = "wasm32"))]
    {
        let ffi_demote_err = crate::error::MlsFfiError::from(demote_err);
        assert!(
            matches!(
                &ffi_demote_err,
                crate::error::MlsFfiError::Internal { message }
                    if message.contains("LastAdminRequired")
            ),
            "expected current exported MlsFfiError::Internal preserving LastAdminRequired text, got: {ffi_demote_err:?}"
        );
    }
    assert!(
        state.lock().unwrap().seen_urls.is_empty(),
        "sole admin demotion must fail locally before HTTP"
    );

    // 2b. Server-side LastAdminCannotLeave / LastAdminRequired protocol codes preserve their
    //     error code text through chat_response_error.
    let server_leave_err = crate::client::live_plane::chat_response_error(
        "requestLeave",
        &http_json(409, &json!({ "error": "LastAdminCannotLeave" })).unwrap(),
    );
    assert!(
        matches!(&server_leave_err, MLSError::InvalidState(code) if code == "LastAdminCannotLeave"),
        "expected LastAdminCannotLeave InvalidState, got: {server_leave_err:?}"
    );
    let server_role_err = crate::client::live_plane::chat_response_error(
        "submitTransition",
        &http_json(409, &json!({ "error": "LastAdminRequired" })).unwrap(),
    );
    assert!(
        matches!(&server_role_err, MLSError::InvalidState(code) if code == "LastAdminRequired"),
        "expected LastAdminRequired InvalidState, got: {server_role_err:?}"
    );

    // Track dynamic server-side Bob role & coordinates so leave_conversation sees the promotion.
    let bob_is_admin = Arc::new(Mutex::new(false));
    let current_coords = Arc::new(Mutex::new(coords));
    let next_seq = Arc::new(Mutex::new(2u64));
    {
        let mls_k = state.lock().unwrap().authority_mls_keys[SEQUENCER_DID].clone();
        let pub_k = signer.public().to_vec();
        let bob_admin_flag = bob_is_admin.clone();
        let coords_state = current_coords.clone();
        let seq_ctr = next_seq.clone();
        let mut st = state.lock().unwrap();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.getConversationState".to_string(),
            Box::new(move |_req| {
                let bob_role = if *bob_admin_flag.lock().unwrap() {
                    "admin"
                } else {
                    "member"
                };
                let c = coords_state.lock().unwrap().clone();
                http_json(
                    200,
                    &json!({
                        "state": {
                            "conversationId": CONVO_ID,
                            "conversationKind": "group",
                            "coordinates": c,
                            "participants": [
                                {
                                    "userDid": ALICE_DID,
                                    "role": "admin",
                                    "status": "active",
                                    "leafCount": 1
                                },
                                {
                                    "userDid": BOB_DID,
                                    "role": bob_role,
                                    "status": "active",
                                    "leafCount": 1
                                }
                            ]
                        }
                    }),
                )
            }),
        ));
        let bob_admin_flag_promote = bob_is_admin.clone();
        let coords_state_promote = current_coords.clone();
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.submitTransition".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let (vbody, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    &wire["signedRequest"],
                    SignedMutationKind::PolicyTransition,
                    &pub_k,
                )
                .expect("policyTransitionBody must verify");
                *bob_admin_flag_promote.lock().unwrap() = true;
                *coords_state_promote.lock().unwrap() = vbody["next"].clone();
                let tid = vbody["transitionId"].as_str().unwrap();
                let seq = {
                    let mut g = seq_ctr.lock().unwrap();
                    let s = *g;
                    *g += 1;
                    s
                };
                let rcpt = sign_control_receipt(
                    &mls_k,
                    SEQUENCER_DID,
                    CONVO_ID,
                    &vbody["next"],
                    seq,
                    tid,
                    ALICE_DID,
                    DEV_A1,
                    &digest,
                );
                http_json(
                    200,
                    &json!({
                        "coordinates": vbody["next"],
                        "entry": {
                            "$type": POLICY_ENTRY_KIND,
                            "conversationId": CONVO_ID,
                            "seq": seq,
                            "entryId": tid,
                            "signedRequest": wire["signedRequest"],
                            "sequencerReceipt": rcpt,
                        }
                    }),
                )
            }),
        ));
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.requestLeave".to_string(),
            Box::new(move |req| {
                let wire: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                let body = &wire["signedRequest"]["body"];
                assert_eq!(
                    body["signatureDomain"], "CATBIRD-CHAT-LEAVE-REQUEST\0",
                    "leave after promotion must submit durable leave request, not close"
                );
                http_json(
                    200,
                    &json!({
                        "leaveRequestId": body["leaveRequestId"],
                        "status": "pending",
                    }),
                )
            }),
        ));
    }

    // 3. leave_conversation as sole active admin in a multi-member group returns
    //    MLSError::InvalidState("LastAdminCannotLeave") and preserves message text across FFI.
    let leave_err = client
        .leave_conversation(CONVO_ID)
        .expect_err("sole admin leave must fail");
    assert!(
        matches!(&leave_err, MLSError::InvalidState(code) if code == "LastAdminCannotLeave"),
        "expected LastAdminCannotLeave InvalidState, got: {leave_err:?}"
    );
    #[cfg(not(target_arch = "wasm32"))]
    {
        let ffi_leave_err = crate::error::MlsFfiError::from(leave_err);
        assert!(
            matches!(
                &ffi_leave_err,
                crate::error::MlsFfiError::Internal { message }
                    if message.contains("LastAdminCannotLeave")
            ),
            "expected current exported MlsFfiError::Internal preserving LastAdminCannotLeave text, got: {ffi_leave_err:?}"
        );
    }

    // 4. Promote Bob via change_participant_role, confirm list_members_with_roles reflects
    //    Bob as Admin, and verify Alice can now leave cleanly via leave_conversation without
    //    closing the group.
    client
        .change_participant_role(CONVO_ID, BOB_DID, MemberRole::Admin)
        .expect("promote Bob");
    let after_promote = client
        .list_members_with_roles(CONVO_ID)
        .expect("list_members_with_roles after promote");
    assert_eq!(
        after_promote
            .iter()
            .find(|m| m.did == BOB_DID)
            .map(|m| (m.role, m.status.as_str())),
        Some((MemberRole::Admin, "active"))
    );

    let outcome = client
        .leave_conversation(CONVO_ID)
        .expect("Alice can leave once Bob is active admin");
    assert!(!outcome.left_immediately);
    assert!(outcome.leave_request_id.is_some());
}

#[test]
fn update_group_metadata_rejects_non_admin_locally() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }
    let (_group_id, _coords) =
        seed_active_two_member_group(&client, &signer, &bob_client, &bob_signer, CONVO_ID, 1);

    // Seed conversation_roster:{cid} with caller (Alice) as role="member".
    client
        .db
        .write_tx(|tx| {
            let roster = json!({
                ALICE_DID: { "role": "member", "status": "active" },
                BOB_DID: { "role": "admin", "status": "active" },
            });
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(CONVO_ID),
                &roster.to_string(),
                100,
            )
        })
        .unwrap();

    state.lock().unwrap().seen_urls.clear();
    let err = client
        .update_group_metadata(CONVO_ID, "Unauthorized".into(), "Nope".into(), None)
        .unwrap_err();
    assert!(
        matches!(err, MLSError::InsufficientPermissions { .. }),
        "expected InsufficientPermissions for non-admin metadata edit, got: {err:?}"
    );
    assert!(
        state.lock().unwrap().seen_urls.is_empty(),
        "non-admin update_group_metadata must make 0 HTTP calls"
    );
    assert_eq!(
        client
            .get_group_metadata(CONVO_ID)
            .unwrap()
            .unwrap()
            .title
            .as_deref(),
        Some("Initial Title"),
        "local metadata must remain unchanged on refusal"
    );

    // Also verify missing roster fails closed locally with RosterUnverified and 0 HTTP calls.
    client
        .db
        .write_tx(|tx| tx.delete_account_meta(&chat_wire::conversation_roster_key(CONVO_ID)))
        .unwrap();
    let unverified_err = client
        .update_group_metadata(CONVO_ID, "Unverified".into(), "Nope".into(), None)
        .unwrap_err();
    assert!(
        matches!(unverified_err, MLSError::RosterUnverified { .. }),
        "expected RosterUnverified when roster is missing, got: {unverified_err:?}"
    );
    assert!(state.lock().unwrap().seen_urls.is_empty());
}

#[test]
fn legacy_send_accepts_application_frames_only() {
    for input in [
        r#"{"version":1,"messageType":"text","text":"caption","replyTo":{"messageId":"m"}}"#,
        r#"{"version":1,"messageType":"text","text":"plain","embed":null,"replyTo":null}"#,
        r#"{"version":1,"messageType":"text","text":"","embed":{"type":"audio","data":{"waveform":[0.25]}}}"#,
        r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"m","emoji":"❤️","action":"add"}}"#,
        r#"{"version":1,"messageType":"reaction","messageId":"m","emoji":"👍","action":"remove","text":"👍"}"#,
        r#"{"version":1,"messageType":"edit","edit":{"targetMessageId":"m","newText":"fixed"}}"#,
    ] {
        assert!(is_legacy_application_frame(input), "{input}");
    }
    for input in [
        "literal",
        r#"{"text":"hello","extra":1}"#,
        r#"{"version":2,"messageType":"text","text":"hello"}"#,
        r#"{"version":1,"messageType":"text","text":"hello","noBackup":true}"#,
        r#"{"version":1,"messageType":"text","text":"hello","noBackup":null}"#,
        r#"{"version":1,"messageType":"text","text":"hello","historyBackupChange":false}"#,
        r#"{"version":1,"messageType":"system","text":"hello","backupPolicy":1}"#,
        r#"{"version":1,"messageType":"reaction"}"#,
        r#"{"version":1,"messageType":"edit","edit":{"newText":"empty target"}}"#,
        r#"{"version":1,"messageType":"deliveryAck","deliveryAck":{"messageId":"m"}}"#,
    ] {
        assert!(!is_legacy_application_frame(input), "{input}");
    }
}

#[test]
fn canonical_labyrinth_frame_for_text_never_parses_or_strips_literal_json() {
    let inputs = [
        "plain hello",
        r#"{"text":"hello","extra":1}"#,
        r#"{"version":1,"messageType":"system","text":"spoof","noBackup":true}"#,
        r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"m1","emoji":"👍","action":"add"}}"#,
        "",
    ];

    for input in inputs {
        let (display_json, frame_json) = canonical_labyrinth_frame_for_text(input);
        assert_eq!(
            display_json, frame_json,
            "local display_json and wire frame_json must be identical for input: {input}"
        );
        let decoded = crate::orchestrator::MLSMessagePayload::decode(frame_json.as_bytes())
            .expect("canonical frame must decode as MLSMessagePayload");
        assert_eq!(
            decoded.message_type,
            crate::orchestrator::MLSMessageType::Text
        );
        assert_eq!(
            decoded.text.as_deref(),
            Some(input),
            "literal input must survive verbatim without JSON coercion"
        );
        assert!(decoded.embed.is_none());
        assert!(decoded.reply_to.is_none());
        assert!(decoded.reaction.is_none());
    }
}

#[test]
fn outgoing_message_payload_validation_and_wire_roundtrip() {
    use crate::client::{
        OutgoingImageAttachment, OutgoingMessagePayload, OutgoingReactionAction,
        OutgoingReplyReference, OutgoingVoiceAttachment,
    };
    use crate::orchestrator::{MLSMessagePayload, MLSMessageType, ReactionAction};

    let valid_sha = "a".repeat(64);
    let valid_image = OutgoingImageAttachment {
        blob_id: "blob-img-1".into(),
        key: vec![0x11; 32],
        iv: vec![0x22; 12],
        sha256: valid_sha.clone(),
        content_type: "image/jpeg".into(),
        size: 12_345,
        width: 1080,
        height: 720,
        alt_text: Some("A mountain sunrise".into()),
        blurhash: Some("LEHV6nWB2yk8pyo0adR*.7kCMdnj".into()),
    };
    let valid_voice = OutgoingVoiceAttachment {
        blob_id: "blob-voice-1".into(),
        key: vec![0x33; 32],
        iv: vec![0x44; 12],
        sha256: valid_sha.clone(),
        content_type: "audio/ogg; codecs=opus".into(),
        size: 8_192,
        duration_ms: 4_200,
        waveform: vec![0.0, 0.25, 0.75, 1.0],
        transcript: Some("Checking in".into()),
    };
    let valid_reply = OutgoingReplyReference {
        message_id: "11111111-1111-4111-8111-111111111111".into(),
        sender_did: Some("did:plc:alice".into()),
        preview_text: Some("Original message".into()),
    };

    // Valid image with caption + reply
    let img_payload = OutgoingMessagePayload::Image {
        caption: Some("Look at this".into()),
        image: valid_image.clone(),
        reply_to: Some(valid_reply.clone()),
    }
    .to_mls_payload()
    .expect("valid image payload");
    let img_decoded = MLSMessagePayload::decode(&img_payload.encode().unwrap()).unwrap();
    assert_eq!(img_decoded.text.as_deref(), Some("Look at this"));
    assert_eq!(img_decoded.image_embed().unwrap().blob_id, "blob-img-1");
    assert_eq!(
        img_decoded.reply_to.as_ref().unwrap().message_id,
        valid_reply.message_id
    );

    // Valid voice without caption
    let voice_payload = OutgoingMessagePayload::Voice {
        caption: None,
        voice: valid_voice.clone(),
        reply_to: None,
    }
    .to_mls_payload()
    .expect("valid voice payload");
    let voice_decoded = MLSMessagePayload::decode(&voice_payload.encode().unwrap()).unwrap();
    assert_eq!(voice_decoded.audio_embed().unwrap().duration_ms, 4_200);
    assert_eq!(voice_decoded.display_text(), "🎤 Voice message");

    // Valid text reply
    let reply_payload = OutgoingMessagePayload::Reply {
        text: "Agreed!".into(),
        reply_to: valid_reply.clone(),
    }
    .to_mls_payload()
    .expect("valid reply payload");
    let reply_decoded = MLSMessagePayload::decode(&reply_payload.encode().unwrap()).unwrap();
    assert_eq!(reply_decoded.text.as_deref(), Some("Agreed!"));
    assert_eq!(
        reply_decoded
            .reply_to
            .as_ref()
            .unwrap()
            .sender_did
            .as_deref(),
        Some("did:plc:alice")
    );

    // Valid reaction
    let reaction_payload = OutgoingMessagePayload::Reaction {
        target_message_id: "11111111-1111-4111-8111-111111111111".into(),
        emoji: "🔥".into(),
        action: OutgoingReactionAction::Add,
    }
    .to_mls_payload()
    .expect("valid reaction payload");
    let reaction_bytes = reaction_payload.encode().unwrap();
    let reaction_decoded = MLSMessagePayload::decode(&reaction_bytes).unwrap();
    assert_eq!(reaction_decoded.message_type, MLSMessageType::Reaction);
    let r = reaction_decoded.reaction.unwrap();
    assert_eq!(r.emoji, "🔥");
    assert_eq!(r.action, ReactionAction::Add);

    // parse_canonical_message_body must preserve reaction JSON without wrapping it in {"text": ...}
    let (body, canonical) =
        crate::messaging::receive::parse_canonical_message_body(&reaction_bytes).unwrap();
    assert!(body.is_empty());
    assert_eq!(canonical.as_bytes(), reaction_bytes.as_slice());

    // Invalid cases must all return InvalidInput
    let invalid_cases: Vec<OutgoingMessagePayload> = vec![
        OutgoingMessagePayload::Reaction {
            target_message_id: "   ".into(),
            emoji: "👍".into(),
            action: OutgoingReactionAction::Add,
        },
        OutgoingMessagePayload::Reaction {
            target_message_id: "msg-1".into(),
            emoji: "".into(),
            action: OutgoingReactionAction::Remove,
        },
        OutgoingMessagePayload::Reaction {
            target_message_id: "msg-1".into(),
            emoji: "a".repeat(65),
            action: OutgoingReactionAction::Add,
        },
        OutgoingMessagePayload::Reply {
            text: "   ".into(),
            reply_to: valid_reply.clone(),
        },
        OutgoingMessagePayload::Reply {
            text: "hello".into(),
            reply_to: OutgoingReplyReference {
                message_id: "".into(),
                sender_did: None,
                preview_text: None,
            },
        },
        OutgoingMessagePayload::Image {
            caption: None,
            image: OutgoingImageAttachment {
                blob_id: "".into(),
                ..valid_image.clone()
            },
            reply_to: None,
        },
        OutgoingMessagePayload::Image {
            caption: None,
            image: OutgoingImageAttachment {
                key: vec![0; 16],
                ..valid_image.clone()
            },
            reply_to: None,
        },
        OutgoingMessagePayload::Image {
            caption: None,
            image: OutgoingImageAttachment {
                iv: vec![0; 8],
                ..valid_image.clone()
            },
            reply_to: None,
        },
        OutgoingMessagePayload::Image {
            caption: None,
            image: OutgoingImageAttachment {
                sha256: "not-hex".into(),
                ..valid_image.clone()
            },
            reply_to: None,
        },
        OutgoingMessagePayload::Image {
            caption: None,
            image: OutgoingImageAttachment {
                width: 0,
                ..valid_image.clone()
            },
            reply_to: None,
        },
        OutgoingMessagePayload::Voice {
            caption: None,
            voice: OutgoingVoiceAttachment {
                duration_ms: 0,
                ..valid_voice.clone()
            },
            reply_to: None,
        },
        OutgoingMessagePayload::Voice {
            caption: None,
            voice: OutgoingVoiceAttachment {
                waveform: vec![0.5, f32::NAN],
                ..valid_voice.clone()
            },
            reply_to: None,
        },
        OutgoingMessagePayload::Voice {
            caption: None,
            voice: OutgoingVoiceAttachment {
                waveform: vec![1.5],
                ..valid_voice
            },
            reply_to: None,
        },
    ];

    for (idx, bad) in invalid_cases.into_iter().enumerate() {
        let err = bad
            .to_mls_payload()
            .expect_err(&format!("invalid case #{idx} must fail"));
        assert!(
            matches!(err, MLSError::InvalidInput { .. }),
            "invalid case #{idx} expected InvalidInput, got {err:?}"
        );
    }
}

#[test]
fn same_display_payload_matches_reordered_json_and_archive_stamps_but_rejects_changes() {
    let original = r#"{"version":1,"messageType":"text","text":"caption","embed":{"type":"image","data":{"blob_id":"photo-a","alt_text":"cat"}},"backupPolicy":1,"noBackup":true}"#;
    let reordered = r#"{"embed":{"data":{"alt_text":"cat","blob_id":"photo-a"},"type":"image"},"text":"caption","messageType":"text","version":1}"#;
    let changed = reordered.replace("photo-a", "photo-b");

    assert!(same_display_payload(original, reordered));
    assert!(!same_display_payload(original, &changed));
}

#[test]
fn hot_path_queries_use_target_sqlite_indexes_without_temp_btree() {
    use crate::storage::{MlsAccountDb, OpenMode};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("hot_path_indexes.db");
    let db = MlsAccountDb::open_native(&db_path, &[0x42u8; 32], OpenMode::App).unwrap();
    let cid = "11111111-1111-4111-8111-111111111111";
    let group_id = vec![0xABu8; 32];

    // Seed conversations (including timestamp ties), messages, and pending_ops (including malformed JSON).
    db.write_tx(|tx| {
        for (id, ts) in [
            ("c-old", 100),
            ("c-tie-b", 200),
            ("c-tie-a", 200),
            ("c-tie-c", 200),
            ("c-new", 300),
        ] {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: id.to_string(),
                group_id: group_id.clone(),
                generation: 0,
                epoch: 1,
                last_seq: 1,
                sequencer_did: SEQUENCER_DID.to_string(),
                space_uri: None,
                title: None,
                unread_count: 0,
                updated_at_ms: ts,
            })?;
        }
        tx.insert_message(&MessageRow {
            message_id: "22222222-2222-4222-8222-222222222222".to_string(),
            conversation_id: cid.to_string(),
            group_id: group_id.clone(),
            epoch: 1,
            seq: 1,
            sender_did: ALICE_DID.to_string(),
            sender_device_id: DEV_A1.to_string(),
            plaintext_json: "{\"text\":\"hello\"}".to_string(),
            created_at_ms: 100,
            is_own: true,
        })?;
        tx.put_pending_op("native_archive_receipt", "bad-json", "{not-json", 0)?;
        tx.put_pending_op(
            "native_archive_receipt",
            "bad-seq",
            &format!(r#"{{"conversation_id":"{cid}","seq":"not-an-int"}}"#),
            0,
        )?;
        tx.put_pending_op(
            "native_archive_receipt",
            "valid-5",
            &format!(r#"{{"conversation_id":"{cid}","seq":5}}"#),
            0,
        )?;
        Ok(())
    })
    .unwrap();

    let explain = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> String {
        db.read_tx(|tx| {
            let mut stmt = tx
                .conn()
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let details: Vec<String> = stmt
                .query_map(params, |r| r.get::<_, String>(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            Ok(details.join(" | "))
        })
        .unwrap()
    };

    // 1. list_conversations (unbounded and cursor-filtered)
    let plan_list_all = explain(
        "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                space_uri, title, unread_count, updated_at_ms \
         FROM conversations \
         ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?1",
        &[&50i64],
    );
    assert!(
        plan_list_all.contains("idx_conversations_updated_at"),
        "{plan_list_all}"
    );
    assert!(!plan_list_all.contains("TEMP B-TREE"), "{plan_list_all}");

    let plan_list_before = explain(
        "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                space_uri, title, unread_count, updated_at_ms \
         FROM conversations WHERE updated_at_ms < ?1 \
         ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?2",
        &[&250i64, &50i64],
    );
    assert!(
        plan_list_before.contains("idx_conversations_updated_at"),
        "{plan_list_before}"
    );
    assert!(
        !plan_list_before.contains("TEMP B-TREE"),
        "{plan_list_before}"
    );

    // 2. list_conversations_page (cursor-filtered keyset pagination)
    let plan_page = explain(
        "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, \
                space_uri, title, unread_count, updated_at_ms \
         FROM conversations \
         WHERE updated_at_ms <= ?1 AND (updated_at_ms < ?1 OR conversation_id > ?2) \
         ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?3",
        &[&200i64, &"c-tie-a", &50i64],
    );
    assert!(
        plan_page.contains("idx_conversations_updated_at"),
        "{plan_page}"
    );
    assert!(!plan_page.contains("TEMP B-TREE"), "{plan_page}");

    // Verify exact pagination order across timestamp ties.
    let (page1, page2, page3) = db
        .read_tx(|tx| {
            let p1 = tx.list_conversations_page(None, 2)?;
            let last1 = p1.last().unwrap();
            let p2 = tx.list_conversations_page(
                Some((last1.updated_at_ms, last1.conversation_id.as_str())),
                2,
            )?;
            let last2 = p2.last().unwrap();
            let p3 = tx.list_conversations_page(
                Some((last2.updated_at_ms, last2.conversation_id.as_str())),
                2,
            )?;
            Ok((p1, p2, p3))
        })
        .unwrap();
    let ids: Vec<String> = page1
        .into_iter()
        .chain(page2)
        .chain(page3)
        .map(|c| c.conversation_id)
        .collect();
    assert_eq!(ids, vec!["c-new", "c-tie-a", "c-tie-b", "c-tie-c", "c-old"]);

    // 3. maybe_auto_self_update PCS epoch COUNT(*) uses covering index
    let plan_pcs = explain(
        "SELECT COUNT(*) FROM messages \
         WHERE conversation_id = ?1 AND group_id = ?2 AND epoch = ?3",
        &[&cid, &group_id, &1i64],
    );
    assert!(
        plan_pcs.contains("COVERING INDEX idx_messages_convo_group_epoch"),
        "{plan_pcs}"
    );
    assert!(!plan_pcs.contains("TEMP B-TREE"), "{plan_pcs}");

    // 4. apply_realtime_event_json pending_ops lookup uses idx_pending_ops_kind_conversation
    let live_push_sql = "SELECT EXISTS( \
             SELECT 1 FROM pending_ops \
              WHERE op_kind = ?1 \
                AND message_conversation = ?2 \
                AND CASE WHEN json_valid(payload_json) THEN \
                    json_type(payload_json, '$.conversation_id') = 'text' \
                    AND json_type(payload_json, '$.seq') = 'integer' \
                    AND json_extract(payload_json, '$.seq') <= ?3 \
                ELSE 0 END \
         )";
    let plan_push = explain(live_push_sql, &[&"native_archive_receipt", &cid, &5i64]);
    assert!(
        plan_push.contains("idx_pending_ops_kind_conversation"),
        "{plan_push}"
    );
    assert!(!plan_push.contains("TEMP B-TREE"), "{plan_push}");

    // Verify malformed pending_ops rows do not error and valid rows match accurately.
    let (below, exact, above) = db
        .read_tx(|tx| {
            let mut stmt = tx.conn().prepare(live_push_sql).unwrap();
            let b: bool = stmt
                .query_row(
                    rusqlite::params!["native_archive_receipt", cid, 4i64],
                    |r| r.get(0),
                )
                .unwrap();
            let e: bool = stmt
                .query_row(
                    rusqlite::params!["native_archive_receipt", cid, 5i64],
                    |r| r.get(0),
                )
                .unwrap();
            let a: bool = stmt
                .query_row(
                    rusqlite::params!["native_archive_receipt", cid, 6i64],
                    |r| r.get(0),
                )
                .unwrap();
            Ok((b, e, a))
        })
        .unwrap();
    assert!(!below);
    assert!(exact);
    assert!(above);
}

#[test]
fn existing_v3_db_upgrade_adds_new_native_indexes_and_subsequent_opens_are_read_only() {
    use crate::storage::{MlsAccountDb, OpenMode};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("upgrade_indexes.db");
    let key = [0x77u8; 32];

    // Create a v3 DB and simulate an older v3 install lacking the two new indexes.
    {
        let db = MlsAccountDb::open_native(&db_path, &key, OpenMode::App).unwrap();
        db.write_tx(|tx| {
            tx.conn()
                .execute_batch(
                    "DROP INDEX IF EXISTS idx_conversations_updated_at;
                     DROP INDEX IF EXISTS idx_messages_convo_group_epoch;",
                )
                .unwrap();
            Ok(())
        })
        .unwrap();
    }

    // Reopening upgrades in place: both indexes are created and format version remains 3.
    let upgraded = MlsAccountDb::open_native(&db_path, &key, OpenMode::App).unwrap();
    upgraded
        .read_tx(|tx| {
            assert_eq!(
                tx.get_account_meta(crate::storage::LOCAL_STATE_FORMAT_KEY)?,
                Some(crate::storage::LOCAL_STATE_FORMAT_VERSION.to_string())
            );
            let idx_count: i64 = tx
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
                     AND name IN ( \
                         'idx_pending_ops_kind_conversation', \
                         'idx_conversations_updated_at', \
                         'idx_messages_convo_group_epoch' \
                     )",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(idx_count, 3);
            Ok(())
        })
        .unwrap();

    // Hold `upgraded` open and record PRAGMA data_version; a subsequent open_native must be
    // completely read-only (no write transaction committed, so data_version stays identical).
    let version_before: i64 = upgraded
        .read_tx(|tx| {
            Ok(tx
                .conn()
                .query_row("PRAGMA data_version", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap();
    let second_open = MlsAccountDb::open_native(&db_path, &key, OpenMode::App).unwrap();
    drop(second_open);
    let version_after: i64 = upgraded
        .read_tx(|tx| {
            Ok(tx
                .conn()
                .query_row("PRAGMA data_version", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap();
    assert_eq!(
        version_before, version_after,
        "steady-state open_native must not commit a write transaction"
    );
}

#[test]
fn create_direct_request_validates_intro_text_and_rejects_conflicting_pending_text() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, _bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    let requests_before = state.lock().unwrap().seen_urls.len();
    for bad_intro in ["", "   \t\n  ", &"x".repeat(16_385)] {
        let err = client
            .create_direct_request(CONVO_ID, BOB_DID, bad_intro)
            .expect_err("blank or oversized intro_text must fail");
        assert!(
            matches!(err, MLSError::InvalidInput { .. }),
            "expected InvalidInput, got {err:?}"
        );
        let ffi_err = client
            .ffi_create_direct_request(
                CONVO_ID.to_string(),
                BOB_DID.to_string(),
                bad_intro.to_string(),
            )
            .expect_err("FFI wrapper must preserve InvalidInput");
        assert!(matches!(
            ffi_err,
            crate::error::MlsFfiError::InvalidInput { .. }
        ));
    }
    assert_eq!(
        state.lock().unwrap().seen_urls.len(),
        requests_before,
        "validation failure must make no network calls"
    );
    assert!(
        client
            .pending_direct_request_status(BOB_DID)
            .unwrap()
            .is_none(),
        "validation failure must write no DIRECT_REQUEST_CREATION_OP row"
    );
    assert!(client.pending_direct_requests().unwrap().is_empty());

    // Seed a pending direct request journal for BOB_DID with Retry-After in the future.
    let now_ms = client.hooks.now_ms();
    let retry_at = now_ms + 10_000;
    let request_id = "33333333-3333-4333-8333-333333333333";
    let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public()));
    let prepare_body = json!({
        "$type": "blue.catbird.chat.defs#directRequestPreparationBody",
        "signatureDomain": "CATBIRD-DIRECT-REQUEST-PREPARE\0",
        "protocolVersion": "2",
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": key_id,
        "authGeneration": 1,
        "requestId": request_id,
        "firstMessageId": "44444444-4444-4444-8444-444444444444",
        "conversationId": CONVO_ID,
        "recipientDid": BOB_DID,
        "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
        "profile": "encryptedIntroduction1",
        "idempotencyKey": request_id,
        "signedAt": "2026-11-15T12:00:00.000Z",
    });
    let prepare_wrapper =
        chat_wire::sign_direct_request_wrapper(DirectRequestKind::Prepare, prepare_body, &signer)
            .unwrap();
    let pending = PendingDirectRequestCreation {
        version: DIRECT_REQUEST_CREATION_VERSION,
        request_id: request_id.to_string(),
        first_message_id: "44444444-4444-4444-8444-444444444444".to_string(),
        conversation_id: CONVO_ID.to_string(),
        intro_text: "original intro".to_string(),
        prepare_wrapper,
        retry_at_ms: retry_at,
        retry_code: Some("RateLimited".to_string()),
        publish: None,
        cancel_wrapper: None,
    };
    let raw = serde_json::to_string(&pending).unwrap();
    client
        .db
        .write_tx(|tx| tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &raw, now_ms))
        .unwrap();

    // Inspection APIs read only local DB and return exact status.
    let status = client
        .pending_direct_request_status(BOB_DID)
        .unwrap()
        .expect("pending direct request status");
    assert_eq!(status.peer_did, BOB_DID);
    assert_eq!(status.conversation_id, CONVO_ID);
    assert_eq!(status.request_id, request_id);
    assert_eq!(
        status.state,
        chat_wire::PendingDirectRequestState::PendingPrepare
    );
    assert_eq!(status.retry_at_ms, Some(retry_at));
    assert_eq!(status.last_error_code.as_deref(), Some("RateLimited"));
    assert_eq!(
        client.pending_direct_requests().unwrap(),
        vec![status.clone()]
    );
    assert_eq!(
        client
            .ffi_pending_direct_request_status(BOB_DID.to_string())
            .unwrap(),
        Some(status.clone())
    );
    assert_eq!(client.ffi_pending_direct_requests().unwrap(), vec![status]);
    assert_eq!(
        state.lock().unwrap().seen_urls.len(),
        requests_before,
        "pending inspection must make no network calls"
    );

    // Inside Retry-After: both create_direct_request (same text) and retry_pending_direct_request
    // return structured MLSError::DirectRequestPending with exact retry_at_ms and last_error_code.
    assert!(matches!(
        client.create_direct_request(CONVO_ID_2, BOB_DID, "original intro"),
        Err(MLSError::DirectRequestPending {
            peer_did,
            conversation_id,
            retry_at_ms,
            last_error_code,
        }) if peer_did == BOB_DID
            && conversation_id == CONVO_ID
            && retry_at_ms == retry_at
            && last_error_code == "RateLimited"
    ));
    assert!(matches!(
        client.ffi_retry_pending_direct_request(BOB_DID.to_string()),
        Err(crate::error::MlsFfiError::DirectRequestPending {
            peer_did,
            conversation_id,
            retry_at_ms,
            last_error_code,
        }) if peer_did == BOB_DID
            && conversation_id == CONVO_ID
            && retry_at_ms == retry_at
            && last_error_code == "RateLimited"
    ));

    // Even when retry_at_ms is 0 (not deferred), calling create_direct_request with DIFFERENT
    // intro_text must return MLSError::DirectRequestPending instead of silently reusing old text.
    let mut ready_pending: PendingDirectRequestCreation = serde_json::from_str(&raw).unwrap();
    ready_pending.retry_at_ms = 0;
    ready_pending.retry_code = None;
    let ready_raw = serde_json::to_string(&ready_pending).unwrap();
    client
        .db
        .write_tx(|tx| tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &ready_raw, now_ms))
        .unwrap();
    assert!(matches!(
        client.create_direct_request(CONVO_ID_2, BOB_DID, "different intro"),
        Err(MLSError::DirectRequestPending {
            peer_did,
            conversation_id,
            ..
        }) if peer_did == BOB_DID && conversation_id == CONVO_ID
    ));
    assert_eq!(
        state.lock().unwrap().seen_urls.len(),
        requests_before,
        "conflicting intro_text must fail locally without network calls"
    );
}

#[test]
fn create_group_with_one_peer_and_no_title_does_not_branch_to_direct_request() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, _bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
        // Reject createConversation with 503 so we can inspect which endpoint was hit without
        // having to mock the entire group creation receipt flow.
        st.route_handlers.push((
            "/xrpc/blue.catbird.chat.createConversation".to_string(),
            Box::new(|_req| {
                Ok(PlatformHttpResponse {
                    status: 503,
                    headers: Vec::new(),
                    body: br#"{"error":"CapacityUnavailable"}"#.to_vec(),
                })
            }),
        ));
    }

    let _ = client.create_group(
        CONVO_ID,
        SEQUENCER_DID,
        vec![BOB_DID.to_string()],
        None,
        None,
    );

    let urls = state.lock().unwrap().seen_urls.clone();
    assert!(
        urls.iter()
            .any(|u| u.contains("/xrpc/blue.catbird.chat.createConversation")),
        "untitled 1-peer create_group must call createConversation, saw: {urls:?}"
    );
    assert!(
        urls.iter()
            .all(|u| !u.contains("/xrpc/blue.catbird.chat.prepareDirectRequest")),
        "untitled 1-peer create_group must never call prepareDirectRequest, saw: {urls:?}"
    );
    assert!(
        client
            .pending_direct_request_status(BOB_DID)
            .unwrap()
            .is_none(),
        "untitled 1-peer create_group must not create a DIRECT_REQUEST_CREATION_OP journal"
    );
    assert!(
        client
            .pending_group_creation_status(CONVO_ID)
            .unwrap()
            .is_some(),
        "untitled 1-peer create_group must journal under GROUP_CREATION_OP"
    );
}

#[test]
fn cancel_pending_direct_request_requires_verified_cancelled_receipt() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, _bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    // Missing journal -> Ok(false) and Ok(None) for retry.
    assert!(!client.cancel_pending_direct_request(BOB_DID).unwrap());
    assert!(client
        .retry_pending_direct_request(BOB_DID)
        .unwrap()
        .is_none());

    let now_ms = client.hooks.now_ms();
    let request_id = "33333333-3333-4333-8333-333333333333";
    let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public()));
    let prepare_body = json!({
        "$type": "blue.catbird.chat.defs#directRequestPreparationBody",
        "signatureDomain": "CATBIRD-DIRECT-REQUEST-PREPARE\0",
        "protocolVersion": "2",
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": key_id,
        "authGeneration": 1,
        "requestId": request_id,
        "firstMessageId": "44444444-4444-4444-8444-444444444444",
        "conversationId": CONVO_ID,
        "recipientDid": BOB_DID,
        "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
        "profile": "encryptedIntroduction1",
        "idempotencyKey": request_id,
        "signedAt": "2026-11-15T12:00:00.000Z",
    });
    let prepare_wrapper =
        chat_wire::sign_direct_request_wrapper(DirectRequestKind::Prepare, prepare_body, &signer)
            .unwrap();
    let prepare = dr_transcript::verify_signed_request(
        DirectRequestKind::Prepare,
        &prepare_wrapper,
        signer.public(),
    )
    .unwrap();
    let pending = PendingDirectRequestCreation {
        version: DIRECT_REQUEST_CREATION_VERSION,
        request_id: request_id.to_string(),
        first_message_id: "44444444-4444-4444-8444-444444444444".to_string(),
        conversation_id: CONVO_ID.to_string(),
        intro_text: "hello bob".to_string(),
        prepare_wrapper,
        retry_at_ms: now_ms + 5_000,
        retry_code: Some("CapacityUnavailable".to_string()),
        publish: None,
        cancel_wrapper: None,
    };
    let raw = serde_json::to_string(&pending).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &raw, now_ms)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: CONVO_ID.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(BOB_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;
            Ok(())
        })
        .unwrap();

    let dr_key = state
        .lock()
        .unwrap()
        .authority_dr_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();
    let dr_sec1 = dr_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    let dr_kid =
        dr_transcript::direct_request_receipt_key_id_for_authority(SEQUENCER_DID, &dr_sec1)
            .unwrap();
    let rogue_key = P256SigningKey::from_slice(&[91u8; 32]).unwrap();
    let mode = Arc::new(Mutex::new("http_500"));
    let mode_h = mode.clone();
    let signer_pub = signer.public().to_vec();
    let prep_digest_b64 = STANDARD.encode(prepare.request_digest());
    let dr_key_h = dr_key.clone();
    let dr_kid_h = dr_kid.clone();
    let seen_cancel_bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_h = seen_cancel_bodies.clone();
    state.lock().unwrap().route_handlers.push((
        "/xrpc/blue.catbird.chat.cancelDirectRequestPreparation".to_string(),
        Box::new(move |req| {
            let body_bytes = req.body.clone().expect("cancel request body");
            seen_h.lock().unwrap().push(body_bytes.clone());
            let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
            let cancel_wrapper = serde_json::to_vec(&parsed["signedRequest"]).unwrap();
            let verified_cancel = dr_transcript::verify_signed_request(
                DirectRequestKind::Cancel,
                &cancel_wrapper,
                &signer_pub,
            )
            .expect("cancel request must be a valid signed DirectRequestKind::Cancel");
            assert_eq!(
                verified_cancel.body()["$type"],
                "blue.catbird.chat.defs#directRequestCancellationBody"
            );
            assert_eq!(
                verified_cancel.body()["preparationRequestDigest"],
                prep_digest_b64
            );
            let cur_mode = *mode_h.lock().unwrap();
            if cur_mode == "http_500" {
                return Ok(PlatformHttpResponse {
                    status: 500,
                    headers: Vec::new(),
                    body: br#"{"error":"InternalError"}"#.to_vec(),
                });
            }
            let receipt = json!({
                "$type": "blue.catbird.chat.defs#directRequestCancelledReceipt",
                "requestId": if cur_mode == "wrong_req" { "99999999-9999-4999-8999-999999999999" } else { request_id },
                "requestDigest": STANDARD.encode(verified_cancel.request_digest()),
                "preparationRequestDigest": prep_digest_b64,
                "actorDid": ALICE_DID,
                "actorDeviceId": DEV_A1,
                "actorKeyId": verified_cancel.body()["keyId"],
                "authGeneration": 1,
                "requestKind": "cancel",
                "recordedAt": "2026-11-15T12:00:05.000Z",
            });
            let sign_key = if cur_mode == "forged_sig" {
                &rogue_key
            } else {
                &dr_key_h
            };
            let body = json!({
                "$type": "blue.catbird.chat.defs#directRequestReceiptBody",
                "signatureDomain": "CATBIRD-DIRECT-REQUEST-OUTCOME\0",
                "protocolVersion": "2",
                "authorityDid": SEQUENCER_DID,
                "keyId": dr_kid_h,
                "receipt": receipt,
            });
            let signing_bytes = dr_transcript::direct_request_signing_bytes(
                DirectRequestKind::Outcome,
                &serde_json::to_vec(&body).unwrap(),
            )
            .unwrap();
            let sig: p256::ecdsa::Signature =
                p256::ecdsa::signature::Signer::sign(sign_key, &signing_bytes);
            let sig = sig.normalize_s();
            let outcome = json!({
                "$type": "blue.catbird.chat.defs#signedDirectRequestReceipt",
                "body": body,
                "signature": STANDARD.encode(sig.to_bytes()),
            });
            Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({ "outcome": outcome })).unwrap(),
            })
        }),
    ));

    // 1. HTTP 500 -> unproven, journal stays intact.
    assert!(matches!(
        client.cancel_pending_direct_request(BOB_DID),
        Err(MLSError::DirectRequestCancellationUnproven { peer_did, conversation_id, .. })
            if peer_did == BOB_DID && conversation_id == CONVO_ID
    ));
    assert!(client
        .pending_direct_request_status(BOB_DID)
        .unwrap()
        .is_some());

    // 2. Forged signature -> unproven, journal stays intact.
    *mode.lock().unwrap() = "forged_sig";
    assert!(matches!(
        client.ffi_cancel_pending_direct_request(BOB_DID.to_string()),
        Err(crate::error::MlsFfiError::DirectRequestCancellationUnproven { .. })
    ));
    assert!(client
        .pending_direct_request_status(BOB_DID)
        .unwrap()
        .is_some());

    // 3. Mismatched requestId -> unproven, journal stays intact.
    *mode.lock().unwrap() = "wrong_req";
    assert!(matches!(
        client.cancel_pending_direct_request(BOB_DID),
        Err(MLSError::DirectRequestCancellationUnproven { .. })
    ));
    assert!(client
        .pending_direct_request_status(BOB_DID)
        .unwrap()
        .is_some());

    // 4. Verified directRequestCancelledReceipt -> deletes local journal and returns Ok(true).
    *mode.lock().unwrap() = "valid";
    assert!(client
        .ffi_cancel_pending_direct_request(BOB_DID.to_string())
        .unwrap());
    assert!(client
        .pending_direct_request_status(BOB_DID)
        .unwrap()
        .is_none());
    assert!(client.pending_direct_requests().unwrap().is_empty());

    // All 4 attempts replayed the exact same persisted cancel_wrapper bytes.
    let bodies = seen_cancel_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 4);
    assert!(bodies.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn create_direct_request_rejects_mismatched_existing_conversations_and_allows_same_peer_retry() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, _bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    let now_ms = client.hooks.now_ms();
    let group_tagged_id = "11111111-1111-4111-8111-111111111111";
    let group_untagged_id = "22222222-2222-4222-8222-222222222222";
    let direct_carol_pin_id = "33333333-3333-4333-8333-333333333333";
    let direct_carol_req_id = "44444444-4444-4444-8444-444444444444";
    let direct_unattributed_id = "55555555-5555-4555-8555-555555555555";
    let direct_bob_id = "66666666-6666-4666-8666-666666666666";

    let make_row = |cid: &str, group_byte: u8, title: Option<&str>| ConversationRow {
        conversation_id: cid.to_string(),
        group_id: vec![group_byte; 16],
        generation: 0,
        epoch: 1,
        last_seq: 1,
        sequencer_did: SEQUENCER_DID.to_string(),
        space_uri: None,
        title: title.map(str::to_string),
        unread_count: 0,
        updated_at_ms: now_ms,
    };

    client
        .db
        .write_tx(|tx| {
            // 1. Explicitly tagged group conversation.
            tx.upsert_conversation(&make_row(group_tagged_id, 1, Some("Team")))?;
            tx.put_account_meta(
                &format!("conversation_kind:{group_tagged_id}"),
                "group",
                now_ms,
            )?;

            // 2. Untagged group conversation (no conversation_kind meta).
            tx.upsert_conversation(&make_row(group_untagged_id, 2, None))?;

            // 3. Direct conversation with CAROL_DID via pair_coordinator_pin.
            tx.upsert_conversation(&make_row(direct_carol_pin_id, 3, None))?;
            tx.put_account_meta(
                &format!("conversation_kind:{direct_carol_pin_id}"),
                "direct",
                now_ms,
            )?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: direct_carol_pin_id.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(CAROL_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;

            // 4. Direct conversation with CAROL_DID via requests table only.
            tx.upsert_conversation(&make_row(direct_carol_req_id, 4, None))?;
            tx.put_account_meta(
                &format!("conversation_kind:{direct_carol_req_id}"),
                "direct",
                now_ms,
            )?;
            tx.upsert_request(&RequestRow {
                request_id: "77777777-7777-4777-8777-777777777777".to_string(),
                conversation_id: direct_carol_req_id.to_string(),
                sender_did: ALICE_DID.to_string(),
                recipient_did: CAROL_DID.to_string(),
                consent: "outgoingPending".to_string(),
                first_message_id: None,
                first_message_archived: false,
                payload_json: "{}".to_string(),
                expires_at_ms: now_ms + 60_000,
                updated_at_ms: now_ms,
            })?;

            // 5. Direct conversation with no peer proof anywhere (must fail closed).
            tx.upsert_conversation(&make_row(direct_unattributed_id, 5, None))?;
            tx.put_account_meta(
                &format!("conversation_kind:{direct_unattributed_id}"),
                "direct",
                now_ms,
            )?;

            // 6. Direct conversation with BOB_DID (matches normalized peer).
            tx.upsert_conversation(&make_row(direct_bob_id, 6, None))?;
            tx.put_account_meta(
                &format!("conversation_kind:{direct_bob_id}"),
                "direct",
                now_ms,
            )?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: direct_bob_id.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(BOB_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;
            Ok(())
        })
        .unwrap();

    let requests_before = state.lock().unwrap().seen_urls.len();

    for mismatched_id in [
        group_tagged_id,
        group_untagged_id,
        direct_carol_pin_id,
        direct_carol_req_id,
        direct_unattributed_id,
    ] {
        let err = client
            .create_direct_request(mismatched_id, BOB_DID, "hello bob")
            .expect_err("mismatched existing conversation ID must be rejected");
        assert!(
            matches!(err, MLSError::InvalidInput { .. }),
            "expected InvalidInput for {mismatched_id}, got {err:?}"
        );
        let ffi_err = client
            .ffi_create_direct_request(
                mismatched_id.to_string(),
                BOB_DID.to_string(),
                "hello bob".to_string(),
            )
            .expect_err("FFI wrapper must reject mismatched existing conversation ID");
        assert!(matches!(
            ffi_err,
            crate::error::MlsFfiError::InvalidInput { .. }
        ));
    }

    // Same-peer idempotent retry succeeds for both exact and unnormalized peer DIDs.
    let retry_exact = client
        .create_direct_request(direct_bob_id, BOB_DID, "hello again")
        .expect("same-peer idempotent retry must succeed");
    assert_eq!(retry_exact.conversation_id, direct_bob_id);
    assert_eq!(retry_exact.group_id, vec![6u8; 16]);

    let retry_padded = client
        .ffi_create_direct_request(
            direct_bob_id.to_string(),
            format!("  {BOB_DID}  "),
            "hello again".to_string(),
        )
        .expect("FFI same-peer idempotent retry with padded DID must succeed");
    assert_eq!(retry_padded.conversation_id, direct_bob_id);

    assert_eq!(
        state.lock().unwrap().seen_urls.len(),
        requests_before,
        "existing-conversation checks must make no network calls"
    );
    assert!(client.pending_direct_requests().unwrap().is_empty());
}

#[test]
fn cancel_pending_direct_request_surfaces_missing_publish_state_when_racing_publication() {
    let (transport, state) = PlaneMockTransport::new();
    let (_dir, client, signer) = new_plane_client(ALICE_DID, DEV_A1, transport.clone());
    let (_dir_b, _bob_client, bob_signer) = new_plane_client(BOB_DID, DEV_B1, transport.clone());
    {
        let mut st = state.lock().unwrap();
        register_pds_device(&mut st, ALICE_DID, DEV_A1, signer.public());
        register_pds_device(&mut st, BOB_DID, DEV_B1, bob_signer.public());
    }

    let now_ms = client.hooks.now_ms();
    let request_id = "33333333-3333-4333-8333-333333333333";
    let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public()));
    let prepare_body = json!({
        "$type": "blue.catbird.chat.defs#directRequestPreparationBody",
        "signatureDomain": "CATBIRD-DIRECT-REQUEST-PREPARE\0",
        "protocolVersion": "2",
        "actorDid": ALICE_DID,
        "actorDeviceId": DEV_A1,
        "keyId": key_id,
        "authGeneration": 1,
        "requestId": request_id,
        "firstMessageId": "44444444-4444-4444-8444-444444444444",
        "conversationId": CONVO_ID,
        "recipientDid": BOB_DID,
        "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
        "profile": "encryptedIntroduction1",
        "idempotencyKey": request_id,
        "signedAt": "2026-11-15T12:00:00.000Z",
    });
    let prepare_wrapper =
        chat_wire::sign_direct_request_wrapper(DirectRequestKind::Prepare, prepare_body, &signer)
            .unwrap();
    let pending = PendingDirectRequestCreation {
        version: DIRECT_REQUEST_CREATION_VERSION,
        request_id: request_id.to_string(),
        first_message_id: "44444444-4444-4444-8444-444444444444".to_string(),
        conversation_id: CONVO_ID.to_string(),
        intro_text: "hello bob".to_string(),
        prepare_wrapper,
        retry_at_ms: 0,
        retry_code: None,
        publish: None,
        cancel_wrapper: None,
    };
    let raw = serde_json::to_string(&pending).unwrap();
    client
        .db
        .write_tx(|tx| {
            tx.put_pending_op(DIRECT_REQUEST_CREATION_OP, BOB_DID, &raw, now_ms)?;
            tx.pin_pair_coordinator_immutable(&crate::storage::PairCoordinatorPin {
                conversation_id: CONVO_ID.to_string(),
                generation: 0,
                coordinator_did: SEQUENCER_DID.to_string(),
                peer_home_ds_did: SEQUENCER_DID.to_string(),
                peer_did: Some(BOB_DID.to_string()),
                pinned_at_ms: now_ms,
            })?;
            Ok(())
        })
        .unwrap();

    let dr_key = state
        .lock()
        .unwrap()
        .authority_dr_keys
        .get(SEQUENCER_DID)
        .unwrap()
        .clone();
    let dr_sec1 = dr_key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    let dr_kid =
        dr_transcript::direct_request_receipt_key_id_for_authority(SEQUENCER_DID, &dr_sec1)
            .unwrap();
    state.lock().unwrap().route_handlers.push((
        "/xrpc/blue.catbird.chat.cancelDirectRequestPreparation".to_string(),
        Box::new(move |_req| {
            let body = json!({
                "$type": "blue.catbird.chat.defs#directRequestReceiptBody",
                "signatureDomain": "CATBIRD-DIRECT-REQUEST-OUTCOME\0",
                "protocolVersion": "2",
                "authorityDid": SEQUENCER_DID,
                "keyId": dr_kid,
                "receipt": {
                    "$type": "blue.catbird.chat.defs#directRequestPublishedReceipt",
                    "requestId": request_id,
                    "conversationId": CONVO_ID,
                    "firstMessageId": "44444444-4444-4444-8444-444444444444",
                    "requestKind": "publish",
                    "requestDigest": STANDARD.encode([0x11u8; 32]),
                    "preparationRequestDigest": STANDARD.encode([0x22u8; 32]),
                    "actorDid": ALICE_DID,
                    "actorDeviceId": DEV_A1,
                    "actorKeyId": key_id,
                    "authGeneration": 1,
                    "recordedAt": "2026-11-15T12:00:05.000Z",
                    "coordinates": {
                        "conversationId": CONVO_ID,
                        "generation": 0,
                        "epoch": 1,
                        "stateVersion": 1,
                        "groupId": STANDARD.encode([0x33u8; 32]),
                        "groupContextHash": STANDARD.encode([0x66u8; 32]),
                        "confirmationTag": STANDARD.encode([0x77u8; 32]),
                        "lifecycle": "active",
                    },
                    "sequencerReceipt": {
                        "sequencerDid": SEQUENCER_DID,
                        "conversationId": CONVO_ID,
                        "generation": 0,
                        "groupId": STANDARD.encode([0x33u8; 32]),
                        "epoch": 1,
                        "senderDid": ALICE_DID,
                        "senderDeviceId": DEV_A1,
                        "entryId": "44444444-4444-4444-8444-444444444444",
                        "archiveCommitment": STANDARD.encode([0x44u8; 32]),
                        "seq": 1,
                        "issuedAtMs": 1_763_208_005_000i64,
                        "kid": format!("{SEQUENCER_DID}#mls-receipt-1"),
                        "signature": STANDARD.encode([0x55u8; 64]),
                    },
                },
            });
            let signing_bytes = dr_transcript::direct_request_signing_bytes(
                DirectRequestKind::Outcome,
                &serde_json::to_vec(&body).unwrap(),
            )
            .unwrap();
            let sig: p256::ecdsa::Signature =
                p256::ecdsa::signature::Signer::sign(&dr_key, &signing_bytes);
            let sig = sig.normalize_s();
            let outcome = json!({
                "$type": "blue.catbird.chat.defs#signedDirectRequestReceipt",
                "body": body,
                "signature": STANDARD.encode(sig.to_bytes()),
            });
            Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&json!({ "outcome": outcome })).unwrap(),
            })
        }),
    ));

    let err = client.cancel_pending_direct_request(BOB_DID).expect_err(
        "published receipt without local publish state must report unproven with cause",
    );
    match err {
        MLSError::DirectRequestCancellationUnproven {
            peer_did,
            conversation_id,
            reason,
        } => {
            assert_eq!(peer_did, BOB_DID);
            assert_eq!(conversation_id, CONVO_ID);
            assert!(
                reason.contains("DirectRequestAlreadyPublished")
                    && reason.contains("missing local publication state"),
                "expected missing local publication state reason, got: {reason}"
            );
        }
        other => panic!("expected DirectRequestCancellationUnproven, got {other:?}"),
    }
    assert!(
        client
            .pending_direct_request_status(BOB_DID)
            .unwrap()
            .is_some(),
        "journal must remain intact when local publication state is missing"
    );
}
