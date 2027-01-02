//! Task 3 integration tests for Encrypted Chat Backups plumbing:
//! - Honest 4-state `LabyrinthFlushReport` (`NotEstablished`, `Disabled`, `Flushed`, `IdleFresh`)
//! - `prepare_labyrinth_archive` & `list_archived_threads` UniFFI DTO exports
//! - Zero-hex `list_pending_otc_sessions` filtering & newest-first ordering (Review Focus #4)
//! - Non-destructive `poll_otc_pairing` across pending, transient 503, wrong code & responder auto-bootstrap (Review Focus #3)
//! - `start_otc_session` automatic mailbox Space creation
//! - `respond_otc_session` already-answered overwrite guard
//! - `cancel_otc_pairing` clearing stale offers and pending initiator state
//! - Fail-closed `EnrollmentDeviceIdentityMismatch` rollback & Keychain preservation
//! - `list_devices()` auth error propagation vs 503 PDS `ds_unavailable` fallback

#![cfg(not(target_arch = "wasm32"))]

#[path = "support/native_archive_auth.rs"]
mod native_archive_auth;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use catbird_mls::client::chat_wire::StoredArchivedReceipt;
use catbird_mls::client::{
    account_db_path, ArchivedThreadList, CatbirdMlsClient, CatbirdMlsClientConfig,
    LabyrinthBackupStatus, LabyrinthFlushReport, LabyrinthFlushState, OtcInitiatedPairing,
    OtcPairingPollOutcome, PendingOtcSessionInfo, PlatformHttpRequest, PlatformHttpResponse,
    PlatformKeyStore, PlatformTransport, QueuedLabyrinthArchivePayload,
    REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::messaging::receive::OriginalSenderArchiveAttestationEnvelope;
use catbird_mls::sim_hooks::{FixedStepClock, SimClientHooks, SimClock};
use catbird_mls::storage::{LabyrinthQueueRow, MessageRow, MlsAccountDb, OpenMode};
use catbird_mls::{MLSError, MLSMessagePayload};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use petrel_core::Cid as PetrelCid;
use serde_json::{json, Value};

const ALICE: &str = "did:plc:backupaliceaaaaaaaaaaaaa";
const DS_DID: &str = "did:web:ds.backups.test";
const DS_URL: &str = "https://ds.backups.test";
const PDS_URL: &str = "https://pds.backups.test";
const PLC_URL: &str = "https://plc.directory/";
const MAILBOX_KEYS: &str = "blue.catbird.partridge.mailboxKeys";

fn all_scopes() -> Vec<String> {
    REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn hooks_with_clock(clock: Arc<FixedStepClock>) -> SimClientHooks {
    let mut hooks = SimClientHooks::system_default();
    hooks.clock = clock;
    hooks
}

fn pick_distinct_six_digit_code(actual: &str) -> String {
    if actual == "000000" {
        "999999".to_owned()
    } else {
        "000000".to_owned()
    }
}

#[derive(Default)]
struct SharedMemKeyStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl SharedMemKeyStore {
    fn get_key(&self, key_id: &str) -> Option<Vec<u8>> {
        self.map.lock().unwrap().get(key_id).cloned()
    }

    fn set_key(&self, key_id: &str, bytes: Vec<u8>) {
        self.map.lock().unwrap().insert(key_id.to_owned(), bytes);
    }
}

impl PlatformKeyStore for SharedMemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        Ok(self
            .map
            .lock()
            .unwrap()
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x5a; 32])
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
        self.map
            .lock()
            .unwrap()
            .retain(|k, _| !k.contains(&account_did_hash));
        Ok(())
    }

    fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
        Ok(None)
    }

    fn store_cached_chat_dpop_token(&self, _: String, _: String, _: i64) -> Result<(), MLSError> {
        Ok(())
    }
}

#[derive(Clone)]
struct EnrolledDeviceRecord {
    device_id: String,
    key_id: String,
    signature_public_key_json: Value,
    auth_generation: i64,
    status: String,
}

/// Each read waits for the other two to enter the transport. The deadline
/// only bounds a failed test and is not a performance assertion.
#[cfg(not(any(feature = "sim", feature = "fixture-public-reads")))]
#[derive(Default)]
struct PresenceReads {
    seen: Mutex<BTreeSet<&'static str>>,
    ready: std::sync::Condvar,
}

#[cfg(not(any(feature = "sim", feature = "fixture-public-reads")))]
impl PresenceReads {
    fn arrive(&self, url: &str) {
        let name = if url.contains("/com.atproto.space.getRepo?") {
            "mailbox"
        } else if url.contains("/com.atproto.repo.getRecord?") && url.contains(MAILBOX_KEYS) {
            "pds"
        } else if url.contains("/blue.catbird.partridge.getEpochHead?") {
            "ds"
        } else {
            return;
        };
        let mut seen = self.seen.lock().unwrap();
        assert!(seen.insert(name), "duplicate {name} probe");
        self.ready.notify_all();
        let (seen, _) = self
            .ready
            .wait_timeout_while(seen, std::time::Duration::from_secs(5), |set| set.len() < 3)
            .unwrap();
        assert_eq!(seen.len(), 3, "probes did not overlap: {seen:?}");
    }
}

#[derive(Default)]
struct PlumbingState {
    #[cfg(not(any(feature = "sim", feature = "fixture-public-reads")))]
    presence_reads: Option<Arc<PresenceReads>>,
    repo: BTreeMap<(String, String, String), (Value, String)>,
    heads: HashMap<String, Vec<Value>>,
    head_floors: HashMap<String, u64>,
    chat_keys: HashMap<String, Vec<Value>>,
    devices: HashMap<String, Vec<EnrolledDeviceRecord>>,
    #[allow(clippy::type_complexity)]
    recovery_shares: HashMap<(String, [u8; 16]), ([u8; 32], [u8; 32])>,
    log: Vec<String>,
    created_spaces: BTreeSet<String>,
    enforce_explicit_space_create: bool,
    /// Queued `(nsid_substring, status, raw_body)` overrides fired once in FIFO order.
    faults: VecDeque<(String, u16, Vec<u8>)>,
}

#[derive(Clone)]
struct PlumbingWorld {
    archive_auth: Arc<native_archive_auth::NativeArchiveAuthFixture>,
    state: Arc<Mutex<PlumbingState>>,
}

impl PlumbingWorld {
    fn with_clock(clock: Arc<FixedStepClock>) -> Self {
        let now_fn: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new({
            let clock = clock.clone();
            move || clock.now_ms()
        });
        Self {
            archive_auth: Arc::new(native_archive_auth::NativeArchiveAuthFixture::new(
                "did:plc:worlddefault000000000000",
                now_fn,
            )),
            state: Arc::new(Mutex::new(PlumbingState::default())),
        }
    }

    fn new() -> (Self, Arc<FixedStepClock>) {
        let clock = Arc::new(FixedStepClock::new(1_764_590_000_000, 0));
        (Self::with_clock(clock.clone()), clock)
    }

    fn push_json_fault(&self, match_substr: &str, status: u16, body: Value) {
        self.state.lock().unwrap().faults.push_back((
            match_substr.to_owned(),
            status,
            serde_json::to_vec(&body).unwrap(),
        ));
    }

    fn push_raw_fault(&self, match_substr: &str, status: u16, body: &[u8]) {
        self.state.lock().unwrap().faults.push_back((
            match_substr.to_owned(),
            status,
            body.to_vec(),
        ));
    }

    fn client(
        &self,
        did: &str,
        storage_root: &std::path::Path,
        clock: Arc<FixedStepClock>,
    ) -> (Arc<CatbirdMlsClient>, Arc<SharedMemKeyStore>, String) {
        let device_id = uuid::Uuid::new_v4().to_string();
        let ks = Arc::new(SharedMemKeyStore::default());
        let client = self.client_with_id_and_ks(did, &device_id, storage_root, ks.clone(), clock);
        (client, ks, device_id)
    }

    fn client_with_id_and_ks(
        &self,
        did: &str,
        device_id: &str,
        storage_root: &std::path::Path,
        keystore: Arc<SharedMemKeyStore>,
        clock: Arc<FixedStepClock>,
    ) -> Arc<CatbirdMlsClient> {
        let decl_value = json!({
            "$type": "blue.catbird.chat.declaration",
            "deliveryService": DS_DID,
            "allowIncoming": "all",
            "protocolVersion": "2",
            "createdAt": "2026-12-01T00:00:00.000Z",
        });
        if let Ok(decl_cid) = canonical_record_cid(&decl_value) {
            self.state
                .lock()
                .unwrap()
                .repo
                .entry((
                    did.to_owned(),
                    "blue.catbird.chat.declaration".to_owned(),
                    "self".to_owned(),
                ))
                .or_insert((decl_value, decl_cid));
        }
        let transport = Arc::new(PlumbingTransport {
            did: did.to_owned(),
            archive_auth: self.archive_auth.clone(),
            state: self.state.clone(),
        });
        CatbirdMlsClient::open_with_hooks(
            CatbirdMlsClientConfig {
                storage_root: storage_root.display().to_string(),
                account_did: did.to_owned(),
                device_id: device_id.to_owned(),
                home_ds_did: DS_DID.to_owned(),
                home_ds_endpoint: DS_URL.to_owned(),
                pds_endpoint: PDS_URL.to_owned(),
            },
            keystore,
            catbird_mls::client::traits::in_memory_public_reads(transport),
            None,
            hooks_with_clock(clock),
        )
        .expect("open client")
    }
}

struct PlumbingTransport {
    did: String,
    archive_auth: Arc<native_archive_auth::NativeArchiveAuthFixture>,
    state: Arc<Mutex<PlumbingState>>,
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&raw[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_pairs(query: Option<&str>) -> HashMap<String, String> {
    query
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((percent_decode(k), percent_decode(v)))
        })
        .collect()
}

fn reply(status: u16, body: Value) -> Result<PlatformHttpResponse, MLSError> {
    Ok(PlatformHttpResponse {
        status,
        headers: Vec::new(),
        body: serde_json::to_vec(&body).unwrap(),
    })
}

fn ok(body: Value) -> Result<PlatformHttpResponse, MLSError> {
    reply(200, body)
}

fn canonical_record_cid(value: &Value) -> Result<String, MLSError> {
    let raw =
        serde_json::to_vec(value).map_err(|e| MLSError::Internal(format!("record render: {e}")))?;
    let typed: petrel_core::Value = petrel_core::from_json(&raw)
        .map_err(|e| MLSError::Internal(format!("record decode: {e}")))?;
    let dagcbor = petrel_core::to_dag_cbor(&typed)
        .map_err(|e| MLSError::Internal(format!("record encode: {e}")))?;
    Ok(PetrelCid::for_dag_cbor(&dagcbor).to_string())
}

impl PlumbingTransport {
    fn repo(
        &self,
        nsid: &str,
        q: &HashMap<String, String>,
        body: &Value,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let mut st = self.state.lock().unwrap();
        match nsid {
            "com.atproto.repo.createRecord" => {
                let key = (
                    body["repo"].as_str().unwrap_or_default().to_owned(),
                    body["collection"].as_str().unwrap_or_default().to_owned(),
                    body["rkey"].as_str().unwrap_or_default().to_owned(),
                );
                if st.repo.contains_key(&key) {
                    return reply(
                        400,
                        json!({ "error": "InvalidRequest", "message": "record already exists" }),
                    );
                }
                let cid = canonical_record_cid(&body["record"])?;
                let uri = format!("at://{}/{}/{}", key.0, key.1, key.2);
                st.repo.insert(key, (body["record"].clone(), cid.clone()));
                ok(json!({ "uri": uri, "cid": cid }))
            }
            "com.atproto.repo.putRecord" => {
                let key = (
                    body["repo"].as_str().unwrap_or_default().to_owned(),
                    body["collection"].as_str().unwrap_or_default().to_owned(),
                    body["rkey"].as_str().unwrap_or_default().to_owned(),
                );
                if key.1 == MAILBOX_KEYS && key.2 != "self" {
                    return reply(403, json!({ "error": "Forbidden" }));
                }
                if let Some(swap) = body["swapRecord"].as_str() {
                    if st.repo.get(&key).map(|(_, cid)| cid.as_str()) != Some(swap) {
                        return reply(400, json!({ "error": "InvalidSwap" }));
                    }
                }
                let cid = canonical_record_cid(&body["record"])?;
                let uri = format!("at://{}/{}/{}", key.0, key.1, key.2);
                st.repo.insert(key, (body["record"].clone(), cid.clone()));
                ok(json!({ "uri": uri, "cid": cid }))
            }
            "com.atproto.repo.getRecord" => {
                let key = (
                    q.get("repo").cloned().unwrap_or_default(),
                    q.get("collection").cloned().unwrap_or_default(),
                    q.get("rkey").cloned().unwrap_or_default(),
                );
                match st.repo.get(&key) {
                    Some((value, cid)) => ok(json!({
                        "uri": format!("at://{}/{}/{}", key.0, key.1, key.2),
                        "cid": cid,
                        "value": value,
                    })),
                    None => reply(400, json!({ "error": "RecordNotFound" })),
                }
            }
            "com.atproto.repo.listRecords" => {
                let repo = q.get("repo").cloned().unwrap_or_default();
                let coll = q.get("collection").cloned().unwrap_or_default();
                let records: Vec<Value> = st
                    .repo
                    .iter()
                    .filter(|((r, c, _), _)| *r == repo && *c == coll)
                    .map(|((r, c, k), (v, cid))| {
                        json!({ "uri": format!("at://{r}/{c}/{k}"), "cid": cid, "value": v })
                    })
                    .collect();
                ok(json!({ "records": records }))
            }
            "com.atproto.repo.deleteRecord" => {
                let key = (
                    body["repo"].as_str().unwrap_or_default().to_owned(),
                    body["collection"].as_str().unwrap_or_default().to_owned(),
                    body["rkey"].as_str().unwrap_or_default().to_owned(),
                );
                st.repo.remove(&key);
                ok(json!({}))
            }
            other => reply(501, json!({ "error": "Unmocked", "message": other })),
        }
    }

    fn ds(
        &self,
        nsid: &str,
        q: &HashMap<String, String>,
        body: &Value,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let mut st = self.state.lock().unwrap();
        match nsid {
            "blue.catbird.chat.enrollDevice" => {
                let b = &body["signedRequest"]["body"];
                let dev = b["deviceId"].as_str().unwrap_or_default().to_owned();
                let pk_raw = catbird_mls::client::chat_wire::json_bytes(&b["signaturePublicKey"])?;
                let key_id = catbird_mls::canonical_transport::derive_key_id(&pk_raw);
                let pk = if b["signaturePublicKey"].is_string() {
                    json!({ "$bytes": b["signaturePublicKey"] })
                } else {
                    b["signaturePublicKey"].clone()
                };
                let keys = st.chat_keys.entry(self.did.clone()).or_default();
                if !keys.contains(&pk) {
                    keys.push(pk.clone());
                }
                let entry = EnrolledDeviceRecord {
                    device_id: dev.clone(),
                    key_id: key_id.clone(),
                    signature_public_key_json: pk.clone(),
                    auth_generation: 1,
                    status: "active".to_owned(),
                };
                let devices = st.devices.entry(self.did.clone()).or_default();
                devices.retain(|d| d.device_id != dev);
                devices.push(entry);
                ok(json!({
                    "device": {
                        "deviceId": dev,
                        "keyId": key_id,
                        "signaturePublicKey": pk,
                        "authGeneration": 1,
                        "status": "active",
                        "createdAt": "2026-12-01T00:00:00.000Z",
                        "updatedAt": "2026-12-01T00:00:00.000Z",
                        "availablePackageCount": 2,
                        "reservedPackageCount": 0,
                    }
                }))
            }
            "blue.catbird.chat.getOwnDevices" => {
                let items: Vec<Value> = st
                    .devices
                    .get(&self.did)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|d| {
                        json!({
                            "deviceId": d.device_id,
                            "keyId": d.key_id,
                            "signaturePublicKey": d.signature_public_key_json,
                            "authGeneration": d.auth_generation,
                            "status": d.status,
                            "createdAt": "2026-12-01T00:00:00.000Z",
                        })
                    })
                    .collect();
                ok(json!({ "items": items }))
            }
            "blue.catbird.chat.getConversationState" => reply(
                404,
                json!({ "error": "ConversationNotFound", "message": "not a live member" }),
            ),
            "blue.catbird.chat.replenishKeyPackages" => ok(json!({ "acceptedCount": 4 })),
            "blue.catbird.chat.publishDirectRequestKeys" => ok(json!({ "published": true })),
            "blue.catbird.partridge.publishEpochHead" => {
                let epoch = body["epoch"].clone();
                let Some(n) = epoch["epochNumber"].as_u64() else {
                    return reply(
                        400,
                        json!({ "error": "InvalidRequest", "message": "missing epochNumber" }),
                    );
                };
                let has_prev_head = !epoch["previousEpochHead"].is_null();
                let has_prev_sig = !epoch["prevSig"].is_null();
                if has_prev_head != has_prev_sig {
                    return reply(
                        400,
                        json!({ "error": "InvalidEpochChain", "message": "half-linked head" }),
                    );
                }
                let expected_genesis = st
                    .head_floors
                    .get(&self.did)
                    .copied()
                    .map(|f| f + 1)
                    .unwrap_or(0);
                let list = st.heads.entry(self.did.clone()).or_default();
                if list.is_empty() {
                    if n != expected_genesis || has_prev_head {
                        return reply(
                            400,
                            json!({
                                "error": "InvalidEpochChain",
                                "message": format!("expected unchained genesis at {expected_genesis}, got {n}")
                            }),
                        );
                    }
                } else if !list.iter().any(|e| e["epochNumber"].as_u64() == Some(n))
                    && !has_prev_head
                {
                    return reply(
                        400,
                        json!({ "error": "InvalidEpochChain", "message": "unchained non-genesis head" }),
                    );
                }
                list.retain(|e| e["epochNumber"].as_u64() != Some(n));
                list.push(epoch);
                list.sort_by_key(|e| e["epochNumber"].as_u64());
                let floor = st.head_floors.entry(self.did.clone()).or_insert(0);
                if n > *floor {
                    *floor = n;
                }
                if let Some(devices) = st.devices.get_mut(&self.did) {
                    for d in devices.iter_mut() {
                        if d.status == "pending_approval" {
                            d.status = "active".to_owned();
                        }
                    }
                }
                ok(json!({}))
            }
            "blue.catbird.partridge.purgeMailbox" => {
                let max_head = st
                    .heads
                    .get(&self.did)
                    .and_then(|list| list.iter().filter_map(|e| e["epochNumber"].as_u64()).max());
                let prev_floor = st.head_floors.get(&self.did).copied();
                let new_floor = match (max_head, prev_floor) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                st.heads.remove(&self.did);
                let restart = match new_floor {
                    Some(floor) => {
                        st.head_floors.insert(self.did.clone(), floor);
                        floor + 1
                    }
                    None => 0,
                };
                ok(json!({ "restartEpochNumber": restart }))
            }
            "blue.catbird.partridge.getEpochHead" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let seq = q.get("epochNumber").and_then(|s| s.parse::<u64>().ok());
                let list = st.heads.get(&did).cloned().unwrap_or_default();
                let found = match seq {
                    Some(n) => list
                        .iter()
                        .find(|e| e["epochNumber"].as_u64() == Some(n))
                        .cloned(),
                    None => list.last().cloned(),
                };
                match found {
                    Some(epoch) => {
                        let upto = epoch["epochNumber"].as_u64();
                        let chain: Vec<Value> = list
                            .iter()
                            .filter(|e| e["epochNumber"].as_u64() <= upto)
                            .cloned()
                            .collect();
                        let floor = chain
                            .first()
                            .and_then(|e| e["epochNumber"].as_u64())
                            .unwrap_or(0);
                        ok(json!({
                            "epoch": epoch,
                            "chain": chain,
                            "floorSeq": floor,
                            "receivedAt": "2026-12-01T00:00:00Z"
                        }))
                    }
                    None => reply(404, json!({ "error": "EpochNotFound", "message": "none" })),
                }
            }
            "blue.catbird.partridge.getMailboxKeysRecord" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let rkey = q.get("rkey").cloned().unwrap_or_default();
                let key = (did.clone(), MAILBOX_KEYS.to_owned(), rkey.clone());
                match st.repo.get(&key) {
                    Some((value, cid)) => ok(json!({
                        "uri": format!("at://{did}/{MAILBOX_KEYS}/{rkey}"),
                        "cid": cid,
                        "value": value,
                    })),
                    None => reply(404, json!({ "error": "RecordNotFound", "message": "none" })),
                }
            }
            "blue.catbird.partridge.getChatDeviceKeys"
            | "blue.catbird.partridge.getMemberDevices" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let items: Vec<Value> = if let Some(devs) = st.devices.get(&did) {
                    devs.iter()
                        .map(|d| {
                            json!({
                                "deviceId": d.device_id,
                                "signingPublicKey": d.signature_public_key_json,
                                "status": d.status,
                                "joinedSeq": 0,
                            })
                        })
                        .collect()
                } else {
                    st.chat_keys
                        .get(&did)
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|k| json!({ "signingPublicKey": k, "status": "active", "joinedSeq": 0 }))
                        .collect()
                };
                ok(json!({ "items": items }))
            }
            "blue.catbird.partridge.getRecoveryShareCapabilities" => ok(json!({
                "supported": true,
                "version": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
                "hpkeSuite": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_PQ_SUITE,
                "keyId": "plumbing-kek-1",
            })),
            "blue.catbird.partridge.putRecoveryShare" => {
                use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
                use base64::Engine as _;
                let decode_b = |field: &str| -> Option<Vec<u8>> {
                    let s = body.get(field)?.get("$bytes")?.as_str()?;
                    STANDARD_NO_PAD
                        .decode(s)
                        .or_else(|_| STANDARD.decode(s))
                        .ok()
                };
                let (Some(vid_v), Some(share_v), Some(ver_v)) = (
                    decode_b("vdeviceId"),
                    decode_b("share"),
                    decode_b("fetchVerifier"),
                ) else {
                    return reply(400, json!({ "error": "InvalidRequest" }));
                };
                let (Ok(vid), Ok(share), Ok(ver)) = (
                    <[u8; 16]>::try_from(vid_v.as_slice()),
                    <[u8; 32]>::try_from(share_v.as_slice()),
                    <[u8; 32]>::try_from(ver_v.as_slice()),
                ) else {
                    return reply(400, json!({ "error": "InvalidRequest" }));
                };
                st.recovery_shares
                    .insert((self.did.clone(), vid), (share, ver));
                ok(json!({ "vdeviceId": { "$bytes": STANDARD_NO_PAD.encode(vid) } }))
            }
            "blue.catbird.partridge.getRecoveryShare" => {
                use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
                use base64::Engine as _;
                let decode_b = |field: &str| -> Option<Vec<u8>> {
                    let s = body.get(field)?.get("$bytes")?.as_str()?;
                    STANDARD_NO_PAD
                        .decode(s)
                        .or_else(|_| STANDARD.decode(s))
                        .ok()
                };
                let (Some(vid_v), Some(tok_v), Some(rpk_v)) = (
                    decode_b("vdeviceId"),
                    decode_b("fetchToken"),
                    decode_b("recipientPublicKey"),
                ) else {
                    return reply(400, json!({ "error": "InvalidRequest" }));
                };
                let (Ok(vid), Ok(tok), Ok(rpk)) = (
                    <[u8; 16]>::try_from(vid_v.as_slice()),
                    <[u8; 32]>::try_from(tok_v.as_slice()),
                    <[u8; labyrinth_protocol::limits::RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN]>::try_from(
                        rpk_v.as_slice(),
                    ),
                ) else {
                    return reply(400, json!({ "error": "InvalidRequest" }));
                };
                let Some((share, verifier)) =
                    st.recovery_shares.get(&(self.did.clone(), vid)).copied()
                else {
                    return reply(404, json!({ "error": "RecoveryShareNotFound" }));
                };
                let expected = labyrinth::recovery_share::fetch_verifier(&self.did, &vid, &tok);
                if verifier != expected {
                    return reply(404, json!({ "error": "RecoveryShareNotFound" }));
                }
                let (enc, sealed) = match labyrinth_protocol::recovery_transit::seal_recovery_share(
                    &self.did, &vid, &rpk, &share,
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        return reply(
                            500,
                            json!({ "error": "InternalServerError", "message": e.to_string() }),
                        )
                    }
                };
                ok(json!({
                    "vdeviceId": { "$bytes": STANDARD_NO_PAD.encode(vid) },
                    "enc": { "$bytes": STANDARD_NO_PAD.encode(enc) },
                    "sealedShare": { "$bytes": STANDARD_NO_PAD.encode(sealed) },
                }))
            }
            "blue.catbird.partridge.deleteRecoveryShare" => {
                use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
                use base64::Engine as _;
                let Some(vid_v) = body
                    .get("vdeviceId")
                    .and_then(|v| v.get("$bytes"))
                    .and_then(Value::as_str)
                    .and_then(|s| {
                        STANDARD_NO_PAD
                            .decode(s)
                            .or_else(|_| STANDARD.decode(s))
                            .ok()
                    })
                else {
                    return reply(400, json!({ "error": "InvalidRequest" }));
                };
                let Ok(vid) = <[u8; 16]>::try_from(vid_v.as_slice()) else {
                    return reply(400, json!({ "error": "InvalidRequest" }));
                };
                st.recovery_shares.remove(&(self.did.clone(), vid));
                ok(json!({ "vdeviceId": { "$bytes": STANDARD_NO_PAD.encode(vid) } }))
            }
            other => reply(501, json!({ "error": "Unmocked", "message": other })),
        }
    }
}

impl PlatformTransport for PlumbingTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        #[cfg(not(any(feature = "sim", feature = "fixture-public-reads")))]
        {
            let reads = self.state.lock().unwrap().presence_reads.clone();
            if let Some(reads) = reads {
                reads.arrive(&request.url);
            }
        }
        {
            let mut st = self.state.lock().unwrap();
            st.log.push(format!("{} {}", request.method, request.url));
            if let Some(pos) = st
                .faults
                .iter()
                .position(|(needle, _, _)| request.url.contains(needle.as_str()))
            {
                let (_, status, body) = st.faults.remove(pos).unwrap();
                return Ok(PlatformHttpResponse {
                    status,
                    headers: Vec::new(),
                    body,
                });
            }
        }
        if request.url.ends_with("/.well-known/did.json") {
            let seq_key = p256::ecdsa::SigningKey::from_slice(&[0x33u8; 32]).unwrap();
            let mut multikey = vec![0x80, 0x24];
            multikey.extend(seq_key.verifying_key().to_sec1_point(true).as_bytes());
            let encoded = multibase::encode(multibase::Base::Base58Btc, multikey);
            let i13_method = labyrinth::protocol::receipt::expected_receipt_key_id(DS_DID);
            return ok(json!({
                "id": DS_DID,
                "verificationMethod": [{
                    "id": i13_method,
                    "controller": DS_DID,
                    "type": "Multikey",
                    "publicKeyMultibase": encoded,
                }],
            }));
        }
        if let Some(did) = request.url.strip_prefix(PLC_URL) {
            return ok(self.archive_auth.did_document(did, PDS_URL)?);
        }
        let (path, query) = match request.url.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (request.url.as_str(), None),
        };
        let Some((base, nsid)) = path.rsplit_once("/xrpc/") else {
            return reply(404, json!({ "error": "NotFound" }));
        };
        let q = query_pairs(query);
        let body: Value = request
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        if nsid == "com.atproto.identity.resolveDid" {
            let did = q.get("did").cloned().unwrap_or_default();
            return ok(json!({ "didDoc": self.archive_auth.did_document(&did, PDS_URL)? }));
        }
        match base {
            PDS_URL if nsid == "com.atproto.sync.getRecord" => {
                let did = q.get("did").cloned().unwrap_or_default();
                let collection = q.get("collection").cloned().unwrap_or_default();
                let rkey = q.get("rkey").cloned().unwrap_or_default();
                let stored = self
                    .state
                    .lock()
                    .unwrap()
                    .repo
                    .get(&(did.clone(), collection.clone(), rkey.clone()))
                    .map(|(v, _)| v.clone());
                let repo_records: Vec<(String, String, Value)> = self
                    .state
                    .lock()
                    .unwrap()
                    .repo
                    .iter()
                    .filter(|((owner, _, _), _)| *owner == did)
                    .map(|((_, coll, key), (value, _))| (coll.clone(), key.clone(), value.clone()))
                    .collect();
                self.archive_auth.build_signed_car_response_in_repo(
                    &did,
                    &collection,
                    &rkey,
                    stored.as_ref(),
                    &repo_records,
                )
            }
            PDS_URL
                if nsid.starts_with("com.atproto.repo.")
                    && nsid != "com.atproto.repo.uploadBlob" =>
            {
                self.repo(nsid, &q, &body)
            }
            PDS_URL
                if nsid.starts_with("com.atproto.space.")
                    || nsid == "com.atproto.repo.uploadBlob" =>
            {
                if nsid == "com.atproto.space.createSpace" {
                    if let (Some(st_type), Some(skey)) =
                        (body["spaceType"].as_str(), body["skey"].as_str())
                    {
                        self.state
                            .lock()
                            .unwrap()
                            .created_spaces
                            .insert(format!("at:space/{}/{st_type}/{skey}", self.did));
                    }
                } else if nsid == "com.atproto.space.deleteSpace" {
                    if let Some(space_uri) = body["space"].as_str() {
                        self.state.lock().unwrap().created_spaces.remove(space_uri);
                    }
                } else if matches!(
                    nsid,
                    "com.atproto.space.applyWrites"
                        | "com.atproto.space.getRecord"
                        | "com.atproto.space.listRecords"
                ) {
                    let target_space = q
                        .get("space")
                        .cloned()
                        .or_else(|| body["space"].as_str().map(str::to_owned));
                    let st = self.state.lock().unwrap();
                    if st.enforce_explicit_space_create {
                        if let Some(space_uri) = target_space {
                            if !st.created_spaces.contains(&space_uri) {
                                return reply(404, json!({ "error": "SpaceNotFound" }));
                            }
                        }
                    }
                }
                self.archive_auth.execute_for(&self.did, &request, |_| {
                    reply(501, json!({ "error": "Unmocked", "message": request.url }))
                })
            }
            DS_URL
                if matches!(
                    nsid,
                    "blue.catbird.chat.relaySpaceCredential" | "blue.catbird.chat.relaySpaceRead"
                ) =>
            {
                self.archive_auth.execute_for(&self.did, &request, |_| {
                    reply(501, json!({ "error": "Unmocked", "message": request.url }))
                })
            }
            DS_URL => self.ds(nsid, &q, &body),
            _ => reply(501, json!({ "error": "Unmocked", "message": request.url })),
        }
    }

    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn open_account_db(dir: &std::path::Path, did: &str) -> MlsAccountDb {
    let db_path = account_db_path(dir, did).expect("db path");
    MlsAccountDb::open_native(&db_path, &[0x5a; 32], OpenMode::App).expect("open raw db")
}

fn enqueue_owner_archive_message(
    dir: &std::path::Path,
    did: &str,
    device_id: &str,
    conversation_id: &str,
    message_id: &str,
    now_ms: i64,
) {
    let payload_msg = MLSMessagePayload::text("hello encrypted backup");
    let plaintext = serde_json::to_string(&payload_msg).unwrap();
    let nonce = [0x42u8; 32];
    let commitment =
        labyrinth::protocol::receipt::compute_archive_commitment(&nonce, plaintext.as_bytes());
    let db = open_account_db(dir, did);
    let signer_json = db
        .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))
        .unwrap()
        .expect("enrolled signer");
    let signer: SignatureKeyPair = serde_json::from_str(&signer_json).unwrap();
    let signer_pk: [u8; 32] = signer.public().try_into().expect("32-byte Ed25519 pk");
    let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
        did,
        device_id,
        &signer_pk,
        conversation_id,
        message_id,
        &commitment,
    );
    let att_sig = signer.sign(&transcript).unwrap();
    let attestation = OriginalSenderArchiveAttestationEnvelope {
        sender_did: did.to_owned(),
        sender_device_id: device_id.to_owned(),
        sender_transport_public_key: signer.public().to_vec(),
        signature: att_sig,
    };
    let seq_key = p256::ecdsa::SigningKey::from_slice(&[0x33u8; 32]).unwrap();
    let receipt_payload = labyrinth::protocol::receipt::SequencerReceiptPayload {
        sequencer_did: DS_DID.to_owned(),
        conversation_id: conversation_id.to_owned(),
        group_id: vec![0x11; 32],
        epoch: 1,
        sender_device_did_url: format!("{did}#{device_id}"),
        entry_id: format!("entry-{message_id}"),
        archive_commitment: commitment,
        seq: 1,
        issued_at_ms: now_ms,
    };
    let signed_receipt = labyrinth::protocol::receipt::sign_sequencer_receipt(
        &seq_key,
        &labyrinth::protocol::receipt::expected_receipt_key_id(DS_DID),
        &receipt_payload,
    )
    .unwrap();
    let stored_receipt = StoredArchivedReceipt {
        sequencer_did: receipt_payload.sequencer_did,
        conversation_id: receipt_payload.conversation_id,
        group_id: receipt_payload.group_id,
        epoch: receipt_payload.epoch,
        sender_device_did_url: receipt_payload.sender_device_did_url,
        entry_id: receipt_payload.entry_id,
        archive_commitment: commitment.to_vec(),
        seq: receipt_payload.seq,
        issued_at_ms: receipt_payload.issued_at_ms,
        key_id: signed_receipt.key_id,
        signature: signed_receipt.signature.to_vec(),
        generation: 1,
        original_sender_attestation: Some(attestation.clone()),
    };
    let payload = QueuedLabyrinthArchivePayload {
        version: 1,
        message_id: message_id.to_owned(),
        conversation_id: conversation_id.to_owned(),
        group_id_hex: "11".repeat(32),
        epoch: 1,
        expected_member_dids: vec![did.to_owned()],
        seq: 1,
        sender_did: did.to_owned(),
        sender_device_id: device_id.to_owned(),
        sequencer_did: DS_DID.to_owned(),
        space_uri: None,
        plaintext_json: plaintext.clone(),
        labyrinth_frame_json: plaintext.clone(),
        mls_ciphertext_b64: String::new(),
        frame_nonce_b64: Some(base64::engine::general_purpose::STANDARD.encode(nonce)),
        sequencer_receipt_json: Some(serde_json::to_string(&stored_receipt).unwrap()),
        original_sender_attestation_json: Some(serde_json::to_string(&attestation).unwrap()),
        created_at_ms: now_ms,
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    db.write_tx(|tx| {
        tx.insert_message(&MessageRow {
            message_id: message_id.to_owned(),
            conversation_id: conversation_id.to_owned(),
            group_id: vec![0x11; 32],
            epoch: 1,
            seq: 1,
            sender_did: did.to_owned(),
            sender_device_id: device_id.to_owned(),
            plaintext_json: plaintext.clone(),
            created_at_ms: now_ms,
            is_own: true,
        })?;
        tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
            item_id: message_id.to_owned(),
            conversation_id: conversation_id.to_owned(),
            group_id_hex: "11".repeat(32),
            seq: 1,
            payload_bytes,
            created_at_ms: now_ms,
        })
    })
    .unwrap();
}

#[test]
fn flush_labyrinth_queue_report_distinguishes_all_four_states() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, dev_id) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();

    // 1. Fresh enabled account without `native.session:<did>` -> NotEstablished.
    let not_est: LabyrinthFlushReport = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(
        not_est,
        LabyrinthFlushReport {
            state: LabyrinthFlushState::NotEstablished,
            flushed_count: 0,
        }
    );
    assert_eq!(alice.flush_labyrinth_queue().unwrap(), 0);

    // 2. Disabled backup -> Disabled.
    {
        let db = open_account_db(dir.path(), ALICE);
        db.write_tx(|tx| {
            let raw = tx.get_labyrinth_state("status_json")?.unwrap();
            let mut st: LabyrinthBackupStatus = serde_json::from_slice(&raw).unwrap();
            st.backup_enabled = false;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).unwrap(),
                clock.now_ms(),
            )
        })
        .unwrap();
    }
    let disabled = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(
        disabled,
        LabyrinthFlushReport {
            state: LabyrinthFlushState::Disabled,
            flushed_count: 0,
        }
    );

    // Re-enable backup, enqueue an item, and flush -> Flushed.
    {
        let db = open_account_db(dir.path(), ALICE);
        db.write_tx(|tx| {
            let raw = tx.get_labyrinth_state("status_json")?.unwrap();
            let mut st: LabyrinthBackupStatus = serde_json::from_slice(&raw).unwrap();
            st.backup_enabled = true;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).unwrap(),
                clock.now_ms(),
            )
        })
        .unwrap();
    }
    enqueue_owner_archive_message(
        dir.path(),
        ALICE,
        &dev_id,
        "conv-flush-states",
        "msg-flush-1",
        clock.now_ms(),
    );
    let flushed = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(flushed.state, LabyrinthFlushState::Flushed);
    assert_eq!(flushed.flushed_count, 1);

    // 4. Immediate repeat flush with empty outbox -> IdleFresh.
    let idle = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(
        idle,
        LabyrinthFlushReport {
            state: LabyrinthFlushState::IdleFresh,
            flushed_count: 0,
        }
    );
}

#[test]
fn prepare_labyrinth_archive_returns_some_on_fresh_and_none_when_remote_exists() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();

    let created = alice_d1
        .ffi_prepare_labyrinth_archive()
        .expect("fresh archive prepare succeeds")
        .expect("fresh account establishes new archive");
    assert!(created.archive_established);

    // Second device on the same account sees the existing remote archive and returns Ok(None).
    let d2_dir = tempfile::tempdir().unwrap();
    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    alice_d2.enroll_device(&all_scopes()).unwrap();
    let presence = alice_d2.labyrinth_recovery_presence().unwrap();
    assert!(presence.requires_recovery);
    assert!(
        alice_d2
            .ffi_prepare_labyrinth_archive()
            .expect("second device prepare returns Ok(None)")
            .is_none(),
        "must not overwrite an existing remote archive"
    );
}

#[cfg(not(any(feature = "sim", feature = "fixture-public-reads")))]
#[test]
fn recovery_presence_overlaps_independent_reads_and_waits_for_all_sources() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock);
    alice.enroll_device(&all_scopes()).unwrap();
    alice.ffi_prepare_labyrinth_archive().unwrap().unwrap();

    let reads = Arc::new(PresenceReads::default());
    world.state.lock().unwrap().presence_reads = Some(reads.clone());
    let presence = alice.labyrinth_recovery_presence().unwrap();
    assert_eq!(reads.seen.lock().unwrap().len(), 3);
    assert!(
        presence.local_state && presence.mailbox_epoch && presence.pds_head && presence.ds_head
    );
    assert!(!presence.requires_recovery);
}

#[test]
fn recovery_presence_propagates_directory_failure_and_retries_cleanly() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock);
    alice.enroll_device(&all_scopes()).unwrap();
    alice.ffi_prepare_labyrinth_archive().unwrap().unwrap();

    for route in [MAILBOX_KEYS, "blue.catbird.partridge.getEpochHead"] {
        world.push_json_fault(route, 503, json!({"error": "Unavailable"}));
        assert!(alice.labyrinth_recovery_presence().is_err(), "{route}");
        let presence = alice.labyrinth_recovery_presence().unwrap();
        assert!(presence.mailbox_epoch && presence.pds_head && presence.ds_head);
    }
}

#[test]
fn list_archived_threads_returns_owner_archive_dto() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, dev_id) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();

    enqueue_owner_archive_message(
        dir.path(),
        ALICE,
        &dev_id,
        "conv-left-owner-archive",
        "msg-owner-1",
        clock.now_ms(),
    );
    let report = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(report.state, LabyrinthFlushState::Flushed);
    assert_eq!(report.flushed_count, 1);

    let list: ArchivedThreadList = alice
        .ffi_list_archived_threads()
        .expect("list_archived_threads succeeds");
    assert!(list.incomplete_sequencer_dids.is_empty());
    let entry = list
        .threads
        .iter()
        .find(|t| t.conversation_id == "conv-left-owner-archive")
        .expect("owner-archived conversation listed");
    assert!(entry.owner_archive);
    assert!(!entry.sender_history);
}

#[test]
fn list_pending_otc_sessions_filters_expired_answered_self_and_sorts_newest_first() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();
    let d3_dir = tempfile::tempdir().unwrap();
    let d4_dir = tempfile::tempdir().unwrap();
    let d5_dir = tempfile::tempdir().unwrap();

    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    alice_d1.prepare_labyrinth_archive().unwrap().unwrap();

    // 1. Expired remote session (created at t=0, expires at t+5m; we'll advance past t+5m).
    let (alice_expired, _, _) = world.client(ALICE, d4_dir.path(), clock.clone());
    let expired_pairing = alice_expired
        .start_otc_pairing_with_generated_code()
        .unwrap();

    // Advance 6 minutes so `expired_pairing` is expired.
    clock.advance_ms(6 * 60 * 1000);

    // 2. Answered remote session (d5 starts, d1 responds).
    let (alice_answered, _, _) = world.client(ALICE, d5_dir.path(), clock.clone());
    let answered_pairing = alice_answered
        .start_otc_pairing_with_generated_code()
        .unwrap();
    alice_d1
        .respond_otc_pairing(
            &answered_pairing.session_id_hex,
            Some(&answered_pairing.six_digit_code),
        )
        .unwrap();

    // 3. Self-initiated session from d1 itself (must be filtered out on d1!).
    clock.advance_ms(1_000);
    let self_pairing = alice_d1.start_otc_pairing_with_generated_code().unwrap();

    // 4. Two valid remote sessions with distinct timestamps (older then newer).
    clock.advance_ms(1_000);
    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    let older_remote = alice_d2.start_otc_pairing_with_generated_code().unwrap();

    clock.advance_ms(5_000);
    let (alice_d3, _, _) = world.client(ALICE, d3_dir.path(), clock.clone());
    let newer_remote = alice_d3.start_otc_pairing_with_generated_code().unwrap();

    let pending: Vec<PendingOtcSessionInfo> = alice_d1
        .ffi_list_pending_otc_sessions()
        .expect("list_pending_otc_sessions succeeds");
    assert_eq!(
        pending.len(),
        2,
        "expected exactly 2 valid remote sessions: {pending:?}"
    );
    assert_eq!(pending[0].session_id_hex, newer_remote.session_id_hex);
    assert_eq!(pending[1].session_id_hex, older_remote.session_id_hex);
    assert!(pending[0].created_at_ms > pending[1].created_at_ms);
    assert!(pending
        .iter()
        .all(|p| p.session_id_hex != expired_pairing.session_id_hex
            && p.session_id_hex != answered_pairing.session_id_hex
            && p.session_id_hex != self_pairing.session_id_hex));
}

#[test]
fn poll_otc_pairing_preserves_initiator_across_pending_wrong_code_and_transient_error() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();

    // Active device d1 is enrolled, but its archive is NOT established yet!
    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    assert!(!alice_d1.labyrinth_status().unwrap().archive_established);

    // New device d2 starts pairing with generated code; verify Debug redacts both code fields.
    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    let pairing: OtcInitiatedPairing = alice_d2
        .ffi_start_otc_pairing_with_generated_code()
        .expect("start_otc_pairing_with_generated_code succeeds");
    assert_eq!(pairing.initiator_mlkem768_ek_len, 1184);
    let debug_str = format!("{pairing:?}");
    assert!(
        !debug_str.contains(&pairing.six_digit_code),
        "Debug output leaked raw six_digit_code: {debug_str}"
    );
    assert!(
        !debug_str.contains(&pairing.formatted_code),
        "Debug output leaked formatted_code: {debug_str}"
    );

    // 1. Poll before responder answers -> WaitingForApproval (initiator preserved).
    let waiting = alice_d2
        .ffi_poll_otc_pairing(pairing.six_digit_code.clone())
        .expect("poll before approval returns WaitingForApproval");
    assert_eq!(waiting, OtcPairingPollOutcome::WaitingForApproval);

    // Legacy complete_otc_pairing before responder answers also preserves initiator.
    let legacy_err = alice_d2
        .complete_otc_pairing(&pairing.six_digit_code)
        .expect_err("legacy complete fails while waiting");
    assert!(
        matches!(legacy_err, MLSError::InvalidInput { .. }),
        "{legacy_err:?}"
    );

    // 2. Transient HTTP 503 during poll -> Err (initiator preserved).
    world.push_json_fault(
        "com.atproto.space.getRecord",
        503,
        json!({ "error": "ServiceUnavailable", "message": "transient 503" }),
    );
    let transient_err = alice_d2
        .ffi_poll_otc_pairing(pairing.six_digit_code.clone())
        .expect_err("transient 503 surfaces as Err");
    let _ = transient_err;

    // 3. Poll with wrong 6-digit code -> Err(InsufficientPermissions) (initiator preserved).
    let wrong_code = pick_distinct_six_digit_code(&pairing.six_digit_code);
    let wrong_err = alice_d2
        .ffi_poll_otc_pairing(wrong_code)
        .expect_err("wrong 6-digit code fails");
    assert!(
        matches!(
            wrong_err,
            catbird_mls::MlsFfiError::InsufficientPermissions { .. }
        ),
        "expected InsufficientPermissions, got {wrong_err:?}"
    );

    // 4. d1 responds directly WITHOUT calling initiate_otc_pairing() and WITHOUT pre-established archive.
    alice_d1
        .respond_otc_pairing(&pairing.session_id_hex, Some(&pairing.six_digit_code))
        .expect("respond_otc_pairing auto-establishes archive and answers session");
    assert!(alice_d1.labyrinth_status().unwrap().archive_established);

    // 5. Subsequent poll with the right code succeeds!
    let outcome = alice_d2
        .ffi_poll_otc_pairing(pairing.six_digit_code.clone())
        .expect("poll succeeds after responder approval");
    match outcome {
        OtcPairingPollOutcome::Completed { completion } => {
            assert_eq!(completion.initiator_mlkem768_ek_len, 1184);
            assert_eq!(completion.responder_mlkem768_ct_len, 1088);
            assert!(completion.new_epoch_seq >= 1);
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    // 6. Advancing past the 5-minute TTL on a fresh unapproved session returns Expired and clears initiator.
    let d3_dir = tempfile::tempdir().unwrap();
    let (alice_d3, _, _) = world.client(ALICE, d3_dir.path(), clock.clone());
    let expiring = alice_d3.start_otc_pairing_with_generated_code().unwrap();
    clock.advance_ms(5 * 60 * 1000 + 1_000);
    let expired = alice_d3
        .poll_otc_pairing(&expiring.six_digit_code)
        .expect("expired poll returns Ok(Expired)");
    assert_eq!(expired, OtcPairingPollOutcome::Expired);
    assert!(matches!(
        alice_d3.poll_otc_pairing(&expiring.six_digit_code),
        Err(MLSError::InvalidState(_))
    ));
}

#[test]
fn poll_otc_pairing_survives_a_transport_failure_after_the_reply_arrives() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();

    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    let pairing = alice_d2.start_otc_pairing_with_generated_code().unwrap();
    alice_d1
        .respond_otc_pairing(&pairing.session_id_hex, Some(&pairing.six_digit_code))
        .unwrap();

    // The reply is readable, but the write that commits the enrollment fails twice.
    for _ in 0..2 {
        world.push_json_fault(
            "com.atproto.space.applyWrites",
            503,
            json!({ "error": "ServiceUnavailable", "message": "transient 503" }),
        );
        alice_d2
            .poll_otc_pairing(&pairing.six_digit_code)
            .expect_err("the failed commit surfaces as an error");
    }

    // The same code and the same reply still complete the pairing.
    let outcome = alice_d2
        .poll_otc_pairing(&pairing.six_digit_code)
        .expect("pairing completes once the transport recovers");
    assert!(
        matches!(outcome, OtcPairingPollOutcome::Completed { .. }),
        "{outcome:?}"
    );
    // A completed session is spent.
    assert!(matches!(
        alice_d2.poll_otc_pairing(&pairing.six_digit_code),
        Err(MLSError::InvalidState(_))
    ));
}

#[test]
fn poll_otc_pairing_ends_the_session_when_the_reply_is_replaced() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();

    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    alice_d1.prepare_labyrinth_archive().unwrap().unwrap();
    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    let pairing = alice_d2.start_otc_pairing_with_generated_code().unwrap();
    let unanswered = world.archive_auth.snapshot_space_state();

    // d2 reads the first reply, then the commit fails: the session is now held to that reply.
    alice_d1
        .respond_otc_pairing(&pairing.session_id_hex, Some(&pairing.six_digit_code))
        .unwrap();
    world.push_json_fault(
        "com.atproto.space.applyWrites",
        503,
        json!({ "error": "ServiceUnavailable", "message": "transient 503" }),
    );
    alice_d2
        .poll_otc_pairing(&pairing.six_digit_code)
        .expect_err("the failed commit surfaces as an error");

    // The mailbox now serves a different reply for the same session.
    world.archive_auth.restore_space_state(unanswered);
    alice_d1
        .respond_otc_pairing(&pairing.session_id_hex, Some(&pairing.six_digit_code))
        .unwrap();

    let err = alice_d2
        .poll_otc_pairing(&pairing.six_digit_code)
        .expect_err("a second reply must not be finished against");
    assert!(
        matches!(err, MLSError::InvalidState(ref m) if m.contains("reply changed")),
        "{err:?}"
    );
    let err = alice_d2
        .poll_otc_pairing(&pairing.six_digit_code)
        .expect_err("the session is gone");
    assert!(
        matches!(err, MLSError::InvalidState(ref m) if m.contains("No pending")),
        "{err:?}"
    );
}

#[test]
fn start_otc_session_bootstraps_missing_mailbox_space() {
    let (world, clock) = PlumbingWorld::new();
    world.state.lock().unwrap().enforce_explicit_space_create = true;

    let d1_dir = tempfile::tempdir().unwrap();
    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    // Account has ZERO pre-existing mailbox Space on PDS.
    let pairing = alice_d1
        .start_otc_pairing_with_generated_code()
        .expect("start_otc_session auto-creates missing mailbox Space");
    assert_eq!(pairing.initiator_mlkem768_ek_len, 1184);

    let st = world.state.lock().unwrap();
    let mailbox_uri = format!("at:space/{ALICE}/blue.catbird.partridge.mailbox/self");
    assert!(
        st.created_spaces.contains(&mailbox_uri),
        "expected mailbox Space to be created via createSpace"
    );
    assert!(
        st.log
            .iter()
            .any(|line| line.contains("com.atproto.space.createSpace")),
        "expected com.atproto.space.createSpace call in transport log"
    );
}

#[test]
fn respond_otc_session_rejects_already_answered_session() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();
    let d3_dir = tempfile::tempdir().unwrap();

    // Enroll d1 and establish archive; link d2 so we have TWO enrolled active devices.
    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    let recovery_code = alice_d1.setup_recovery_code().unwrap();

    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    alice_d2.enroll_device(&all_scopes()).unwrap();
    alice_d2.restore_with_recovery_code(&recovery_code).unwrap();

    // d3 initiates OTC pairing.
    let (alice_d3, _, _) = world.client(ALICE, d3_dir.path(), clock.clone());
    let pairing = alice_d3.start_otc_pairing_with_generated_code().unwrap();

    // d1 answers first -> succeeds.
    alice_d1
        .respond_otc_pairing(&pairing.session_id_hex, Some(&pairing.six_digit_code))
        .expect("first responder succeeds");

    // d2 attempts to answer the already-answered session -> rejected without overwriting!
    let err = alice_d2
        .respond_otc_pairing(&pairing.session_id_hex, Some(&pairing.six_digit_code))
        .expect_err("second responder must be rejected");
    assert!(
        matches!(err, MLSError::InvalidInput { ref message } if message.contains("OTC session already answered")),
        "expected InvalidInput('OTC session already answered'), got {err:?}"
    );

    // d3 still completes cleanly using d1's untouched responder payload.
    let outcome = alice_d3.poll_otc_pairing(&pairing.six_digit_code).unwrap();
    assert!(matches!(outcome, OtcPairingPollOutcome::Completed { .. }));
}

#[test]
fn cancel_otc_pairing_clears_stale_offer_and_initiator() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();

    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    alice_d1.prepare_labyrinth_archive().unwrap().unwrap();

    // Create a stale legacy offer on d1 via initiate_otc_pairing().
    let stale_offer = alice_d1.initiate_otc_pairing().unwrap();

    // d2 starts a pairing with a DIFFERENT 6-digit code.
    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    let other_code = pick_distinct_six_digit_code(&stale_offer.six_digit_code);
    let initiated = alice_d2.start_otc_pairing(&other_code).unwrap();

    // Cancel stale offer on d1 -> direct respond_otc_pairing with d2's code now succeeds.
    alice_d1
        .ffi_cancel_otc_pairing()
        .expect("cancel_otc_pairing succeeds");
    alice_d1
        .respond_otc_pairing(&initiated.session_id_hex, Some(&other_code))
        .expect("direct respond succeeds after cancel_otc_pairing clears stale offer");

    // Cancel initiator on d2 -> pending_otc_initiator is cleared so poll fails with InvalidState.
    alice_d2
        .ffi_cancel_otc_pairing()
        .expect("cancel_otc_pairing clears initiator");
    let err = alice_d2
        .poll_otc_pairing(&other_code)
        .expect_err("poll after cancel must report no pending session");
    assert!(matches!(err, MLSError::InvalidState(_)), "{err:?}");
}

#[test]
fn enroll_device_already_exists_plus_401_returns_mismatch_and_rolls_back_state() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let ks = Arc::new(SharedMemKeyStore::default());
    let device_id = uuid::Uuid::new_v4().to_string();

    let alice = world.client_with_id_and_ks(ALICE, &device_id, dir.path(), ks.clone(), clock);
    let keychain_key = format!("mls-signer:{}", alice.account_did_hash());
    let prior_signer_bytes = b"prior-valid-keychain-signer-bytes".to_vec();
    ks.set_key(&keychain_key, prior_signer_bytes.clone());

    // Simulate POST enrollDevice -> 409 DeviceAlreadyExists, followed by GET getOwnDevices -> 401 NotAuthorized.
    world.push_json_fault(
        "blue.catbird.chat.enrollDevice",
        409,
        json!({ "error": "DeviceAlreadyExists", "message": "already enrolled under another key" }),
    );
    // The refusal repeats on a freshly signed read and the account's PDS holds no record of
    // this device under this key, so the mismatch is proven.
    push_signed_read_refusal(&world, "NotAuthorized");
    push_signed_read_refusal(&world, "NotAuthorized");

    let err = alice
        .enroll_device(&all_scopes())
        .expect_err("DeviceAlreadyExists + 401 must fail closed");
    assert!(
        matches!(err, MLSError::InvalidState(ref code) if code == "EnrollmentDeviceIdentityMismatch"),
        "expected EnrollmentDeviceIdentityMismatch, got {err:?}"
    );

    // SQLite uncommitted rows must have been rolled back.
    let db = open_account_db(dir.path(), ALICE);
    db.read_tx(|tx| {
        assert!(
            tx.get_account_meta("enrolled_signer_json")?.is_none(),
            "enrolled_signer_json must be rolled back"
        );
        assert!(
            tx.get_account_meta("scoped_identity")?.is_none(),
            "scoped_identity must be rolled back"
        );
        assert!(
            tx.get_account_meta(&format!("authorized_device_keys:{ALICE}"))?
                .is_none(),
            "authorized_device_keys must be rolled back"
        );
        Ok(())
    })
    .unwrap();

    // Prior Keychain signer bytes must NOT have been overwritten.
    assert_eq!(
        ks.get_key(&keychain_key),
        Some(prior_signer_bytes),
        "Keychain mls-signer must remain untouched on mismatch"
    );
}

#[test]
fn enrollment_identity_verdict_requires_local_evidence_on_both_apis() {
    use catbird_mls::MlsFfiError;

    for ffi in [true, false] {
        let (world, clock) = PlumbingWorld::new();
        let dir = tempfile::tempdir().unwrap();
        let (alice, _, _) = world.client(ALICE, dir.path(), clock);
        world.push_json_fault(
            "blue.catbird.chat.enrollDevice",
            409,
            json!({"error": "EnrollmentDeviceIdentityMismatch", "message": "EnrollmentDeviceIdentityMismatch"}),
        );
        if ffi {
            let error = alice.ffi_enroll_device(all_scopes()).unwrap_err();
            assert_ne!(error, MlsFfiError::EnrollmentDeviceIdentityMismatch);
        } else {
            let error = alice.enroll_device(&all_scopes()).unwrap_err();
            assert!(!is_identity_mismatch(&error));
        }
        assert!(
            local_signer_json(dir.path()).is_some(),
            "a remote refusal cannot erase local identity"
        );
    }

    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock);
    push_device_already_exists(&world);
    push_signed_read_refusal(&world, "NotAuthorized");
    push_signed_read_refusal(&world, "NotAuthorized");
    assert_eq!(
        alice.ffi_enroll_device(all_scopes()).unwrap_err(),
        MlsFfiError::EnrollmentDeviceIdentityMismatch
    );
    assert!(local_signer_json(dir.path()).is_none());
}

fn push_device_already_exists(world: &PlumbingWorld) {
    world.push_json_fault(
        "blue.catbird.chat.enrollDevice",
        409,
        json!({ "error": "DeviceAlreadyExists", "message": "already enrolled" }),
    );
}

fn push_signed_read_refusal(world: &PlumbingWorld, code: &str) {
    world.push_json_fault(
        "blue.catbird.chat.getOwnDevices",
        401,
        json!({ "error": code, "message": "refused" }),
    );
}

fn own_devices_read_count(world: &PlumbingWorld) -> usize {
    let st = world.state.lock().unwrap();
    st.log
        .iter()
        .filter(|line| line.contains("blue.catbird.chat.getOwnDevices"))
        .count()
}

fn local_signer_json(dir: &std::path::Path) -> Option<String> {
    open_account_db(dir, ALICE)
        .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))
        .unwrap()
}

fn is_identity_mismatch(err: &MLSError) -> bool {
    matches!(err, MLSError::InvalidState(code) if code == "EnrollmentDeviceIdentityMismatch")
}

/// `mls-ds` answers `NotAuthorized` for a replayed request too. One refusal that does not
/// repeat on a freshly signed read is not a mismatch: the existing enrollment is adopted.
#[test]
fn enroll_device_adopts_existing_enrollment_when_refusal_does_not_repeat() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, device_id) = world.client(ALICE, dir.path(), clock);

    // First attempt: the enrollment request is lost before `mls-ds` answers.
    world.push_json_fault(
        "blue.catbird.chat.enrollDevice",
        503,
        json!({ "error": "Unavailable", "message": "ds restarting" }),
    );
    alice
        .enroll_device(&all_scopes())
        .expect_err("first attempt fails on the outage");
    let signer_json = local_signer_json(dir.path()).expect("signer minted before the request");
    let signer: SignatureKeyPair = serde_json::from_str(&signer_json).unwrap();

    // `mls-ds` nevertheless recorded the device under this exact key.
    world
        .state
        .lock()
        .unwrap()
        .devices
        .entry(ALICE.to_owned())
        .or_default()
        .push(EnrolledDeviceRecord {
            device_id: device_id.clone(),
            key_id: catbird_mls::canonical_transport::derive_key_id(signer.public()),
            signature_public_key_json: json!({
                "$bytes": base64::engine::general_purpose::STANDARD.encode(signer.public())
            }),
            auth_generation: 1,
            status: "active".to_owned(),
        });

    push_device_already_exists(&world);
    push_signed_read_refusal(&world, "NotAuthorized");
    let reads_before = own_devices_read_count(&world);

    alice
        .enroll_device(&all_scopes())
        .expect("a refusal that does not repeat must not block adoption");
    assert_eq!(
        own_devices_read_count(&world) - reads_before,
        2,
        "the refused read is retried exactly once"
    );
    assert_eq!(
        local_signer_json(dir.path()),
        Some(signer_json),
        "the adopted enrollment keeps its signer"
    );
}

/// Session, scope and gateway failures say nothing about the device key. They are returned
/// unchanged, without a second read and without touching local state.
#[test]
fn enroll_device_session_or_gateway_401_is_not_identity_mismatch() {
    enum Refusal {
        Code(&'static str),
        RawGateway,
    }
    for refusal in [
        Refusal::Code("AuthRequired"),
        Refusal::Code("InsufficientPermissions"),
        Refusal::Code("ReplayDetected"),
        Refusal::RawGateway,
    ] {
        let (world, clock) = PlumbingWorld::new();
        let dir = tempfile::tempdir().unwrap();
        let (alice, _, _) = world.client(ALICE, dir.path(), clock);

        push_device_already_exists(&world);
        let expected = match refusal {
            Refusal::Code(code) => {
                push_signed_read_refusal(&world, code);
                code
            }
            Refusal::RawGateway => {
                world.push_raw_fault("blue.catbird.chat.getOwnDevices", 401, b"Unauthorized");
                "HTTP 401"
            }
        };

        let err = alice
            .enroll_device(&all_scopes())
            .expect_err("the refused read fails enrollment");
        assert!(!is_identity_mismatch(&err), "{expected}: got {err:?}");
        assert!(
            format!("{err:?}").contains(expected),
            "{expected}: got {err:?}"
        );
        assert_eq!(
            own_devices_read_count(&world),
            1,
            "{expected}: no second read"
        );
        assert!(
            local_signer_json(dir.path()).is_some(),
            "{expected}: the local signer must be kept for the retry"
        );
    }
}

/// A verified PDS record carrying this key proves `mls-ds` held the device under it, so a
/// repeated refusal has another cause. The local identity is kept.
#[test]
fn enroll_device_repeated_refusal_is_not_mismatch_when_pds_holds_this_key() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock);
    alice.enroll_device(&all_scopes()).unwrap();
    let signer_json = local_signer_json(dir.path()).expect("enrolled signer");

    // Reopen the enrollment as if its completion had never been recorded locally.
    open_account_db(dir.path(), ALICE)
        .write_tx(|tx| {
            tx.delete_account_meta("auth_generation")?;
            tx.delete_account_meta("enrolled_device_id")
        })
        .unwrap();

    push_device_already_exists(&world);
    push_signed_read_refusal(&world, "NotAuthorized");
    push_signed_read_refusal(&world, "NotAuthorized");

    let err = alice
        .enroll_device(&all_scopes())
        .expect_err("the repeated refusal fails enrollment");
    assert!(
        matches!(err, MLSError::NotAuthorized { .. }),
        "expected the original NotAuthorized, got {err:?}"
    );
    assert_eq!(
        local_signer_json(dir.path()),
        Some(signer_json),
        "a signer the PDS record vouches for must not be rolled back"
    );
}

/// The production failure: the local database was wiped but the device ID kept, so a fresh
/// signer meets a device ID that `mls-ds` and the PDS hold under the previous key.
#[test]
fn enroll_device_repeated_refusal_is_mismatch_when_pds_holds_another_key() {
    let (world, clock) = PlumbingWorld::new();
    let first_dir = tempfile::tempdir().unwrap();
    let (first, _, device_id) = world.client(ALICE, first_dir.path(), clock.clone());
    first.enroll_device(&all_scopes()).unwrap();

    let wiped_dir = tempfile::tempdir().unwrap();
    let reinstalled = world.client_with_id_and_ks(
        ALICE,
        &device_id,
        wiped_dir.path(),
        Arc::new(SharedMemKeyStore::default()),
        clock,
    );
    push_device_already_exists(&world);
    push_signed_read_refusal(&world, "NotAuthorized");
    push_signed_read_refusal(&world, "NotAuthorized");

    let err = reinstalled
        .enroll_device(&all_scopes())
        .expect_err("a device ID held under another key must fail closed");
    assert!(is_identity_mismatch(&err), "got {err:?}");
    assert!(
        local_signer_json(wiped_dir.path()).is_none(),
        "the uncommitted diverged signer must be rolled back"
    );
    assert!(
        local_signer_json(first_dir.path()).is_some(),
        "the original device keeps its state"
    );
}

#[test]
fn list_devices_propagates_401_auth_error_and_keeps_503_pds_fallback() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, dev_id) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();

    // 1. 401 NotAuthorized propagates as Err.
    world.push_json_fault(
        "blue.catbird.chat.getOwnDevices",
        401,
        json!({ "error": "NotAuthorized", "message": "bad signature" }),
    );
    let err = alice
        .list_devices()
        .expect_err("401 NotAuthorized must propagate");
    assert!(
        matches!(err, MLSError::NotAuthorized { .. }),
        "expected NotAuthorized, got {err:?}"
    );

    // 2. 401 InsufficientPermissions propagates as Err.
    world.push_json_fault(
        "blue.catbird.chat.getOwnDevices",
        401,
        json!({ "error": "InsufficientPermissions", "message": "scope denied" }),
    );
    let err = alice
        .list_devices()
        .expect_err("401 InsufficientPermissions must propagate");
    assert!(
        matches!(err, MLSError::InsufficientPermissions { .. }),
        "expected InsufficientPermissions, got {err:?}"
    );

    // 3. Non-JSON HTTP 401 propagates as Err.
    world.push_raw_fault("blue.catbird.chat.getOwnDevices", 401, b"Unauthorized");
    let err = alice
        .list_devices()
        .expect_err("raw HTTP 401 must propagate");
    assert!(
        matches!(
            err,
            MLSError::Transport {
                status: Some(401),
                retryable: false,
                ..
            }
        ),
        "expected HTTP 401 transport error, got {err:?}"
    );

    // 4. 503 Unavailable still falls back to verified PDS inventory with ds_unavailable.
    world.push_json_fault(
        "blue.catbird.chat.getOwnDevices",
        503,
        json!({ "error": "Unavailable", "message": "ds restarting" }),
    );
    let devices = alice
        .list_devices()
        .expect("503 keeps verified PDS fallback");
    let own = devices
        .iter()
        .find(|d| d.device_id == dev_id)
        .expect("own device returned from PDS fallback");
    assert_eq!(own.status, "ds_unavailable");
    assert!(own.is_current_device);
}

#[test]
fn start_fresh_labyrinth_backup_fail_closed_when_purge_refused() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, dev_id) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .prepare_labyrinth_archive()
        .unwrap()
        .expect("fresh archive");
    alice.setup_recovery_code().unwrap();
    let before = alice.labyrinth_status().unwrap();
    assert!(before.archive_established);
    assert_eq!(before.epoch_seq, 1);
    assert!(before.has_recovery_code);

    world.push_json_fault(
        "blue.catbird.partridge.purgeMailbox",
        401,
        json!({
            "error": "NotAuthorized",
            "message": "pending device must wait for the 72-hour notice hold to complete"
        }),
    );

    let err = alice
        .start_fresh_labyrinth_backup()
        .expect_err("refused purgeMailbox must fail closed");
    assert!(
        format!("{err:?}").contains("NotAuthorized") || format!("{err}").contains("72-hour"),
        "expected refusal error, got {err:?}"
    );

    // Must not have deleted the mailbox Space or cleared local state.
    let log = world.state.lock().unwrap().log.clone();
    assert!(
        !log.iter()
            .any(|entry| entry.contains("com.atproto.space.deleteSpace")),
        "deleteSpace must not run when purgeMailbox is refused: {log:?}"
    );
    let after = alice.labyrinth_status().unwrap();
    assert!(after.archive_established);
    assert_eq!(after.epoch_seq, before.epoch_seq);
    assert!(after.has_recovery_code);
    assert_eq!(after.active_device_ids, vec![dev_id]);
}

#[test]
fn start_fresh_labyrinth_backup_restarts_at_monotonic_epoch_and_preserves_device_and_convo_floors()
{
    let (world, clock) = PlumbingWorld::new();
    world.state.lock().unwrap().enforce_explicit_space_create = true;
    let d1_dir = tempfile::tempdir().unwrap();
    let (alice_d1, _, dev1_id) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    let signer_before = open_account_db(d1_dir.path(), ALICE)
        .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))
        .unwrap()
        .expect("enrolled signer");

    // Establish epoch 0, set up recovery code (0 -> 1), and restore a sibling device (1 -> 2).
    let initial = alice_d1
        .prepare_labyrinth_archive()
        .unwrap()
        .expect("initial archive");
    assert_eq!(initial.epoch_seq, 0);
    let old_code = alice_d1.setup_recovery_code().unwrap();
    let after_setup_epoch = alice_d1.labyrinth_status().unwrap().epoch_seq;
    let sibling_dir = tempfile::tempdir().unwrap();
    let (alice_sibling, _, _) = world.client(ALICE, sibling_dir.path(), clock.clone());
    alice_sibling.enroll_device(&all_scopes()).unwrap();
    let sibling_restored = alice_sibling.restore_with_recovery_code(&old_code).unwrap();
    assert_eq!(sibling_restored.epoch_seq, after_setup_epoch + 1);
    let expected_restart_epoch = sibling_restored.epoch_seq + 1;

    let before = alice_d1.labyrinth_status().unwrap();
    assert!(before.has_recovery_code);

    // Seed an unrelated conversation Space writer floor alongside the personal mailbox floor.
    let convo_space_uri = "at:space/did:plc:peer/blue.catbird.mls.conversation/c1";
    let floor_state_key = format!("native.placements:writer_rev_floors:{ALICE}");
    {
        let db = open_account_db(d1_dir.path(), ALICE);
        db.write_tx(|tx| {
            let mut entries: Vec<(String, String, String)> = tx
                .get_labyrinth_state(&floor_state_key)?
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            entries.push((
                convo_space_uri.to_owned(),
                ALICE.to_owned(),
                "3lb2convofloor".to_owned(),
            ));
            entries.push((
                labyrinth::store::canonical_writer_floor_space(&before.mailbox_space_uri),
                ALICE.to_owned(),
                "3lb2oldmailbox".to_owned(),
            ));
            tx.put_labyrinth_state(
                &floor_state_key,
                &serde_json::to_vec(&entries).unwrap(),
                clock.now_ms(),
            )
        })
        .unwrap();
    }

    // Also open an OTC offer on device 1 so we verify OTC state is cleared on Start fresh.
    let _otc = alice_d1.start_otc_pairing_with_generated_code().unwrap();

    world.state.lock().unwrap().log.clear();

    let restarted = alice_d1
        .start_fresh_labyrinth_backup()
        .expect("start_fresh_labyrinth_backup succeeds");
    assert!(restarted.archive_established);
    assert!(restarted.backup_enabled);
    assert_eq!(restarted.epoch_seq, expected_restart_epoch);
    assert!(!restarted.has_recovery_code);
    assert!(!restarted.has_passkey_prf);
    assert!(!restarted.recovery_needs_attention);
    assert_eq!(restarted.pending_directory_epoch, None);
    assert_eq!(restarted.active_device_ids, vec![dev1_id.clone()]);

    // Verify wire order: purgeMailbox -> deleteSpace -> createSpace -> publishEpochHead.
    let log = world.state.lock().unwrap().log.clone();
    let idx = |needle: &str| {
        log.iter()
            .position(|entry| entry.contains(needle))
            .unwrap_or_else(|| panic!("expected {needle} in log: {log:?}"))
    };
    assert!(idx("blue.catbird.partridge.purgeMailbox") < idx("com.atproto.space.deleteSpace"));
    assert!(idx("com.atproto.space.deleteSpace") < idx("com.atproto.space.createSpace"));
    assert!(idx("com.atproto.space.createSpace") < idx("blue.catbird.partridge.publishEpochHead"));

    // Verify DS epoch head is an unchained restarted genesis at expected_restart_epoch.
    {
        let st = world.state.lock().unwrap();
        let heads = st.heads.get(ALICE).expect("restarted heads");
        assert_eq!(heads.len(), 1);
        assert_eq!(
            heads[0]["epochNumber"].as_u64(),
            Some(expected_restart_epoch)
        );
        assert!(heads[0]["previousEpochHead"].is_null());
        assert!(heads[0]["prevSig"].is_null());
    }

    // Verify enrolled device_id & signer are preserved and conversation Space floor survived.
    let db = open_account_db(d1_dir.path(), ALICE);
    let signer_after = db
        .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))
        .unwrap()
        .expect("enrolled signer preserved");
    assert_eq!(signer_before, signer_after);
    assert_eq!(
        db.read_tx(|tx| tx.get_account_meta("enrolled_device_id"))
            .unwrap()
            .as_deref(),
        Some(dev1_id.as_str())
    );
    let floor_entries: Vec<(String, String, String)> = serde_json::from_slice(
        &db.read_tx(|tx| tx.get_labyrinth_state(&floor_state_key))
            .unwrap()
            .expect("writer floors present"),
    )
    .unwrap();
    assert!(
        floor_entries
            .iter()
            .any(|(space, author, rev)| space == convo_space_uri
                && author == ALICE
                && rev == "3lb2convofloor"),
        "conversation Space anti-rollback floor must be preserved: {floor_entries:?}"
    );
    let canonical_mailbox =
        labyrinth::store::canonical_writer_floor_space(&before.mailbox_space_uri);
    assert!(
        !floor_entries
            .iter()
            .any(|(space, _, rev)| space == &canonical_mailbox && rev == "3lb2oldmailbox"),
        "stale personal mailbox writer floor must be cleared: {floor_entries:?}"
    );

    // A fresh recovery code commits the next epoch after restart, and a second device detects
    // remote presence even though epoch 0 does not exist, then restores cleanly.
    let new_code = alice_d1.setup_recovery_code().unwrap();
    let post_new_code_epoch = alice_d1.labyrinth_status().unwrap().epoch_seq;
    assert_eq!(post_new_code_epoch, expected_restart_epoch + 1);

    let d2_dir = tempfile::tempdir().unwrap();
    let (alice_d2, _, _) = world.client(ALICE, d2_dir.path(), clock.clone());
    alice_d2.enroll_device(&all_scopes()).unwrap();
    let presence = alice_d2.labyrinth_recovery_presence().unwrap();
    assert!(
        presence.requires_recovery,
        "second device must detect restarted backup chain without epoch 0"
    );
    let restored = alice_d2.restore_with_recovery_code(&new_code).unwrap();
    assert!(restored.archive_established);
    assert_eq!(restored.epoch_seq, post_new_code_epoch + 1);
}

#[test]
fn start_fresh_labyrinth_backup_tolerates_missing_mailbox_space_on_retry() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .prepare_labyrinth_archive()
        .unwrap()
        .expect("initial archive");

    // Simulate a retry where the PDS mailbox Space was already deleted in an earlier attempt.
    world.push_json_fault(
        "com.atproto.space.deleteSpace",
        404,
        json!({ "error": "SpaceNotFound", "message": "already deleted" }),
    );
    let status = alice
        .start_fresh_labyrinth_backup()
        .expect("SpaceNotFound on deleteSpace must be treated as idempotent");
    assert!(status.archive_established);
    assert_eq!(status.epoch_seq, 1);
}

/// The account PDS keeps the old chain's public `mailboxKeys` snapshots after `mls-ds` loses
/// its head chain (a server wipe): epochs 0, 1 and 2 here. With no head chain and no floor,
/// `purgeMailbox` answers `restartEpochNumber = 0`, so the new chain walks back over numbers
/// the old one used. Start fresh must delete the old public records first; otherwise the
/// snapshot at 0 refuses the new genesis (`store conflict: record already exists`).
#[test]
fn start_fresh_labyrinth_backup_removes_old_public_epoch_snapshots_before_restarting() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    alice_d1
        .prepare_labyrinth_archive()
        .unwrap()
        .expect("initial archive");
    let old_code = alice_d1.setup_recovery_code().unwrap();
    let after_old_setup = alice_d1.labyrinth_status().unwrap().epoch_seq;
    let mut old_devices = Vec::new();
    for step in 1..=2u64 {
        let dir = tempfile::tempdir().unwrap();
        let (device, _, _) = world.client(ALICE, dir.path(), clock.clone());
        device.enroll_device(&all_scopes()).unwrap();
        let restored = device.restore_with_recovery_code(&old_code).unwrap();
        assert_eq!(restored.epoch_seq, after_old_setup + step);
        old_devices.push((dir, device));
    }

    let key = |rkey: &str| (ALICE.to_owned(), MAILBOX_KEYS.to_owned(), rkey.to_owned());
    let final_epoch = after_old_setup + 2;
    let epoch_rkeys: Vec<String> = (0..=final_epoch).map(|n| format!("{n:012}")).collect();
    let old_snapshots: Vec<_> = {
        let mut st = world.state.lock().unwrap();
        // The delivery service was wiped: no head chain, no floor.
        st.heads.remove(ALICE);
        st.head_floors.remove(ALICE);
        epoch_rkeys
            .iter()
            .map(|rkey| {
                st.repo
                    .get(&key(rkey))
                    .cloned()
                    .expect("the PDS keeps the old epoch snapshot")
            })
            .collect()
    };

    // A reinstalled device starts fresh; the chain restarts at 0.
    let d_new_dir = tempfile::tempdir().unwrap();
    let (alice_new, _, _) = world.client(ALICE, d_new_dir.path(), clock.clone());
    alice_new.enroll_device(&all_scopes()).unwrap();
    world.state.lock().unwrap().log.clear();
    let restarted = alice_new
        .start_fresh_labyrinth_backup()
        .expect("start fresh succeeds over old public snapshots");
    assert!(restarted.archive_established);
    assert_eq!(restarted.epoch_seq, 0);
    assert_eq!(restarted.pending_directory_epoch, None);

    // The old records were deleted after the purge and before the mailbox Space was touched.
    let log = world.state.lock().unwrap().log.clone();
    let idx = |needle: &str| {
        log.iter()
            .position(|entry| entry.contains(needle))
            .unwrap_or_else(|| panic!("expected {needle} in log: {log:?}"))
    };
    assert!(idx("blue.catbird.partridge.purgeMailbox") < idx("com.atproto.repo.deleteRecord"));
    assert!(idx("com.atproto.repo.deleteRecord") < idx("com.atproto.space.deleteSpace"));
    {
        let st = world.state.lock().unwrap();
        for rkey in &epoch_rkeys[1..] {
            assert!(!st.repo.contains_key(&key(rkey)));
        }
        assert_ne!(st.repo.get(&key("000000000000")), Some(&old_snapshots[0]));
    }

    // The new chain advances over the same epoch numbers the old one used.
    let new_code = alice_new.setup_recovery_code().unwrap();
    let after_new_setup = alice_new.labyrinth_status().unwrap().epoch_seq;
    assert_eq!(after_new_setup, after_old_setup);
    let mut new_devices = Vec::new();
    for step in 1..=2u64 {
        let dir = tempfile::tempdir().unwrap();
        let (device, _, _) = world.client(ALICE, dir.path(), clock.clone());
        device.enroll_device(&all_scopes()).unwrap();
        let restored = device
            .restore_with_recovery_code(&new_code)
            .expect("the new chain publishes over an old epoch number");
        assert_eq!(restored.epoch_seq, after_new_setup + step);
        assert_eq!(restored.pending_directory_epoch, None);
        new_devices.push((dir, device));
    }

    let st = world.state.lock().unwrap();
    for (rkey, old) in epoch_rkeys.iter().zip(&old_snapshots) {
        let current = st
            .repo
            .get(&key(rkey))
            .unwrap_or_else(|| panic!("new chain snapshot at {rkey}"));
        assert_ne!(current, old, "snapshot {rkey} belongs to the new chain");
    }
    let last_rkey = epoch_rkeys.last().expect("final rkey");
    assert_eq!(
        st.repo
            .get(&key("self"))
            .map(|(record, _)| &record["current"]),
        st.repo
            .get(&key(last_rkey))
            .map(|(record, _)| &record["current"]),
    );
    let heads = st.heads.get(ALICE).expect("delivery service head chain");
    assert_eq!(heads.len(), (final_epoch + 1) as usize);
    assert_eq!(
        heads[final_epoch as usize]["epochNumber"].as_u64(),
        Some(final_epoch)
    );
}

/// The PDS refusing to delete the old public records stops Start fresh before the mailbox
/// Space or any local state is touched, so a retry can finish it.
#[test]
fn start_fresh_labyrinth_backup_fails_closed_when_public_keys_cannot_be_removed() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, dev_id) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .prepare_labyrinth_archive()
        .unwrap()
        .expect("initial archive");
    alice.setup_recovery_code().unwrap();
    let before = alice.labyrinth_status().unwrap();
    assert!(before.archive_established);

    world.push_json_fault(
        "com.atproto.repo.deleteRecord",
        403,
        json!({ "error": "Forbidden", "message": "collection is create-only" }),
    );
    world.state.lock().unwrap().log.clear();
    let err = alice
        .start_fresh_labyrinth_backup()
        .expect_err("a refused public key deletion must fail Start fresh");
    assert!(
        format!("{err}").contains("old public backup keys"),
        "expected the public key removal error, got {err:?}"
    );

    let log = world.state.lock().unwrap().log.clone();
    assert!(
        !log.iter()
            .any(|entry| entry.contains("com.atproto.space.deleteSpace")
                || entry.contains("com.atproto.space.createSpace")),
        "the mailbox Space must not be touched: {log:?}"
    );
    let after = alice.labyrinth_status().unwrap();
    assert!(after.archive_established);
    assert!(after.has_recovery_code);
    assert_eq!(after.epoch_seq, before.epoch_seq);
    assert_eq!(after.active_device_ids, vec![dev_id]);

    // Once the PDS allows it, a retry completes.
    let retried = alice
        .start_fresh_labyrinth_backup()
        .expect("retry after the PDS allows deletion");
    assert!(retried.archive_established);
    assert!(!retried.has_recovery_code);
}

#[test]
fn start_fresh_labyrinth_backup_promotes_pending_approval_device_to_active() {
    let (world, clock) = PlumbingWorld::new();
    let d1_dir = tempfile::tempdir().unwrap();
    let (alice_d1, _, _) = world.client(ALICE, d1_dir.path(), clock.clone());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    alice_d1
        .prepare_labyrinth_archive()
        .unwrap()
        .expect("initial archive");
    alice_d1.setup_recovery_code().unwrap();
    let epoch_before_restart = alice_d1.labyrinth_status().unwrap().epoch_seq;

    // Enroll a second device and mark it pending_approval on DS (simulating post-72h hold).
    let d2_dir = tempfile::tempdir().unwrap();
    let (alice_d2, _, dev2_id) = world.client(ALICE, d2_dir.path(), clock.clone());
    alice_d2.enroll_device(&all_scopes()).unwrap();
    {
        let mut st = world.state.lock().unwrap();
        let devices = st.devices.get_mut(ALICE).unwrap();
        let d2 = devices.iter_mut().find(|d| d.device_id == dev2_id).unwrap();
        d2.status = "pending_approval".to_owned();
    }
    let before_devices = alice_d2.list_devices().unwrap();
    assert_eq!(
        before_devices
            .iter()
            .find(|d| d.device_id == dev2_id)
            .unwrap()
            .status,
        "pending_approval"
    );

    let restarted = alice_d2
        .start_fresh_labyrinth_backup()
        .expect("pending device can start fresh after 72h hold");
    assert!(restarted.archive_established);
    assert_eq!(restarted.epoch_seq, epoch_before_restart + 1);
    assert_eq!(restarted.pending_directory_epoch, None);

    let after_devices = alice_d2.list_devices().unwrap();
    assert_eq!(
        after_devices
            .iter()
            .find(|d| d.device_id == dev2_id)
            .unwrap()
            .status,
        "active",
        "publishing the restarted genesis head must promote pending_approval to active"
    );
}

#[test]
fn start_fresh_labyrinth_backup_invalidates_local_status_when_recreate_fails_after_delete() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .prepare_labyrinth_archive()
        .unwrap()
        .expect("initial archive");
    let previous = alice.setup_recovery_code_with_receipt().unwrap();
    // Older databases have a current receipt in status_json but no separate counter.
    open_account_db(dir.path(), ALICE)
        .write_tx(|tx| {
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    ["recovery_generation_high_water"],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();
    let _otc = alice.start_otc_pairing_with_generated_code().unwrap();
    let before = alice.labyrinth_status().unwrap();
    assert!(before.archive_established);
    assert!(before.has_recovery_code);

    // Fail createSpace AFTER purgeMailbox + deleteSpace have already destroyed the old mailbox.
    world.push_json_fault(
        "com.atproto.space.createSpace",
        503,
        json!({ "error": "Unavailable", "message": "pds restarting" }),
    );
    let err = alice
        .start_fresh_labyrinth_backup()
        .expect_err("503 on createSpace should propagate");
    assert!(format!("{err:?}").contains("503") || format!("{err}").contains("Unavailable"));

    // Local backup status and pending OTC state must already be invalidated so the UI never
    // claims the destroyed backup or its recovery methods still exist.
    let interrupted = alice.labyrinth_status().unwrap();
    assert!(!interrupted.archive_established);
    assert!(!interrupted.has_recovery_code);
    assert!(!interrupted.has_passkey_prf);
    assert!(!interrupted.recovery_needs_attention);
    assert_eq!(interrupted.epoch_seq, 0);
    assert!(interrupted.active_device_ids.is_empty());

    // Retrying Start fresh after the PDS comes back completes cleanly at the next monotonic epoch.
    let recovered = alice
        .start_fresh_labyrinth_backup()
        .expect("retry after interrupted start fresh must succeed");
    assert!(recovered.archive_established);
    assert_eq!(recovered.epoch_seq, before.epoch_seq + 1);
    assert_eq!(recovered.recovery_generation, 0);
    let next = alice.setup_recovery_code_with_receipt().unwrap();
    assert_eq!(next.recovery_generation, previous.recovery_generation + 1);
    assert!(matches!(
        alice.acknowledge_recovery_generation(previous.recovery_generation),
        Err(MLSError::InvalidState(reason)) if reason == "StaleRecoveryReceipt"
    ));
    assert!(alice.labyrinth_status().unwrap().recovery_needs_attention);
    let acknowledged = alice
        .acknowledge_recovery_generation(next.recovery_generation)
        .unwrap();
    assert!(!acknowledged.recovery_needs_attention);
}

// ---------------------------------------------------------------------------
// Spaces/Labyrinth latency: request-count regressions
// ---------------------------------------------------------------------------

fn request_log_len(world: &PlumbingWorld) -> usize {
    world.state.lock().unwrap().log.len()
}

fn requests_since(world: &PlumbingWorld, start: usize) -> Vec<String> {
    world.state.lock().unwrap().log[start..].to_vec()
}

fn mark_directory_publication_pending(dir: &std::path::Path, clock: &FixedStepClock) {
    let db = open_account_db(dir, ALICE);
    db.write_tx(|tx| {
        let raw = tx.get_labyrinth_state("status_json")?.unwrap();
        let mut st: LabyrinthBackupStatus = serde_json::from_slice(&raw).unwrap();
        st.pending_directory_epoch = Some(st.epoch_seq + 1);
        tx.put_labyrinth_state(
            "status_json",
            &serde_json::to_vec(&st).unwrap(),
            clock.now_ms(),
        )
    })
    .unwrap();
}

#[test]
fn labyrinth_status_reads_are_local_even_with_a_held_publication() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .ffi_prepare_labyrinth_archive()
        .unwrap()
        .expect("fresh archive");
    mark_directory_publication_pending(dir.path(), &clock);

    let start = request_log_len(&world);
    for _ in 0..10 {
        let status = alice.labyrinth_status().unwrap();
        assert!(status.pending_directory_epoch.is_some());
    }
    let requests = requests_since(&world, start);
    println!(
        "labyrinth_status x10 with a held publication: {} requests",
        requests.len()
    );
    assert!(
        requests.is_empty(),
        "status reads must not touch the network: {requests:?}"
    );

    // The held publication is retried by the flush path instead.
    let start = request_log_len(&world);
    let _ = alice.flush_labyrinth_queue_report();
    let flush_requests = requests_since(&world, start).len();
    println!("flush retrying the held publication: {flush_requests} requests");
    assert!(flush_requests > 0, "flush must retry the held publication");
}

#[test]
fn prepared_archive_makes_the_following_idle_flush_local() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .ffi_prepare_labyrinth_archive()
        .unwrap()
        .expect("fresh archive");

    let start = request_log_len(&world);
    let report = alice.flush_labyrinth_queue_report().unwrap();
    let requests = requests_since(&world, start);
    println!(
        "idle flush right after prepare: {} requests",
        requests.len()
    );
    assert_eq!(report.state, LabyrinthFlushState::IdleFresh);
    assert!(requests.is_empty(), "{requests:?}");
}

#[test]
fn failed_idle_flush_backs_off_instead_of_reopening_every_drain() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .ffi_prepare_labyrinth_archive()
        .unwrap()
        .expect("fresh archive");
    // Past the 10-minute idle freshness window, so the next empty-queue flush reopens.
    clock.advance_ms(11 * 60 * 1000);

    for _ in 0..500 {
        world.push_json_fault("/xrpc/", 503, json!({ "error": "Unavailable" }));
    }
    let start = request_log_len(&world);
    alice
        .flush_labyrinth_queue_report()
        .expect_err("server unavailable fails the refresh");
    let failed_open = requests_since(&world, start).len();
    assert!(failed_open > 0);

    // Inside the 30 s backoff: nine more drains send nothing.
    let start = request_log_len(&world);
    for _ in 0..9 {
        let report = alice.flush_labyrinth_queue_report().unwrap();
        assert_eq!(report.state, LabyrinthFlushState::IdleFresh);
    }
    let backed_off = requests_since(&world, start).len();
    println!("failed idle flush: {failed_open} requests; 9 drains in backoff: {backed_off}");
    assert_eq!(backed_off, 0);

    // After the delay the refresh is retried, and a success clears the backoff.
    world.state.lock().unwrap().faults.clear();
    clock.advance_ms(31 * 1000);
    let start = request_log_len(&world);
    let report = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(report.state, LabyrinthFlushState::Flushed);
    assert!(!requests_since(&world, start).is_empty());
    let report = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(report.state, LabyrinthFlushState::IdleFresh);

    // A second failure after a success starts the schedule again at 30 s.
    clock.advance_ms(11 * 60 * 1000);
    for _ in 0..500 {
        world.push_json_fault("/xrpc/", 503, json!({ "error": "Unavailable" }));
    }
    alice.flush_labyrinth_queue_report().unwrap_err();
    clock.advance_ms(31 * 1000);
    let start = request_log_len(&world);
    let _ = alice.flush_labyrinth_queue_report();
    assert!(
        !requests_since(&world, start).is_empty(),
        "the backoff restarts at 30 s after a success"
    );
}

#[test]
fn circle_roster_calls_reuse_one_archive_session() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .ffi_prepare_labyrinth_archive()
        .unwrap()
        .expect("fresh archive");

    let circle_id = "01982b6e-a100-7000-8000-000000000001";
    let mut per_call = Vec::new();
    for _ in 0..3 {
        let start = request_log_len(&world);
        assert!(alice
            .circle_roster(circle_id.to_owned(), vec![], 0)
            .unwrap()
            .members
            .is_empty());
        per_call.push(requests_since(&world, start));
    }
    let counts: Vec<usize> = per_call.iter().map(Vec::len).collect();
    println!("circle_roster x3 requests per call: {counts:?}");
    let mailbox_key_reads = |requests: &[String]| {
        requests
            .iter()
            .filter(|url| url.contains(MAILBOX_KEYS))
            .count()
    };
    assert!(
        mailbox_key_reads(&per_call[0]) > 0,
        "the first call opens the archive"
    );
    // Every read still asks for the newest mailbox epoch, so that a removed
    // device is noticed, but the archive is not opened again.
    for later in &per_call[1..] {
        assert!(mailbox_key_reads(later) <= mailbox_key_reads(&per_call[0]));
        assert!(later.len() < per_call[0].len());
    }
}

#[test]
fn archive_listings_reuse_one_archive_session() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .ffi_prepare_labyrinth_archive()
        .unwrap()
        .expect("fresh archive");

    let mut counts = Vec::new();
    for _ in 0..3 {
        let start = request_log_len(&world);
        alice.list_recovery_methods().unwrap();
        counts.push(requests_since(&world, start).len());
    }
    println!("list_recovery_methods x3 requests per call: {counts:?}");
    assert!(counts[1] < counts[0] && counts[2] < counts[0], "{counts:?}");

    let mut counts = Vec::new();
    for _ in 0..3 {
        let start = request_log_len(&world);
        let _: ArchivedThreadList = alice.list_archived_threads().unwrap();
        counts.push(requests_since(&world, start).len());
    }
    println!("list_archived_threads x3 requests per call: {counts:?}");
    assert!(
        counts[1] <= counts[0] && counts[2] <= counts[0],
        "{counts:?}"
    );
}

#[test]
fn spaces_eligibility_probe_is_cached_per_handle() {
    let (world, clock) = PlumbingWorld::new();
    let dir = tempfile::tempdir().unwrap();
    let (alice, _, _) = world.client(ALICE, dir.path(), clock.clone());
    let probes = |world: &PlumbingWorld| {
        world
            .state
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|url| url.ends_with("/xrpc/com.atproto.space.getSpace"))
            .count()
    };

    // Launch: coordinator open, MLS init and enrollment each check eligibility.
    assert!(
        alice
            .check_spaces_eligibility(&all_scopes())
            .unwrap()
            .eligible
    );
    assert!(
        alice
            .check_spaces_eligibility(&all_scopes())
            .unwrap()
            .eligible
    );
    alice.enroll_device(&all_scopes()).unwrap();
    println!(
        "launch eligibility checks x3: {} getSpace probes",
        probes(&world)
    );
    assert_eq!(probes(&world), 1);

    // Scopes are evaluated on every call, without a new probe.
    let missing = alice.check_spaces_eligibility(&[]).unwrap();
    assert!(!missing.eligible);
    assert_eq!(probes(&world), 1);

    // The positive answer expires after 5 minutes.
    clock.advance_ms(5 * 60 * 1000 + 1);
    alice.check_spaces_eligibility(&all_scopes()).unwrap();
    assert_eq!(probes(&world), 2);
}
