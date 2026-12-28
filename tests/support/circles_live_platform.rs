//! A live-device `PlatformTransport` for driving `CatbirdMlsClient`'s real
//! Circles constructor path (`circles_open_session`) in tests.
//!
//! Every request goes over HTTP-shaped `PlatformHttpRequest`s, the way the
//! iOS/Android transports see them:
//! - the PDS (`PDS_URL`): `com.atproto.repo.{putRecord,getRecord,listRecords,deleteRecord}`
//!   with real `swapRecord` CAS semantics and canonical DAG-CBOR CIDs, plus
//!   `com.atproto.space.*` served with Nov-12 ES256 Space credentials & RFC 9421 MACs;
//! - mls-ds (`DS_URL`): device enrollment and the Labyrinth epoch directory
//!   (`publishEpochHead`, `getEpochHead`, `getMailboxKeysRecord`,
//!   `getChatDeviceKeys`, `getMemberDevices`).

#[path = "native_archive_auth.rs"]
mod native_archive_auth;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use atproto_spaces::lthash::compute_dagcbor_cid;
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, PlatformHttpRequest, PlatformHttpResponse,
    PlatformKeyStore, PlatformTransport,
};
use catbird_mls::MLSError;
use serde_json::{json, Value};

pub const DS_DID: &str = "did:web:ds.circles.test";
pub const DS_URL: &str = "https://ds.circles.test";
pub const PDS_URL: &str = "https://pds.circles.test";
pub const MAILBOX_KEYS: &str = "blue.catbird.partridge.mailboxKeys";

#[derive(Default)]
pub struct LiveState {
    /// `(repo, collection, rkey) -> (record value, cid)`.
    pub repo: BTreeMap<(String, String, String), (Value, String)>,
    /// mls-ds epoch heads (`EpochPublicDef` JSON) per DID, ascending.
    heads: HashMap<String, Vec<Value>>,
    /// Enrolled chat device signing keys `(device_id, $bytes)` per DID.
    chat_keys: HashMap<String, Vec<(String, Value)>>,
    /// V3 erasable recovery shares keyed by `(did, vdevice_id)` -> `(share, fetch_verifier)`.
    #[allow(clippy::type_complexity)]
    recovery_shares: HashMap<(String, [u8; 16]), ([u8; 32], [u8; 32])>,
    /// `"<METHOD> <url>"` of every request, for diagnostics.
    pub log: Vec<String>,
    /// Refuse `com.atproto.identity.resolveDid` at the transport, as
    /// CatbirdMLSCore's outbound validator does on a device.
    pub refuse_resolve_did: bool,
    /// DIDs whose mls-ds chat-device reads fail (HTTP 500), as when the
    /// directory cross-check refuses a peer's device list.
    pub fail_device_keys_for: std::collections::BTreeSet<String>,
    /// When true, all HTTP requests fail as if the device is offline.
    pub offline: bool,
    /// When `Some(n)`, allow `n` `blue.catbird.partridge.readState` writes and fail the next one.
    pub fail_read_state_write_after: Option<usize>,
    /// Number of `blue.catbird.partridge.readState` writes sent to Space storage.
    pub read_state_writes: usize,
    /// Optional callback invoked on each HTTP request (outside the `LiveState` lock).
    #[allow(clippy::type_complexity)]
    pub on_http_request: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

#[derive(Clone)]
pub struct LiveWorld {
    pub archive_auth: Arc<native_archive_auth::NativeArchiveAuthFixture>,
    pub state: Arc<Mutex<LiveState>>,
}

impl Default for LiveWorld {
    fn default() -> Self {
        Self::with_clock(Arc::new(|| chrono::Utc::now().timestamp_millis()))
    }
}

#[allow(dead_code)]
impl LiveWorld {
    /// Construct a `LiveWorld` sharing a controllable clock with `NativeArchiveAuthFixture`.
    pub fn with_clock(now_ms: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            archive_auth: Arc::new(native_archive_auth::NativeArchiveAuthFixture::new(
                "did:plc:worlddefault000000000000",
                now_ms,
            )),
            state: Arc::new(Mutex::new(LiveState::default())),
        }
    }

    /// A live (UUIDv4 device) client for `did` on this world.
    pub fn client(&self, did: &str, storage_root: &std::path::Path) -> Arc<CatbirdMlsClient> {
        self.client_with_observer_and_hooks(
            did,
            storage_root,
            None,
            catbird_mls::sim_hooks::SimClientHooks::system_default(),
        )
    }

    pub fn client_with_observer(
        &self,
        did: &str,
        storage_root: &std::path::Path,
        observer: Option<Arc<dyn catbird_mls::client::PlatformChangeObserver>>,
    ) -> Arc<CatbirdMlsClient> {
        self.client_with_observer_and_hooks(
            did,
            storage_root,
            observer,
            catbird_mls::sim_hooks::SimClientHooks::system_default(),
        )
    }

    /// A live (UUIDv4 device) client for `did` with custom `SimClientHooks` (e.g. `FixedStepClock`).
    pub fn client_with_hooks(
        &self,
        did: &str,
        storage_root: &std::path::Path,
        hooks: catbird_mls::sim_hooks::SimClientHooks,
    ) -> Arc<CatbirdMlsClient> {
        self.client_with_observer_and_hooks(did, storage_root, None, hooks)
    }

    pub fn client_with_observer_and_hooks(
        &self,
        did: &str,
        storage_root: &std::path::Path,
        observer: Option<Arc<dyn catbird_mls::client::PlatformChangeObserver>>,
        hooks: catbird_mls::sim_hooks::SimClientHooks,
    ) -> Arc<CatbirdMlsClient> {
        let decl_value = json!({
            "$type": "blue.catbird.chat.declaration",
            "deliveryService": DS_DID,
            "allowIncoming": "all",
            "protocolVersion": "2",
            "createdAt": "2026-11-07T00:00:00.000Z",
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
        let transport = Arc::new(LiveTransport {
            did: did.to_owned(),
            archive_auth: self.archive_auth.clone(),
            state: self.state.clone(),
        });
        CatbirdMlsClient::open_with_hooks(
            CatbirdMlsClientConfig {
                storage_root: storage_root.display().to_string(),
                account_did: did.to_owned(),
                device_id: uuid::Uuid::new_v4().to_string(),
                home_ds_did: DS_DID.to_owned(),
                home_ds_endpoint: DS_URL.to_owned(),
                pds_endpoint: PDS_URL.to_owned(),
            },
            Arc::new(MemKeyStore::default()),
            catbird_mls::client::traits::in_memory_public_reads(transport),
            observer,
            hooks,
        )
        .expect("open client")
    }

    pub fn set_offline(&self, offline: bool) {
        self.state.lock().unwrap().offline = offline;
    }

    pub fn read_state_write_count(&self) -> usize {
        self.state.lock().unwrap().read_state_writes
    }

    /// Clear `did`'s epoch heads, chat keys, and `mailboxKeys` so a fresh device simulates a full-chain reset.
    pub fn reset_peer_chain(&self, did: &str) {
        let mut st = self.state.lock().unwrap();
        st.heads.remove(did);
        st.chat_keys.remove(did);
        st.repo
            .retain(|(r, c, _), _| !(r == did && c == MAILBOX_KEYS));
    }

    /// The stored public-repo `mailboxKeys/<rkey>` record of `did`, if any.
    pub fn mailbox_keys(&self, did: &str, rkey: &str) -> Option<Value> {
        self.state
            .lock()
            .unwrap()
            .repo
            .get(&(did.to_owned(), MAILBOX_KEYS.to_owned(), rkey.to_owned()))
            .map(|(v, _)| v.clone())
    }

    /// Remove all stored public-repo `mailboxKeys/*` records for `did` (test helper).
    pub fn clear_mailbox_keys(&self, did: &str) {
        self.state
            .lock()
            .unwrap()
            .repo
            .retain(|(r, c, _), _| !(r == did && c == MAILBOX_KEYS));
    }

    pub fn has_ds_head(&self, did: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .heads
            .get(did)
            .is_some_and(|h| !h.is_empty())
    }

    pub fn ds_head_seqs(&self, did: &str) -> Vec<u64> {
        self.state
            .lock()
            .unwrap()
            .heads
            .get(did)
            .map(|list| {
                list.iter()
                    .filter_map(|e| e["epochNumber"].as_u64())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct MemKeyStore(Mutex<HashMap<String, Vec<u8>>>);

impl PlatformKeyStore for MemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x5a; 32])
            .clone())
    }
    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.0.lock().unwrap().get(&key_id).cloned())
    }
    fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
        self.0.lock().unwrap().insert(key_id, bytes);
        Ok(())
    }
    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.0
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

struct LiveTransport {
    did: String,
    archive_auth: Arc<native_archive_auth::NativeArchiveAuthFixture>,
    state: Arc<Mutex<LiveState>>,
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

fn query_pairs(query: Option<&str>) -> Vec<(String, String)> {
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

/// `https://plc.directory/<did>` (the did:plc fallback resolver).
pub const PLC_URL: &str = "https://plc.directory/";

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
    let raw = serde_json::to_vec(value)
        .map_err(|e| MLSError::Internal(format!("circles live fixture record render: {e}")))?;
    let typed: petrel_core::Value = petrel_core::from_json(&raw)
        .map_err(|e| MLSError::Internal(format!("circles live fixture record decode: {e}")))?;
    let dagcbor = petrel_core::to_dag_cbor(&typed)
        .map_err(|e| MLSError::Internal(format!("circles live fixture record encode: {e}")))?;
    Ok(compute_dagcbor_cid(&dagcbor).to_string())
}

impl LiveTransport {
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
                if key.0 != self.did {
                    return reply(
                        401,
                        json!({ "error": "AuthRequired", "message": "not your repo" }),
                    );
                }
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
                if key.0 != self.did {
                    return reply(
                        401,
                        json!({ "error": "AuthRequired", "message": "not your repo" }),
                    );
                }
                // The production gateway's `Y-6` / `B4` rule: only the `self` pointer of
                // `mailboxKeys` may be overwritten; an epoch snapshot needs `createRecord`.
                if key.1 == "blue.catbird.partridge.mailboxKeys" && key.2 != "self" {
                    return reply(
                        403,
                        json!({ "error": "Forbidden", "message": "Overwriting immutable blue.catbird.partridge.mailboxKeys epoch snapshots is forbidden" }),
                    );
                }
                if let Some(swap) = body["swapRecord"].as_str() {
                    if st.repo.get(&key).map(|(_, cid)| cid.as_str()) != Some(swap) {
                        return reply(
                            400,
                            json!({ "error": "InvalidSwap", "message": "record was at another cid" }),
                        );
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
                    None => reply(
                        400,
                        json!({ "error": "RecordNotFound", "message": "Could not locate record" }),
                    ),
                }
            }
            "com.atproto.repo.listRecords" => {
                let repo = q.get("repo").cloned().unwrap_or_default();
                let coll = q.get("collection").cloned().unwrap_or_default();
                let records: Vec<Value> = st
                    .repo
                    .iter()
                    .filter(|((r, c, _), _)| *r == repo && *c == coll)
                    .map(|((r, c, k), (v, cid))| json!({ "uri": format!("at://{r}/{c}/{k}"), "cid": cid, "value": v }))
                    .collect();
                ok(json!({ "records": records }))
            }
            "com.atproto.repo.deleteRecord" => {
                let key = (
                    body["repo"].as_str().unwrap_or_default().to_owned(),
                    body["collection"].as_str().unwrap_or_default().to_owned(),
                    body["rkey"].as_str().unwrap_or_default().to_owned(),
                );
                if key.0 != self.did {
                    return reply(
                        401,
                        json!({ "error": "AuthRequired", "message": "not your repo" }),
                    );
                }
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
                if !keys.iter().any(|(d, k)| d == &dev && k == &pk) {
                    keys.push((dev.clone(), pk.clone()));
                }
                ok(json!({
                    "device": {
                        "deviceId": dev,
                        "keyId": key_id,
                        "signaturePublicKey": pk,
                        "authGeneration": 1,
                        "status": "active",
                        "createdAt": "2026-11-07T00:00:00.000Z",
                        "updatedAt": "2026-11-07T00:00:00.000Z",
                        "availablePackageCount": 2,
                        "reservedPackageCount": 0,
                    }
                }))
            }
            "blue.catbird.chat.replenishKeyPackages" => ok(json!({ "acceptedCount": 4 })),
            "blue.catbird.chat.publishDirectRequestKeys" => ok(json!({ "published": true })),
            "blue.catbird.partridge.publishEpochHead" => {
                let epoch = body["epoch"].clone();
                let n = epoch["epochNumber"].as_u64();
                let list = st.heads.entry(self.did.clone()).or_default();
                list.retain(|e| e["epochNumber"].as_u64() != n);
                list.push(epoch);
                list.sort_by_key(|e| e["epochNumber"].as_u64());
                ok(json!({}))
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
                            "receivedAt": "2026-11-07T00:00:00Z"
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
            "blue.catbird.partridge.purgeMailbox" => {
                // mls-ds drops the heads and raises the floor: the next
                // genesis must start above every epoch it ever held.
                let restart = st
                    .heads
                    .remove(&self.did)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|e| e["epochNumber"].as_u64())
                    .max()
                    .map_or(0, |n| n + 1);
                ok(json!({ "restartEpochNumber": restart }))
            }
            "blue.catbird.partridge.deleteAccountData" => {
                st.heads.remove(&self.did);
                st.chat_keys.remove(&self.did);
                ok(json!({}))
            }
            "blue.catbird.partridge.getChatDeviceKeys"
            | "blue.catbird.partridge.getMemberDevices" => {
                let did = q.get("did").cloned().unwrap_or_default();
                if st.fail_device_keys_for.contains(&did) {
                    return reply(
                        500,
                        json!({ "error": "InternalServerError", "message": "injected" }),
                    );
                }
                let items: Vec<Value> = st
                    .chat_keys
                    .get(&did)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(device_id, k)| {
                        json!({
                            "deviceId": device_id,
                            "signingPublicKey": k,
                            "status": "active",
                            "joinedSeq": 0,
                        })
                    })
                    .collect();
                ok(json!({ "items": items }))
            }
            "blue.catbird.partridge.getRecoveryShareCapabilities" => ok(json!({
                "supported": true,
                "version": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
                "hpkeSuite": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_PQ_SUITE,
                "keyId": "live-world-kek-1",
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

impl PlatformTransport for LiveTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let on_http_request = {
            let mut st = self.state.lock().unwrap();
            st.log.push(format!("{} {}", request.method, request.url));
            if st.offline {
                return Err(MLSError::Internal("simulated offline".into()));
            }
            st.on_http_request.clone()
        };
        if let Some(hook) = on_http_request {
            hook(&request.url);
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
        let q: HashMap<String, String> = query_pairs(query).into_iter().collect();
        let body: Value = request
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        if nsid == "com.atproto.identity.resolveDid" {
            if self.state.lock().unwrap().refuse_resolve_did {
                return Err(MLSError::InvalidInput {
                    message: "outbound request not allowed: com.atproto.identity.resolveDid".into(),
                });
            }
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
                if nsid == "com.atproto.space.applyWrites" {
                    if let Some(writes) = body["writes"].as_array() {
                        let count = writes
                            .iter()
                            .filter(|w| {
                                w["collection"].as_str() == Some("blue.catbird.partridge.readState")
                            })
                            .count();
                        if count > 0 {
                            let mut st = self.state.lock().unwrap();
                            if let Some(remaining) = st.fail_read_state_write_after {
                                if remaining == 0 {
                                    return Err(MLSError::Internal(
                                        "simulated mid-batch read-state network error".into(),
                                    ));
                                }
                                st.fail_read_state_write_after = Some(remaining - 1);
                            }
                            st.read_state_writes += count;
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
