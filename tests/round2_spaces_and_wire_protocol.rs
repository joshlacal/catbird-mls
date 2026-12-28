//! Round-2 integration tests for ATProto Spaces PoP credential caching and ratified wire-protocol
//! upgrades (`WP-1` 0-RTT live push, `WP-2` 1-RTT `includeState`, `WP-3` piggybacked `acknowledge`).

#![cfg(not(target_arch = "wasm32"))]

#[allow(dead_code)]
#[path = "fixtures/direct_request_i13.rs"]
mod direct_request_i13;
#[allow(dead_code)]
#[path = "support/native_archive_auth.rs"]
mod native_archive_auth;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::canonical_transport::derive_key_id;
use catbird_mls::chat_v2::transcript::direct_request as dr_transcript;
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::client::chat_wire;
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, PlatformChangeEvent, PlatformChangeObserver,
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore,
    PlatformTransport, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::groups::lifecycle::MemberRole;
use catbird_mls::MLSError;
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
use native_archive_auth::NativeArchiveAuthFixture;
use p256::ecdsa::SigningKey as P256SigningKey;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::Serialize;
use serde_json::{json, Value};

const DS_DID: &str = "did:web:ds.catbird.blue";
const DS_URL: &str = "https://ds.catbird.blue";
const PDS_URL: &str = "https://pds.catbird.blue";
const ALICE_DID: &str = "did:plc:alicewptestaaaaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobwptestbbbbbbbbbbbbbbb";

struct MemKeyStore {
    seed: u8,
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemKeyStore {
    fn new(seed: u8) -> Self {
        Self {
            seed,
            map: Mutex::new(HashMap::new()),
        }
    }
}

impl PlatformKeyStore for MemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let mut g = self.map.lock().unwrap();
        Ok(g.entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![self.seed; 32])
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

    fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
        Ok(None)
    }

    fn store_cached_chat_dpop_token(&self, _: String, _: String, _: i64) -> Result<(), MLSError> {
        Ok(())
    }
}

#[derive(Serialize)]
struct AckVerifyTranscript<'a> {
    #[serde(rename = "keyId")]
    key_id: &'a str,
    #[serde(rename = "upToSeq")]
    up_to_seq: i64,
    #[serde(rename = "signedAt")]
    signed_at: &'a str,
    generation: i64,
    #[serde(rename = "actorDeviceId")]
    actor_device_id: &'a str,
    #[serde(rename = "authGeneration")]
    auth_generation: i64,
    #[serde(rename = "conversationId")]
    conversation_id: &'a str,
}

struct MockDsState {
    receipt_sk: P256SigningKey,
    pds_records: BTreeMap<(String, String, String), Value>,
    dr_keys: BTreeMap<String, Vec<(String, Value, Value)>>,
    convo_kps: BTreeMap<(String, String), Vec<Value>>,
    conversations: BTreeMap<String, Value>,
    entries: BTreeMap<String, Vec<Value>>,
    pending_welcomes: BTreeMap<(String, String), Vec<Value>>,
    leaf_recoveries: BTreeMap<String, Vec<Value>>,
    acked_welcomes: Vec<String>,
    acked_watermarks: BTreeMap<(String, String), i64>,
    piggybacked_acks: Vec<Value>,
    labyrinth_epochs: BTreeMap<String, Vec<Value>>,
    device_keys: BTreeMap<(String, String), [u8; 32]>,
    dr_revisions: BTreeMap<(String, String), i64>,
    creates: BTreeMap<String, (Vec<u8>, Value)>,
    last_sequenced: Option<(String, u64, Value, Value)>,
    get_conversation_state_calls: usize,
    acknowledge_entries_calls: usize,
    extended_query_error: Option<(u16, &'static str)>,
    entry_query_signatures: Vec<String>,
    last_get_entries_include_state: bool,
    last_get_entries_deletions_after: Option<String>,
    account_deletions: Vec<Value>,
    last_state_deletions_after: Option<String>,
    inventory_session_seq: u64,
    get_conversations_calls: usize,
    get_leaf_recovery_inbox_calls: usize,
    get_subscription_ticket_calls: usize,
    create_space_calls: usize,
    completed_recovery_sessions: std::collections::BTreeSet<String>,
    get_entries_calls_by_cid: BTreeMap<String, usize>,
    hidden_chat_device_keys: std::collections::BTreeSet<(String, String)>,
    replenish_calls: BTreeMap<(String, String), usize>,
    fail_next_replenish: bool,
    request_leaf_recovery_calls: usize,
}

struct SharedMockDs {
    inner: Mutex<MockDsState>,
    archive_auth: NativeArchiveAuthFixture,
    transport_http_calls: AtomicUsize,
    space_cred_calls: AtomicUsize,
    omit_inline_state: AtomicBool,
    reject_piggybacked_ack: AtomicBool,
    strip_atproto_kem_for_did: Mutex<Option<String>>,
    expire_next_ticket_once: AtomicBool,
}

impl SharedMockDs {
    fn new() -> Arc<Self> {
        let mut rng = ChaCha20Rng::from_seed([0x59; 32]);
        let mut sk_bytes = [0u8; 32];
        rng.fill_bytes(&mut sk_bytes);
        sk_bytes[0] |= 1;
        let receipt_sk = P256SigningKey::from_slice(&sk_bytes).expect("valid P256 key");
        Arc::new(Self {
            inner: Mutex::new(MockDsState {
                receipt_sk,
                pds_records: BTreeMap::new(),
                dr_keys: BTreeMap::new(),
                convo_kps: BTreeMap::new(),
                conversations: BTreeMap::new(),
                entries: BTreeMap::new(),
                pending_welcomes: BTreeMap::new(),
                leaf_recoveries: BTreeMap::new(),
                acked_welcomes: Vec::new(),
                acked_watermarks: BTreeMap::new(),
                piggybacked_acks: Vec::new(),
                labyrinth_epochs: BTreeMap::new(),
                device_keys: BTreeMap::new(),
                dr_revisions: BTreeMap::new(),
                creates: BTreeMap::new(),
                last_sequenced: None,
                get_conversation_state_calls: 0,
                acknowledge_entries_calls: 0,
                extended_query_error: None,
                entry_query_signatures: Vec::new(),
                last_get_entries_include_state: false,
                last_get_entries_deletions_after: None,
                account_deletions: Vec::new(),
                last_state_deletions_after: None,
                inventory_session_seq: 1,
                get_conversations_calls: 0,
                get_leaf_recovery_inbox_calls: 0,
                get_subscription_ticket_calls: 0,
                create_space_calls: 0,
                completed_recovery_sessions: std::collections::BTreeSet::new(),
                get_entries_calls_by_cid: BTreeMap::new(),
                hidden_chat_device_keys: std::collections::BTreeSet::new(),
                replenish_calls: BTreeMap::new(),
                fail_next_replenish: false,
                request_leaf_recovery_calls: 0,
            }),
            archive_auth: NativeArchiveAuthFixture::new(
                ALICE_DID,
                Arc::new(|| chrono::Utc::now().timestamp_millis()),
            ),
            transport_http_calls: AtomicUsize::new(0),
            space_cred_calls: AtomicUsize::new(0),
            omit_inline_state: AtomicBool::new(false),
            reject_piggybacked_ack: AtomicBool::new(false),
            strip_atproto_kem_for_did: Mutex::new(None),
            expire_next_ticket_once: AtomicBool::new(false),
        })
    }

    fn take_counts(&self) -> (usize, usize) {
        (
            self.transport_http_calls.swap(0, Ordering::Relaxed),
            self.space_cred_calls.swap(0, Ordering::Relaxed),
        )
    }

    fn for_account(self: &Arc<Self>, account_did: &str) -> Arc<dyn PlatformTransport> {
        Arc::new(MockTransport {
            ds: Arc::clone(self),
            account_did: account_did.to_owned(),
        })
    }

    fn receipt_did_doc(&self) -> Value {
        let g = self.inner.lock().unwrap();
        let method = dr_transcript::direct_request_receipt_key_id_for_authority(
            DS_DID,
            g.receipt_sk
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        )
        .unwrap();
        serde_json::from_slice(&direct_request_i13::authority_document(
            &g.receipt_sk,
            &method,
            DS_DID,
        ))
        .unwrap()
    }

    fn execute(
        &self,
        account: &str,
        req: PlatformHttpRequest,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let url = req.url.as_str();
        let q = query_map(url);
        let body_json: Value = req
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or_else(|| json!({}));

        if url.ends_with("/.well-known/did.json") {
            return ok_json(self.receipt_did_doc());
        }
        if let Some(raw_did) = url.strip_prefix("https://plc.directory/") {
            let did = raw_did.split('?').next().unwrap_or(raw_did);
            return ok_json(json!({
                "id": did,
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": PDS_URL
                }]
            }));
        }
        if url.contains("/xrpc/com.atproto.identity.resolveDid") {
            let did = q.get("did").cloned().unwrap_or_default();
            if did == DS_DID {
                return ok_json(self.receipt_did_doc());
            }
            return ok_json(json!({
                "didDoc": {
                    "id": did,
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": PDS_URL
                    }]
                }
            }));
        }

        let mut g = self.inner.lock().unwrap();

        if url.contains("/xrpc/com.atproto.repo.createRecord")
            || url.contains("/xrpc/com.atproto.repo.putRecord")
        {
            let repo = body_json["repo"].as_str().unwrap_or_default().to_string();
            let coll = body_json["collection"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let rkey = body_json["rkey"].as_str().unwrap_or_default().to_string();
            let rec = body_json["record"].clone();
            g.pds_records
                .insert((repo.clone(), coll.clone(), rkey.clone()), rec);
            return ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rkey}"),
                "cid": "bafyreimock"
            }));
        }

        if url.contains("/xrpc/com.atproto.repo.listRecords") {
            let repo = q.get("repo").cloned().unwrap_or_default();
            let coll = q.get("collection").cloned().unwrap_or_default();
            let records: Vec<Value> = g
                .pds_records
                .iter()
                .filter(|((r, c, _), _)| r == &repo && c == &coll)
                .map(|((r, c, rk), val)| {
                    json!({
                        "uri": format!("at://{r}/{c}/{rk}"),
                        "cid": "bafyreimock",
                        "value": val
                    })
                })
                .collect();
            return ok_json(json!({ "records": records }));
        }

        if url.contains("/xrpc/com.atproto.repo.getRecord") {
            let key = (
                q.get("repo").cloned().unwrap_or_default(),
                q.get("collection").cloned().unwrap_or_default(),
                q.get("rkey").cloned().unwrap_or_default(),
            );
            let Some(value) = g.pds_records.get(&key).cloned() else {
                return xrpc_error(400, "RecordNotFound", "not found");
            };
            let (repo, coll, rk) = key;
            return ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rk}"),
                "cid": "bafyreimock",
                "value": value
            }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.publishEpochHead") {
            let chain = g.labyrinth_epochs.entry(account.to_owned()).or_default();
            chain.push(body_json["epoch"].clone());
            return ok_json(json!({}));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getEpochHead") {
            let chain = g
                .labyrinth_epochs
                .get(q.get("did").map_or("", String::as_str))
                .cloned()
                .unwrap_or_default();
            let Some(last) = chain.last().cloned() else {
                return xrpc_error(404, "EpochNotFound", "no epoch");
            };
            let floor = chain[0]["epochNumber"].clone();
            return ok_json(json!({ "epoch": last, "chain": chain, "floorSeq": floor }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getMailboxKeysRecord") {
            let repo = q.get("did").cloned().unwrap_or_default();
            let rkey = q.get("rkey").cloned().unwrap_or_default();
            let coll = labyrinth::records::nsid::MAILBOX_KEYS.to_string();
            let Some((value, cid)) = self.archive_auth.mailbox_keys_record(&repo, &rkey) else {
                return xrpc_error(404, "RecordNotFound", "no mailbox keys");
            };
            return ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rkey}"),
                "cid": cid,
                "value": value
            }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getChatDeviceKeys") {
            let did = q.get("did").cloned().unwrap_or_default();
            let items: Vec<Value> = g
                .device_keys
                .iter()
                .filter(|((owner, dev), _)| {
                    *owner == did
                        && !g
                            .hidden_chat_device_keys
                            .contains(&(did.clone(), dev.clone()))
                })
                .map(|(_, key)| {
                    json!({
                        "keyId": derive_key_id(key),
                        "signingPublicKey": { "$bytes": STANDARD.encode(key) },
                    })
                })
                .collect();
            return ok_json(json!({ "items": items }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getMemberDevices") {
            let did = q.get("did").cloned().unwrap_or_default();
            let thread_id = q.get("threadId").cloned().unwrap_or_default();
            let active_devs: Option<std::collections::BTreeSet<String>> = g
                .conversations
                .get(&thread_id)
                .and_then(|st| st.get("leaves"))
                .and_then(Value::as_array)
                .map(|leaves| {
                    leaves
                        .iter()
                        .filter(|l| l["userDid"].as_str() == Some(did.as_str()))
                        .filter_map(|l| l["deviceId"].as_str().map(str::to_owned))
                        .collect()
                });
            let items: Vec<Value> = g
                .device_keys
                .iter()
                .filter(|((owner, dev), _)| {
                    *owner == did
                        && active_devs
                            .as_ref()
                            .is_none_or(|devs| devs.contains(dev.as_str()))
                })
                .map(|(_, key)| {
                    json!({
                        "signingPublicKey": { "$bytes": STANDARD.encode(key) },
                        "joinedSeq": 0,
                    })
                })
                .collect();
            return ok_json(json!({ "items": items }));
        }

        if url.contains("/xrpc/blue.catbird.chat.enrollDevice") {
            let b = &body_json["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap().to_string();
            let dev = b["deviceId"].as_str().unwrap().to_string();
            let kps = b["keyPackages"].as_array().cloned().unwrap_or_default();
            let key: [u8; 32] = chat_wire::json_bytes(&b["signaturePublicKey"])
                .unwrap()
                .try_into()
                .unwrap();
            g.device_keys.insert((did.clone(), dev.clone()), key);
            g.convo_kps
                .entry((did, dev.clone()))
                .or_default()
                .extend(kps);
            return ok_json(json!({ "device": {
                "deviceId": dev,
                "keyId": derive_key_id(&key),
                "signaturePublicKey": { "$bytes": STANDARD.encode(key) },
                "authGeneration": 1,
                "status": "active",
                "createdAt": "2026-11-03T00:00:00.000Z",
                "updatedAt": "2026-11-03T00:00:00.000Z",
                "availablePackageCount": 2,
                "reservedPackageCount": 0,
            }}));
        }

        if url.contains("/xrpc/blue.catbird.chat.getOwnDevices") {
            let items: Vec<Value> = g
                .device_keys
                .iter()
                .filter(|((owner, _), _)| owner == account)
                .map(|((owner, dev), key)| {
                    let mut item = json!({ "device": {
                        "deviceId": dev,
                        "keyId": derive_key_id(key),
                        "signaturePublicKey": { "$bytes": STANDARD.encode(key) },
                        "authGeneration": 1,
                        "status": "active",
                        "createdAt": "2026-11-03T00:00:00.000Z",
                        "updatedAt": "2026-11-03T00:00:00.000Z",
                        "availablePackageCount": g.convo_kps.get(&(owner.clone(), dev.clone())).map_or(0, Vec::len),
                        "reservedPackageCount": 0,
                    }});
                    if let Some(rev) = g.dr_revisions.get(&(owner.clone(), dev.clone())) {
                        item["directRequestKeyPool"] = json!({
                            "enabled": true,
                            "revision": rev,
                            "usableCount": 8,
                            "reservedCount": 0,
                            "asOf": "2026-11-03T00:00:00.000Z",
                            "usableUntil": "2026-11-10T00:10:00.000Z",
                        });
                    }
                    item
                })
                .collect();
            return ok_json(json!({
                "items": items,
                "hasMore": false,
                "snapshotExpiresAt": "2026-11-03T00:05:00.000Z",
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.replenishKeyPackages") {
            let b = &body_json["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap().to_string();
            let dev = b["actorDeviceId"].as_str().unwrap().to_string();
            *g.replenish_calls
                .entry((did.clone(), dev.clone()))
                .or_default() += 1;
            if std::mem::take(&mut g.fail_next_replenish) {
                return xrpc_error(503, "CapacityUnavailable", "temporary replenish outage");
            }
            let kps = b["keyPackages"].as_array().cloned().unwrap_or_default();
            let n = kps.len();
            let pool = g.convo_kps.entry((did, dev)).or_default();
            pool.extend(kps);
            let total = pool.len();
            return ok_json(json!({
                "acceptedCount": n,
                "device": { "availablePackageCount": total },
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.publishDirectRequestKeys") {
            let b = &body_json["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap().to_string();
            let dev = b["actorDeviceId"].as_str().unwrap().to_string();
            let revision = b["revision"].as_i64().unwrap();
            g.dr_revisions.insert((did.clone(), dev.clone()), revision);
            let mut list = Vec::new();
            for item in b["keys"].as_array().cloned().unwrap_or_default() {
                list.push((
                    dev.clone(),
                    item["keyPackage"].clone(),
                    item["grant"].clone(),
                ));
            }
            g.dr_keys.insert(did, list);
            return ok_json(json!({ "published": true }));
        }

        if url.contains("/xrpc/blue.catbird.chat.createConversation") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["conversationId"].as_str().unwrap().to_string();
            let request_bytes = req.body.clone().unwrap_or_default();
            if let Some((_, recorded_answer)) = g.creates.get(&cid) {
                return ok_json(recorded_answer.clone());
            }
            let coords = b["next"].clone();
            let mut parts = b["manifest"]["participants"].clone();
            let creator_did = b["manifest"]["actorLeaf"]["userDid"].as_str();
            if let Some(arr) = parts.as_array_mut() {
                for p in arr {
                    p["leafCount"] = json!(usize::from(p["userDid"].as_str() == creator_did));
                }
            }
            g.conversations.insert(
                cid.clone(),
                json!({
                    "conversationKind": "group",
                    "sequencerDid": DS_DID,
                    "coordinates": coords.clone(),
                    "participants": parts,
                    "leaves": [b["manifest"]["actorLeaf"]],
                    "metadataSnapshot": b["metadataSnapshot"],
                    "snapshotSeq": 1,
                }),
            );
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#creationEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": 1,
                "signedRequest": sr,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = control_sequencer_receipt(&g, &entry, &coords);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());
            let answer = json!({ "result": {
                "$type": "blue.catbird.chat.defs#conversationCreatedResult",
                "coordinates": coords,
                "entry": entry,
            }});
            g.creates.insert(cid, (request_bytes, answer.clone()));
            return ok_json(answer);
        }

        if url.contains("/xrpc/blue.catbird.chat.acceptConversation") {
            let mut sr = body_json["signedRequest"].clone();
            if sr["signature"].is_string() {
                sr["signature"] = json!({ "$bytes": sr["signature"].take() });
            }
            let b = &sr["body"];
            let cid = b["next"]["conversationId"].as_str().unwrap().to_string();
            let next_coords = b["next"].clone();
            let invitee_did = b["actorDid"].as_str().unwrap().to_string();
            let invitee_dev = b["actorDeviceId"].as_str().unwrap().to_string();
            let rec_req_id = b["recoveryRequestId"].as_str().unwrap().to_string();
            let Some(kp) = g
                .convo_kps
                .get_mut(&(invitee_did.clone(), invitee_dev.clone()))
                .and_then(Vec::pop)
            else {
                return xrpc_error(400, "KeyPackageUnavailable", "KeyPackageUnavailable");
            };
            if let Some(st) = g.conversations.get_mut(&cid) {
                st["coordinates"] = next_coords.clone();
                if let Some(arr) = st["participants"].as_array_mut() {
                    for p in arr {
                        if p["userDid"].as_str() == Some(&invitee_did) {
                            p["status"] = json!("active");
                        }
                    }
                }
            }
            let next_seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#participantAcceptanceEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": next_seq,
                "coordinates": next_coords.clone(),
                "signedRequest": sr,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = control_sequencer_receipt(&g, &entry, &next_coords);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());
            g.conversations.get_mut(&cid).unwrap()["snapshotSeq"] = json!(next_seq);
            let expires_at = "2099-01-01T00:00:00.000Z";
            let view = json!({
                "$type": "blue.catbird.chat.defs#leafRecoveryView",
                "conversationId": cid,
                "recoveryRequestId": rec_req_id,
                "requesterDid": invitee_did,
                "requesterDeviceId": invitee_dev,
                "recoveryKind": "add",
                "boundCoordinate": next_coords,
                "status": "open",
                "requestedAt": b["signedAt"],
                "expiresAt": expires_at,
                "reservation": {
                    "conversationId": cid,
                    "recoveryRequestId": rec_req_id,
                    "boundCoordinate": next_coords,
                    "requesterDid": invitee_did,
                    "requesterDeviceId": invitee_dev,
                    "requesterKeyId": b["keyId"],
                    "requesterAuthGeneration": b["authGeneration"],
                    "keyPackageRef": kp["keyPackageRef"],
                    "cipherSuite": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
                    "purpose": "leafRecovery",
                    "status": "active",
                    "expiresAt": expires_at,
                    "keyPackage": kp,
                },
            });
            g.leaf_recoveries.entry(cid).or_default().push(view.clone());
            return ok_json(json!({
                "seq": next_seq,
                "coordinates": next_coords,
                "entry": entry,
                "recovery": view,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.requestLeafRecovery") {
            g.request_leaf_recovery_calls += 1;
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_string();
            let did = b["actorDid"].as_str().unwrap().to_string();
            let dev = b["actorDeviceId"].as_str().unwrap().to_string();
            let Some(state) = g.conversations.get(&cid) else {
                return xrpc_error(400, "ConversationNotFound", "conversation not found");
            };
            if state["coordinates"] != b["prior"] {
                return xrpc_error(400, "StaleCoordinates", "StaleCoordinates");
            }
            let holds_leaf = state["leaves"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|leaf| leaf["userDid"] == did && leaf["deviceId"] == dev);
            if holds_leaf != (b["recoveryKind"] == "replace") {
                return xrpc_error(400, "RecoveryKindMismatch", "RecoveryKindMismatch");
            }
            if g.leaf_recoveries
                .get(&cid)
                .into_iter()
                .flatten()
                .any(|request| {
                    request["status"] == "open"
                        && request["requesterDid"] == did
                        && request["requesterDeviceId"] == dev
                })
            {
                return xrpc_error(409, "LeafRecoveryAlreadyOpen", "LeafRecoveryAlreadyOpen");
            }
            let Some(kp) = g
                .convo_kps
                .get_mut(&(did.clone(), dev.clone()))
                .and_then(Vec::pop)
            else {
                return xrpc_error(400, "KeyPackageUnavailable", "KeyPackageUnavailable");
            };
            let expires_at = "2099-01-01T00:00:00.000Z";
            let view = json!({
                "$type": "blue.catbird.chat.defs#leafRecoveryView",
                "conversationId": cid,
                "recoveryRequestId": b["recoveryRequestId"],
                "requesterDid": did,
                "requesterDeviceId": dev,
                "recoveryKind": b["recoveryKind"],
                "boundCoordinate": b["prior"],
                "status": "open",
                "requestedAt": b["signedAt"],
                "expiresAt": expires_at,
                "signedRequest": sr,
                "reservation": {
                    "conversationId": cid,
                    "recoveryRequestId": b["recoveryRequestId"],
                    "boundCoordinate": b["prior"],
                    "requesterDid": did,
                    "requesterDeviceId": dev,
                    "requesterKeyId": b["keyId"],
                    "requesterAuthGeneration": b["authGeneration"],
                    "keyPackageRef": kp["keyPackageRef"],
                    "cipherSuite": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
                    "purpose": "leafRecovery",
                    "status": "active",
                    "expiresAt": expires_at,
                    "keyPackage": kp,
                },
            });
            g.leaf_recoveries.entry(cid).or_default().push(view.clone());
            return ok_json(json!({ "recovery": view }));
        }

        if url.contains("/xrpc/blue.catbird.chat.submitTransition") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let btype = b["$type"].as_str().unwrap_or("");
            let cid = b["next"]["conversationId"].as_str().unwrap().to_string();
            let next_coords = b["next"].clone();
            let next_seq = (g.entries.get(&cid).map(Vec::len).unwrap_or(0) as i64) + 1;
            let entry_kind = match btype.trim_start_matches("blue.catbird.chat.defs#") {
                "commitTransitionBody" => "commitEntry",
                "leafRecoveryFulfillmentBody" => "leafRecoveryFulfillmentEntry",
                "leaveCommitFulfillmentBody" => "leaveCommitFulfillmentEntry",
                "policyTransitionBody" => "policyEntry",
                "metadataTransitionBody" => "metadataEntry",
                other => panic!("unexpected transition {other}"),
            };
            if btype.ends_with("leafRecoveryFulfillmentBody") {
                let wb = &b["manifest"]["welcomeBundle"];
                let welcome_id = wb["welcomeId"].as_str().unwrap().to_string();
                let opaque = wb["opaqueWelcome"].clone();
                let snap = b["metadataSnapshot"].clone();
                for del in wb["deliveries"].as_array().cloned().unwrap_or_default() {
                    let r_did = del["recipientDid"].as_str().unwrap().to_string();
                    let r_dev = del["recipientDeviceId"].as_str().unwrap().to_string();
                    g.pending_welcomes
                        .entry((r_did, r_dev))
                        .or_default()
                        .push(json!({
                            "welcomeId": welcome_id,
                            "conversationId": cid,
                            "sequencerDid": DS_DID,
                            "transitionSeq": next_seq,
                            "coordinates": next_coords,
                            "opaqueWelcome": opaque,
                            "metadataSnapshot": snap,
                        }));
                }
            }
            let mut entry = json!({
                "$type": format!("blue.catbird.chat.defs#{entry_kind}"),
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": next_seq,
                "signedRequest": sr,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = control_sequencer_receipt(&g, &entry, &next_coords);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());
            if let Some(st) = g.conversations.get_mut(&cid) {
                st["coordinates"] = next_coords.clone();
                st["snapshotSeq"] = json!(next_seq);
                if let Some(snapshot) = b.get("metadataSnapshot") {
                    st["metadataSnapshot"] = snapshot.clone();
                }
                for change in b["manifest"]["leafChanges"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    let leaves = st["leaves"].as_array_mut().unwrap();
                    if change["$type"] == "blue.catbird.chat.defs#addLeafByRecovery" {
                        leaves.push(json!({
                            "userDid": change["userDid"],
                            "deviceId": change["deviceId"],
                            "leafOrigin": "recovery",
                        }));
                    } else if change["$type"] == "blue.catbird.chat.defs#removeLeaf" {
                        leaves.retain(|leaf| {
                            !(leaf["userDid"] == change["userDid"]
                                && leaf["deviceId"] == change["deviceId"])
                        });
                    }
                }
                for change in b["participantChanges"].as_array().into_iter().flatten() {
                    if change["$type"] == "blue.catbird.chat.defs#removeParticipant" {
                        if let Some(parts) = st["participants"].as_array_mut() {
                            for p in parts {
                                if p["userDid"] == change["userDid"] {
                                    p["status"] = json!("removed");
                                }
                            }
                        }
                    }
                }
                let leaves_snap = st["leaves"].as_array().cloned().unwrap_or_default();
                if let Some(parts) = st["participants"].as_array_mut() {
                    for p in parts {
                        let lc = leaves_snap
                            .iter()
                            .filter(|l| l["userDid"] == p["userDid"])
                            .count();
                        p["leafCount"] = json!(lc);
                    }
                }
            }
            for request in g.leaf_recoveries.get_mut(&cid).into_iter().flatten() {
                if request["status"] == "open" {
                    request["status"] = json!("fulfilled");
                    request["reservation"]["status"] = json!("consumed");
                }
            }
            return ok_json(json!({
                "coordinates": next_coords,
                "entry": entry,
                "welcomes": [],
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.sendMessage") {
            if self.reject_piggybacked_ack.load(Ordering::Relaxed)
                && body_json.get("acknowledge").is_some()
            {
                return xrpc_error(400, "InvalidRequest", "unknown field acknowledge");
            }
            return sequence_send(&mut g, &body_json);
        }

        if url.contains("/xrpc/blue.catbird.chat.getConversations") {
            g.get_conversations_calls += 1;
            let sid = format!("wp-test-session-{}", g.inventory_session_seq);
            let list: Vec<Value> = g
                .conversations
                .values()
                .filter(|st| {
                    st["participants"].as_array().is_none_or(|parts| {
                        parts.iter().any(|p| p["userDid"].as_str() == Some(account))
                    })
                })
                .cloned()
                .collect();
            return ok_json(json!({
                "conversations": list,
                "inventorySessionId": sid,
                "snapshotEventCursor": sid,
                "snapshotExpiresAt": "2099-01-01T00:00:00.000Z",
                "hasMore": false,
                "nextPageCursor": null,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getSubscriptionTicket") {
            g.get_subscription_ticket_calls += 1;
            assert!(
                req.headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("catbird-chat-read")),
                "getSubscriptionTicket must carry catbird-chat-read header"
            );
            assert!(
                req.headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("catbird-chat-read-signature")),
                "getSubscriptionTicket must carry catbird-chat-read-signature header"
            );
            assert!(
                req.headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("content-type")
                        && h.value.eq_ignore_ascii_case("application/json")),
                "getSubscriptionTicket must send application/json content-type"
            );
            let sid = body_json["inventorySessionId"]
                .as_str()
                .expect("inventorySessionId");
            let cursor = body_json["eventCursor"].as_str().expect("eventCursor");
            assert_eq!(
                sid, cursor,
                "getSubscriptionTicket eventCursor must equal snapshotEventCursor/inventorySessionId"
            );
            assert_eq!(
                body_json["supportedProtocolVersions"],
                json!(["1", "2"]),
                "supportedProtocolVersions must match inventory session"
            );
            if self.expire_next_ticket_once.swap(false, Ordering::Relaxed) {
                g.inventory_session_seq += 1;
                return xrpc_error(400, "InventorySessionExpired", "inventory session expired");
            }
            if !g.completed_recovery_sessions.contains(sid) {
                return xrpc_error(
                    400,
                    "InventoryIncomplete",
                    "leaf recovery domain not consumed",
                );
            }
            return ok_json(json!({
                "ticket": format!("ticket-for-{sid}-{}", g.get_subscription_ticket_calls),
                "endpoint": "wss://ds.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents",
                "expiresAt": "2099-01-01T00:00:30.000Z",
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getPendingWelcomes") {
            let dev = q.get("actorDeviceId").cloned().unwrap_or_default();
            let found: Vec<Value> = g
                .pending_welcomes
                .iter_mut()
                .filter(|((_, d), _)| d == &dev)
                .flat_map(|(_, v)| std::mem::take(v))
                .collect();
            return ok_json(json!({ "welcomes": found }));
        }

        if url.contains("/xrpc/blue.catbird.chat.acknowledgeWelcome") {
            let wid = body_json["signedRequest"]["body"]["welcomeId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            g.acked_welcomes.push(wid);
            return ok_json(json!({ "acknowledged": true }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getConversationState") {
            g.get_conversation_state_calls += 1;
            g.last_state_deletions_after = q.get("deletionsAfter").cloned();
            let cid = q.get("conversationId").expect("conversation ID");
            let dev = q.get("actorDeviceId").expect("actor device ID");
            let Some(state) = g.conversations.get(cid).cloned() else {
                return xrpc_error(400, "ConversationNotFound", "not found");
            };
            let current_leaf = state["leaves"].as_array().is_some_and(|leaves| {
                leaves
                    .iter()
                    .any(|leaf| leaf["deviceId"].as_str() == Some(dev.as_str()))
            });
            let requests: Vec<Value> = g
                .leaf_recoveries
                .get(cid)
                .into_iter()
                .flatten()
                .filter(|r| {
                    current_leaf
                        && r["requesterDeviceId"].as_str() != Some(dev.as_str())
                        && r["status"] == "open"
                })
                .cloned()
                .collect();
            let del_after: Option<i64> = q.get("deletionsAfter").and_then(|s| s.parse().ok());
            if del_after.is_none() && g.account_deletions.len() > 100 {
                return xrpc_error(400, "InvalidRequest", "PaginationRequired");
            }
            let filtered_del: Vec<Value> = g
                .account_deletions
                .iter()
                .filter(|d| d["seq"].as_i64().unwrap_or(0) > del_after.unwrap_or(0))
                .cloned()
                .collect();
            let has_more_del = filtered_del.len() > 100;
            let del_page: Vec<Value> = filtered_del.into_iter().take(100).collect();
            let mut resp = json!({
                "state": state,
                "pendingLeafRecoveryRequests": requests,
                "pendingResetRequests": [],
                "pendingLeaveRequests": [],
                "accountDeletions": del_page,
            });
            if has_more_del {
                let cur = resp["accountDeletions"]
                    .as_array()
                    .and_then(|a| a.last())
                    .and_then(|e| e["seq"].as_i64())
                    .unwrap();
                resp["deletionsCursor"] = json!(cur);
            }
            return ok_json(resp);
        }

        if url.contains("/xrpc/blue.catbird.chat.getLeafRecoveryInbox") {
            g.get_leaf_recovery_inbox_calls += 1;
            if let Some(sid) = q.get("inventorySessionId") {
                g.completed_recovery_sessions.insert(sid.clone());
            }
            let dev = q.get("actorDeviceId").cloned().unwrap_or_default();
            let requests: Vec<Value> = g
                .leaf_recoveries
                .values()
                .flatten()
                .filter(|r| r["requesterDeviceId"].as_str() == Some(dev.as_str()))
                .cloned()
                .collect();
            return ok_json(json!({
                "items": requests,
                "inventorySessionId": q.get("inventorySessionId"),
                "snapshotEventCursor": "wp-cursor",
                "snapshotExpiresAt": "2099-01-01T00:00:00.000Z",
                "hasMore": false,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getEntries") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            *g.get_entries_calls_by_cid.entry(cid.clone()).or_default() += 1;
            if !g.conversations.contains_key(&cid) {
                return xrpc_error(400, "ConversationNotFound", "conversation not found");
            }
            let after: i64 = q.get("afterSeq").and_then(|s| s.parse().ok()).unwrap_or(0);
            let include_state = q.get("includeState").map(String::as_str) == Some("true");
            g.last_get_entries_include_state = include_state;
            g.last_get_entries_deletions_after = q.get("deletionsAfter").cloned();
            if let Some((status, code)) = g.extended_query_error {
                let signature = req
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("catbird-chat-read-signature"))
                    .expect("getEntries must carry a device-signed read proof")
                    .value
                    .clone();
                g.entry_query_signatures.push(signature);
                if q.contains_key("includeState") || q.contains_key("deletionsAfter") {
                    return xrpc_error(status, code, "request refused");
                }
            }
            let limit = q
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 100);
            let mut list: Vec<Value> = g
                .entries
                .get(&cid)
                .into_iter()
                .flatten()
                .filter(|e| e["seq"].as_i64().unwrap_or(0) > after)
                .take(limit)
                .cloned()
                .collect();
            list.sort_by_key(|e| e["seq"].as_i64().unwrap_or_default());
            let mut out = json!({ "entries": list });
            if include_state && !self.omit_inline_state.load(Ordering::Relaxed) {
                let del_after: Option<i64> = q.get("deletionsAfter").and_then(|s| s.parse().ok());
                if del_after.is_none() && g.account_deletions.len() > 100 {
                    return xrpc_error(400, "InvalidRequest", "PaginationRequired");
                }
                if let Some(state) = g.conversations.get(&cid).cloned() {
                    let dev = q.get("actorDeviceId").cloned().unwrap_or_default();
                    let current_leaf = state["leaves"].as_array().is_some_and(|leaves| {
                        leaves
                            .iter()
                            .any(|leaf| leaf["deviceId"].as_str() == Some(dev.as_str()))
                    });
                    let requests: Vec<Value> = g
                        .leaf_recoveries
                        .get(&cid)
                        .into_iter()
                        .flatten()
                        .filter(|r| {
                            current_leaf
                                && r["requesterDeviceId"].as_str() != Some(dev.as_str())
                                && r["status"] == "open"
                        })
                        .cloned()
                        .collect();
                    let filtered_del: Vec<Value> = g
                        .account_deletions
                        .iter()
                        .filter(|d| d["seq"].as_i64().unwrap_or(0) > del_after.unwrap_or(0))
                        .cloned()
                        .collect();
                    let has_more_del = filtered_del.len() > 100;
                    let del_page: Vec<Value> = filtered_del.into_iter().take(100).collect();
                    let mut snap = json!({
                        "state": state,
                        "pendingLeafRecoveryRequests": requests,
                        "pendingResetRequests": [],
                        "pendingLeaveRequests": [],
                        "accountDeletions": del_page,
                    });
                    if has_more_del {
                        let cur = snap["accountDeletions"]
                            .as_array()
                            .and_then(|a| a.last())
                            .and_then(|e| e["seq"].as_i64())
                            .unwrap();
                        snap["deletionsCursor"] = json!(cur);
                    }
                    out["conversationState"] = snap;
                }
            }
            return ok_json(out);
        }

        if url.contains("/xrpc/blue.catbird.chat.acknowledgeEntries") {
            g.acknowledge_entries_calls += 1;
            let cid = body_json["conversationId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let dev = body_json["actorDeviceId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let wm = body_json["upToSeq"].as_i64().unwrap_or(0);
            g.acked_watermarks.insert((cid, dev), wm);
            return ok_json(json!({ "watermarkSeq": wm }));
        }

        ok_json(json!({}))
    }
}

struct MockTransport {
    ds: Arc<SharedMockDs>,
    account_did: String,
}

impl PlatformTransport for MockTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        self.ds.transport_http_calls.fetch_add(1, Ordering::Relaxed);
        if request
            .url
            .contains("/xrpc/com.atproto.space.authorizeSpaceSync")
            || request
                .url
                .contains("/xrpc/blue.catbird.chat.relaySpaceCredential")
        {
            self.ds.space_cred_calls.fetch_add(1, Ordering::Relaxed);
        }
        if request.url.contains("/xrpc/com.atproto.space.createSpace") {
            self.ds.inner.lock().unwrap().create_space_calls += 1;
        }
        if request.url.starts_with("https://plc.directory/") {
            let stripped = self.ds.strip_atproto_kem_for_did.lock().unwrap().clone();
            if let Some(target_did) = stripped {
                let raw_did = request
                    .url
                    .strip_prefix("https://plc.directory/")
                    .unwrap_or("")
                    .split('?')
                    .next()
                    .unwrap_or("");
                if raw_did == target_did {
                    let mut resp =
                        self.ds
                            .archive_auth
                            .execute_for(&self.account_did, &request, |raw| {
                                self.ds.execute(&self.account_did, raw.clone())
                            })?;
                    if resp.status == 200 {
                        if let Ok(mut doc) = serde_json::from_slice::<Value>(&resp.body) {
                            if let Some(methods) = doc
                                .get_mut("verificationMethod")
                                .and_then(Value::as_array_mut)
                            {
                                methods.retain(|m| {
                                    !m["id"]
                                        .as_str()
                                        .is_some_and(|id| id.ends_with("#atproto_kem"))
                                });
                            }
                            resp.body = serde_json::to_vec(&doc).unwrap();
                        }
                    }
                    return Ok(resp);
                }
            }
        }
        self.ds
            .archive_auth
            .execute_for(&self.account_did, &request, |raw| {
                self.ds.execute(&self.account_did, raw.clone())
            })
    }

    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn control_sequencer_receipt(g: &MockDsState, entry: &Value, coordinate: &Value) -> Value {
    let signed_request = &entry["signedRequest"];
    let body = &signed_request["body"];
    let actor_did = body["actorDid"].as_str().expect("actorDid");
    let actor_device_id = body["actorDeviceId"].as_str().expect("actorDeviceId");
    let body_type = body["$type"].as_str().expect("$type");
    let public_key = g
        .device_keys
        .get(&(actor_did.to_owned(), actor_device_id.to_owned()))
        .expect("enrolled actor key");
    let kind = SignedMutationKind::from_type_id(body_type).expect("control kind");
    let (_, request_digest) =
        chat_wire::verify_signed_mutation_body_and_digest(signed_request, kind, public_key)
            .expect("valid control signature");
    let conversation_id = entry["conversationId"].as_str().unwrap();
    let entry_id = entry["entryId"].as_str().unwrap();
    let seq = entry["seq"].as_u64().unwrap();
    let generation = coordinate["generation"].as_u64().unwrap();
    let group_id = chat_wire::json_bytes(&coordinate["groupId"]).unwrap();
    let epoch = coordinate["epoch"].as_u64().unwrap();
    let issued_at_ms = chrono::DateTime::parse_from_rfc3339(entry["receivedAt"].as_str().unwrap())
        .unwrap()
        .timestamp_millis();
    let payload = SequencerReceiptPayload {
        sequencer_did: DS_DID.to_owned(),
        conversation_id: conversation_id.to_string(),
        group_id,
        epoch,
        sender_device_did_url: format!("{actor_did}#{actor_device_id}"),
        entry_id: entry_id.to_string(),
        archive_commitment: request_digest,
        seq,
        issued_at_ms,
    };
    let signed =
        sign_sequencer_receipt(&g.receipt_sk, &format!("{DS_DID}#mls-receipt-1"), &payload)
            .expect("sign control receipt");
    json!({
        "kid": signed.key_id,
        "sequencerDid": signed.payload.sequencer_did,
        "conversationId": signed.payload.conversation_id,
        "generation": generation,
        "groupId": { "$bytes": STANDARD.encode(&signed.payload.group_id) },
        "epoch": signed.payload.epoch,
        "seq": signed.payload.seq,
        "entryId": signed.payload.entry_id,
        "senderDid": actor_did,
        "senderDeviceId": actor_device_id,
        "archiveCommitment": { "$bytes": STANDARD.encode(signed.payload.archive_commitment) },
        "issuedAtMs": signed.payload.issued_at_ms,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

fn verify_piggybacked_ack_signature(g: &MockDsState, actor_did: &str, ack: &Value) -> i64 {
    let cid = ack["conversationId"].as_str().expect("ack conversationId");
    let dev = ack["actorDeviceId"].as_str().expect("ack actorDeviceId");
    let key_id = ack["keyId"].as_str().expect("ack keyId");
    let signed_at = ack["signedAt"].as_str().expect("ack signedAt");
    let up_to_seq = ack["upToSeq"].as_i64().expect("ack upToSeq");
    let generation = ack["generation"].as_i64().expect("ack generation");
    let auth_generation = ack["authGeneration"].as_i64().expect("ack authGeneration");
    let sig_bytes: [u8; 64] = chat_wire::json_bytes(&ack["signature"])
        .expect("ack signature bytes")
        .try_into()
        .expect("64-byte Ed25519 signature");

    let pub_key = g
        .device_keys
        .get(&(actor_did.to_owned(), dev.to_owned()))
        .expect("sender device key enrolled");
    assert_eq!(derive_key_id(pub_key), key_id);

    let cbor = serde_ipld_dagcbor::to_vec(&AckVerifyTranscript {
        key_id,
        up_to_seq,
        signed_at,
        generation,
        actor_device_id: dev,
        auth_generation,
        conversation_id: cid,
    })
    .expect("encode ack transcript DAG-CBOR");
    let mut transcript = Vec::with_capacity(25 + cbor.len());
    transcript.extend_from_slice(b"CATBIRD-CHAT-ACK-ENTRIES\0");
    transcript.extend_from_slice(&cbor);

    let vk = EdVerifyingKey::from_bytes(pub_key).expect("Ed25519 verifying key");
    let sig = EdSignature::from_bytes(&sig_bytes);
    vk.verify(&transcript, &sig)
        .expect("piggybacked acknowledge signature must verify over CATBIRD-CHAT-ACK-ENTRIES\\0");
    up_to_seq
}

fn sequence_send(g: &mut MockDsState, body_json: &Value) -> Result<PlatformHttpResponse, MLSError> {
    let sr = body_json["signedRequest"].clone();
    let b = &sr["body"];
    let cid = b["prior"]["conversationId"].as_str().unwrap().to_string();
    let actor_did = b["actorDid"].as_str().unwrap().to_string();
    let actor_dev = b["actorDeviceId"].as_str().unwrap().to_string();
    let gen = b["prior"]["generation"].as_u64().unwrap_or(0);
    let epoch = b["prior"]["epoch"].as_u64().unwrap_or(0);
    let group_id = chat_wire::json_bytes(&b["prior"]["groupId"]).unwrap();
    let commit_arr: [u8; 32] = chat_wire::json_bytes(&b["aad"]["archiveCommitment"])
        .unwrap()
        .try_into()
        .unwrap();
    let seq = (g.entries.get(&cid).map(Vec::len).unwrap_or(0) as u64) + 1;
    let entry_id = uuid::Uuid::new_v4().to_string();
    let payload = SequencerReceiptPayload {
        sequencer_did: DS_DID.to_string(),
        conversation_id: cid.clone(),
        group_id,
        epoch,
        sender_device_did_url: format!("{actor_did}#{actor_dev}"),
        entry_id: entry_id.clone(),
        archive_commitment: commit_arr,
        seq,
        issued_at_ms: 1_762_000_000_000 + (seq as i64),
    };
    let signed =
        sign_sequencer_receipt(&g.receipt_sk, &format!("{DS_DID}#mls-receipt-1"), &payload)
            .unwrap();
    let rcpt_json = json!({
        "kid": signed.key_id,
        "sequencerDid": signed.payload.sequencer_did,
        "conversationId": signed.payload.conversation_id,
        "generation": gen,
        "groupId": { "$bytes": STANDARD.encode(&signed.payload.group_id) },
        "epoch": signed.payload.epoch,
        "seq": signed.payload.seq,
        "entryId": signed.payload.entry_id,
        "senderDid": actor_did,
        "senderDeviceId": actor_dev,
        "archiveCommitment": { "$bytes": STANDARD.encode(signed.payload.archive_commitment) },
        "issuedAtMs": signed.payload.issued_at_ms,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    });
    let entry = json!({
        "$type": "blue.catbird.chat.defs#applicationEntry",
        "entryId": entry_id,
        "conversationId": cid.clone(),
        "seq": seq,
        "signedRequest": sr,
        "sequencerReceipt": rcpt_json.clone(),
        "receivedAt": b["signedAt"],
    });
    g.last_sequenced = Some((cid.clone(), seq, entry.clone(), rcpt_json.clone()));
    g.entries
        .entry(cid.clone())
        .or_default()
        .push(entry.clone());

    let mut resp = json!({ "entry": entry, "sequencerReceipt": rcpt_json });
    if let Some(ack) = body_json.get("acknowledge").filter(|v| v.is_object()) {
        let verified_wm = verify_piggybacked_ack_signature(g, &actor_did, ack);
        g.piggybacked_acks.push(ack.clone());
        g.acked_watermarks.insert((cid, actor_dev), verified_wm);
        resp["acknowledgedSeq"] = json!(verified_wm);
        resp["prunedCount"] = json!(0);
    }
    ok_json(resp)
}

fn ok_json(val: Value) -> Result<PlatformHttpResponse, MLSError> {
    Ok(PlatformHttpResponse {
        status: 200,
        headers: vec![PlatformHttpHeader {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        body: serde_json::to_vec(&val).unwrap(),
    })
}

fn xrpc_error(status: u16, code: &str, message: &str) -> Result<PlatformHttpResponse, MLSError> {
    Ok(PlatformHttpResponse {
        status,
        headers: vec![PlatformHttpHeader {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        body: serde_json::to_vec(&json!({ "error": code, "message": message })).unwrap(),
    })
}

fn pct_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(url: &str) -> BTreeMap<String, String> {
    let Some((_, q)) = url.split_once('?') else {
        return BTreeMap::new();
    };
    q.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((pct_decode(k), pct_decode(v)))
        })
        .collect()
}

fn setup_two_party_room() -> (
    tempfile::TempDir,
    Arc<SharedMockDs>,
    Arc<CatbirdMlsClient>,
    Arc<CatbirdMlsClient>,
    &'static str,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ds = SharedMockDs::new();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    let alice = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("alice").to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: "11111111-1111-4111-8111-111111111111".to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xA1)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(ALICE_DID)),
        None,
    )
    .expect("open alice");

    let bob = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: "22222222-2222-4222-8222-222222222222".to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB2)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(BOB_DID)),
        None,
    )
    .expect("open bob");

    alice.enroll_device(&scopes).expect("enroll alice");
    bob.enroll_device(&scopes).expect("enroll bob");

    let cid = "33333333-3333-4333-8333-333333333333";
    alice
        .create_group(
            cid,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Round-2 WP Test Room".to_string()),
            None,
        )
        .expect("alice create group");
    bob.sync().expect("bob accepts invite");
    alice.sync().expect("alice adds bob");
    bob.sync().expect("bob joins group");

    (tmp, ds, alice, bob, cid)
}

#[test]
fn wp1_live_push_decrypts_in_zero_http_rtts_rejects_forgeries_and_falls_back_on_gaps() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();

    // Prime Bob's PDS device-key cache via one initial message sync.
    alice
        .send_message(cid, "44444444-4444-4444-8444-444444444401", "prime msg")
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);

    // 1. Contiguous inline `messageAvailableEvent` (`seq == last_seq + 1`) applies in 0 HTTP RTTs!
    alice
        .send_message(
            cid,
            "44444444-4444-4444-8444-444444444402",
            "zero-rtt live push",
        )
        .unwrap();
    let (ev_cid, ev_seq, ev_entry, ev_rcpt) =
        ds.inner.lock().unwrap().last_sequenced.clone().unwrap();
    let frame_json = serde_json::to_string(&json!({
        "$type": "blue.catbird.chat.defs#eventEnvelope",
        "previousCursor": "c-1",
        "cursor": "c-2",
        "createdAt": "2026-11-30T18:00:00.000Z",
        "payload": {
            "$type": "blue.catbird.chat.defs#messageAvailableEvent",
            "conversationId": ev_cid,
            "seq": ev_seq,
            "entry": ev_entry,
            "sequencerReceipt": ev_rcpt,
        }
    }))
    .unwrap();

    let _ = ds.take_counts();
    let applied = bob.apply_realtime_event_json(&frame_json).unwrap();
    let (http_calls, _) = ds.take_counts();
    assert_eq!(applied, 1);
    assert_eq!(
        http_calls, 0,
        "WP-1 warm contiguous inline push must execute in 0 HTTP calls"
    );
    let msgs = bob.list_messages(cid, None, 10).unwrap();
    assert!(msgs
        .iter()
        .any(|m| m.plaintext_json.contains("zero-rtt live push")));

    // Duplicate delivery of the exact same `seq` is an idempotent 0-HTTP no-op.
    assert_eq!(bob.apply_realtime_event_json(&frame_json).unwrap(), 0);
    assert_eq!(ds.take_counts().0, 0);

    // 2. Forged outer Ed25519 signature (`CATBIRD-CHAT-MESSAGE\0`) fails closed (`Cryptography`).
    alice
        .send_message(
            cid,
            "44444444-4444-4444-8444-444444444403",
            "authentic msg 3",
        )
        .unwrap();
    let (ev_cid3, ev_seq3, mut forged_outer_entry, ev_rcpt3) =
        ds.inner.lock().unwrap().last_sequenced.clone().unwrap();
    forged_outer_entry["signedRequest"]["signature"] =
        json!({ "$bytes": STANDARD.encode([0xAAu8; 64]) });
    let forged_outer_frame = serde_json::to_string(&json!({
        "$type": "blue.catbird.chat.defs#messageAvailableEvent",
        "conversationId": ev_cid3,
        "seq": ev_seq3,
        "entry": forged_outer_entry,
        "sequencerReceipt": ev_rcpt3,
    }))
    .unwrap();
    let err = bob
        .apply_realtime_event_json(&forged_outer_frame)
        .unwrap_err();
    assert!(
        matches!(err, MLSError::Cryptography(_)),
        "expected Cryptography, got {err:?}"
    );

    // 3. Forged `I13` sequencerReceipt signature fails closed and rolls back SAVEPOINT cleanly!
    let (_, _, clean_entry3, mut forged_rcpt3) =
        ds.inner.lock().unwrap().last_sequenced.clone().unwrap();
    forged_rcpt3["signature"] = json!({ "$bytes": STANDARD.encode([0xBBu8; 64]) });
    let mut entry_with_forged_rcpt = clean_entry3.clone();
    entry_with_forged_rcpt["sequencerReceipt"] = forged_rcpt3.clone();
    let forged_rcpt_frame = serde_json::to_string(&json!({
        "$type": "blue.catbird.chat.defs#messageAvailableEvent",
        "conversationId": ev_cid3,
        "seq": ev_seq3,
        "entry": entry_with_forged_rcpt,
        "sequencerReceipt": forged_rcpt3,
    }))
    .unwrap();
    let rcpt_err = bob
        .apply_realtime_event_json(&forged_rcpt_frame)
        .unwrap_err();
    assert!(
        matches!(rcpt_err, MLSError::Cryptography(_)),
        "expected Cryptography on forged I13 receipt, got {rcpt_err:?}"
    );

    // 4. Sequence gap (`seq == last_seq + 2` after skipping msg 3) falls back to `getEntries`
    // and recovers BOTH msg 3 and msg 4 cleanly!
    alice
        .send_message(
            cid,
            "44444444-4444-4444-8444-444444444404",
            "gap recovery msg 4",
        )
        .unwrap();
    let (ev_cid4, ev_seq4, ev_entry4, ev_rcpt4) =
        ds.inner.lock().unwrap().last_sequenced.clone().unwrap();
    let gap_frame = serde_json::to_string(&json!({
        "$type": "blue.catbird.chat.defs#messageAvailableEvent",
        "conversationId": ev_cid4,
        "seq": ev_seq4,
        "entry": ev_entry4,
        "sequencerReceipt": ev_rcpt4,
    }))
    .unwrap();
    let gap_applied = bob.apply_realtime_event_json(&gap_frame).unwrap();
    assert_eq!(
        gap_applied, 2,
        "gap fallback must apply both missed seq 3 and seq 4"
    );

    // 5. Legacy `messageAvailableEvent` with `entry` omitted falls back to `sync_conversation`.
    alice
        .send_message(
            cid,
            "44444444-4444-4444-8444-444444444405",
            "legacy hint msg 5",
        )
        .unwrap();
    let (ev_cid5, ev_seq5, _, _) = ds.inner.lock().unwrap().last_sequenced.clone().unwrap();
    let legacy_hint = serde_json::to_string(&json!({
        "$type": "blue.catbird.chat.defs#messageAvailableEvent",
        "conversationId": ev_cid5,
        "seq": ev_seq5,
    }))
    .unwrap();
    assert_eq!(bob.apply_realtime_event_json(&legacy_hint).unwrap(), 1);
}

#[test]
fn wp2_include_state_eliminates_get_conversation_state_and_falls_back_when_omitted() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();

    alice
        .send_message(cid, "55555555-5555-4555-8555-555555555501", "wp2 msg 1")
        .unwrap();
    let before_state_calls = ds.inner.lock().unwrap().get_conversation_state_calls;

    // Active room `sync_conversation` sends `includeState=true` and makes 0 `getConversationState` calls.
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);
    {
        let g = ds.inner.lock().unwrap();
        assert!(g.last_get_entries_include_state);
        assert_eq!(
            g.last_get_entries_deletions_after.as_deref(),
            Some("0"),
            "WP-2 getEntries?includeState=true must always send deletionsAfter=0 when no local deletions exist"
        );
        assert_eq!(
            g.get_conversation_state_calls, before_state_calls,
            "WP-2 sync_conversation must skip getConversationState when conversationState is inline"
        );
    }

    // >100 `accountDeletions` regression: `deletionsAfter=0` prevents `PaginationRequired` 400 on
    // `getEntries?includeState=true` and `deletionsCursor` drains page 2 via `getConversationState`.
    {
        let mut g = ds.inner.lock().unwrap();
        g.account_deletions = (1..=105)
            .map(|i| {
                json!({
                    "$type": "blue.catbird.chat.defs#accountDeletedEntry",
                    "seq": 10_000 + i,
                    "conversationId": cid,
                })
            })
            .collect();
    }
    alice
        .send_message(
            cid,
            "55555555-5555-4555-8555-555555555504",
            "wp2 >100 deletions cursor drain",
        )
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);
    {
        let mut g = ds.inner.lock().unwrap();
        assert_eq!(
            g.last_state_deletions_after.as_deref(),
            Some("10100"),
            "WP-2 must drain deletionsCursor=10100 via getConversationState?deletionsAfter=10100"
        );
        g.account_deletions.clear();
    }
    let before_state_calls = ds.inner.lock().unwrap().get_conversation_state_calls;

    // Full `sync()` also skips `getConversationState` when `getEntries` returns `conversationState`.
    alice
        .send_message(cid, "55555555-5555-4555-8555-555555555502", "wp2 msg 2")
        .unwrap();
    assert_eq!(bob.sync().unwrap(), 1);
    assert_eq!(
        ds.inner.lock().unwrap().get_conversation_state_calls,
        before_state_calls,
        "WP-2 full sync() must also skip getConversationState"
    );

    // Fallback: when an older server omits `conversationState`, client falls back to `getConversationState`.
    ds.omit_inline_state.store(true, Ordering::Relaxed);
    alice
        .send_message(
            cid,
            "55555555-5555-4555-8555-555555555503",
            "wp2 legacy fallback",
        )
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);
    assert_eq!(
        ds.inner.lock().unwrap().get_conversation_state_calls,
        before_state_calls + 1,
        "omitted conversationState must cleanly fall back to getConversationState"
    );
}

#[test]
fn wp2_strict_legacy_service_receives_a_fresh_signed_read_and_paged_state() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();
    alice
        .send_message(
            cid,
            "55555555-5555-4555-8555-555555555505",
            "legacy message",
        )
        .unwrap();
    for (status, code) in [(403, "NotAuthorized"), (500, "InvalidRequest")] {
        ds.inner.lock().unwrap().extended_query_error = Some((status, code));
        assert!(bob.sync_conversation(cid).is_err());
        let mut g = ds.inner.lock().unwrap();
        assert_eq!(
            g.entry_query_signatures.len(),
            1,
            "refused request must not be retried"
        );
        g.entry_query_signatures.clear();
    }
    {
        let mut g = ds.inner.lock().unwrap();
        g.extended_query_error = Some((400, "InvalidRequest"));
        g.account_deletions = (1..=105)
            .map(|i| {
                json!({
                    "$type": "blue.catbird.chat.defs#accountDeletedEntry",
                    "conversationId": cid,
                    "seq": 10_000 + i,
                })
            })
            .collect();
    }
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);
    let g = ds.inner.lock().unwrap();
    assert_eq!(g.entry_query_signatures.len(), 2);
    assert_ne!(g.entry_query_signatures[0], g.entry_query_signatures[1]);
    assert!(!g.last_get_entries_include_state);
    assert!(g.last_get_entries_deletions_after.is_none());
    assert_eq!(g.last_state_deletions_after.as_deref(), Some("10100"));
}

#[test]
fn wp3_piggybacked_ack_verifies_signature_clamps_unflushed_archive_and_falls_back() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();

    // Establish Bob's Labyrinth archive session so durable archive clamping is enforced.
    bob.flush_labyrinth_queue().unwrap();

    // Alice sends two messages; Bob receives them via sync_conversation (witness copies queued, NOT yet flushed!).
    alice
        .send_message(cid, "66666666-6666-4666-8666-666666666601", "wp3 inbound 1")
        .unwrap();
    alice
        .send_message(cid, "66666666-6666-4666-8666-666666666602", "wp3 inbound 2")
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 2);
    let inbound_msgs = bob.list_messages(cid, None, 10).unwrap();
    let first_inbound_seq = inbound_msgs
        .iter()
        .map(|m| m.seq)
        .min()
        .expect("min inbound seq");
    let max_inbound_seq = inbound_msgs
        .iter()
        .map(|m| m.seq)
        .max()
        .expect("max inbound seq");

    // Before flushing Bob's witness queue, Bob's reply must clamp piggybacked ack strictly below
    // `first_inbound_seq` (`upToSeq <= first_inbound_seq - 1`).
    ds.inner.lock().unwrap().piggybacked_acks.clear();
    bob.send_message(
        cid,
        "66666666-6666-4666-8666-666666666603",
        "bob reply before archive flush",
    )
    .unwrap();
    {
        let g = ds.inner.lock().unwrap();
        if let Some(ack) = g.piggybacked_acks.last() {
            assert!(
                ack["upToSeq"].as_i64().unwrap() < first_inbound_seq,
                "piggybacked ack must never advance past unflushed labyrinth_queue witness items"
            );
        }
    }

    // Now Bob flushes Labyrinth archive queue -> `max_inbound_seq` (and Bob's own reply seq) are durable!
    bob.flush_labyrinth_queue().unwrap();
    ds.inner.lock().unwrap().piggybacked_acks.clear();
    let explicit_acks_before = ds.inner.lock().unwrap().acknowledge_entries_calls;

    bob.send_message(
        cid,
        "66666666-6666-4666-8666-666666666604",
        "bob reply piggybacking durable ack",
    )
    .unwrap();
    {
        let g = ds.inner.lock().unwrap();
        assert_eq!(
            g.piggybacked_acks.len(),
            1,
            "sendMessage must attach signed piggybacked acknowledge"
        );
        assert!(
            g.piggybacked_acks[0]["upToSeq"].as_i64().unwrap() >= max_inbound_seq,
            "piggybacked ack must advance through flushed durable seq"
        );
    }

    // Subsequent explicit `acknowledge_entries_up_to(cid, max_inbound_seq)` is a 0-HTTP no-op!
    let _ = ds.take_counts();
    bob.acknowledge_entries_up_to(cid, max_inbound_seq).unwrap();
    assert_eq!(
        ds.take_counts().0,
        0,
        "acknowledgedSeq committed during sendMessage must make follow-up acknowledge_entries_up_to a 0-HTTP noop"
    );
    assert_eq!(
        ds.inner.lock().unwrap().acknowledge_entries_calls,
        explicit_acks_before
    );

    // Fallback: if an older server rejects unknown field `acknowledge` (`400 InvalidRequest`),
    // `send_message` retries cleanly without `acknowledge` and still delivers the message.
    alice.sync_conversation(cid).unwrap();
    alice.flush_labyrinth_queue().unwrap();
    ds.reject_piggybacked_ack.store(true, Ordering::Relaxed);
    alice
        .send_message(
            cid,
            "66666666-6666-4666-8666-666666666605",
            "alice send against legacy strict server",
        )
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);
}

#[test]
fn spaces_pop_credential_cache_eliminates_repeated_exchanges_across_client_archive_ops() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();

    alice
        .send_message(
            cid,
            "77777777-7777-4777-8777-777777777701",
            "bootstrap archive",
        )
        .unwrap();
    bob.sync_conversation(cid).unwrap();
    alice.flush_labyrinth_queue().unwrap();
    bob.flush_labyrinth_queue().unwrap();

    // Prime warm cache once, then verify 3 consecutive flushes + read-state advances + history
    // reindexes execute with ZERO PoP Space credential exchanges (`space_cred_calls == 0`)!
    alice
        .send_message(cid, "77777777-7777-4777-8777-777777777702", "warm prime")
        .unwrap();
    bob.sync_conversation(cid).unwrap();
    alice.flush_labyrinth_queue().unwrap();
    alice.advance_read_state(cid, 1).unwrap();
    bob.verify_and_reindex_history(cid).unwrap();

    for i in 0..3u64 {
        let mid = format!("77777777-7777-4777-8777-77777777771{i}");
        alice
            .send_message(cid, &mid, &format!("warm spaces op #{i}"))
            .unwrap();
        bob.sync_conversation(cid).unwrap();

        let _ = ds.take_counts();
        assert_eq!(alice.flush_labyrinth_queue().unwrap(), 1);
        let (_, flush_creds) = ds.take_counts();
        assert_eq!(
            flush_creds, 0,
            "warm flush_labyrinth_queue must make 0 Space cred exchanges"
        );

        let _ = ds.take_counts();
        alice.advance_read_state(cid, 2 + i).unwrap();
        let (_, rs_creds) = ds.take_counts();
        assert_eq!(
            rs_creds, 0,
            "warm advance_read_state must make 0 Space cred exchanges"
        );

        let _ = ds.take_counts();
        bob.verify_and_reindex_history(cid).unwrap();
        let (_, reindex_creds) = ds.take_counts();
        assert_eq!(
            reindex_creds, 0,
            "warm verify_and_reindex_history must make 0 Space cred exchanges"
        );
    }

    // Full archive flush with queued conversation must park the healthy session so a
    // subsequent read-state-only flush reuses it with 0 Space credential exchanges.
    alice
        .send_message(
            cid,
            "77777777-7777-4777-8777-777777777799",
            "full flush parks session",
        )
        .unwrap();
    bob.sync_conversation(cid).unwrap();
    let full_report = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(
        full_report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert_eq!(full_report.flushed_count, 1);

    // Queue a read-state advance (higher than the previous `advance_read_state(cid, 4)`).
    alice.mark_conversation_read(cid, 10).unwrap();
    let _ = ds.take_counts();
    let rs_report = alice.flush_labyrinth_queue_report().unwrap();
    let (_, rs_flush_creds) = ds.take_counts();
    assert_eq!(
        rs_report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert_eq!(rs_report.flushed_count, 1);
    assert_eq!(
        rs_flush_creds, 0,
        "read-state-only flush after full archive flush must reuse parked session with 0 Space cred exchanges"
    );
}

#[test]
fn missing_atproto_kem_fails_cleanly_before_create_space_and_stops_queue_pileup() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();
    *ds.strip_atproto_kem_for_did.lock().unwrap() = Some(ALICE_DID.to_string());

    // Queue one message BEFORE the capability check has run (simulating a newly enrolled
    // Bluesky-PDS account receiving/sending its first message before opening backup settings).
    alice
        .send_message(
            cid,
            "88888888-8888-4888-8888-888888888801",
            "first message on bluesky pds without atproto_kem",
        )
        .unwrap();
    assert_eq!(
        alice.list_pending_labyrinth_queue(None, 100).unwrap().len(),
        1
    );

    // 1. First flush detects missing `#atproto_kem` BEFORE `createSpace` or `authorizeSpaceSync`,
    //    returns `OperationNotSupported` with `LabyrinthMissingAtprotoKem` (NOT `Internal`),
    //    and clears the hopeless unestablished queue.
    let _ = ds.take_counts();
    ds.inner.lock().unwrap().create_space_calls = 0;
    let err = alice
        .flush_labyrinth_queue_report()
        .expect_err("flush without #atproto_kem must fail with non-retryable precondition");
    match &err {
        MLSError::OperationNotSupported { reason } => {
            assert!(
                reason.contains("LabyrinthMissingAtprotoKem"),
                "expected LabyrinthMissingAtprotoKem token, got: {reason}"
            );
        }
        other => panic!("expected OperationNotSupported, got {other:?}"),
    }
    assert_eq!(
        ds.inner.lock().unwrap().create_space_calls,
        0,
        "must not call createSpace when account lacks #atproto_kem"
    );
    assert_eq!(
        ds.take_counts().1,
        0,
        "must not perform Space credential exchange when account lacks #atproto_kem"
    );
    assert!(
        alice
            .list_pending_labyrinth_queue(None, 100)
            .unwrap()
            .is_empty(),
        "hopeless unestablished queue items must be cleared instead of piling up"
    );

    // 2. Cold-start readiness check surfaces the exact same token.
    let reason = alice
        .labyrinth_backup_unavailable_reason()
        .expect("readiness check succeeds")
        .expect("must report backup unavailable");
    assert!(reason.contains("LabyrinthMissingAtprotoKem"), "{reason}");

    // 3. Explicit `prepare_labyrinth_archive`, `start_fresh_labyrinth_backup`, and
    //    read-state calls all fail cleanly with `OperationNotSupported` and 0 `createSpace`.
    for op_err in [
        alice.prepare_labyrinth_archive().unwrap_err(),
        alice.start_fresh_labyrinth_backup().unwrap_err(),
        alice.list_read_states().unwrap_err(),
        alice.get_read_state(cid).unwrap_err(),
        alice.advance_read_state(cid, 1).unwrap_err(),
    ] {
        assert!(
            matches!(&op_err, MLSError::OperationNotSupported { reason } if reason.contains("LabyrinthMissingAtprotoKem")),
            "expected OperationNotSupported(LabyrinthMissingAtprotoKem), got {op_err:?}"
        );
    }
    assert_eq!(ds.inner.lock().unwrap().create_space_calls, 0);

    // 4. Subsequent sends/receives do NOT pile up pending queue items, and repeated background
    //    flushes short-circuit with 0 HTTP calls during the cooldown window.
    alice
        .send_message(
            cid,
            "88888888-8888-4888-8888-888888888802",
            "second message must not pile up queue",
        )
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 2);
    assert!(
        alice
            .list_pending_labyrinth_queue(None, 100)
            .unwrap()
            .is_empty(),
        "queue must remain empty while #atproto_kem is known missing"
    );

    let _ = ds.take_counts();
    let err2 = alice.flush_labyrinth_queue_report().unwrap_err();
    assert!(matches!(
        &err2,
        MLSError::OperationNotSupported { reason } if reason.contains("LabyrinthMissingAtprotoKem")
    ));
    assert_eq!(
        ds.take_counts().0,
        0,
        "repeated background flush during missing-#atproto_kem cooldown must make 0 HTTP calls"
    );
}

/// A reconnect whose cached inventory session the server refuses (it expired, or the server
/// restarted) applies what arrived while the stream was down before it subscribes at the new
/// session's snapshot cursor: a message, a group invitation, and later that group's Welcome.
///
/// Fail-before: the reconnect anchored a new inventory session by paging `getConversations`,
/// `getPendingWelcomes` and `getLeafRecoveryInbox` only to satisfy the server's completion gate,
/// discarded every item, and subscribed at the new cursor. Events recorded before that cursor
/// were never delivered, so the message, the invitation and the Welcome stayed unseen until an
/// unrelated full sync.
#[test]
fn reconnect_with_refused_inventory_session_applies_missed_items_before_subscribing() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();
    let _first: Value =
        serde_json::from_str(&bob.prepare_subscription_ticket().expect("first ticket")).unwrap();

    // While Bob's stream is down, Alice sends a message and invites him to a second group.
    alice
        .send_message(
            cid,
            "99999999-9999-4999-8999-999999999911",
            "sent while the stream was down",
        )
        .unwrap();
    let second = "44444444-4444-4444-8444-444444444499";
    alice
        .create_group(
            second,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Second Room".to_string()),
            None,
        )
        .expect("alice creates the second group");

    // The server restarted: Bob's cached session is refused on reconnect.
    ds.expire_next_ticket_once.store(true, Ordering::Relaxed);
    let ticket: Value = serde_json::from_str(
        &bob.prepare_subscription_ticket()
            .expect("reconnect after the refused session"),
    )
    .unwrap();
    assert!(ticket["wsUrl"]
        .as_str()
        .unwrap()
        .contains("cursor=wp-test-session-2"));
    assert!(
        bob.list_messages(cid, None, 10)
            .unwrap()
            .iter()
            .any(|m| m.plaintext_json.contains("sent while the stream was down")),
        "the message recorded before the new cursor is applied before subscribing"
    );

    // Bob accepted the invitation during that reconnect, so Alice can admit him. His Welcome
    // is then recorded while his stream is down again.
    alice.sync().expect("alice admits bob");
    ds.expire_next_ticket_once.store(true, Ordering::Relaxed);
    let ticket: Value = serde_json::from_str(
        &bob.prepare_subscription_ticket()
            .expect("second reconnect after the refused session"),
    )
    .unwrap();
    assert!(ticket["wsUrl"]
        .as_str()
        .unwrap()
        .contains("cursor=wp-test-session-3"));
    assert!(
        bob.list_conversations(None, 50)
            .unwrap()
            .iter()
            .any(|row| row.conversation_id == second),
        "the Welcome recorded before the new cursor is joined before subscribing"
    );
    alice
        .send_message(
            second,
            "99999999-9999-4999-8999-999999999912",
            "hello in the second room",
        )
        .unwrap();
    assert_eq!(bob.sync_conversation(second).unwrap(), 1);
}

#[test]
fn prepare_subscription_ticket_reuses_inventory_session_and_applies_dag_cbor_frames() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();

    // Prime Bob's PDS device-key cache with one message via `sync_conversation`.
    alice
        .send_message(
            cid,
            "99999999-9999-4999-8999-999999999901",
            "prime before ws",
        )
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);

    // 1. `bob.sync()` completes an inventory session (`getConversations` + `getPendingWelcomes`).
    //    Then `prepare_subscription_ticket()` reuses that session, consumes `getLeafRecoveryInbox`
    //    once, and mints a ticket WITHOUT creating any new `getConversations` session.
    bob.sync().unwrap();
    {
        let mut g = ds.inner.lock().unwrap();
        g.get_conversations_calls = 0;
        g.get_leaf_recovery_inbox_calls = 0;
        g.get_subscription_ticket_calls = 0;
    }

    let ticket_1: Value =
        serde_json::from_str(&bob.prepare_subscription_ticket().expect("mint ticket 1")).unwrap();
    let ws_url_1 = ticket_1["wsUrl"].as_str().unwrap();
    assert!(ws_url_1.starts_with("wss://ds.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents?"));
    assert!(ws_url_1.contains("cursor=wp-test-session-1"));
    assert!(ws_url_1.contains("ticket=ticket-for-wp-test-session-1-1"));

    // 2. Reconnecting (`prepare_subscription_ticket()` a 2nd time) reuses the SAME completed
    //    session with ZERO `getConversations` and ZERO extra `getLeafRecoveryInbox` calls!
    let ticket_2: Value =
        serde_json::from_str(&bob.prepare_subscription_ticket().expect("mint ticket 2")).unwrap();
    assert!(ticket_2["wsUrl"]
        .as_str()
        .unwrap()
        .contains("ticket=ticket-for-wp-test-session-1-2"));
    {
        let g = ds.inner.lock().unwrap();
        assert_eq!(
            g.get_conversations_calls, 0,
            "reusing live inventory session must make 0 extra getConversations calls"
        );
        assert_eq!(
            g.get_leaf_recovery_inbox_calls, 1,
            "getLeafRecoveryInbox must only be drained once per inventory session"
        );
        assert_eq!(g.get_subscription_ticket_calls, 2);
    }

    // 3. When the server reports `InventorySessionExpired`, `prepare_subscription_ticket()`
    //    refreshes the inventory session once and succeeds transparently.
    ds.expire_next_ticket_once.store(true, Ordering::Relaxed);
    let ticket_3: Value = serde_json::from_str(
        &bob.prepare_subscription_ticket()
            .expect("refresh expired session"),
    )
    .unwrap();
    assert!(ticket_3["wsUrl"]
        .as_str()
        .unwrap()
        .contains("cursor=wp-test-session-2"));
    assert_eq!(ds.inner.lock().unwrap().get_conversations_calls, 1);

    // 4. Binary ATProto DAG-CBOR frame (`{"op": 1, "t": "#eventEnvelope"}` + CBOR body) containing
    //    an inline `messageAvailableEvent` encoded identically to prod `mls-ds` (where every byte
    //    field of `signedRequest` and `sequencerReceipt` is a CBOR major-type-2 byte string, e.g.
    //    32-byte hashes/keys and 64-byte Ed25519/ES256 signatures requiring base64 `=`/`==` padding)
    //    applies in 0 HTTP RTTs and decrypts Alice's message!
    alice
        .send_message(
            cid,
            "99999999-9999-4999-8999-999999999902",
            "live dag-cbor push message",
        )
        .unwrap();
    let (ev_cid, ev_seq, mut ev_entry, ev_rcpt) =
        ds.inner.lock().unwrap().last_sequenced.clone().unwrap();
    // Mirror `mls-ds` `encode_canonical_generated_chat_json_v1` -> `petrel-catbird` DTO -> DAG-CBOR:
    // wrap every schema-declared byte field in `signedRequest` as `{"$bytes": ...}` so
    // `petrel_core::from_json` produces `petrel_core::Value::Bytes` (CBOR Major 2 byte strings).
    let wrap_bytes = |slot: &mut Value| {
        if let Some(b64) = slot.as_str() {
            *slot = json!({ "$bytes": b64 });
        }
    };
    wrap_bytes(&mut ev_entry["signedRequest"]["signature"]);
    wrap_bytes(&mut ev_entry["signedRequest"]["body"]["prior"]["groupId"]);
    wrap_bytes(&mut ev_entry["signedRequest"]["body"]["prior"]["groupContextHash"]);
    wrap_bytes(&mut ev_entry["signedRequest"]["body"]["prior"]["confirmationTag"]);
    wrap_bytes(&mut ev_entry["signedRequest"]["body"]["aad"]["archiveCommitment"]);
    wrap_bytes(&mut ev_entry["signedRequest"]["body"]["applicationMessage"]["bytes"]);
    wrap_bytes(&mut ev_entry["signedRequest"]["body"]["applicationMessage"]["sha256"]);
    let envelope_json = json!({
        "previousCursor": "wp-test-session-2",
        "cursor": "ev-cursor-2",
        "createdAt": "2026-12-06T18:00:00.000Z",
        "payload": {
            "$type": "blue.catbird.chat.defs#messageAvailableEvent",
            "conversationId": ev_cid,
            "seq": ev_seq,
            "entry": ev_entry,
            "sequencerReceipt": ev_rcpt,
        }
    });
    let header_val: petrel_core::Value =
        petrel_core::from_json(br##"{"op":1,"t":"blue.catbird.chat.defs#eventEnvelope"}"##)
            .unwrap();
    let body_val: petrel_core::Value =
        petrel_core::from_json(&serde_json::to_vec(&envelope_json).unwrap()).unwrap();
    // Prove the fixture really encodes CBOR Major 2 byte strings (64-byte signature + 32-byte
    // groupId) that would fail `STANDARD.decode` with `Invalid padding` under `STANDARD_NO_PAD`.
    let sig_val = match &body_val {
        petrel_core::Value::Object(env) => match env.get("payload") {
            Some(petrel_core::Value::Object(p)) => match p.get("entry") {
                Some(petrel_core::Value::Object(e)) => match e.get("signedRequest") {
                    Some(petrel_core::Value::Object(sr)) => sr.get("signature"),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        },
        _ => None,
    };
    assert!(
        matches!(sig_val, Some(petrel_core::Value::Bytes(b)) if b.len() == 64),
        "test fixture must encode signedRequest.signature as a 64-byte CBOR byte string"
    );
    let mut cbor_frame = petrel_core::to_dag_cbor(&header_val).unwrap();
    cbor_frame.extend_from_slice(&petrel_core::to_dag_cbor(&body_val).unwrap());

    let _ = ds.take_counts();
    let applied = bob
        .apply_realtime_event_frame(&cbor_frame)
        .expect("apply prod-shaped DAG-CBOR messageAvailableEvent frame with CBOR Major 2 bytes");
    assert_eq!(applied, 1);
    assert_eq!(
        ds.take_counts().0,
        0,
        "warm DAG-CBOR inline push must apply in 0 HTTP RTTs"
    );
    assert!(bob
        .list_messages(cid, None, 10)
        .unwrap()
        .iter()
        .any(|m| m.plaintext_json.contains("live dag-cbor push message")));

    // 4b. A `conversationChangedEvent` DAG-CBOR frame (e.g. control transition / commit) syncs
    //     that single conversation via 1-RTT `getEntries` with 0 `getConversations` calls.
    alice
        .send_message(
            cid,
            "99999999-9999-4999-8999-999999999903",
            "post-transition conversationChangedEvent message",
        )
        .unwrap();
    let changed_hdr: petrel_core::Value =
        petrel_core::from_json(br##"{"op":1,"t":"blue.catbird.chat.defs#eventEnvelope"}"##)
            .unwrap();
    let changed_body: petrel_core::Value = petrel_core::from_json(
        &serde_json::to_vec(&json!({
            "previousCursor": "ev-cursor-2",
            "cursor": "ev-cursor-3",
            "createdAt": "2026-12-06T18:00:01.000Z",
            "payload": {
                "$type": "blue.catbird.chat.defs#conversationChangedEvent",
                "conversationId": cid,
                "seq": 3,
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let mut changed_frame = petrel_core::to_dag_cbor(&changed_hdr).unwrap();
    changed_frame.extend_from_slice(&petrel_core::to_dag_cbor(&changed_body).unwrap());
    ds.inner.lock().unwrap().get_conversations_calls = 0;
    assert_eq!(
        bob.apply_realtime_event_frame(&changed_frame)
            .expect("apply conversationChangedEvent DAG-CBOR frame"),
        1
    );
    assert_eq!(
        ds.inner.lock().unwrap().get_conversations_calls,
        0,
        "conversationChangedEvent must reconcile via 1-RTT sync_conversation without getConversations"
    );
    assert!(bob.list_messages(cid, None, 10).unwrap().iter().any(|m| m
        .plaintext_json
        .contains("post-transition conversationChangedEvent message")));

    // 5. Benign typing frame returns Ok(0); `op: -1` error frame clears cached inventory session
    //    and returns `InvalidState("SubscriptionStreamError:...")`.
    let typing_hdr: petrel_core::Value =
        petrel_core::from_json(br##"{"op":1,"t":"#typingEvent"}"##).unwrap();
    let typing_body: petrel_core::Value =
        petrel_core::from_json(br#"{"conversationId":"x","isTyping":true}"#).unwrap();
    let mut typing_frame = petrel_core::to_dag_cbor(&typing_hdr).unwrap();
    typing_frame.extend_from_slice(&petrel_core::to_dag_cbor(&typing_body).unwrap());
    assert_eq!(bob.apply_realtime_event_frame(&typing_frame).unwrap(), 0);

    let err_hdr: petrel_core::Value = petrel_core::from_json(br#"{"op":-1}"#).unwrap();
    let err_body: petrel_core::Value =
        petrel_core::from_json(br#"{"error":"CursorExpired","message":"too old"}"#).unwrap();
    let mut err_frame = petrel_core::to_dag_cbor(&err_hdr).unwrap();
    err_frame.extend_from_slice(&petrel_core::to_dag_cbor(&err_body).unwrap());
    let stream_err = bob.apply_realtime_event_frame(&err_frame).unwrap_err();
    assert!(
        matches!(&stream_err, MLSError::InvalidState(msg) if msg.contains("SubscriptionStreamError:CursorExpired")),
        "expected SubscriptionStreamError:CursorExpired, got {stream_err:?}"
    );
}

#[test]
fn orphaned_pre_wipe_group_does_not_poison_healthy_peer_backup_and_live_omission_still_fails_closed(
) {
    let (tmp, ds, alice, bob_old, dead_cid) = setup_two_party_room();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let bob_old_dev = "22222222-2222-4222-8222-222222222222";
    let bob_new_dev = "22222222-2222-4222-8222-222222222299";

    // Exchange one message in `dead_cid` so Alice holds `applied > 0` local MLS state with `bob_old`.
    alice
        .send_message(
            dead_cid,
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01",
            "pre-wipe message in orphaned group",
        )
        .unwrap();
    bob_old.sync_conversation(dead_cid).unwrap();
    alice.flush_labyrinth_queue().unwrap();

    // Enroll Bob's active post-wipe device (`bob_new`) and establish a second healthy room `live_cid`
    // containing ONLY `alice` + `bob_new`, with `bob_new` publishing Bob's Labyrinth epoch head.
    let bob_new = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob_new").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: bob_new_dev.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB9)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(BOB_DID)),
        None,
    )
    .expect("open bob_new");
    bob_new.enroll_device(&scopes).expect("enroll bob_new");

    let live_cid = "77777777-7777-4777-8777-777777777777";
    alice
        .create_group(
            live_cid,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Healthy Active Room".to_string()),
            None,
        )
        .unwrap();
    // Hide `dead_cid` only while `bob_new` runs `sync()` (in prod, `bob_new` enrolled after the
    // Dec-5 DB wipe, so `bob_new` never saw `dead_cid`), while keeping `dead_cid` visible during
    // `alice.sync()` below so `alice` does not mark `dead_cid` server-missing until Step 2.
    let paused_dead = ds
        .inner
        .lock()
        .unwrap()
        .conversations
        .remove(dead_cid)
        .unwrap();
    bob_new.sync().unwrap();
    ds.inner
        .lock()
        .unwrap()
        .conversations
        .insert(dead_cid.to_string(), paused_dead);
    alice.sync().unwrap();
    let paused_dead = ds
        .inner
        .lock()
        .unwrap()
        .conversations
        .remove(dead_cid)
        .unwrap();
    bob_new.sync().unwrap();

    // Have `bob_new` establish Bob's Labyrinth epoch head so Alice must verify Bob's chat device
    // directory when backing up `live_cid`.
    bob_new
        .send_message(
            live_cid,
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01",
            "hello from bob_new",
        )
        .unwrap();
    bob_new.flush_labyrinth_queue().unwrap();
    alice.sync_conversation(live_cid).unwrap();

    // Simulate the Dec-5 `mls-ds` DB wipe: `dead_cid` is absent from `mls-ds` (omitted from
    // `getConversations`, `400 ConversationNotFound` on `getEntries`/`getConversationState`), and
    // Bob's pre-wipe device row (`bob_old_dev`) is absent from `getChatDeviceKeys`.
    let (saved_dead_convo, saved_dead_entries) = {
        let mut g = ds.inner.lock().unwrap();
        let entries = g.entries.remove(dead_cid).unwrap_or_default();
        g.hidden_chat_device_keys
            .insert((BOB_DID.to_string(), bob_old_dev.to_string()));
        (paused_dead, entries)
    };

    // 1. Before `alice.sync()` observes `dead_cid` missing, flushing `live_cid` fails closed with
    //    actionable diagnostics naming `kind=omitted_from_ds`, `peer=BOB_DID`, and `dead_cid`.
    alice
        .send_message(
            live_cid,
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb02",
            "healthy chat message blocked before orphan detection",
        )
        .unwrap();
    let pre_sync_err = alice
        .flush_labyrinth_queue_report()
        .expect_err("unmarked missing pre-wipe leaf must fail closed with diagnostics")
        .to_string();
    assert!(
        pre_sync_err
            .contains("chat device directory omits or revokes a live shared MLS group leaf"),
        "{pre_sync_err}"
    );
    assert!(
        pre_sync_err.contains("kind=omitted_from_ds"),
        "{pre_sync_err}"
    );
    assert!(pre_sync_err.contains(BOB_DID), "{pre_sync_err}");
    assert!(
        pre_sync_err.contains(&format!("conversation={dead_cid}")),
        "{pre_sync_err}"
    );

    // 2. Running `alice.sync()` observes `dead_cid` absent from `getConversations` + `400
    //    ConversationNotFound` on `getEntries`, marks it server-missing non-destructively (local
    //    messages stay intact!), and stops spamming `getEntries`/`getConversationState` on future
    //    syncs.
    alice.sync().unwrap();
    assert!(
        alice
            .list_messages(dead_cid, None, 10)
            .unwrap()
            .iter()
            .any(|m| m
                .plaintext_json
                .contains("pre-wipe message in orphaned group")),
        "marking server-missing must never delete local conversation messages"
    );
    {
        let mut g = ds.inner.lock().unwrap();
        g.get_entries_calls_by_cid.clear();
        g.get_conversation_state_calls = 0;
    }
    alice.sync().unwrap();
    assert_eq!(
        ds.inner
            .lock()
            .unwrap()
            .get_entries_calls_by_cid
            .get(dead_cid)
            .copied()
            .unwrap_or(0),
        0,
        "subsequent sync must not spam getEntries 400s for server-missing orphaned groups"
    );

    // 3. Now `alice.flush_labyrinth_queue_report()` succeeds cleanly for `live_cid` (both Bob's
    //    received message and Alice's sent message flush to Spaces)!
    let report = alice.flush_labyrinth_queue_report().expect(
        "healthy active conversation must back up once orphaned pre-wipe group is marked missing",
    );
    assert_eq!(report.flushed_count, 2);
    assert!(alice
        .list_pending_labyrinth_queue(None, 100)
        .unwrap()
        .is_empty());

    // 4. Byzantine check: omitting `bob_new`'s ACTIVE unrevoked leaf in `live_cid` MUST still
    //    fail closed with actionable diagnostics naming `live_cid`.
    ds.inner
        .lock()
        .unwrap()
        .hidden_chat_device_keys
        .insert((BOB_DID.to_string(), bob_new_dev.to_string()));
    alice
        .send_message(
            live_cid,
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb03",
            "message under Byzantine DS omission",
        )
        .unwrap();
    let byzantine_err = alice
        .flush_labyrinth_queue_report()
        .expect_err("omitting active live leaf from DS must still fail closed")
        .to_string();
    assert!(
        byzantine_err.contains("kind=omitted_from_ds"),
        "{byzantine_err}"
    );
    assert!(byzantine_err.contains(BOB_DID), "{byzantine_err}");
    assert!(
        byzantine_err.contains(&format!("conversation={live_cid}")),
        "{byzantine_err}"
    );

    // 5. Self-healing: if `dead_cid` reappears in `getConversations` inventory, `alice.sync()`
    //    clears `conversation_server_missing` and resumes querying `dead_cid`.
    {
        let mut g = ds.inner.lock().unwrap();
        g.conversations
            .insert(dead_cid.to_string(), saved_dead_convo);
        g.entries.insert(dead_cid.to_string(), saved_dead_entries);
        g.get_entries_calls_by_cid.clear();
    }
    alice.sync().unwrap();
    assert!(
        ds.inner
            .lock()
            .unwrap()
            .get_entries_calls_by_cid
            .get(dead_cid)
            .copied()
            .unwrap_or(0)
            >= 1,
        "reappearing in getConversations must self-heal and resume syncing dead_cid"
    );
}

#[test]
fn kicked_member_without_atproto_kem_completes_realtime_sync_and_notifies_ui() {
    struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);
    impl PlatformChangeObserver for RecordingObserver {
        fn on_change(&self, event: PlatformChangeEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let ds = SharedMockDs::new();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let bob_observer = Arc::new(RecordingObserver(Mutex::new(Vec::new())));

    let alice = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("alice").to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: "11111111-1111-4111-8111-111111111111".to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xA1)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(ALICE_DID)),
        None,
    )
    .expect("open alice");

    let bob = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: "22222222-2222-4222-8222-222222222222".to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB2)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(BOB_DID)),
        Some(bob_observer.clone()),
    )
    .expect("open bob");

    alice.enroll_device(&scopes).expect("enroll alice");
    bob.enroll_device(&scopes).expect("enroll bob");

    // Simulate a default Bluesky-hosted PDS account (no `#atproto_kem` in DID doc) for Bob.
    *ds.strip_atproto_kem_for_did.lock().unwrap() = Some(BOB_DID.to_string());

    let cid = "88888888-8888-4888-8888-888888888888";
    alice
        .create_group(
            cid,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Removal Banner Test".to_string()),
            None,
        )
        .unwrap();
    bob.sync().unwrap();
    alice.sync().unwrap();
    bob.sync().unwrap();

    alice
        .send_message(
            cid,
            "cccccccc-cccc-4ccc-8ccc-cccccccccc01",
            "Hello before removal",
        )
        .unwrap();
    assert_eq!(bob.sync_conversation(cid).unwrap(), 1);
    assert!(bob
        .list_members(cid)
        .unwrap()
        .contains(&BOB_DID.to_string()));

    // Alice removes Bob from the group.
    alice
        .remove_group_member(MemberRole::Admin, cid, BOB_DID)
        .expect("alice removes bob");

    bob_observer.0.lock().unwrap().clear();
    ds.inner.lock().unwrap().create_space_calls = 0;

    // Deliver the live `conversationChangedEvent` DAG-CBOR frame to Bob. Even though Bob's DID
    // document lacks `#atproto_kem`, kick rescue must NOT abort entry sync or crash the stream.
    let changed_hdr: petrel_core::Value =
        petrel_core::from_json(br##"{"op":1,"t":"blue.catbird.chat.defs#eventEnvelope"}"##)
            .unwrap();
    let changed_body: petrel_core::Value = petrel_core::from_json(
        &serde_json::to_vec(&json!({
            "previousCursor": "ev-cursor-1",
            "cursor": "ev-cursor-2",
            "createdAt": "2026-12-06T21:00:00.000Z",
            "payload": {
                "$type": "blue.catbird.chat.defs#conversationChangedEvent",
                "conversationId": cid,
                "seq": 5,
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let mut changed_frame = petrel_core::to_dag_cbor(&changed_hdr).unwrap();
    changed_frame.extend_from_slice(&petrel_core::to_dag_cbor(&changed_body).unwrap());

    let applied = bob
        .apply_realtime_event_frame(&changed_frame)
        .expect("kick transition on account without #atproto_kem must not crash realtime stream");
    assert!(
        applied >= 1,
        "removal commit + policy must apply cleanly, got applied={applied}"
    );
    assert_eq!(
        ds.inner.lock().unwrap().create_space_calls,
        0,
        "kick rescue on account without #atproto_kem must make 0 createSpace calls"
    );
    assert!(
        !bob.list_members(cid)
            .unwrap()
            .contains(&BOB_DID.to_string()),
        "Bob must observe self removed from local group membership immediately"
    );
    assert!(
        bob_observer
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|ev| matches!(ev, PlatformChangeEvent::ConversationsUpdated)),
        "live removal must emit ConversationsUpdated so UI shows removal banner immediately"
    );
    assert_eq!(
        bob.rescue_conversation_on_kick(cid)
            .expect("explicit rescue_conversation_on_kick without #atproto_kem returns Ok(0)"),
        0
    );
}

#[test]
fn auto_replenishes_key_packages_when_pool_drops_below_low_water() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ds = SharedMockDs::new();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let alice_dev = "11111111-1111-4111-8111-111111111111";
    let bob_dev = "22222222-2222-4222-8222-222222222222";

    let alice = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("alice").to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: alice_dev.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xA1)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(ALICE_DID)),
        None,
    )
    .expect("open alice");

    let bob = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: bob_dev.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB2)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(BOB_DID)),
        None,
    )
    .expect("open bob");

    alice.enroll_device(&scopes).expect("enroll alice");
    bob.enroll_device(&scopes).expect("enroll bob");

    let bob_key = (BOB_DID.to_string(), bob_dev.to_string());
    // Fresh enrollment uploads 2 inline KPs + 16 replenished KPs = 18 available.
    assert_eq!(
        bob.available_key_package_count().expect("initial count"),
        18
    );
    assert_eq!(ds.inner.lock().unwrap().replenish_calls[&bob_key], 1);

    // Join 12 groups in sequence without any manual `replenish_key_packages` calls.
    // The first 10 joins draw the pool from 18 down to 8 (at low-water, no extra replenish yet).
    // The 11th join drops available to 7 (< 8), triggering automatic replenishment back to 20.
    for idx in 0..12u8 {
        let cid = format!("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa{idx:02x}");
        alice
            .create_group(
                &cid,
                DS_DID,
                vec![BOB_DID.to_string()],
                Some(format!("Group {idx}")),
                None,
            )
            .expect("alice creates group");
        bob.sync().expect("bob accepts invitation");
        alice.sync().expect("alice fulfills bob's add");
        bob.sync().expect("bob joins welcome");

        let bob_replenish_calls = ds.inner.lock().unwrap().replenish_calls[&bob_key];
        if idx < 10 {
            assert_eq!(
                bob_replenish_calls, 1,
                "pool still >= 8 after join #{idx}, should not replenish early"
            );
        } else {
            assert_eq!(
                bob_replenish_calls, 2,
                "pool dropped below 8 on join #10 (11th group) and must auto-replenish once"
            );
        }
    }

    // After 12 joins (10 + 1 triggering refill to 20 + 1 more join = 19 left):
    assert_eq!(
        bob.available_key_package_count()
            .expect("post-replenish count"),
        19
    );
    assert_eq!(
        bob.list_conversations(None, 50)
            .expect("bob conversations")
            .len(),
        12,
        "bob must cleanly join all 12 groups without running out of KeyPackages"
    );
}

#[test]
fn accept_conversation_and_leaf_recovery_self_heal_on_key_package_unavailable() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ds = SharedMockDs::new();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let alice_dev = "11111111-1111-4111-8111-111111111111";
    let bob_dev1 = "22222222-2222-4222-8222-222222222222";
    let bob_dev2 = "33333333-3333-4333-8333-333333333333";

    let alice = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("alice").to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: alice_dev.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xA1)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(ALICE_DID)),
        None,
    )
    .expect("open alice");

    let bob1 = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob1").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: bob_dev1.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB1)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(BOB_DID)),
        None,
    )
    .expect("open bob1");

    alice.enroll_device(&scopes).expect("enroll alice");
    bob1.enroll_device(&scopes).expect("enroll bob1");

    // 1. Reactive self-heal on `acceptConversation`: drain Bob's server-side KP pool to 0 even
    // though Bob's local cache thinks it still holds 18 KPs.
    let bob1_key = (BOB_DID.to_string(), bob_dev1.to_string());
    ds.inner
        .lock()
        .unwrap()
        .convo_kps
        .entry(bob1_key.clone())
        .or_default()
        .clear();

    let cid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01";
    alice
        .create_group(
            cid,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Self-Heal Group".to_string()),
            None,
        )
        .expect("alice creates group");

    bob1.sync()
        .expect("acceptConversation must replenish and retry once on KeyPackageUnavailable");
    assert_eq!(
        ds.inner.lock().unwrap().replenish_calls[&bob1_key],
        2,
        "bob1 must have replenished reactively after KeyPackageUnavailable"
    );
    assert_eq!(
        bob1.available_key_package_count().expect("bob1 count"),
        19,
        "20 replenished minus 1 reserved by the retried acceptConversation"
    );
    alice.sync().expect("alice fulfills bob1 add");
    bob1.sync().expect("bob1 joins welcome");
    assert!(bob1
        .list_members(cid)
        .expect("bob1 members")
        .contains(&BOB_DID.to_string()));

    // 2. Reactive self-heal on `requestLeafRecovery` (`ensure_own_leaf_recovery`): enroll Bob's
    // second device (active participant without a local leaf), drain its server KP pool to 0, and
    // verify `sync()` replenishes and retries `requestLeafRecovery` once cleanly.
    let bob2 = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob2").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: bob_dev2.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB2)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(BOB_DID)),
        None,
    )
    .expect("open bob2");
    let bob2_signature_key = bob2
        .enroll_device(&scopes)
        .expect("enroll bob2")
        .signature_public_key;
    // `P0 S2b`: a member admits an account's new device only with a verified `admissionProof`,
    // here the approval signed by Bob's first device.
    let bob2_approval = bob1
        .sign_sibling_leaf_approval(bob_dev2, &bob2_signature_key, 1)
        .expect("bob1 signs siblingLeafApproval for bob2");
    bob2.store_own_admission_proof(&bob2_approval)
        .expect("bob2 stores siblingLeafApproval");

    let bob2_key = (BOB_DID.to_string(), bob_dev2.to_string());
    {
        let mut g = ds.inner.lock().unwrap();
        g.convo_kps.entry(bob2_key.clone()).or_default().clear();
        g.request_leaf_recovery_calls = 0;
    }

    bob2.sync()
        .expect("ensure_own_leaf_recovery must replenish and retry once on KeyPackageUnavailable");
    {
        let g = ds.inner.lock().unwrap();
        assert_eq!(
            g.request_leaf_recovery_calls, 2,
            "first requestLeafRecovery hit KeyPackageUnavailable; single retry succeeded"
        );
        assert_eq!(
            g.replenish_calls[&bob2_key], 2,
            "bob2 must have replenished reactively once"
        );
    }
    assert_eq!(bob2.available_key_package_count().expect("bob2 count"), 19);

    alice.sync().expect("alice fulfills bob2 recovery");
    bob2.sync().expect("bob2 joins recovered group");
    alice
        .send_message(
            cid,
            "dddddddd-dddd-4ddd-8ddd-dddddddddd01",
            "Welcome bob2 after self-heal",
        )
        .expect("alice sends message");
    assert_eq!(bob2.sync_conversation(cid).expect("bob2 syncs msg"), 1);
    assert!(bob2
        .list_messages(cid, None, 20)
        .expect("bob2 messages")
        .iter()
        .any(|m| m.plaintext_json.contains("Welcome bob2 after self-heal")));
}

#[test]
fn background_key_package_replenish_failure_is_non_fatal_and_debounced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ds = SharedMockDs::new();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let bob_dev = "22222222-2222-4222-8222-222222222222";

    let bob = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: bob_dev.to_string(),
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB2)),
        catbird_mls::client::traits::in_memory_public_reads(ds.for_account(BOB_DID)),
        None,
    )
    .expect("open bob");

    bob.enroll_device(&scopes).expect("enroll bob");
    let bob_key = (BOB_DID.to_string(), bob_dev.to_string());

    // Simulate an upgraded device that enrolled before local KP tracking existed and has only 2
    // KPs left on the server, while `replenishKeyPackages` suffers a transient 503 outage.
    bob.db()
        .write_tx(|tx| tx.delete_account_meta("key_package_known_available_count"))
        .unwrap();
    {
        let mut g = ds.inner.lock().unwrap();
        g.convo_kps.entry(bob_key.clone()).or_default().truncate(2);
        g.fail_next_replenish = true;
    }

    assert_eq!(
        bob.sync()
            .expect("transient background KP replenish failure must be non-fatal to sync()"),
        0
    );
    assert_eq!(
        ds.inner.lock().unwrap().replenish_calls[&bob_key],
        2,
        "first sync attempted background replenish once after detecting 2 available KPs"
    );

    // Immediate back-to-back sync within the failure cooldown must be debounced (0 extra calls).
    assert_eq!(bob.sync().expect("debounced sync succeeds"), 0);
    assert_eq!(
        ds.inner.lock().unwrap().replenish_calls[&bob_key],
        2,
        "subsequent sync within failure cooldown must not spam replenishKeyPackages"
    );
}

#[cfg(feature = "labyrinth")]
#[test]
fn p2_6_live_sync_control_markers_eliminate_false_gaps_and_surface_censorship() {
    let (_tmp, ds, alice, bob, cid) = setup_two_party_room();
    let space_uri = alice
        .db()
        .read_tx(|tx| tx.get_conversation(cid))
        .expect("get convo")
        .expect("convo exists")
        .space_uri
        .expect("space_uri set");

    let batch_collection = "blue.catbird.partridge.batch";

    // 1. Send message 1 BEFORE a real OpenMLS Commit epoch bump, then flush.
    let m1_id = "99999999-9999-4999-8999-999999999901";
    alice
        .send_message(cid, m1_id, "before real MLS commit")
        .expect("alice send m1");
    assert_eq!(bob.sync_conversation(cid).expect("bob sync m1"), 1);
    assert_eq!(alice.flush_labyrinth_queue().expect("alice flush m1"), 1);
    bob.flush_labyrinth_queue().expect("bob flush m1");

    // 2. Real OpenMLS epoch-bumping Commit (`self_update`) — consumes a shared `seq`!
    alice.self_update(cid).expect("alice self_update commit");
    assert_eq!(bob.sync_conversation(cid).expect("bob sync commit"), 1);
    // Flush control markers from both Alice (creator of commit) and Bob (sync peer)
    // to prove both paths enqueue & flush verified control markers and dedupe cleanly.
    alice
        .flush_labyrinth_queue()
        .expect("alice flush commit control marker");
    bob.flush_labyrinth_queue()
        .expect("bob flush commit control marker");

    // Record existing Space senderBatch rkeys before m2 so we can identify m2's exact batch(es).
    let alice_rkeys_before_m2: std::collections::BTreeSet<String> = ds
        .archive_auth
        .space_record_rkeys(&space_uri, ALICE_DID, batch_collection)
        .into_iter()
        .collect();
    let bob_rkeys_before_m2: std::collections::BTreeSet<String> = ds
        .archive_auth
        .space_record_rkeys(&space_uri, BOB_DID, batch_collection)
        .into_iter()
        .collect();

    // 3. Send message 2 RIGHT AFTER the Commit (adjacent to the epoch boundary) and flush.
    let m2_id = "99999999-9999-4999-8999-999999999902";
    alice
        .send_message(cid, m2_id, "adjacent to epoch boundary")
        .expect("alice send m2");
    let m2_seq = alice
        .list_messages(cid, None, 20)
        .expect("list messages")
        .into_iter()
        .find(|m| m.message_id == m2_id)
        .expect("m2 persisted")
        .seq as u64;
    assert_eq!(bob.sync_conversation(cid).expect("bob sync m2"), 1);
    assert_eq!(alice.flush_labyrinth_queue().expect("alice flush m2"), 1);
    bob.flush_labyrinth_queue().expect("bob flush m2");

    let m2_alice_rkeys: Vec<String> = ds
        .archive_auth
        .space_record_rkeys(&space_uri, ALICE_DID, batch_collection)
        .into_iter()
        .filter(|k| !alice_rkeys_before_m2.contains(k))
        .collect();
    let m2_bob_rkeys: Vec<String> = ds
        .archive_auth
        .space_record_rkeys(&space_uri, BOB_DID, batch_collection)
        .into_iter()
        .filter(|k| !bob_rkeys_before_m2.contains(k))
        .collect();
    assert!(
        !m2_alice_rkeys.is_empty(),
        "m2 must have produced at least one senderBatch record"
    );

    // 4. Send message 3 so m2 sits strictly between the Commit marker and m3.
    let m3_id = "99999999-9999-4999-8999-999999999903";
    alice
        .send_message(cid, m3_id, "after m2")
        .expect("alice send m3");
    assert_eq!(bob.sync_conversation(cid).expect("bob sync m3"), 1);
    assert_eq!(alice.flush_labyrinth_queue().expect("alice flush m3"), 1);
    bob.flush_labyrinth_queue().expect("bob flush m3");

    // Clean check: real epoch-bumping Commit MUST NOT cause any false-positive gap, and
    // encrypted control-seq markers MUST NEVER leak into displayable `messages`.
    let clean_alice = alice
        .load_labyrinth_history_page(cid)
        .expect("alice load clean history page");
    assert_eq!(clean_alice.undecryptable, 0);
    assert_eq!(
        clean_alice.messages.len(),
        3,
        "only the 3 application messages should appear; control markers must stay hidden"
    );
    assert!(
        clean_alice.missing_receipt_seqs.is_empty(),
        "verified Commit control-seq marker must eliminate false-positive receipt gap; got {:?}",
        clean_alice.missing_receipt_seqs
    );

    let clean_bob = bob
        .load_labyrinth_history_page(cid)
        .expect("bob load clean history page");
    assert_eq!(clean_bob.undecryptable, 0);
    assert_eq!(clean_bob.messages.len(), 3);
    assert!(
        clean_bob.missing_receipt_seqs.is_empty(),
        "bob restore must also see zero false-positive gaps; got {:?}",
        clean_bob.missing_receipt_seqs
    );

    // 5. Simulate a hostile Space host censoring m2 right next to the Commit epoch boundary!
    for (repo, rkeys) in [(ALICE_DID, &m2_alice_rkeys), (BOB_DID, &m2_bob_rkeys)] {
        if rkeys.is_empty() {
            continue;
        }
        let writes: Vec<Value> = rkeys
            .iter()
            .map(|rkey| {
                json!({
                    "$type": "com.atproto.space.applyWrites#delete",
                    "collection": batch_collection,
                    "rkey": rkey,
                })
            })
            .collect();
        let resp = ds
            .archive_auth
            .replay_apply(
                repo,
                &json!({
                    "space": space_uri,
                    "repo": repo,
                    "writes": writes,
                }),
            )
            .expect("hostile space delete");
        assert_eq!(resp.status, 200);
    }

    let censored_alice = alice
        .load_labyrinth_history_page(cid)
        .expect("alice load censored history page");
    assert_eq!(censored_alice.undecryptable, 0);
    assert_eq!(censored_alice.messages.len(), 2);
    assert_eq!(
        censored_alice.missing_receipt_seqs,
        vec![m2_seq],
        "hostile omission of m2 adjacent to Commit must surface exact missing seq"
    );

    let censored_bob = bob
        .load_labyrinth_history_page(cid)
        .expect("bob load censored history page");
    assert_eq!(censored_bob.undecryptable, 0);
    assert_eq!(censored_bob.messages.len(), 2);
    assert_eq!(censored_bob.missing_receipt_seqs, vec![m2_seq]);
}
