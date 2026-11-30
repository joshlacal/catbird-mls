//! Deterministic release-mode benchmark harness for `catbird-mls` (`ctl` task #112).
//!
//! Measures:
//! (a) Single message encrypt + persist latency (`CatbirdMlsClient::send_message` & OpenMLS+SQLCipher)
//! (b) Single message decrypt + verify + persist latency (`CatbirdMlsClient::sync` & OpenMLS+SQLCipher)
//! (c) Burst of 50 sequential messages encrypt + decrypt + persist (`send_message` x50 + `sync` 50)
//! (d) `MlsGroup::load` latency, `list_messages`/`list_members` latency, and exact `openmls_kv` ops/msg

#![cfg(not(target_arch = "wasm32"))]

#[allow(dead_code)]
#[path = "../tests/fixtures/direct_request_i13.rs"]
mod direct_request_i13;
#[allow(dead_code)]
#[path = "../tests/support/native_archive_auth.rs"]
mod native_archive_auth;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::canonical_transport::derive_key_id;
use catbird_mls::chat_v2::transcript::direct_request as dr_transcript;
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::client::chat_wire;
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, PlatformHttpHeader, PlatformHttpRequest,
    PlatformHttpResponse, PlatformKeyStore, PlatformTransport, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::storage::{
    KvBackend, MlsAccountDb, OpenMlsKvError, OpenMlsKvProvider, OpenMlsKvStorage, OpenMode,
    RusqliteKvBackend,
};
use catbird_mls::MLSError;
use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
use native_archive_auth::NativeArchiveAuthFixture;
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use p256::ecdsa::SigningKey as P256SigningKey;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};

const DS_DID: &str = "did:web:ds.catbird.blue";
const DS_URL: &str = "https://ds.catbird.blue";
const PDS_URL: &str = "https://pds.catbird.blue";
const ALICE_DID: &str = "did:plc:aliceperfbenchaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobperfbenchbbbbbbbbbbbb";
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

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

struct PerfDsState {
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
    labyrinth_epochs: BTreeMap<String, Vec<Value>>,
    device_keys: BTreeMap<(String, String), [u8; 32]>,
    dr_revisions: BTreeMap<(String, String), i64>,
    creates: BTreeMap<String, (Vec<u8>, Value)>,
    send_order: BTreeMap<(String, String, String), (u64, u64, u64)>,
    last_sequenced_event: Option<(String, u64, Value, Value)>,
    get_conversation_state_calls: usize,
    acknowledge_entries_calls: usize,
}

struct SharedPerfDs {
    inner: Mutex<PerfDsState>,
    archive_auth: NativeArchiveAuthFixture,
    http_calls: AtomicUsize,
    transport_http_calls: AtomicUsize,
    space_cred_calls: AtomicUsize,
}

impl SharedPerfDs {
    fn new() -> Arc<Self> {
        let mut rng = ChaCha20Rng::from_seed([0x37; 32]);
        let mut sk_bytes = [0u8; 32];
        rng.fill_bytes(&mut sk_bytes);
        sk_bytes[0] |= 1;
        let receipt_sk = P256SigningKey::from_slice(&sk_bytes).expect("valid P256 key");
        Arc::new(Self {
            inner: Mutex::new(PerfDsState {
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
                labyrinth_epochs: BTreeMap::new(),
                device_keys: BTreeMap::new(),
                dr_revisions: BTreeMap::new(),
                creates: BTreeMap::new(),
                send_order: BTreeMap::new(),
                last_sequenced_event: None,
                get_conversation_state_calls: 0,
                acknowledge_entries_calls: 0,
            }),
            archive_auth: NativeArchiveAuthFixture::new(
                ALICE_DID,
                Arc::new(|| chrono::Utc::now().timestamp_millis()),
            ),
            http_calls: AtomicUsize::new(0),
            transport_http_calls: AtomicUsize::new(0),
            space_cred_calls: AtomicUsize::new(0),
        })
    }

    fn take_http_calls(&self) -> usize {
        self.http_calls.swap(0, Ordering::Relaxed)
    }

    fn take_transport_http_calls(&self) -> (usize, usize) {
        (
            self.transport_http_calls.swap(0, Ordering::Relaxed),
            self.space_cred_calls.swap(0, Ordering::Relaxed),
        )
    }

    fn for_account(self: &Arc<Self>, account_did: &str) -> Arc<dyn PlatformTransport> {
        Arc::new(AccountTransport {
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
        self.http_calls.fetch_add(1, Ordering::Relaxed);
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

        if url.contains("/xrpc/com.atproto.repo.deleteRecord") {
            let repo = body_json["repo"].as_str().unwrap_or_default().to_string();
            let coll = body_json["collection"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let rkey = body_json["rkey"].as_str().unwrap_or_default().to_string();
            g.pds_records.remove(&(repo, coll, rkey));
            return ok_json(json!({}));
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

        if url.contains("/xrpc/blue.catbird.labyrinth.publishEpochHead") {
            let chain = g.labyrinth_epochs.entry(account.to_owned()).or_default();
            chain.push(body_json["epoch"].clone());
            return ok_json(json!({}));
        }

        if url.contains("/xrpc/blue.catbird.labyrinth.getEpochHead") {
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

        if url.contains("/xrpc/blue.catbird.labyrinth.getMailboxKeysRecord") {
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

        if url.contains("/xrpc/blue.catbird.labyrinth.getChatDeviceKeys") {
            let did = q.get("did").cloned().unwrap_or_default();
            let items: Vec<Value> = g
                .device_keys
                .iter()
                .filter(|((owner, _), _)| *owner == did)
                .map(|(_, key)| {
                    json!({
                        "keyId": derive_key_id(key),
                        "signingPublicKey": { "$bytes": STANDARD.encode(key) },
                    })
                })
                .collect();
            return ok_json(json!({ "items": items }));
        }

        if url.contains("/xrpc/blue.catbird.labyrinth.getMemberDevices") {
            let did = q.get("did").cloned().unwrap_or_default();
            let items: Vec<Value> = g
                .device_keys
                .iter()
                .filter(|((owner, _), _)| *owner == did)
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
            let kps = b["keyPackages"].as_array().cloned().unwrap_or_default();
            let n = kps.len();
            g.convo_kps.entry((did, dev)).or_default().extend(kps);
            return ok_json(json!({ "acceptedCount": n }));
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
            let kp = g
                .convo_kps
                .get_mut(&(invitee_did.clone(), invitee_dev.clone()))
                .and_then(Vec::pop)
                .expect("invitee KP");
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
                    "cipherSuite": "MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519",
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
            return sequence_send(&mut g, &body_json);
        }

        if url.contains("/xrpc/blue.catbird.chat.getConversations") {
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
                "inventorySessionId": "perf-session",
                "hasMore": false,
                "nextPageCursor": null,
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
            return ok_json(json!({
                "state": state,
                "pendingLeafRecoveryRequests": requests,
                "pendingResetRequests": [],
                "pendingLeaveRequests": [],
                "accountDeletions": [],
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getLeafRecoveryInbox") {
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
                "snapshotEventCursor": "perf-cursor",
                "snapshotExpiresAt": "2099-01-01T00:00:00.000Z",
                "hasMore": false,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getEntries") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let after: i64 = q.get("afterSeq").and_then(|s| s.parse().ok()).unwrap_or(0);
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
            if q.get("includeState").map(String::as_str) == Some("true") {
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
                    out["conversationState"] = json!({
                        "state": state,
                        "pendingLeafRecoveryRequests": requests,
                        "pendingResetRequests": [],
                        "pendingLeaveRequests": [],
                        "accountDeletions": [],
                    });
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

struct AccountTransport {
    ds: Arc<SharedPerfDs>,
    account_did: String,
}

impl PlatformTransport for AccountTransport {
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

fn control_sequencer_receipt(g: &PerfDsState, entry: &Value, coordinate: &Value) -> Value {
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

fn sequence_send(g: &mut PerfDsState, body_json: &Value) -> Result<PlatformHttpResponse, MLSError> {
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
    let send_counter = b["sendCounter"].as_u64().expect("sendCounter");
    g.send_order.insert(
        (cid.clone(), actor_did.clone(), actor_dev.clone()),
        (gen, epoch, send_counter),
    );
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
    g.last_sequenced_event = Some((cid.clone(), seq, entry.clone(), rcpt_json.clone()));
    g.entries
        .entry(cid.clone())
        .or_default()
        .push(entry.clone());
    let mut resp = json!({ "entry": entry, "sequencerReceipt": rcpt_json });
    if let Some(ack) = body_json.get("acknowledge").filter(|v| v.is_object()) {
        if let Some(wm) = ack["upToSeq"].as_i64().filter(|s| *s >= 1) {
            g.acked_watermarks.insert((cid, actor_dev), wm);
            resp["acknowledgedSeq"] = json!(wm);
            resp["prunedCount"] = json!(0);
        }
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

// ---------------------------------------------------------------------------
// Counting KvBackend for exact OpenMLS storage ops per message
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy, Debug)]
struct KvOpCounts {
    gets: usize,
    puts: usize,
    deletes: usize,
    lists: usize,
}

struct CountingKv<'a> {
    inner: RusqliteKvBackend<'a>,
    gets: &'a AtomicUsize,
    puts: &'a AtomicUsize,
    deletes: &'a AtomicUsize,
    lists: &'a AtomicUsize,
}

impl KvBackend for CountingKv<'_> {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, OpenMlsKvError> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.inner.kv_get(version, scope, key)
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), OpenMlsKvError> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.inner.kv_put(version, scope, key, value)
    }

    fn kv_delete(&self, version: u16, scope: &str, key: &[u8]) -> Result<(), OpenMlsKvError> {
        self.deletes.fetch_add(1, Ordering::Relaxed);
        self.inner.kv_delete(version, scope, key)
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, OpenMlsKvError> {
        self.lists.fetch_add(1, Ordering::Relaxed);
        self.inner.kv_list_keys_in_scope(version, scope)
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, OpenMlsKvError> {
        self.lists.fetch_add(1, Ordering::Relaxed);
        self.inner.kv_list_entries_in_scope(version, scope)
    }

    fn kv_count_all(&self) -> Result<usize, OpenMlsKvError> {
        self.inner.kv_count_all()
    }
}

fn summarize(label: &str, samples: &mut [Duration]) -> (f64, f64, f64) {
    samples.sort_unstable();
    let n = samples.len();
    let p50_us = samples[n / 2].as_secs_f64() * 1_000_000.0;
    let p95_idx = ((n as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let p95_us = samples[p95_idx].as_secs_f64() * 1_000_000.0;
    let mean_us = samples.iter().map(Duration::as_secs_f64).sum::<f64>() * 1_000_000.0 / (n as f64);
    println!(
        "{label:<46} | n={n:>3} | p50={:>9.1} µs ({:>6.2} ms) | p95={:>9.1} µs ({:>6.2} ms) | mean={:>9.1} µs",
        p50_us,
        p50_us / 1000.0,
        p95_us,
        p95_us / 1000.0,
        mean_us
    );
    (p50_us, p95_us, mean_us)
}

fn bench_openmls_storage_and_group_ops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let alice_db =
        MlsAccountDb::open_native(dir.path().join("alice_raw.db"), &[0x11; 32], OpenMode::App)
            .expect("open alice_raw.db");
    let bob_db =
        MlsAccountDb::open_native(dir.path().join("bob_raw.db"), &[0x22; 32], OpenMode::App)
            .expect("open bob_raw.db");

    let alice_signer = SignatureKeyPair::new(SignatureScheme::from(CIPHERSUITE)).unwrap();
    let bob_signer = SignatureKeyPair::new(SignatureScheme::from(CIPHERSUITE)).unwrap();

    let bob_kp = bob_db
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            bob_signer.store(provider.storage()).unwrap();
            let cred = CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:bob#dev-1".to_vec()).into(),
                signature_key: bob_signer.public().into(),
            };
            let kp = KeyPackage::builder()
                .leaf_node_capabilities(
                    Capabilities::builder()
                        .ciphersuites(vec![CIPHERSUITE])
                        .build(),
                )
                .build(CIPHERSUITE, &provider, &bob_signer, cred)
                .unwrap();
            Ok(kp.key_package().clone())
        })
        .unwrap();

    let (group_id_bytes, welcome_bytes) = alice_db
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            alice_signer.store(provider.storage()).unwrap();
            let cred = CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:alice#dev-1".to_vec()).into(),
                signature_key: alice_signer.public().into(),
            };
            let cfg = MlsGroupCreateConfig::builder()
                .ciphersuite(CIPHERSUITE)
                .use_ratchet_tree_extension(true)
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(5)
                .build();
            let mut group = MlsGroup::new(&provider, &alice_signer, &cfg, cred).unwrap();
            let (_commit, welcome_out, _gi) = group
                .add_members(&provider, &alice_signer, &[bob_kp])
                .unwrap();
            group.merge_pending_commit(&provider).unwrap();
            let welcome_bytes = welcome_out.tls_serialize_detached().unwrap();
            Ok((group.group_id().as_slice().to_vec(), welcome_bytes))
        })
        .unwrap();

    bob_db
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            let join_cfg = MlsGroupJoinConfig::builder()
                .use_ratchet_tree_extension(true)
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(5)
                .build();
            let MlsMessageBodyIn::Welcome(welcome) =
                MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
                    .unwrap()
                    .extract()
            else {
                panic!("expected welcome");
            };
            let staged =
                StagedWelcome::new_from_welcome(&provider, &join_cfg, welcome, None).unwrap();
            let _group = staged.into_group(&provider).unwrap();
            Ok(())
        })
        .unwrap();

    let gid = GroupId::from_slice(&group_id_bytes);

    // Measure (d) exact OpenMLS KV ops per cold load, cold encrypt, warm encrypt, cold decrypt, warm decrypt
    let gets = AtomicUsize::new(0);
    let puts = AtomicUsize::new(0);
    let deletes = AtomicUsize::new(0);
    let lists = AtomicUsize::new(0);
    let reset_counts = || KvOpCounts {
        gets: gets.swap(0, Ordering::Relaxed),
        puts: puts.swap(0, Ordering::Relaxed),
        deletes: deletes.swap(0, Ordering::Relaxed),
        lists: lists.swap(0, Ordering::Relaxed),
    };

    let (load_counts, cold_enc_counts, warm_enc_counts, sample_ct) = alice_db
        .write_tx(|tx| {
            let _ = reset_counts();
            let backend = CountingKv {
                inner: RusqliteKvBackend(tx.conn()),
                gets: &gets,
                puts: &puts,
                deletes: &deletes,
                lists: &lists,
            };
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(backend)).unwrap();
            let _loaded = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
            let load_c = reset_counts();

            // Cold load + create_message
            let mut cold_group = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
            let _ = cold_group
                .create_message(&provider, &alice_signer, b"cold plaintext")
                .unwrap();
            let cold_c = reset_counts();

            // Warm cached group create_message (reload after cold_group mutated DB)
            let mut group = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
            let _ = reset_counts();
            let msg = group
                .create_message(&provider, &alice_signer, b"warm plaintext")
                .unwrap();
            let warm_c = reset_counts();
            let ct = msg.tls_serialize_detached().unwrap();
            Ok((load_c, cold_c, warm_c, ct))
        })
        .unwrap();

    // Create a second ciphertext for warm decrypt test
    let sample_ct_2 = alice_db
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            let mut group = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
            Ok(group
                .create_message(&provider, &alice_signer, b"warm plaintext 2")
                .unwrap()
                .tls_serialize_detached()
                .unwrap())
        })
        .unwrap();

    let (cold_dec_counts, warm_dec_counts) = bob_db
        .write_tx(|tx| {
            let _ = reset_counts();
            let backend = CountingKv {
                inner: RusqliteKvBackend(tx.conn()),
                gets: &gets,
                puts: &puts,
                deletes: &deletes,
                lists: &lists,
            };
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(backend)).unwrap();
            let mut cold_group = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
            let proto1 = MlsMessageIn::tls_deserialize_exact(&sample_ct)
                .unwrap()
                .try_into_protocol_message()
                .unwrap();
            let _ = cold_group.process_message(&provider, proto1).unwrap();
            let cold_c = reset_counts();

            let proto2 = MlsMessageIn::tls_deserialize_exact(&sample_ct_2)
                .unwrap()
                .try_into_protocol_message()
                .unwrap();
            let _ = cold_group.process_message(&provider, proto2).unwrap();
            let warm_c = reset_counts();
            Ok((cold_c, warm_c))
        })
        .unwrap();

    println!("--- OpenMLS Storage Ops per Operation (SQLCipher X-Wing PQ) ---");
    println!(
        "MlsGroup::load only                : gets={} puts={} deletes={} lists={}",
        load_counts.gets, load_counts.puts, load_counts.deletes, load_counts.lists
    );
    println!(
        "Uncached load + create_message     : gets={} puts={} deletes={} lists={}",
        cold_enc_counts.gets, cold_enc_counts.puts, cold_enc_counts.deletes, cold_enc_counts.lists
    );
    println!(
        "Cached MlsGroup::create_message    : gets={} puts={} deletes={} lists={}",
        warm_enc_counts.gets, warm_enc_counts.puts, warm_enc_counts.deletes, warm_enc_counts.lists
    );
    println!(
        "Uncached load + process_message    : gets={} puts={} deletes={} lists={}",
        cold_dec_counts.gets, cold_dec_counts.puts, cold_dec_counts.deletes, cold_dec_counts.lists
    );
    println!(
        "Cached MlsGroup::process_message   : gets={} puts={} deletes={} lists={}",
        warm_dec_counts.gets, warm_dec_counts.puts, warm_dec_counts.deletes, warm_dec_counts.lists
    );

    // Measure MlsGroup::load latency inside read_tx (disk-backed SQLCipher)
    let mut load_samples = Vec::with_capacity(50);
    for _ in 0..5 {
        alice_db
            .read_tx(|rx| {
                let provider =
                    OpenMlsKvProvider::new(OpenMlsKvStorage::new(RusqliteKvBackend(rx.conn())))
                        .unwrap();
                let _ = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
                Ok(())
            })
            .unwrap();
    }
    for _ in 0..50 {
        let t0 = Instant::now();
        alice_db
            .read_tx(|rx| {
                let provider =
                    OpenMlsKvProvider::new(OpenMlsKvStorage::new(RusqliteKvBackend(rx.conn())))
                        .unwrap();
                let _ = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
                Ok(())
            })
            .unwrap();
        load_samples.push(t0.elapsed());
    }
    summarize("raw_openmls_group_load_sqlcipher", &mut load_samples);
}

fn bench_live_client_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ds = SharedPerfDs::new();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    let alice_dev = "11111111-1111-4111-8111-111111111111".to_string();
    let bob_dev = "22222222-2222-4222-8222-222222222222".to_string();

    let alice = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("alice").to_string_lossy().into_owned(),
            account_did: ALICE_DID.to_string(),
            device_id: alice_dev,
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xA1)),
        ds.for_account(ALICE_DID),
        None,
    )
    .expect("open alice");

    let bob = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("bob").to_string_lossy().into_owned(),
            account_did: BOB_DID.to_string(),
            device_id: bob_dev,
            home_ds_did: DS_DID.to_string(),
            home_ds_endpoint: DS_URL.to_string(),
            pds_endpoint: PDS_URL.to_string(),
        },
        Arc::new(MemKeyStore::new(0xB2)),
        ds.for_account(BOB_DID),
        None,
    )
    .expect("open bob");

    alice.enroll_device(&scopes).expect("enroll alice");
    bob.enroll_device(&scopes).expect("enroll bob");
    alice
        .prepare_labyrinth_archive()
        .expect("prepare alice archive");
    bob.prepare_labyrinth_archive()
        .expect("prepare bob archive");

    let cid = "33333333-3333-4333-8333-333333333333";
    alice
        .create_group(
            cid,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Perf Bench Group".to_string()),
            None,
        )
        .expect("alice create group");
    bob.sync().expect("bob accepts invite");
    alice.sync().expect("alice adds bob");
    bob.sync().expect("bob joins group");

    // Deterministic UUIDv4 generator so runs are 100% repeatable
    let mut next_id_counter: u128 = 1;
    let mut det_uuid = move || -> String {
        let n = next_id_counter;
        next_id_counter += 1;
        let mut bytes = n.to_be_bytes();
        bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
        bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant RFC4122
        uuid::Uuid::from_bytes(bytes).hyphenated().to_string()
    };

    // Warmup 5 messages end-to-end
    for i in 0..5 {
        let mid = det_uuid();
        alice
            .send_message(cid, &mid, &format!("warmup message {i}"))
            .expect("warmup send");
        bob.sync().expect("warmup sync");
    }
    let _ = ds.take_http_calls();

    // (a) Single message encrypt+persist & (b) Single message decrypt+verify+persist (N=30)
    let single_iters = 30;
    let mut single_enc_samples = Vec::with_capacity(single_iters);
    let mut single_dec_samples = Vec::with_capacity(single_iters);
    let mut enc_http_total = 0usize;
    let mut dec_http_total = 0usize;

    for i in 0..single_iters {
        let mid = det_uuid();
        let payload = format!("single latency probe #{i} with realistic chat text payload");

        let _ = ds.take_http_calls();
        let t_enc = Instant::now();
        alice
            .send_message(cid, &mid, &payload)
            .expect("send_message");
        single_enc_samples.push(t_enc.elapsed());
        enc_http_total += ds.take_http_calls();

        let t_dec = Instant::now();
        let applied = bob.sync().expect("bob.sync single");
        single_dec_samples.push(t_dec.elapsed());
        dec_http_total += ds.take_http_calls();
        assert_eq!(applied, 1);
    }

    // (c) Burst of 50 sequential messages: encrypt+persist & batch decrypt+persist (M=7 rounds)
    let burst_rounds = 7;
    let burst_size = 50usize;
    let mut burst_enc_samples = Vec::with_capacity(burst_rounds);
    let mut burst_dec_samples = Vec::with_capacity(burst_rounds);
    let mut burst_total_samples = Vec::with_capacity(burst_rounds);

    for r in 0..burst_rounds {
        let mids: Vec<(String, String)> = (0..burst_size)
            .map(|k| {
                (
                    det_uuid(),
                    format!("burst round {r} msg {k} — testing sequential MLS ratchet throughput"),
                )
            })
            .collect();

        let t_enc = Instant::now();
        for (mid, text) in &mids {
            alice.send_message(cid, mid, text).expect("burst send");
        }
        let d_enc = t_enc.elapsed();

        let t_dec = Instant::now();
        let applied = bob.sync().expect("burst sync");
        let d_dec = t_dec.elapsed();
        assert_eq!(applied as usize, burst_size);

        burst_enc_samples.push(d_enc);
        burst_dec_samples.push(d_dec);
        burst_total_samples.push(d_enc + d_dec);
    }

    // (d) Read-path & UI query hot paths: list_messages(50), list_members, redundant acknowledge_entries_up_to
    let mut list_msgs_samples = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let rows = bob.list_messages(cid, None, 50).expect("list_messages");
        list_msgs_samples.push(t0.elapsed());
        assert_eq!(rows.len(), 50);
    }

    let mut list_members_samples = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let members = bob.list_members(cid).expect("list_members");
        list_members_samples.push(t0.elapsed());
        assert_eq!(members.len(), 2);
    }

    let latest_seq = bob.list_messages(cid, None, 1).unwrap()[0].seq;
    // First ack advances watermark; subsequent 50 calls measure steady-state idempotent ack cost
    bob.acknowledge_entries_up_to(cid, latest_seq).unwrap();
    let mut noop_ack_samples = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        bob.acknowledge_entries_up_to(cid, latest_seq).unwrap();
        noop_ack_samples.push(t0.elapsed());
    }

    println!("\n--- CatbirdMlsClient Live End-to-End Benchmarks (SQLCipher App Mode) ---");
    summarize("single_send_message_e2e", &mut single_enc_samples);
    println!(
        "  -> avg HTTP roundtrips per send_message: {:.2}",
        enc_http_total as f64 / single_iters as f64
    );
    summarize("single_sync_decrypt_e2e", &mut single_dec_samples);
    println!(
        "  -> avg HTTP roundtrips per single sync : {:.2}",
        dec_http_total as f64 / single_iters as f64
    );
    let (b_enc_p50, _, _) = summarize("burst_50_send_encrypt_persist", &mut burst_enc_samples);
    println!(
        "  -> burst_50 encrypt per-msg p50        : {:.1} µs/msg",
        b_enc_p50 / (burst_size as f64)
    );
    let (b_dec_p50, _, _) = summarize("burst_50_sync_decrypt_persist", &mut burst_dec_samples);
    println!(
        "  -> burst_50 decrypt per-msg p50        : {:.1} µs/msg",
        b_dec_p50 / (burst_size as f64)
    );
    let (b_tot_p50, _, _) = summarize(
        "burst_50_total_encrypt_decrypt_persist",
        &mut burst_total_samples,
    );
    println!(
        "  -> burst_50 combined per-msg p50       : {:.1} µs/msg",
        b_tot_p50 / (burst_size as f64)
    );
    summarize("query_list_messages_limit_50", &mut list_msgs_samples);
    summarize("query_list_members", &mut list_members_samples);
    summarize("acknowledge_entries_idempotent_noop", &mut noop_ack_samples);

    // (e) ATProto Spaces Labyrinth archive flush, read-state advance, and history verification (Cold vs Warm)
    let _ = alice
        .flush_labyrinth_queue()
        .expect("initial alice archive bootstrap + flush");
    let _ = bob
        .flush_labyrinth_queue()
        .expect("initial bob archive bootstrap + flush");
    let _ = ds.take_transport_http_calls();

    let spaces_iters = 15usize;
    let mut flush_cold_samples = Vec::with_capacity(spaces_iters);
    let (mut flush_cold_http, mut flush_cold_cred) = (0usize, 0usize);
    let mut flush_samples = Vec::with_capacity(spaces_iters);
    let mut flush_http_total = 0usize;
    let mut flush_cred_total = 0usize;
    for i in 0..spaces_iters {
        // Cold step (cleared cache)
        let mid_c = det_uuid();
        alice
            .send_message(cid, &mid_c, &format!("spaces cold archive bench #{i}"))
            .expect("send before cold spaces flush");
        bob.sync().expect("bob sync before cold spaces flush");
        alice.clear_space_auth_cache();
        let _ = ds.take_transport_http_calls();
        let t0 = Instant::now();
        let flushed = alice
            .flush_labyrinth_queue()
            .expect("alice cold spaces flush");
        flush_cold_samples.push(t0.elapsed());
        let (h, c) = ds.take_transport_http_calls();
        flush_cold_http += h;
        flush_cold_cred += c;
        assert_eq!(flushed, 1);

        // Warm step immediately at matching repo scale (cache populated by prior step)
        let mid_w = det_uuid();
        alice
            .send_message(cid, &mid_w, &format!("spaces warm archive bench #{i}"))
            .expect("send before warm spaces flush");
        bob.sync().expect("bob sync before warm spaces flush");
        let _ = ds.take_transport_http_calls();
        let t1 = Instant::now();
        let flushed_w = alice
            .flush_labyrinth_queue()
            .expect("alice warm spaces flush");
        flush_samples.push(t1.elapsed());
        let (hw, cw) = ds.take_transport_http_calls();
        flush_http_total += hw;
        flush_cred_total += cw;
        assert_eq!(flushed_w, 1);
    }

    let mut read_state_cold_samples = Vec::with_capacity(spaces_iters);
    let (mut read_state_cold_http, mut read_state_cold_cred) = (0usize, 0usize);
    let mut read_state_samples = Vec::with_capacity(spaces_iters);
    let mut read_state_http_total = 0usize;
    let mut read_state_cred_total = 0usize;
    let base_read_seq = bob.list_messages(cid, None, 1).unwrap()[0].seq.max(1) as u64;
    for i in 0..spaces_iters {
        alice.clear_space_auth_cache();
        let _ = ds.take_transport_http_calls();
        let t0 = Instant::now();
        let _ = alice
            .advance_read_state(cid, base_read_seq + (i as u64) * 2 + 1)
            .expect("cold advance_read_state");
        read_state_cold_samples.push(t0.elapsed());
        let (h, c) = ds.take_transport_http_calls();
        read_state_cold_http += h;
        read_state_cold_cred += c;

        let _ = ds.take_transport_http_calls();
        let t1 = Instant::now();
        let _ = alice
            .advance_read_state(cid, base_read_seq + (i as u64) * 2 + 2)
            .expect("warm advance_read_state");
        read_state_samples.push(t1.elapsed());
        let (hw, cw) = ds.take_transport_http_calls();
        read_state_http_total += hw;
        read_state_cred_total += cw;
    }

    let mut reindex_cold_samples = Vec::with_capacity(spaces_iters);
    let (mut reindex_cold_http, mut reindex_cold_cred) = (0usize, 0usize);
    let mut reindex_samples = Vec::with_capacity(spaces_iters);
    let mut reindex_http_total = 0usize;
    let mut reindex_cred_total = 0usize;
    for _ in 0..spaces_iters {
        bob.clear_space_auth_cache();
        let _ = ds.take_transport_http_calls();
        let t0 = Instant::now();
        let _ = bob
            .verify_and_reindex_history(cid)
            .expect("cold verify_and_reindex_history");
        reindex_cold_samples.push(t0.elapsed());
        let (h, c) = ds.take_transport_http_calls();
        reindex_cold_http += h;
        reindex_cold_cred += c;

        let _ = ds.take_transport_http_calls();
        let t1 = Instant::now();
        let _ = bob
            .verify_and_reindex_history(cid)
            .expect("warm verify_and_reindex_history");
        reindex_samples.push(t1.elapsed());
        let (hw, cw) = ds.take_transport_http_calls();
        reindex_http_total += hw;
        reindex_cred_total += cw;
    }

    // (f) Wire-Protocol Upgrades (WP-1 0-RTT live push, WP-2 1-RTT sync_conversation, WP-3 piggybacked ack)
    let _ = bob
        .flush_labyrinth_queue()
        .expect("bob flush witness queue");
    let wp_iters = 25usize;
    let mut wp1_samples = Vec::with_capacity(wp_iters);
    let mut wp1_http_total = 0usize;
    // Prime Bob's 60s PDS device-key cache once (as any active room session already has)
    {
        let mid = det_uuid();
        alice
            .send_message(cid, &mid, "wp1 prime pds cache")
            .expect("wp1 prime send");
        bob.sync_conversation(cid)
            .expect("wp1 prime sync_conversation");
    }
    for i in 0..wp_iters {
        let mid = det_uuid();
        alice
            .send_message(cid, &mid, &format!("wp1 0-RTT live push #{i}"))
            .expect("wp1 send");
        let (ev_cid, ev_seq, ev_entry, ev_rcpt) = ds
            .inner
            .lock()
            .unwrap()
            .last_sequenced_event
            .clone()
            .expect("last_sequenced_event");
        let frame_json = serde_json::to_string(&json!({
            "$type": "blue.catbird.chat.defs#eventEnvelope",
            "previousCursor": format!("cur-{i}"),
            "cursor": format!("cur-{}", i + 1),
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
        let _ = ds.take_transport_http_calls();
        let t0 = Instant::now();
        let applied = bob
            .apply_realtime_event_json(&frame_json)
            .expect("wp1 apply_realtime_event_json");
        wp1_samples.push(t0.elapsed());
        let (h, _) = ds.take_transport_http_calls();
        wp1_http_total += h;
        assert_eq!(applied, 1);
    }

    let mut wp2_samples = Vec::with_capacity(wp_iters);
    let mut wp2_ds_http_total = 0usize;
    let get_state_before = ds.inner.lock().unwrap().get_conversation_state_calls;
    for i in 0..wp_iters {
        let mid = det_uuid();
        alice
            .send_message(cid, &mid, &format!("wp2 1-RTT room sync #{i}"))
            .expect("wp2 send");
        let _ = ds.take_http_calls();
        let t0 = Instant::now();
        let applied = bob.sync_conversation(cid).expect("wp2 sync_conversation");
        wp2_samples.push(t0.elapsed());
        wp2_ds_http_total += ds.take_http_calls();
        assert_eq!(applied, 1);
    }
    let wp2_get_state_delta =
        ds.inner.lock().unwrap().get_conversation_state_calls - get_state_before;

    let _ = bob
        .flush_labyrinth_queue()
        .expect("bob flush before wp3 reply loop");
    let mut wp3_reply_samples = Vec::with_capacity(wp_iters);
    let mut wp3_followup_ack_http = 0usize;
    let ack_calls_before = ds.inner.lock().unwrap().acknowledge_entries_calls;
    for i in 0..wp_iters {
        let in_mid = det_uuid();
        alice
            .send_message(cid, &in_mid, &format!("wp3 inbound #{i}"))
            .expect("wp3 inbound send");
        let (ev_cid, ev_seq, ev_entry, ev_rcpt) = ds
            .inner
            .lock()
            .unwrap()
            .last_sequenced_event
            .clone()
            .unwrap();
        let frame = serde_json::to_string(&json!({
            "$type": "blue.catbird.chat.defs#messageAvailableEvent",
            "conversationId": ev_cid,
            "seq": ev_seq,
            "entry": ev_entry,
            "sequencerReceipt": ev_rcpt,
        }))
        .unwrap();
        bob.apply_realtime_event_json(&frame).unwrap();
        // Flush Bob's witness copy so `ev_seq` is archive-durable and eligible for piggybacked ack
        bob.flush_labyrinth_queue().unwrap();

        let reply_mid = det_uuid();
        let t0 = Instant::now();
        bob.send_message(cid, &reply_mid, &format!("wp3 reply #{i} piggybacking ack"))
            .expect("wp3 reply send_message");
        wp3_reply_samples.push(t0.elapsed());

        let _ = ds.take_http_calls();
        bob.acknowledge_entries_up_to(cid, ev_seq as i64)
            .expect("wp3 post-reply acknowledge_entries_up_to should be 0-HTTP noop");
        wp3_followup_ack_http += ds.take_http_calls();
        alice.sync_conversation(cid).unwrap();
    }
    let wp3_explicit_ack_delta =
        ds.inner.lock().unwrap().acknowledge_entries_calls - ack_calls_before;

    println!("\n--- ATProto Spaces & Labyrinth Archive Benchmarks (Cold vs Warm PoP Cache) ---");
    summarize("spaces_flush_labyrinth_queue_COLD", &mut flush_cold_samples);
    println!(
        "  -> COLD avg transport HTTP / Space cred exchanges       : {:.2} HTTP ({:.2} cred)",
        flush_cold_http as f64 / spaces_iters as f64,
        flush_cold_cred as f64 / spaces_iters as f64
    );
    summarize("spaces_flush_labyrinth_queue_WARM", &mut flush_samples);
    println!(
        "  -> WARM avg transport HTTP / Space cred exchanges       : {:.2} HTTP ({:.2} cred)",
        flush_http_total as f64 / spaces_iters as f64,
        flush_cred_total as f64 / spaces_iters as f64
    );
    summarize(
        "spaces_advance_read_state_COLD",
        &mut read_state_cold_samples,
    );
    println!(
        "  -> COLD avg transport HTTP / Space cred exchanges       : {:.2} HTTP ({:.2} cred)",
        read_state_cold_http as f64 / spaces_iters as f64,
        read_state_cold_cred as f64 / spaces_iters as f64
    );
    summarize("spaces_advance_read_state_WARM", &mut read_state_samples);
    println!(
        "  -> WARM avg transport HTTP / Space cred exchanges       : {:.2} HTTP ({:.2} cred)",
        read_state_http_total as f64 / spaces_iters as f64,
        read_state_cred_total as f64 / spaces_iters as f64
    );
    summarize("spaces_verify_and_reindex_COLD", &mut reindex_cold_samples);
    println!(
        "  -> COLD avg transport HTTP / Space cred exchanges       : {:.2} HTTP ({:.2} cred)",
        reindex_cold_http as f64 / spaces_iters as f64,
        reindex_cold_cred as f64 / spaces_iters as f64
    );
    summarize("spaces_verify_and_reindex_WARM", &mut reindex_samples);
    println!(
        "  -> WARM avg transport HTTP / Space cred exchanges       : {:.2} HTTP ({:.2} cred)",
        reindex_http_total as f64 / spaces_iters as f64,
        reindex_cred_total as f64 / spaces_iters as f64
    );

    println!("\n--- Wire-Protocol Upgrades (WP-1 / WP-2 / WP-3) ---");
    summarize("wp1_apply_realtime_event_0rtt", &mut wp1_samples);
    println!(
        "  -> avg HTTP roundtrips per WP-1 live push               : {:.2} HTTP",
        wp1_http_total as f64 / wp_iters as f64
    );
    summarize("wp2_sync_conversation_include_state", &mut wp2_samples);
    println!(
        "  -> avg DS+PDS HTTP calls: {:.2} | getConversationState calls: {}",
        wp2_ds_http_total as f64 / wp_iters as f64,
        wp2_get_state_delta
    );
    summarize(
        "wp3_send_message_with_piggybacked_ack",
        &mut wp3_reply_samples,
    );
    println!(
        "  -> follow-up acknowledge_entries HTTP calls: {:.2} | explicit acknowledgeEntries RPCs: {}",
        wp3_followup_ack_http as f64 / wp_iters as f64,
        wp3_explicit_ack_delta
    );
}

fn main() {
    println!("==========================================================================================");
    println!(" catbird-mls Release Performance Benchmark (X-Wing PQ + SQLCipher 4 App Mode)");
    println!("==========================================================================================");
    bench_openmls_storage_and_group_ops();
    bench_live_client_end_to_end();
}
