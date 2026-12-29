//! Phase 4 Integration Tests for `OD-1C` Server-Side Delegation-Token Enforcement
//! (`Wave 4`, Task W4-2 core, Review Focus #4).
//!
//! Exercises real `CatbirdMlsClient`, real OpenMLS `0x0010`, real SQLCipher WAL (`MlsAccountDb`),
//! real CARv1 PDS device proofs (`NativeArchiveAuthFixture`), real ES256 `I13` sequencer receipts,
//! real `atproto-space-delegation+jwt` JWTs, real `X-Catbird-Workspace-Host-Stale-Allow` header &
//! `workspaceHostStaleAllow` field, real `signedSetWorkspaceBinding` transitions, and real
//! multi-process App-Group SQLCipher lease/refresh coordination:
//!
//! 1. Proactive ~4.5-minute local lease hit & refresh per `(memberDid, channelSpaceUri)`.
//! 2. Reactive mint + single-retry on `ChannelAuthorizationRequired` (halting after 1 retry).
//! 3. Concurrent single-use delegation token minting (never deduplicated across concurrent/retried calls).
//! 4. HTTP `429 RateLimitExceeded` / `RateLimited` honoring `Retry-After` (no spin, no stale-allow).
//! 5. Immediate halt on `ChannelAccessDenied` and `DelegationTokenRejected` (zero retries, lease invalidated).
//! 6. Legacy third-party PDS `MethodNotFound` / `XRPCNotSupported` / `404` -> typed `SpacesUnsupportedByPds`
//!    (while `400 InvalidRequest` on modern PDSes does NOT trigger `SpacesUnsupportedByPds`).
//! 7. Admin-signed `setWorkspaceBinding` happy path, moderator/member refusal, immutable `groupDid`,
//!    and fail-closed `PublicReadSpaceForbidden` rejection for `publicRead: true` Spaces.
//! 8. Global static `inviteSecret` stripping on `OD-1C` workspace/channel create & admin updates,
//!    staying read-tolerant of legacy `inviteLinkAccess` records during transition.
//! 9. Linkless `approvalRequired` knocks keyed by `(conversationId, requesterDid)` without `inviteLinkId`
//!    (plus admin `list_join_requests` + `resolve_join_request` approval and open OD-1C join).
//! 10. Stale-allow outage banner propagation (`X-Catbird-Workspace-Host-Stale-Allow` header &
//!     `workspaceHostStaleAllow` JSON field) and recovery clearing.
//! 11. Multi-process / iOS Share Extension App-Group SQLCipher coordination
//!     (`channel_delegation_leases`, `try_acquire_delegation_refresh_slot`, `record_delegation_lease`,
//!     `get_channel_auth_outage_state`, stale slot expiry takeover).

#[allow(dead_code)]
#[path = "support/native_archive_auth.rs"]
mod native_archive_auth;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use catbird_mls::canonical_transport::derive_key_id;
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::client::chat_wire;
use catbird_mls::client::invite_link;
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, PlatformHttpHeader, PlatformHttpRequest,
    PlatformHttpResponse, PlatformKeyStore, PlatformTransport, RedeemInviteLinkOutcomeDto,
    REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::metadata::{ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding};
use catbird_mls::sim_hooks::{OsSimEntropy, SimClientHooks, SimClock};
use catbird_mls::storage::OpenMode;
use catbird_mls::workspaces::{
    channels_space_uri, delegation_token_audience, is_legacy_pds_spaces_unsupported,
    parse_stale_allow_signal, strip_static_invite_secret_from_channel_record,
    ChannelAuthOutageState, ChannelHistoryVisibilityRecord, ChannelJoinAccessRecord, ChannelRecord,
    CreateChannelInput, CreateWorkspaceInput, JoinChannelOd1cInput, UpdateChannelCategoryInput,
    WorkspaceClient, CHANNEL_COLLECTION, DEFAULT_CHANNELS_SKEY, OD1C_NO_DEDUP_HEADER,
    OD1C_PROACTIVE_LEASE_TTL_MS, OD1C_STALE_ALLOW_GRACE_MS, SPACE_POLICY_COLLECTION,
    WORKSPACE_HOST_STALE_ALLOW_HEADER,
};
use catbird_mls::{MLSError, MlsFfiError};
use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
use native_archive_auth::NativeArchiveAuthFixture;
use p256::ecdsa::SigningKey as P256SigningKey;
use rand::RngCore;
use serde_json::{json, Value};

const DS_DID: &str = "did:web:ds.catbird.blue";
const DS_URL: &str = "https://ds.catbird.blue";
const PDS_URL: &str = "https://pds.catbird.blue";
const WS_GROUP_DID: &str = "did:plc:wsphase4groupaaaaaaaaaaa";
const WS_OTHER_GROUP_DID: &str = "did:plc:wsphase4otherbbbbbbbbbbb";
const WS_HOST_ORIGIN: &str = "https://groups.phase4.test";
const WS_HOST_DID: &str = "did:web:groups.phase4.test";

const ALICE_DID: &str = "did:plc:alicephase4aaaaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobphase4bbbbbbbbbbbbbbb";

struct MemKeyStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemKeyStore {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

impl PlatformKeyStore for MemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let mut g = self.map.lock().unwrap();
        Ok(g.entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| {
                let mut k = vec![0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut k);
                k
            })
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

struct TestClock(AtomicI64);

impl TestClock {
    fn new(start_ms: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(start_ms)))
    }

    fn advance_ms(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::SeqCst);
    }

    fn now_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst) / 1_000
    }
}

impl SimClock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Debug)]
enum MockPdsDelegationBehavior {
    Normal,
    Http404,
    MethodNotFound,
    XrpcNotSupported,
    InvalidRequest400,
    Unauthorized401,
}

#[derive(Clone, Debug)]
enum MockSendAuthBehavior {
    Accept {
        stale_allow_header: bool,
        stale_allow_body: bool,
    },
    RequireDelegationOnceThenAccept,
    AlwaysRequireDelegation,
    RateLimited {
        retry_after_secs: u64,
    },
    ChannelAccessDenied,
    DelegationTokenRejected,
}

struct Od1cMockState {
    clock: Arc<TestClock>,
    auth_fixture: Arc<NativeArchiveAuthFixture>,
    receipt_key: P256SigningKey,
    receipt_kid: String,
    pds_records: BTreeMap<(String, String, String), Value>,
    device_keys: BTreeMap<(String, String), [u8; 32]>,
    pds_behavior: MockPdsDelegationBehavior,
    send_behavior: MockSendAuthBehavior,
    public_read_spaces: BTreeSet<String>,
    /// Tracks every `com.atproto.space.getDelegationToken` call: `(url, no_dedup_header, jti)`.
    delegation_calls: Vec<(String, Option<String>, String)>,
    /// Tracks every `sendMessage` call: `(conversation_id, has_delegation_token, delegation_token)`.
    send_calls: Vec<(String, bool, Option<String>)>,
    /// Tracks every `setWorkspaceBinding` call: `(conversation_id, binding_json)`.
    set_binding_calls: Vec<(String, Value)>,
    /// Tracks every `redeemInviteLink` call: `(body_json)`.
    redeem_calls: Vec<Value>,
    /// Stored Space records: `space_uri -> (collection, rkey) -> Value`.
    space_records: BTreeMap<String, BTreeMap<(String, String), Value>>,
    /// Stored spaces: `group_did -> space_uri -> space_type`.
    spaces: BTreeMap<String, BTreeMap<String, String>>,
    /// Stored join requests per conversation: `conversation_id -> Vec<Value>`.
    join_requests: BTreeMap<String, Vec<Value>>,
    /// Registered `mls-ds` bindings: `conversation_id -> Value`.
    ds_bindings: BTreeMap<String, Value>,
    /// Next entry seq per conversation.
    next_seq: BTreeMap<String, i64>,
    /// Counter for unique `jti`s.
    jti_counter: AtomicUsize,
    /// Counter for `sendMessage` reactive retry simulation.
    send_challenge_count: AtomicUsize,
    /// Counter for mock group creation.
    group_counter: AtomicUsize,
}

impl Od1cMockState {
    fn new(clock: Arc<TestClock>) -> Self {
        let receipt_key = P256SigningKey::random(&mut rand::rngs::OsRng);
        let clock_for_auth = Arc::clone(&clock);
        let auth_fixture = Arc::new(NativeArchiveAuthFixture::new(
            ALICE_DID,
            Arc::new(move || clock_for_auth.now_ms()),
        ));
        Self {
            clock,
            auth_fixture,
            receipt_key,
            receipt_kid: format!("{DS_DID}#mls-receipt-1"),
            pds_records: BTreeMap::new(),
            device_keys: BTreeMap::new(),
            pds_behavior: MockPdsDelegationBehavior::Normal,
            send_behavior: MockSendAuthBehavior::Accept {
                stale_allow_header: false,
                stale_allow_body: false,
            },
            public_read_spaces: BTreeSet::new(),
            delegation_calls: Vec::new(),
            send_calls: Vec::new(),
            set_binding_calls: Vec::new(),
            redeem_calls: Vec::new(),
            space_records: BTreeMap::new(),
            spaces: BTreeMap::new(),
            join_requests: BTreeMap::new(),
            ds_bindings: BTreeMap::new(),
            next_seq: BTreeMap::new(),
            jti_counter: AtomicUsize::new(0),
            send_challenge_count: AtomicUsize::new(0),
            group_counter: AtomicUsize::new(0),
        }
    }

    fn receipt_did_doc(&self) -> Value {
        let compressed = self
            .receipt_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let mut prefixed = Vec::with_capacity(2 + compressed.len());
        prefixed.extend_from_slice(&[0x80, 0x24]);
        prefixed.extend_from_slice(&compressed);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &prefixed);
        json!({
            "id": DS_DID,
            "verificationMethod": [{
                "id": self.receipt_kid,
                "type": "Multikey",
                "controller": DS_DID,
                "publicKeyMultibase": multibase,
            }],
            "service": [{
                "id": "#atproto_mls",
                "type": "AtprotoMlsDeliveryService",
                "serviceEndpoint": DS_URL,
            }]
        })
    }

    fn sign_control_receipt(
        &self,
        cid: &str,
        seq: i64,
        signed_req: &Value,
        coords: &Value,
    ) -> Value {
        let now_ms = self.clock.now_ms();
        let received_at = chrono::DateTime::from_timestamp_millis(now_ms)
            .unwrap()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let body = &signed_req["body"];
        let actor_did = body["actorDid"].as_str().unwrap();
        let actor_dev = body["actorDeviceId"].as_str().unwrap();
        let kind = SignedMutationKind::from_type_id(body["$type"].as_str().unwrap()).unwrap();
        let pk = self
            .device_keys
            .get(&(actor_did.to_owned(), actor_dev.to_owned()))
            .expect("enrolled actor key");
        let (_, request_digest) =
            chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, pk)
                .expect("valid control mutation");
        let commitment = if kind == SignedMutationKind::InviteLinkRedemption {
            invite_link::compute_invite_redeem_commitment_from_coordinate(&request_digest, coords)
                .unwrap()
        } else {
            request_digest
        };
        let entry_id = body["transitionId"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().hyphenated().to_string());
        let group_id = chat_wire::json_bytes(&coords["groupId"]).unwrap();
        let epoch = coords["epoch"].as_u64().unwrap_or(0);
        let gen = coords["generation"].as_u64().unwrap_or(0);
        let payload = SequencerReceiptPayload {
            sequencer_did: DS_DID.to_owned(),
            conversation_id: cid.to_owned(),
            group_id,
            epoch,
            sender_device_did_url: format!("{actor_did}#{actor_dev}"),
            entry_id: entry_id.clone(),
            archive_commitment: commitment,
            seq: seq as u64,
            issued_at_ms: now_ms,
        };
        let signed =
            sign_sequencer_receipt(&self.receipt_key, &self.receipt_kid, &payload).unwrap();
        json!({
            "entryId": entry_id,
            "receivedAt": received_at,
            "receipt": {
                "$type": "blue.catbird.chat.defs#sequencerReceipt",
                "sequencerDid": signed.payload.sequencer_did,
                "kid": signed.key_id,
                "conversationId": signed.payload.conversation_id,
                "groupId": coords["groupId"],
                "generation": gen,
                "epoch": signed.payload.epoch,
                "seq": signed.payload.seq,
                "entryId": signed.payload.entry_id,
                "messageId": entry_id,
                "archiveCommitment": { "$bytes": STANDARD.encode(signed.payload.archive_commitment) },
                "issuedAtMs": signed.payload.issued_at_ms,
                "senderDid": actor_did,
                "senderDeviceId": actor_dev,
                "signature": { "$bytes": STANDARD.encode(signed.signature) },
            }
        })
    }

    fn sign_app_receipt(&self, cid: &str, seq: i64, signed_req: &Value) -> Value {
        let now_ms = self.clock.now_ms();
        let body = &signed_req["body"];
        let msg_id = body["messageId"].as_str().unwrap().to_owned();
        let actor_did = body["actorDid"].as_str().unwrap();
        let actor_dev = body["actorDeviceId"].as_str().unwrap();
        let coords = &body["prior"];
        let aad_bytes =
            catbird_mls::canonical_transport::canonical_application_aad_bytes(&body["aad"])
                .unwrap();
        let (commitment, _) =
            catbird_mls::messaging::receive::verify_application_aad_archive_evidence(
                &aad_bytes, cid, &msg_id,
            )
            .unwrap();
        let group_id = chat_wire::json_bytes(&coords["groupId"]).unwrap();
        let epoch = coords["epoch"].as_u64().unwrap_or(0);
        let gen = coords["generation"].as_u64().unwrap_or(0);
        let payload = SequencerReceiptPayload {
            sequencer_did: DS_DID.to_owned(),
            conversation_id: cid.to_owned(),
            group_id,
            epoch,
            sender_device_did_url: format!("{actor_did}#{actor_dev}"),
            entry_id: msg_id.clone(),
            archive_commitment: commitment,
            seq: seq as u64,
            issued_at_ms: now_ms,
        };
        let signed =
            sign_sequencer_receipt(&self.receipt_key, &self.receipt_kid, &payload).unwrap();
        json!({
            "$type": "blue.catbird.chat.defs#sequencerReceipt",
            "sequencerDid": signed.payload.sequencer_did,
            "kid": signed.key_id,
            "conversationId": signed.payload.conversation_id,
            "groupId": coords["groupId"],
            "generation": gen,
            "epoch": signed.payload.epoch,
            "seq": signed.payload.seq,
            "entryId": signed.payload.entry_id,
            "messageId": msg_id,
            "archiveCommitment": { "$bytes": STANDARD.encode(signed.payload.archive_commitment) },
            "issuedAtMs": signed.payload.issued_at_ms,
            "senderDid": actor_did,
            "senderDeviceId": actor_dev,
            "signature": { "$bytes": STANDARD.encode(signed.signature) },
        })
    }

    fn next_convo_seq(&mut self, cid: &str) -> i64 {
        let entry = self.next_seq.entry(cid.to_owned()).or_insert(0);
        *entry += 1;
        *entry
    }
}

struct Od1cMockTransport {
    actor_did: String,
    state: Arc<Mutex<Od1cMockState>>,
    archive_auth: Arc<NativeArchiveAuthFixture>,
}

impl Od1cMockTransport {
    fn new(actor_did: &str, state: Arc<Mutex<Od1cMockState>>) -> Self {
        let archive_auth = Arc::clone(&state.lock().unwrap().auth_fixture);
        Self {
            actor_did: actor_did.to_owned(),
            state,
            archive_auth,
        }
    }
}

fn ok_json(val: Value) -> PlatformHttpResponse {
    PlatformHttpResponse {
        status: 200,
        headers: vec![PlatformHttpHeader {
            name: "content-type".into(),
            value: "application/json".into(),
        }],
        body: serde_json::to_vec(&val).unwrap(),
    }
}

fn err_json(status: u16, headers: Vec<PlatformHttpHeader>, val: Value) -> PlatformHttpResponse {
    PlatformHttpResponse {
        status,
        headers,
        body: serde_json::to_vec(&val).unwrap(),
    }
}

fn parse_query(url: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some((_, q)) = url.split_once('?') else {
        return map;
    };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(byte) = u8::from_str_radix(hex_str, 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn header_val<'a>(req: &'a PlatformHttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn make_delegation_jwt(iss: &str, space_uri: &str, aud: &str, jti: &str, now_secs: i64) -> String {
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "alg": "ES256",
            "typ": "atproto-space-delegation+jwt",
            "kid": "#atproto",
        }))
        .unwrap(),
    );
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": iss,
            "sub": space_uri,
            "aud": aud,
            "iat": now_secs,
            "exp": now_secs + 60,
            "jti": jti,
        }))
        .unwrap(),
    );
    let sig = URL_SAFE_NO_PAD.encode([0x42u8; 64]);
    format!("{header}.{payload}.{sig}")
}

impl Od1cMockTransport {
    fn execute_inner(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let mut st = self.state.lock().unwrap();

        // PLC / DID docs for sequencer receipt & PDS device proof resolution
        if let Some(raw_did) = req.url.strip_prefix("https://plc.directory/") {
            let did = raw_did.split('?').next().unwrap_or(raw_did).to_owned();
            return Ok(ok_json(json!({
                "id": did,
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": PDS_URL,
                }]
            })));
        }
        if req.url.contains("/xrpc/com.atproto.identity.resolveDid") {
            let q = parse_query(&req.url);
            let did = q.get("did").cloned().unwrap_or_default();
            if did == DS_DID {
                return Ok(ok_json(st.receipt_did_doc()));
            }
            return Ok(ok_json(json!({
                "didDoc": {
                    "id": did,
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": PDS_URL,
                    }]
                }
            })));
        }
        if req.url.ends_with("/.well-known/did.json") {
            if req.url.starts_with(WS_HOST_ORIGIN) {
                return Ok(ok_json(json!({
                    "id": WS_HOST_DID,
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": WS_HOST_ORIGIN,
                    }]
                })));
            }
            return Ok(ok_json(st.receipt_did_doc()));
        }

        // PDS repo endpoints for device directory (`blue.catbird.chat.device`)
        if req.url.contains("/xrpc/com.atproto.repo.createRecord")
            || req.url.contains("/xrpc/com.atproto.repo.putRecord")
        {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let repo = body["repo"].as_str().unwrap_or_default().to_owned();
            let coll = body["collection"].as_str().unwrap_or_default().to_owned();
            let rkey = body["rkey"].as_str().unwrap_or_default().to_owned();
            let rec = body["record"].clone();
            st.pds_records
                .insert((repo.clone(), coll.clone(), rkey.clone()), rec);
            return Ok(ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rkey}"),
                "cid": "bafyreimock",
            })));
        }
        if req.url.contains("/xrpc/com.atproto.repo.getRecord") {
            let q = parse_query(&req.url);
            let repo = q.get("repo").cloned().unwrap_or_default();
            let coll = q.get("collection").cloned().unwrap_or_default();
            let rkey = q.get("rkey").cloned().unwrap_or_default();
            let Some(val) = st
                .pds_records
                .get(&(repo.clone(), coll.clone(), rkey.clone()))
                .cloned()
            else {
                return Ok(err_json(
                    400,
                    vec![],
                    json!({"error": "RecordNotFound", "message": "not found"}),
                ));
            };
            return Ok(ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rkey}"),
                "cid": "bafyreimock",
                "value": val,
            })));
        }
        if req.url.contains("/xrpc/com.atproto.repo.listRecords") {
            let q = parse_query(&req.url);
            let repo = q.get("repo").cloned().unwrap_or_default();
            let coll = q.get("collection").cloned().unwrap_or_default();
            let records: Vec<Value> = st
                .pds_records
                .iter()
                .filter(|((r, c, _), _)| r == &repo && c == &coll)
                .map(|((r, c, rk), val)| {
                    json!({
                        "uri": format!("at://{r}/{c}/{rk}"),
                        "cid": "bafyreimock",
                        "value": val,
                    })
                })
                .collect();
            return Ok(ok_json(json!({ "records": records })));
        }
        if req.url.contains("/xrpc/com.atproto.sync.getRepoStatus") {
            let q = parse_query(&req.url);
            let did = q.get("did").cloned().unwrap_or_default();
            return Ok(ok_json(
                json!({ "did": did, "active": true, "rev": "mock" }),
            ));
        }
        if req
            .url
            .contains("/xrpc/blue.catbird.chat.publishDirectRequestKeys")
        {
            return Ok(ok_json(json!({ "published": true })));
        }
        if req
            .url
            .contains("/xrpc/blue.catbird.partridge.getEpochHead")
        {
            return Ok(err_json(
                404,
                vec![],
                json!({"error": "EpochNotFound", "message": "no archive epoch head"}),
            ));
        }

        // com.atproto.space.getDelegationToken
        if req
            .url
            .contains("/xrpc/com.atproto.space.getDelegationToken")
        {
            let q = parse_query(&req.url);
            let space_uri = q.get("space").cloned().unwrap_or_default();
            let no_dedup = header_val(&req, OD1C_NO_DEDUP_HEADER).map(str::to_owned);
            match &st.pds_behavior {
                MockPdsDelegationBehavior::Http404 => {
                    return Ok(err_json(404, vec![], json!({"error": "NotFound"})));
                }
                MockPdsDelegationBehavior::MethodNotFound => {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "MethodNotFound", "message": "Method Not Found"}),
                    ));
                }
                MockPdsDelegationBehavior::XrpcNotSupported => {
                    return Ok(err_json(
                        501,
                        vec![],
                        json!({"error": "XRPCNotSupported", "message": "Spaces not supported"}),
                    ));
                }
                MockPdsDelegationBehavior::InvalidRequest400 => {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "InvalidRequest", "message": "missing or invalid scope"}),
                    ));
                }
                MockPdsDelegationBehavior::Unauthorized401 => {
                    return Ok(err_json(
                        401,
                        vec![],
                        json!({"error": "AuthRequired", "message": "session expired"}),
                    ));
                }
                MockPdsDelegationBehavior::Normal => {}
            }
            let group_did = catbird_mls::workspaces::channel_space_group_did(&space_uri)
                .unwrap_or_else(|_| WS_GROUP_DID.to_owned());
            let aud = delegation_token_audience(&group_did).unwrap();
            let n = st.jti_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let jti = format!("jti-od1c-{n:06}");
            let token =
                make_delegation_jwt(&self.actor_did, &space_uri, &aud, &jti, st.clock.now_secs());
            st.delegation_calls.push((req.url.clone(), no_dedup, jti));
            return Ok(ok_json(json!({ "token": token })));
        }

        // com.atproto.server.getServiceAuth
        if req.url.contains("/xrpc/com.atproto.server.getServiceAuth") {
            let hdr = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"ES256\"}");
            let pay = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(
                    &json!({ "iss": self.actor_did, "exp": st.clock.now_secs() + 60 }),
                )
                .unwrap(),
            );
            let sig = URL_SAFE_NO_PAD.encode([7u8; 64]);
            return Ok(ok_json(json!({ "token": format!("{hdr}.{pay}.{sig}") })));
        }

        // group-host endpoints for workspace/channel tests
        if req.url.contains("/xrpc/org.atgrp.internal.createGroup") {
            let n = st.group_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let suffix_char = char::from(b'a' + ((n % 26) as u8));
            let did = format!("did:plc:odtcgroupaaaaaaaaaaaaaa{suffix_char}");
            st.spaces.entry(did.clone()).or_default();
            return Ok(ok_json(json!({
                "did": did,
                "meta": format!("at:space/{did}/org.atgrp.meta/self"),
                "members": format!("at:space/{did}/org.atgrp.members/self"),
            })));
        }
        if req.url.contains("/xrpc/org.atgrp.internal.getGroupAuth") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let group = body["group"].as_str().unwrap_or(WS_GROUP_DID);
            return Ok(ok_json(json!({
                "did": group,
                "accessJwt": "mock.group.jwt",
                "pds": WS_HOST_ORIGIN,
                "expiresAt": "2027-01-01T00:00:00.000Z",
                "collections": [],
            })));
        }
        if req.url.contains("/xrpc/com.atproto.space.createSpace") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let stype = body["spaceType"].as_str().unwrap_or_default();
            let skey = body["skey"].as_str().unwrap_or_default();
            let group_did = WS_GROUP_DID;
            let uri = format!("at:space/{group_did}/{stype}/{skey}");
            st.spaces
                .entry(group_did.to_owned())
                .or_default()
                .insert(uri.clone(), stype.to_owned());
            if let Some(pol) = body.get("policy") {
                st.space_records.entry(uri.clone()).or_default().insert(
                    (SPACE_POLICY_COLLECTION.to_owned(), "self".to_owned()),
                    pol.clone(),
                );
            }
            return Ok(ok_json(json!({ "uri": uri })));
        }
        if req.url.contains("/xrpc/com.atproto.space.putRecord") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let space = body["space"].as_str().unwrap_or_default().to_owned();
            let col = body["collection"].as_str().unwrap_or_default().to_owned();
            let rkey = body["rkey"].as_str().unwrap_or_default().to_owned();
            let rec = body["record"].clone();
            st.space_records
                .entry(space.clone())
                .or_default()
                .insert((col.clone(), rkey.clone()), rec);
            return Ok(ok_json(json!({
                "uri": format!("at://{}/{col}/{rkey}", body["repo"].as_str().unwrap_or(WS_GROUP_DID)),
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            })));
        }
        if req
            .url
            .contains("/xrpc/org.atgrp.internal.listSpaceRecords")
        {
            let q = parse_query(&req.url);
            let space = q.get("space").cloned().unwrap_or_default();
            let col_filter = q.get("collection").cloned();
            let group = q
                .get("group")
                .cloned()
                .unwrap_or_else(|| WS_GROUP_DID.to_owned());
            let mut records = Vec::new();
            if let Some(entries) = st.space_records.get(&space) {
                for ((col, rkey), val) in entries {
                    if col_filter.as_deref().is_some_and(|f| f != col) {
                        continue;
                    }
                    records.push(json!({
                        "repo": group,
                        "uri": format!("at://{group}/{col}/{rkey}"),
                        "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                        "value": val,
                        "createdAt": "2026-12-29T00:00:00.000Z",
                    }));
                }
            }
            return Ok(ok_json(json!({ "records": records })));
        }
        if req.url.contains("/xrpc/org.atgrp.internal.getGroup") {
            let q = parse_query(&req.url);
            let group = q
                .get("group")
                .cloned()
                .unwrap_or_else(|| WS_GROUP_DID.to_owned());
            return Ok(ok_json(json!({
                "group": {
                    "did": group,
                    "handle": "team.groups.phase4.test",
                    "displayName": "Phase 4 Team",
                    "memberCount": 2,
                    "viewer": { "roles": [{ "role": "admin" }, { "role": "member" }] }
                },
                "spaces": []
            })));
        }

        // mls-ds clean-chat endpoints
        if req.url.contains("/xrpc/blue.catbird.chat.enrollDevice") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let b = &body["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap().to_owned();
            let dev = b["deviceId"].as_str().unwrap().to_owned();
            let key: [u8; 32] = chat_wire::json_bytes(&b["signaturePublicKey"])
                .unwrap()
                .try_into()
                .unwrap();
            st.device_keys.insert((did, dev.clone()), key);
            return Ok(ok_json(json!({
                "device": {
                    "deviceId": dev,
                    "keyId": derive_key_id(&key),
                    "signaturePublicKey": { "$bytes": STANDARD.encode(key) },
                    "authGeneration": 1,
                    "status": "active",
                    "verificationTier": "verified",
                    "createdAt": "2026-12-28T00:00:00.000Z",
                    "updatedAt": "2026-12-28T00:00:00.000Z",
                    "availablePackageCount": 2,
                    "reservedPackageCount": 0,
                }
            })));
        }
        if req
            .url
            .contains("/xrpc/blue.catbird.chat.replenishKeyPackages")
        {
            return Ok(ok_json(json!({ "availablePackageCount": 16 })));
        }
        if req
            .url
            .contains("/xrpc/blue.catbird.chat.createConversation")
        {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let signed_req = &body["signedRequest"];
            let cid = signed_req["body"]["conversationId"]
                .as_str()
                .unwrap()
                .to_owned();
            if let Some(wb) = signed_req["body"].get("workspaceBinding") {
                let space_uri = wb["channelSpaceUri"].as_str().unwrap_or_default();
                if st.public_read_spaces.contains(space_uri) {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "PublicReadSpaceForbidden", "message": "Space has publicRead: true"}),
                    ));
                }
                st.ds_bindings.insert(cid.clone(), wb.clone());
            }
            let seq = st.next_convo_seq(&cid);
            let next_coords = &signed_req["body"]["next"];
            let rc = st.sign_control_receipt(&cid, seq, signed_req, next_coords);
            return Ok(ok_json(json!({
                "outcome": "created",
                "conversationId": cid,
                "coordinates": next_coords,
                "entry": {
                    "$type": "blue.catbird.chat.defs#creationEntry",
                    "entryId": rc["entryId"],
                    "conversationId": cid,
                    "seq": seq,
                    "signedRequest": signed_req,
                    "sequencerReceipt": rc["receipt"],
                    "receivedAt": rc["receivedAt"],
                }
            })));
        }
        if req.url.contains("/xrpc/blue.catbird.chat.submitTransition") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let signed_req = &body["signedRequest"];
            let body_type = signed_req["body"]["$type"].as_str().unwrap_or_default();
            if body_type == "blue.catbird.chat.defs#setWorkspaceBindingBody" {
                let cid = signed_req["body"]["prior"]["conversationId"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let wb = signed_req["body"]["workspaceBinding"].clone();
                st.set_binding_calls.push((cid.clone(), wb.clone()));
                let space_uri = wb["channelSpaceUri"].as_str().unwrap_or_default();
                if st.public_read_spaces.contains(space_uri) {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "PublicReadSpaceForbidden", "message": "Space has publicRead: true"}),
                    ));
                }
                st.ds_bindings.insert(cid.clone(), wb);
                let seq = st.next_convo_seq(&cid);
                let next_coords = &signed_req["body"]["next"];
                let rc = st.sign_control_receipt(&cid, seq, signed_req, next_coords);
                return Ok(ok_json(json!({
                    "coordinates": next_coords,
                    "entry": {
                        "$type": "blue.catbird.chat.defs#setWorkspaceBindingEntry",
                        "entryId": rc["entryId"],
                        "conversationId": cid,
                        "seq": seq,
                        "signedRequest": signed_req,
                        "sequencerReceipt": rc["receipt"],
                        "receivedAt": rc["receivedAt"],
                    }
                })));
            }
            // Fallback for metadata transitions
            let cid = signed_req["body"]["prior"]["conversationId"]
                .as_str()
                .unwrap()
                .to_owned();
            let seq = st.next_convo_seq(&cid);
            let next_coords = &signed_req["body"]["next"];
            let rc = st.sign_control_receipt(&cid, seq, signed_req, next_coords);
            return Ok(ok_json(json!({
                "coordinates": next_coords,
                "entry": {
                    "$type": "blue.catbird.chat.defs#metadataEntry",
                    "entryId": rc["entryId"],
                    "conversationId": cid,
                    "seq": seq,
                    "signedRequest": signed_req,
                    "sequencerReceipt": rc["receipt"],
                    "receivedAt": rc["receivedAt"],
                }
            })));
        }
        if req.url.contains("/xrpc/blue.catbird.chat.sendMessage") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let signed_req = &body["signedRequest"];
            let cid = signed_req["body"]["prior"]["conversationId"]
                .as_str()
                .unwrap()
                .to_owned();
            let del_tok = body
                .get("delegationToken")
                .and_then(Value::as_str)
                .map(str::to_owned);
            st.send_calls
                .push((cid.clone(), del_tok.is_some(), del_tok.clone()));

            match st.send_behavior.clone() {
                MockSendAuthBehavior::RequireDelegationOnceThenAccept => {
                    if del_tok.is_none()
                        && st.send_challenge_count.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        return Ok(err_json(
                            400,
                            vec![],
                            json!({"error": "ChannelAuthorizationRequired", "message": "ChannelAuthorizationRequired"}),
                        ));
                    }
                }
                MockSendAuthBehavior::AlwaysRequireDelegation => {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "ChannelAuthorizationRequired", "message": "ChannelAuthorizationRequired"}),
                    ));
                }
                MockSendAuthBehavior::RateLimited { retry_after_secs } => {
                    return Ok(err_json(
                        429,
                        vec![PlatformHttpHeader {
                            name: "retry-after".into(),
                            value: retry_after_secs.to_string(),
                        }],
                        json!({"error": "RateLimited", "message": "RateLimited"}),
                    ));
                }
                MockSendAuthBehavior::ChannelAccessDenied => {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "ChannelAccessDenied", "message": "ChannelAccessDenied"}),
                    ));
                }
                MockSendAuthBehavior::DelegationTokenRejected => {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "DelegationTokenRejected", "message": "DelegationTokenRejected"}),
                    ));
                }
                MockSendAuthBehavior::Accept { .. } => {}
            }

            let seq = st.next_convo_seq(&cid);
            let receipt = st.sign_app_receipt(&cid, seq, signed_req);
            let msg_id = signed_req["body"]["messageId"].as_str().unwrap();
            let now_rfc = chrono::DateTime::from_timestamp_millis(st.clock.now_ms())
                .unwrap()
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string();
            let mut out = json!({
                "entry": {
                    "$type": "blue.catbird.chat.defs#applicationEntry",
                    "entryId": msg_id,
                    "conversationId": cid,
                    "seq": seq,
                    "signedRequest": signed_req,
                    "sequencerReceipt": receipt,
                    "receivedAt": now_rfc,
                },
                "sequencerReceipt": receipt,
            });
            let mut headers = vec![PlatformHttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            }];
            if let MockSendAuthBehavior::Accept {
                stale_allow_header,
                stale_allow_body,
            } = st.send_behavior
            {
                if stale_allow_body {
                    out["workspaceHostStaleAllow"] = json!(true);
                }
                if stale_allow_header {
                    headers.push(PlatformHttpHeader {
                        name: WORKSPACE_HOST_STALE_ALLOW_HEADER.into(),
                        value: "true".into(),
                    });
                }
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers,
                body: serde_json::to_vec(&out).unwrap(),
            });
        }
        if req.url.contains("/xrpc/blue.catbird.chat.redeemInviteLink") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            st.redeem_calls.push(body.clone());
            match st.send_behavior.clone() {
                MockSendAuthBehavior::ChannelAccessDenied => {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "ChannelAccessDenied", "message": "ChannelAccessDenied"}),
                    ));
                }
                MockSendAuthBehavior::DelegationTokenRejected => {
                    return Ok(err_json(
                        400,
                        vec![],
                        json!({"error": "DelegationTokenRejected", "message": "DelegationTokenRejected"}),
                    ));
                }
                MockSendAuthBehavior::RateLimited { retry_after_secs } => {
                    return Ok(err_json(
                        429,
                        vec![PlatformHttpHeader {
                            name: "retry-after".into(),
                            value: retry_after_secs.to_string(),
                        }],
                        json!({"error": "RateLimited", "message": "RateLimited"}),
                    ));
                }
                _ => {}
            }
            let signed_req = &body["signedRequest"];
            let cid = signed_req["body"]["conversationId"]
                .as_str()
                .unwrap()
                .to_owned();
            let approval_required = body
                .get("approvalRequired")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let now_rfc = chrono::DateTime::from_timestamp_millis(st.clock.now_ms())
                .unwrap()
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string();
            let exp_rfc = chrono::DateTime::from_timestamp_millis(
                st.clock.now_ms() + 7 * 24 * 60 * 60 * 1_000,
            )
            .unwrap()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
            if approval_required {
                let req_did = signed_req["body"]["actorDid"].as_str().unwrap();
                let req_dev = signed_req["body"]["actorDeviceId"].as_str().unwrap();
                let pk = st
                    .device_keys
                    .get(&(req_did.to_owned(), req_dev.to_owned()))
                    .expect("requester key");
                let (_, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    signed_req,
                    SignedMutationKind::InviteLinkRedemption,
                    pk,
                )
                .unwrap();
                let jr_id = uuid::Uuid::new_v4().hyphenated().to_string();
                let jr_view = json!({
                    "joinRequestId": jr_id,
                    "conversationId": cid,
                    "requesterDid": signed_req["body"]["actorDid"],
                    "requesterDeviceId": signed_req["body"]["actorDeviceId"],
                    "recoveryRequestId": signed_req["body"]["recoveryRequestId"],
                    "keyPackageRef": { "$bytes": signed_req["body"]["keyPackageRef"] },
                    "redemptionDigest": { "$bytes": STANDARD.encode(digest) },
                    "signedRedemption": signed_req,
                    "status": "pending",
                    "requestedAt": now_rfc,
                    "expiresAt": exp_rfc,
                });
                st.join_requests
                    .entry(cid.clone())
                    .or_default()
                    .push(jr_view.clone());
                return Ok(ok_json(json!({
                    "outcome": "joinRequested",
                    "conversationId": cid,
                    "joinRequest": jr_view,
                })));
            }
            let seq = st.next_convo_seq(&cid);
            let next_coords = json!({
                "conversationId": cid,
                "generation": 0,
                "stateVersion": seq,
                "groupId": { "$bytes": STANDARD.encode([9u8; 32]) },
                "epoch": 0,
                "groupContextHash": { "$bytes": STANDARD.encode([1u8; 32]) },
                "confirmationTag": { "$bytes": STANDARD.encode([2u8; 32]) },
                "lifecycle": "active",
            });
            let recovery = json!({
                "recoveryRequestId": signed_req["body"]["recoveryRequestId"],
                "conversationId": cid,
                "recoveryKind": "joinAdd",
                "requesterDid": signed_req["body"]["actorDid"],
                "requesterDeviceId": signed_req["body"]["actorDeviceId"],
                "boundCoordinate": next_coords,
                "boundGeneration": 0,
                "status": "open",
                "requestedAt": now_rfc,
                "expiresAt": exp_rfc,
                "reservation": {
                    "keyPackageRef": { "$bytes": signed_req["body"]["keyPackageRef"] },
                    "keyPackage": body["keyPackage"],
                }
            });
            let rc = st.sign_control_receipt(&cid, seq, signed_req, &next_coords);
            return Ok(ok_json(json!({
                "outcome": "joinedAwaitingLeaf",
                "conversationId": cid,
                "coordinates": next_coords,
                "entry": {
                    "$type": "blue.catbird.chat.defs#inviteLinkRedemptionEntry",
                    "entryId": rc["entryId"],
                    "conversationId": cid,
                    "seq": seq,
                    "signedRequest": signed_req,
                    "sequencerReceipt": rc["receipt"],
                    "receivedAt": rc["receivedAt"],
                    "next": next_coords,
                    "recovery": recovery,
                },
                "recovery": recovery,
            })));
        }
        if req.url.contains("/xrpc/blue.catbird.chat.listJoinRequests") {
            let q = parse_query(&req.url);
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let list = st.join_requests.get(&cid).cloned().unwrap_or_default();
            return Ok(ok_json(json!({ "requests": list })));
        }
        if req
            .url
            .contains("/xrpc/blue.catbird.chat.resolveJoinRequest")
        {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or(b"{}")).unwrap();
            let signed_req = &body["signedRequest"];
            let cid = signed_req["body"]["conversationId"]
                .as_str()
                .unwrap()
                .to_owned();
            let jr_id = signed_req["body"]["joinRequestId"]
                .as_str()
                .unwrap()
                .to_owned();
            let seq = st.next_convo_seq(&cid);
            let next_coords = &signed_req["body"]["next"];
            let rc = st.sign_control_receipt(&cid, seq, signed_req, next_coords);
            let mut jr = st
                .join_requests
                .get(&cid)
                .and_then(|v| v.iter().find(|item| item["joinRequestId"] == jr_id))
                .cloned()
                .unwrap_or_else(|| json!({"joinRequestId": jr_id, "conversationId": cid}));
            jr["status"] = json!("approved");
            jr["resolvedAt"] = rc["receivedAt"].clone();
            jr["resolvedByDid"] = json!(self.actor_did);
            return Ok(ok_json(json!({
                "coordinates": next_coords,
                "joinRequest": jr,
                "entry": {
                    "$type": "blue.catbird.chat.defs#joinRequestApprovedEntry",
                    "entryId": rc["entryId"],
                    "conversationId": cid,
                    "seq": seq,
                    "signedRequest": signed_req,
                    "sequencerReceipt": rc["receipt"],
                    "receivedAt": rc["receivedAt"],
                }
            })));
        }
        if req
            .url
            .contains("/xrpc/blue.catbird.chat.getLeafRecoveryInbox")
        {
            return Ok(ok_json(json!({ "requests": [] })));
        }

        Ok(err_json(
            404,
            vec![],
            json!({"error": "NotFound", "message": format!("unhandled mock URL {}", req.url)}),
        ))
    }
}

impl PlatformTransport for Od1cMockTransport {
    fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        if req.url.starts_with(WS_HOST_ORIGIN)
            || req
                .url
                .contains("/xrpc/com.atproto.space.getDelegationToken")
            || req.url.contains("/xrpc/com.atproto.space.createSpace")
            || req.url.contains("/xrpc/com.atproto.space.putRecord")
        {
            return self.execute_inner(req);
        }
        self.archive_auth
            .execute_for(&self.actor_did, &req, |raw| self.execute_inner(raw.clone()))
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

fn open_enrolled_client(
    did: &str,
    device_id: &str,
    storage_root: &std::path::Path,
    keystore: Arc<MemKeyStore>,
    state: Arc<Mutex<Od1cMockState>>,
    clock: Arc<TestClock>,
    mode: OpenMode,
) -> Arc<CatbirdMlsClient> {
    let cfg = CatbirdMlsClientConfig {
        account_did: did.to_owned(),
        device_id: device_id.to_owned(),
        storage_root: storage_root.to_string_lossy().into_owned(),
        home_ds_did: DS_DID.to_owned(),
        home_ds_endpoint: DS_URL.to_owned(),
        pds_endpoint: PDS_URL.to_owned(),
    };
    let hooks = SimClientHooks {
        clock,
        entropy: Arc::new(OsSimEntropy),
        ..SimClientHooks::system_default()
    };
    let transport: Arc<dyn PlatformTransport> = catbird_mls::client::traits::in_memory_public_reads(
        Arc::new(Od1cMockTransport::new(did, state)),
    );
    let client =
        CatbirdMlsClient::open_with_hooks_and_mode(cfg, keystore, transport, None, hooks, mode)
            .expect("open client");
    if mode == OpenMode::App {
        let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        client.enroll_device(&scopes).expect("enroll_device");
    }
    client
}

fn default_channel_binding(rkey: &str) -> WorkspaceBinding {
    WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY),
        channel_rkey: rkey.to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::Shared,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
    }
}

#[test]
fn test_od1c_proactive_lease_hit_and_refresh_after_four_and_half_minutes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111111",
        dir.path(),
        ks,
        state.clone(),
        clock.clone(),
        OpenMode::App,
    );
    alice.set_od1c_enforcement_enabled(true).unwrap();

    let cid1 = uuid::Uuid::new_v4().hyphenated().to_string();
    let cid2 = uuid::Uuid::new_v4().hyphenated().to_string();
    let binding1 = default_channel_binding("3m4od1cchan01");
    let binding2 = default_channel_binding("3m4od1cchan02");
    alice
        .create_channel_conversation(
            &cid1,
            DS_DID,
            vec![],
            Some("general".into()),
            None,
            binding1.clone(),
        )
        .unwrap();
    alice
        .create_channel_conversation(&cid2, DS_DID, vec![], Some("random".into()), None, binding2)
        .unwrap();

    // 1. Cold send mints 1 fresh delegation token and caches ~4.5m lease in SQLCipher.
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid1, &m1, "hello cold").unwrap();
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.delegation_calls.len(),
            1,
            "cold send must mint 1 delegation token"
        );
        assert!(
            st.send_calls[0].1,
            "cold sendMessage must attach delegationToken"
        );
    }
    let lease = alice
        .get_channel_delegation_lease(&binding1.channel_space_uri)
        .unwrap()
        .expect("lease persisted in SQLCipher");
    assert_eq!(
        lease.lease_expires_at_ms - lease.last_verified_at_ms,
        OD1C_PROACTIVE_LEASE_TTL_MS
    );

    // 2. Warm sends at +60s and +240s (including on sibling channel in SAME Space!) hit lease: 0 mints!
    clock.advance_ms(60_000);
    let m2 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid1, &m2, "hello warm 1").unwrap();
    clock.advance_ms(180_000); // total +240s (< 270s)
    let m3 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid2, &m3, "hello warm sibling channel")
        .unwrap();
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.delegation_calls.len(),
            1,
            "warm sends across same Space must mint 0 new tokens"
        );
        assert!(!st.send_calls[1].1, "warm send must omit delegationToken");
        assert!(
            !st.send_calls[2].1,
            "sibling channel in same Space shares lease"
        );
    }

    // 3. Past 4.5m (+271s total): proactively mints a NEW unique token (different jti).
    clock.advance_ms(31_000); // total +271s (> 270s)
    let m4 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid1, &m4, "hello expired proactive refresh")
        .unwrap();
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.delegation_calls.len(),
            2,
            "expired lease must proactively mint fresh token"
        );
        assert_ne!(
            st.delegation_calls[0].2, st.delegation_calls[1].2,
            "fresh token must have unique jti"
        );
        assert!(
            st.send_calls[3].1,
            "proactive refresh send must attach delegationToken"
        );
    }
}

#[test]
fn test_od1c_reactive_retry_on_channel_authorization_required() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_100_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111112",
        dir.path(),
        ks,
        state.clone(),
        clock.clone(),
        OpenMode::App,
    );

    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let binding = default_channel_binding("3m4od1creact1");
    alice
        .create_channel_conversation(
            &cid,
            DS_DID,
            vec![],
            Some("general".into()),
            None,
            binding.clone(),
        )
        .unwrap();
    // Seed a warm local lease so first attempt sends WITHOUT a token, simulating mls-ds cache eviction.
    alice
        .record_delegation_lease(&binding.channel_space_uri, &binding.group_did, None)
        .unwrap();
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::RequireDelegationOnceThenAccept;

    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m1, "reactive retry message")
        .unwrap();
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.send_calls.len(),
            2,
            "first send challenged, single retry succeeded"
        );
        assert!(!st.send_calls[0].1, "first attempt sent warm without token");
        assert!(
            st.send_calls[1].1,
            "reactive retry attached freshly minted token"
        );
        assert_eq!(st.delegation_calls.len(), 1);
    }

    // If server ALWAYS returns ChannelAuthorizationRequired, client MUST halt after single retry (no loop).
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::AlwaysRequireDelegation;
    let m2 = uuid::Uuid::new_v4().hyphenated().to_string();
    let err = alice
        .send_message(&cid, &m2, "persistent challenge")
        .unwrap_err();
    assert!(
        matches!(err, MLSError::ChannelAuthorizationRequired { .. }),
        "expected ChannelAuthorizationRequired after bounded single retry, got: {err:?}"
    );
    let st = state.lock().unwrap();
    assert_eq!(
        st.send_calls.len(),
        4,
        "must attempt at most initial + 1 reactive retry (no spin)"
    );
}

#[test]
fn test_od1c_concurrent_single_use_delegation_tokens_never_deduplicated() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_200_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111113",
        dir.path(),
        ks,
        state.clone(),
        clock,
        OpenMode::App,
    );
    let space_uri = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);

    let handles: Vec<_> = (0..6)
        .map(|_| {
            let c = alice.clone();
            let s = space_uri.clone();
            std::thread::spawn(move || c.mint_channel_delegation_token(&s, WS_GROUP_DID).unwrap())
        })
        .collect();
    let tokens: BTreeSet<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        tokens.len(),
        6,
        "all 6 concurrent single-use tokens must be unique"
    );

    let st = state.lock().unwrap();
    assert_eq!(
        st.delegation_calls.len(),
        6,
        "every call must reach PDS without deduplication"
    );
    let no_dedup_ids: BTreeSet<String> = st
        .delegation_calls
        .iter()
        .filter_map(|(_, hdr, _)| hdr.clone())
        .collect();
    assert_eq!(
        no_dedup_ids.len(),
        6,
        "every request must carry a distinct non-dedup header value"
    );
}

#[test]
fn test_od1c_429_respects_retry_after_no_spin_no_stale_allow() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_300_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111114",
        dir.path(),
        ks,
        state.clone(),
        clock.clone(),
        OpenMode::App,
    );
    alice.set_od1c_enforcement_enabled(true).unwrap();

    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let binding = default_channel_binding("3m4od1c429001");
    alice
        .create_channel_conversation(&cid, DS_DID, vec![], Some("general".into()), None, binding)
        .unwrap();

    state.lock().unwrap().send_behavior = MockSendAuthBehavior::RateLimited {
        retry_after_secs: 45,
    };
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    let err = alice.send_message(&cid, &m1, "hit rate limit").unwrap_err();
    assert!(
        matches!(
            err,
            MLSError::ChannelAuthRateLimited {
                retry_after_seconds: 45,
                ..
            }
        ),
        "429 must return typed ChannelAuthRateLimited(45), got: {err:?}"
    );
    let outage = alice.get_channel_auth_outage_state(&cid).unwrap();
    assert!(
        !outage.active,
        "429 MUST NEVER activate stale-allow outage banner"
    );
    assert_eq!(outage.retry_after_seconds, Some(45));

    let calls_before = state.lock().unwrap().send_calls.len();
    let del_before = state.lock().unwrap().delegation_calls.len();
    // Follow-up send within Retry-After window (20s < 45s) MUST NOT spin against PDS or mls-ds!
    clock.advance_ms(20_000);
    let err2 = alice.send_message(&cid, &m1, "hit rate limit").unwrap_err();
    assert!(matches!(err2, MLSError::ChannelAuthRateLimited { .. }));
    assert_eq!(
        state.lock().unwrap().send_calls.len(),
        calls_before,
        "must honor Retry-After without hitting mls-ds"
    );
    assert_eq!(
        state.lock().unwrap().delegation_calls.len(),
        del_before,
        "must honor Retry-After without spinning PDS"
    );

    // Once Retry-After elapses (46s > 45s), send succeeds cleanly!
    clock.advance_ms(26_000);
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::Accept {
        stale_allow_header: false,
        stale_allow_body: false,
    };
    alice.send_message(&cid, &m1, "hit rate limit").unwrap();
    let outage_after = alice.get_channel_auth_outage_state(&cid).unwrap();
    assert!(!outage_after.active);
    assert_eq!(outage_after.retry_after_seconds, None);
}

#[test]
fn test_od1c_channel_access_denied_and_delegation_token_rejected_halt_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_400_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111115",
        dir.path(),
        ks,
        state.clone(),
        clock,
        OpenMode::App,
    );
    alice.set_od1c_enforcement_enabled(true).unwrap();

    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let binding = default_channel_binding("3m4od1cdeny01");
    alice
        .create_channel_conversation(
            &cid,
            DS_DID,
            vec![],
            Some("general".into()),
            None,
            binding.clone(),
        )
        .unwrap();

    // 1. ChannelAccessDenied halts immediately with 0 retries and invalidates any cached lease.
    alice
        .record_delegation_lease(&binding.channel_space_uri, &binding.group_did, None)
        .unwrap();
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::ChannelAccessDenied;
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    let err = alice.send_message(&cid, &m1, "denied").unwrap_err();
    assert!(
        matches!(err, MLSError::ChannelAccessDenied { .. }),
        "got {err:?}"
    );
    assert_eq!(
        state.lock().unwrap().send_calls.len(),
        1,
        "ChannelAccessDenied must halt immediately (0 retries)"
    );
    let lease_after = alice
        .get_channel_delegation_lease(&binding.channel_space_uri)
        .unwrap()
        .unwrap();
    assert_eq!(
        lease_after.lease_expires_at_ms, 0,
        "ChannelAccessDenied must invalidate local lease"
    );

    // 2. DelegationTokenRejected halts immediately with 0 retries.
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::DelegationTokenRejected;
    let m2 = uuid::Uuid::new_v4().hyphenated().to_string();
    let err2 = alice.send_message(&cid, &m2, "rejected").unwrap_err();
    assert!(
        matches!(err2, MLSError::DelegationTokenRejected { .. }),
        "got {err2:?}"
    );
    assert_eq!(
        state.lock().unwrap().send_calls.len(),
        2,
        "DelegationTokenRejected must halt immediately (0 retries)"
    );
}

#[test]
fn test_od1c_legacy_pds_method_not_found_surfaces_spaces_unsupported_error() {
    // Pure classifier checks: ONLY 404 / MethodNotFound / XRPCNotSupported map to SpacesUnsupportedByPds!
    assert!(is_legacy_pds_spaces_unsupported(
        404,
        b"{\"error\":\"NotFound\"}"
    ));
    assert!(is_legacy_pds_spaces_unsupported(
        400,
        b"{\"error\":\"MethodNotFound\"}"
    ));
    assert!(is_legacy_pds_spaces_unsupported(
        501,
        b"{\"error\":\"XRPCNotSupported\"}"
    ));
    assert!(
        !is_legacy_pds_spaces_unsupported(400, b"{\"error\":\"InvalidRequest\"}"),
        "modern bsky.social PDS returning 400 InvalidRequest MUST NOT be misclassified as legacy unsupported"
    );
    assert!(!is_legacy_pds_spaces_unsupported(
        401,
        b"{\"error\":\"AuthRequired\"}"
    ));
    assert!(!is_legacy_pds_spaces_unsupported(
        500,
        b"{\"error\":\"InternalServerError\"}"
    ));

    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_500_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111116",
        dir.path(),
        ks,
        state.clone(),
        clock,
        OpenMode::App,
    );
    let space_uri = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);

    for behavior in [
        MockPdsDelegationBehavior::MethodNotFound,
        MockPdsDelegationBehavior::XrpcNotSupported,
        MockPdsDelegationBehavior::Http404,
    ] {
        state.lock().unwrap().pds_behavior = behavior.clone();
        let err = alice
            .mint_channel_delegation_token(&space_uri, WS_GROUP_DID)
            .unwrap_err();
        assert!(
            matches!(err, MLSError::SpacesUnsupportedByPds { .. }),
            "expected SpacesUnsupportedByPds for {behavior:?}, got {err:?}"
        );
        let ffi_err = MlsFfiError::from(err);
        assert!(matches!(
            ffi_err,
            MlsFfiError::SpacesUnsupportedByPds { .. }
        ));
    }

    // Modern PDS returning 400 InvalidRequest or 401 AuthRequired MUST NOT surface SpacesUnsupportedByPds!
    for behavior in [
        MockPdsDelegationBehavior::InvalidRequest400,
        MockPdsDelegationBehavior::Unauthorized401,
    ] {
        state.lock().unwrap().pds_behavior = behavior.clone();
        let err = alice
            .mint_channel_delegation_token(&space_uri, WS_GROUP_DID)
            .unwrap_err();
        assert!(
            !matches!(err, MLSError::SpacesUnsupportedByPds { .. }),
            "{behavior:?} MUST NOT produce SpacesUnsupportedByPds; got {err:?}"
        );
    }
}

#[test]
fn test_od1c_set_workspace_binding_happy_path_and_public_read_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_600_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111117",
        dir.path(),
        ks,
        state.clone(),
        clock,
        OpenMode::App,
    );

    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let initial_binding = default_channel_binding("3m4od1cbind01");
    alice
        .create_channel_conversation(
            &cid,
            DS_DID,
            vec![],
            Some("general".into()),
            None,
            initial_binding.clone(),
        )
        .unwrap();

    // 1. Happy path: admin registers/moves channelSpaceUri within same groupDid via signedSetWorkspaceBinding.
    let moved_binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: channels_space_uri(WS_GROUP_DID, "staff"),
        channel_rkey: "3m4od1cbind02".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::Shared,
        post_policy: ChannelPostPolicy::ModeratorsAndAdmins,
        predecessor_conversation_id: None,
    };
    let res = alice
        .set_workspace_binding(&cid, moved_binding.clone())
        .unwrap();
    assert_eq!(res.conversation_id, cid);
    assert_eq!(res.state_version, 1);
    assert_eq!(res.binding, moved_binding);
    assert!(alice.is_channel_od1c_enabled(&cid).unwrap());
    assert_eq!(state.lock().unwrap().set_binding_calls.len(), 1);

    // 2. Cross-group hijacking (changing immutable groupDid) fails closed locally before hitting network.
    let hijack = WorkspaceBinding {
        group_did: WS_OTHER_GROUP_DID.to_owned(),
        channel_space_uri: channels_space_uri(WS_OTHER_GROUP_DID, "default"),
        channel_rkey: "3m4od1chijack".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::Shared,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
    };
    let hijack_err = alice.set_workspace_binding(&cid, hijack).unwrap_err();
    assert!(
        hijack_err.to_string().contains("immutable"),
        "got {hijack_err:?}"
    );
    assert_eq!(
        state.lock().unwrap().set_binding_calls.len(),
        1,
        "local immutable groupDid check must not hit network"
    );

    // 3. publicRead: true Space rejected by mls-ds with PublicReadSpaceForbidden fails clearly without mutating state.
    let public_space = channels_space_uri(WS_GROUP_DID, "public-leak");
    state
        .lock()
        .unwrap()
        .public_read_spaces
        .insert(public_space.clone());
    let public_binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: public_space.clone(),
        channel_rkey: "3m4od1cpub001".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::Shared,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
    };
    let pub_err = alice
        .set_workspace_binding(&cid, public_binding)
        .unwrap_err();
    assert!(
        matches!(pub_err, MLSError::PublicReadSpaceForbidden { ref channel_space_uri, .. } if channel_space_uri == &public_space),
        "expected typed PublicReadSpaceForbidden, got: {pub_err:?}"
    );

    // 4. Subsequent rescue to a new private Space within the same groupDid succeeds at stateVersion 2
    //    (proving the rejected publicRead attempt did NOT mutate local coordinates) AND mints the
    //    delegation token against the TARGET Space (`channels/rescued`), never deadlocking on the old Space.
    let rescued_space = channels_space_uri(WS_GROUP_DID, "rescued");
    let rescued_binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: rescued_space.clone(),
        channel_rkey: "3m4od1cresc01".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::Shared,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
    };
    let rescued = alice
        .set_workspace_binding(&cid, rescued_binding.clone())
        .unwrap();
    assert_eq!(rescued.state_version, 2);
    assert_eq!(rescued.binding, rescued_binding);
    let last_del_url = state
        .lock()
        .unwrap()
        .delegation_calls
        .last()
        .unwrap()
        .0
        .clone();
    assert!(
        last_del_url.contains("rescued"),
        "setWorkspaceBinding rescue must mint delegation token for target Space, got: {last_del_url}"
    );
}

#[test]
fn test_od1c_global_static_invite_secret_stripping_on_create_and_update() {
    // 1. Pure record stripper preserves read tolerance and strips static inviteSecret under OD-1C.
    let legacy_json = json!({
        "$type": "blue.catbird.chat.channel",
        "channelMode": "mls",
        "conversationId": uuid::Uuid::new_v4().hyphenated().to_string(),
        "sequencerDid": DS_DID,
        "name": "legacy-channel",
        "order": 100,
        "historyVisibility": { "$type": "blue.catbird.chat.channel#historyShared" },
        "postPolicy": "allMembers",
        "joinAccess": {
            "$type": "blue.catbird.chat.channel#inviteLinkAccess",
            "inviteLinkId": uuid::Uuid::new_v4().hyphenated().to_string(),
            "inviteSecret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mode": "approvalRequired"
        },
        "archived": false,
        "createdAt": "2026-12-29T00:00:00.000Z"
    });
    let mut legacy_rec: ChannelRecord =
        serde_json::from_value(legacy_json).expect("read-tolerant legacy decode");
    assert!(strip_static_invite_secret_from_channel_record(
        &mut legacy_rec,
        true
    ));
    let serialized = serde_json::to_string(&legacy_rec).unwrap();
    assert!(
        !serialized.contains("inviteSecret"),
        "OD-1C update must strip inviteSecret completely"
    );
    assert!(
        matches!(
            legacy_rec.join_access,
            Some(ChannelJoinAccessRecord::DelegationAccess {
                approval_required: Some(true)
            })
        ),
        "must preserve approvalRequired semantics in DelegationAccess"
    );

    // 2. End-to-end WorkspaceClient with OD-1C enabled: create_workspace, create_channel, update_channel_category!
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_700_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111118",
        dir.path(),
        ks,
        state.clone(),
        clock,
        OpenMode::App,
    );
    alice.set_od1c_enforcement_enabled(true).unwrap();
    let ws = WorkspaceClient::with_mls_client(alice.clone()).with_od1c_enforcement(true);

    let created_ws = ws
        .create_workspace(CreateWorkspaceInput {
            host_origin: WS_HOST_ORIGIN.into(),
            host_did: WS_HOST_DID.into(),
            handle: "od1c.groups.phase4.test".into(),
            display_name: "OD-1C Workspace".into(),
            description: None,
            join_policy: Some("open".into()),
            meta_public_read: Some(false),
            stewards: vec![],
            admission_token: None,
            default_sequencer_did: DS_DID.into(),
            archive_indexer_did: None,
            default_history_visibility: Some(ChannelHistoryPolicy::Shared),
        })
        .unwrap();
    assert_eq!(created_ws.channels.len(), 1);
    assert_eq!(
        created_ws.channels[0].invite_secret, None,
        "OD-1C #general MUST NEVER populate inviteSecret"
    );
    assert_eq!(
        created_ws.channels[0].invite_link_id, None,
        "OD-1C #general uses DelegationAccess"
    );

    let ch = ws
        .create_channel(CreateChannelInput {
            group_did: WS_GROUP_DID.into(),
            host_origin: WS_HOST_ORIGIN.into(),
            host_did: WS_HOST_DID.into(),
            channel_space_uri: Some(channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY)),
            category_rkey: None,
            name: "engineering".into(),
            topic: Some("OD-1C eng".into()),
            order: 200,
            history_policy: ChannelHistoryPolicy::Shared,
            rolling_days: None,
            post_policy: ChannelPostPolicy::AllMembers,
            unlisted: false,
            allowed_roles: vec![],
            approval_required: Some(false),
            sequencer_did: DS_DID.into(),
        })
        .unwrap();
    assert_eq!(
        ch.invite_secret, None,
        "OD-1C create_channel MUST NEVER populate inviteSecret"
    );

    // Seed a legacy OD-1A channel record WITH inviteSecret into the mock Space, then run update_channel_category
    // under OD-1C -> must strip inviteSecret on write!
    let legacy_space = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);
    let legacy_rkey = "3m4od1cleg001".to_owned();
    let legacy_cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let legacy_space_rec = ChannelRecord {
        record_type: CHANNEL_COLLECTION.into(),
        channel_mode: "mls".into(),
        conversation_id: legacy_cid,
        sequencer_did: DS_DID.into(),
        category_rkey: None,
        name: "legacy".into(),
        topic: None,
        order: 300,
        history_visibility: ChannelHistoryVisibilityRecord::Shared { rolling_days: None },
        post_policy: ChannelPostPolicy::AllMembers,
        join_access: Some(ChannelJoinAccessRecord::InviteLinkAccess {
            invite_link_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            invite_secret: Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into()),
            mode: Some("open".into()),
        }),
        archived: Some(false),
        created_at: "2026-12-29T00:00:00.000Z".into(),
    };
    state
        .lock()
        .unwrap()
        .space_records
        .entry(legacy_space.clone())
        .or_default()
        .insert(
            (CHANNEL_COLLECTION.into(), legacy_rkey.clone()),
            serde_json::to_value(&legacy_space_rec).unwrap(),
        );
    let updated_dto = ws
        .update_channel_category(UpdateChannelCategoryInput {
            group_did: WS_GROUP_DID.into(),
            host_origin: WS_HOST_ORIGIN.into(),
            host_did: WS_HOST_DID.into(),
            channel_space_uri: legacy_space.clone(),
            channel_rkey: legacy_rkey.clone(),
            category_rkey: Some("3m4od1ccat001".into()),
            order: Some(350),
        })
        .unwrap();
    assert_eq!(
        updated_dto.invite_secret, None,
        "admin update under OD-1C MUST strip legacy inviteSecret"
    );
    let persisted = state
        .lock()
        .unwrap()
        .space_records
        .get(&legacy_space)
        .unwrap()
        .get(&(CHANNEL_COLLECTION.into(), legacy_rkey))
        .unwrap()
        .clone();
    assert!(
        !persisted.to_string().contains("inviteSecret"),
        "persisted Space record must contain zero inviteSecret: {persisted}"
    );
}

#[test]
fn test_od1c_approval_required_knock_without_invite_link_id() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_800_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks_a = Arc::new(MemKeyStore::new());
    let ks_b = Arc::new(MemKeyStore::new());

    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111119",
        dir_a.path(),
        ks_a,
        state.clone(),
        clock.clone(),
        OpenMode::App,
    );
    let bob = open_enrolled_client(
        BOB_DID,
        "22222222-2222-4222-8222-222222222221",
        dir_b.path(),
        ks_b,
        state.clone(),
        clock,
        OpenMode::App,
    );
    alice.set_od1c_enforcement_enabled(true).unwrap();
    bob.set_od1c_enforcement_enabled(true).unwrap();

    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let unlisted_space = channels_space_uri(WS_GROUP_DID, "mods");
    let binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: unlisted_space.clone(),
        channel_rkey: "3m4od1cmods01".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::Shared,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
    };
    alice
        .create_channel_conversation(&cid, DS_DID, vec![], Some("mods".into()), None, binding)
        .unwrap();

    // 1. Bob submits an approvalRequired knock WITHOUT inviteLinkId or inviteSecret!
    let knock_res = bob
        .join_channel_with_delegation(JoinChannelOd1cInput {
            group_did: WS_GROUP_DID.into(),
            host_origin: WS_HOST_ORIGIN.into(),
            host_did: WS_HOST_DID.into(),
            channel_space_uri: unlisted_space.clone(),
            channel_rkey: "3m4od1cmods01".into(),
            conversation_id: cid.clone(),
            sequencer_did: DS_DID.into(),
            approval_required: true,
        })
        .unwrap();
    assert_eq!(knock_res.outcome, RedeemInviteLinkOutcomeDto::JoinRequested);
    assert!(
        knock_res.invite_link_id.is_empty(),
        "linkless knock carries no inviteLinkId"
    );
    let jr = knock_res.join_request.expect("joinRequest returned");
    assert_eq!(jr.conversation_id, cid);
    assert_eq!(jr.requester_did, BOB_DID);
    assert!(jr.invite_link_id.is_empty());

    // Inspect wire body: NO inviteLinkId, NO linkProofSignature, HAS delegationToken + approvalRequired!
    {
        let st = state.lock().unwrap();
        let req_body = st.redeem_calls.last().unwrap();
        assert!(req_body["delegationToken"].as_str().is_some());
        assert_eq!(req_body["approvalRequired"], json!(true));
        assert!(req_body["signedRequest"]["body"]
            .get("inviteLinkId")
            .is_none());
        assert!(req_body["signedRequest"]["body"]
            .get("linkProofSignature")
            .is_none());
    }

    // 2. Admin Alice lists & independently verifies Bob's linkless knock, then approves it!
    let listed = alice.list_join_requests(&cid).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(
        listed[0].verified_redemption,
        "admin must verify linkless OD-1C knock via PDS device key"
    );
    assert_eq!(listed[0].requester_did, BOB_DID);
    let resolved = alice
        .resolve_join_request(&cid, &jr.join_request_id, true)
        .unwrap();
    assert!(resolved.approved);
    assert_eq!(resolved.join_request.requester_did, BOB_DID);

    // 3. Open-mode OD-1C linkless admission on default Space returns JoinedAwaitingLeaf without inviteLinkId.
    let cid_open = uuid::Uuid::new_v4().hyphenated().to_string();
    let open_res = bob
        .join_channel_with_delegation(JoinChannelOd1cInput {
            group_did: WS_GROUP_DID.into(),
            host_origin: WS_HOST_ORIGIN.into(),
            host_did: WS_HOST_DID.into(),
            channel_space_uri: channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY),
            channel_rkey: "3m4od1copen01".into(),
            conversation_id: cid_open.clone(),
            sequencer_did: DS_DID.into(),
            approval_required: false,
        })
        .unwrap();
    assert_eq!(
        open_res.outcome,
        RedeemInviteLinkOutcomeDto::JoinedAwaitingLeaf
    );
    assert!(open_res.invite_link_id.is_empty());
    assert!(open_res.recovery_request_id.is_some());
}

#[test]
fn test_od1c_stale_allow_outage_banner_propagation_and_recovery() {
    // Pure header/body detector check
    assert!(parse_stale_allow_signal(
        &[PlatformHttpHeader {
            name: "X-Catbird-Workspace-Host-Stale-Allow".into(),
            value: "true".into(),
        }],
        None
    ));
    assert!(parse_stale_allow_signal(
        &[],
        Some(&json!({"workspaceHostStaleAllow": true}))
    ));
    assert!(!parse_stale_allow_signal(
        &[],
        Some(&json!({"workspaceHostStaleAllow": false}))
    ));

    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_900_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());
    let alice = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111120",
        dir.path(),
        ks,
        state.clone(),
        clock.clone(),
        OpenMode::App,
    );
    alice.set_od1c_enforcement_enabled(true).unwrap();

    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let binding = default_channel_binding("3m4od1cout001");
    alice
        .create_channel_conversation(
            &cid,
            DS_DID,
            vec![],
            Some("general".into()),
            None,
            binding.clone(),
        )
        .unwrap();

    // First send succeeds normally, establishing last_verified_at_ms.
    let verified_at = clock.now_ms();
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid, &m1, "healthy send").unwrap();
    assert!(!alice.get_channel_auth_outage_state(&cid).unwrap().active);

    // Advance 5 minutes so proactive lease expires; group-host now enters outage and mls-ds replies
    // with X-Catbird-Workspace-Host-Stale-Allow: true + workspaceHostStaleAllow: true.
    clock.advance_ms(300_000);
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::Accept {
        stale_allow_header: true,
        stale_allow_body: true,
    };
    let m2 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid, &m2, "outage grace send").unwrap();

    let banner: ChannelAuthOutageState = alice.get_channel_auth_outage_state(&cid).unwrap();
    assert!(
        banner.active,
        "stale-allow send must activate non-blocking outage banner"
    );
    assert_eq!(banner.group_did.as_deref(), Some(WS_GROUP_DID));
    assert_eq!(
        banner.channel_space_uri.as_deref(),
        Some(binding.channel_space_uri.as_str())
    );
    assert_eq!(
        banner.stale_grace_expires_at,
        Some(verified_at + OD1C_STALE_ALLOW_GRACE_MS)
    );
    assert_eq!(banner.retry_after_seconds, None);
    assert!(banner.message.as_deref().is_some_and(|m| !m.is_empty()));
    assert_eq!(alice.list_active_channel_auth_outages().unwrap().len(), 1);

    // Host recovers -> healthy send clears outage banner!
    clock.advance_ms(10_000);
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::Accept {
        stale_allow_header: false,
        stale_allow_body: false,
    };
    let m3 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid, &m3, "recovered send").unwrap();
    let cleared = alice.get_channel_auth_outage_state(&cid).unwrap();
    assert!(!cleared.active, "healthy send must clear outage banner");
    assert!(alice.list_active_channel_auth_outages().unwrap().is_empty());
}

#[test]
fn test_od1c_multi_process_share_extension_lease_and_refresh_slot_coordination() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_001_000_000);
    let state = Arc::new(Mutex::new(Od1cMockState::new(clock.clone())));
    let ks = Arc::new(MemKeyStore::new());

    // Open TWO separate client instances against the SAME App-Group SQLCipher DB file,
    // simulating main iOS app + iOS Share Extension (`OpenMode::App` and `OpenMode::PushExtension`).
    let main_app = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111121",
        dir.path(),
        ks.clone(),
        state.clone(),
        clock.clone(),
        OpenMode::App,
    );
    let share_ext = open_enrolled_client(
        ALICE_DID,
        "11111111-1111-4111-8111-111111111121",
        dir.path(),
        ks,
        state.clone(),
        clock.clone(),
        OpenMode::PushExtension,
    );

    let space_uri = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);

    // 1. Cold cache: main_app acquires the refresh slot via BEGIN IMMEDIATE on shared SQLCipher WAL.
    let slot_main = main_app
        .try_acquire_delegation_refresh_slot(&space_uri, WS_GROUP_DID, "ios-main-app", Some(15_000))
        .unwrap();
    assert!(slot_main.acquired);
    assert!(!slot_main.existing_lease_valid);
    assert_eq!(slot_main.holder_id, "ios-main-app");

    // 2. Concurrently, share_ext tries to acquire -> sees main_app holds slot, does NOT race OAuth refresh!
    let slot_ext_contended = share_ext
        .try_acquire_delegation_refresh_slot(
            &space_uri,
            WS_GROUP_DID,
            "ios-share-ext",
            Some(15_000),
        )
        .unwrap();
    assert!(!slot_ext_contended.acquired);
    assert!(!slot_ext_contended.existing_lease_valid);
    assert_eq!(slot_ext_contended.holder_id, "ios-main-app");

    // 3. main_app completes token mint + records proactive ~4.5m lease in shared SQLCipher.
    let lease = main_app
        .record_delegation_lease(&space_uri, WS_GROUP_DID, None)
        .unwrap();
    assert_eq!(
        lease.lease_expires_at_ms,
        clock.now_ms() + OD1C_PROACTIVE_LEASE_TTL_MS
    );

    // 4. share_ext checks slot again -> immediately observes valid shared lease across WAL (0 OAuth refresh)!
    let slot_ext_warm = share_ext
        .try_acquire_delegation_refresh_slot(
            &space_uri,
            WS_GROUP_DID,
            "ios-share-ext",
            Some(15_000),
        )
        .unwrap();
    assert!(!slot_ext_warm.acquired);
    assert!(slot_ext_warm.existing_lease_valid);
    assert_eq!(
        slot_ext_warm.lease_expires_at_ms,
        Some(lease.lease_expires_at_ms)
    );

    // 5. After lease expires (+275s), if main_app crashes while holding a slot, share_ext safely takes
    //    over once the 15s slot TTL elapses!
    clock.advance_ms(275_000);
    let crashed_slot = main_app
        .try_acquire_delegation_refresh_slot(
            &space_uri,
            WS_GROUP_DID,
            "ios-main-crashed",
            Some(15_000),
        )
        .unwrap();
    assert!(crashed_slot.acquired);
    clock.advance_ms(16_000);
    let takeover = share_ext
        .try_acquire_delegation_refresh_slot(
            &space_uri,
            WS_GROUP_DID,
            "ios-share-ext",
            Some(15_000),
        )
        .unwrap();
    assert!(
        takeover.acquired,
        "share_ext must cleanly recover expired refresh slot"
    );
    assert_eq!(takeover.holder_id, "ios-share-ext");
    share_ext
        .release_delegation_refresh_slot(&space_uri, "ios-share-ext")
        .unwrap();

    // 6. Verify outage state persisted by one process is visible from the other process across WAL.
    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let binding = default_channel_binding("3m4od1cshare1");
    main_app.set_od1c_enforcement_enabled(true).unwrap();
    main_app
        .create_channel_conversation(&cid, DS_DID, vec![], Some("general".into()), None, binding)
        .unwrap();
    state.lock().unwrap().send_behavior = MockSendAuthBehavior::Accept {
        stale_allow_header: true,
        stale_allow_body: true,
    };
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    main_app
        .send_message(&cid, &m1, "share-ext outage check")
        .unwrap();
    let ext_outage = share_ext.get_space_auth_outage_state(&space_uri).unwrap();
    assert!(
        ext_outage.active,
        "share_ext must observe outage banner across shared SQLCipher WAL"
    );
    assert_eq!(ext_outage.group_did.as_deref(), Some(WS_GROUP_DID));
}
