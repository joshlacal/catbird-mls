//! Phase 2 Integration Tests for Scalable MLS Channels Core (`Task W2-3`).
//!
//! Exercises the real `CatbirdMlsClient`, real `MLSContext` (`MlsEngineContext`), real OpenMLS
//! `0x0010` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`), real CARv1 PDS `blue.catbird.chat.device`
//! proofs (`NativeArchiveAuthFixture`), real ES256 `I13` sequencer receipts, and real
//! `process_push_notification_with_hooks`:
//!
//! 1. Out-of-band `getRatchetTree` on `channel` Welcomes (omitting inline extension `2`) +
//!    1-bit tampered tree fails closed (`O8`) while preserving Bob's one-time KeyPackage.
//! 2. Compact `0xFF01` `rosterHash` verified against paginated `getConversationRoster`
//!    (including `409 SnapshotChanged` restart and tamper fail-closed) + auto-rotate channel
//!    invite links at 100 denial entries.
//! 3. `signedBatchMembershipFulfillment` committer & recipient:
//!    - Strict `D-2`/`O13` non-mixing (`joinAdd` never mixed with sibling `add`/`replace`).
//!    - Multi-recipient batch bundling + server 1-recipient Welcome rebuild +
//!      `sharedEncryptedGroupInfoSha256` & `encryptedGroupSecretsSha256` verification & tamper
//!      rejection.
//!    - Generation-scoped `add`/`replace`/`requestLeave` on `channel`.
//! 4. Deterministic-jitter committer spreading (`SHA256(cid || epoch || deviceId)` in `0..=3000 ms`
//!    for `> 10` leaves, `0 ms` for `<= 10`, zero desktop/daemon priority) with clock gating.
//! 5. Tree healing (24h jittered foreground join self-update + >128-ct blank-subtree hash lottery
//!    with per-channel rate limit) and relaxed active-sender PCS on `channel` (`>= 500` sent or
//!    `>= 14d` active; passive lurker skipped; `group` unchanged).
//! 6. Scheduled `D-1` verification without join storm:
//!    - Synchronous on join: ONLY own + fulfilling committer + `metadataAuthorProof` admin leaf.
//!    - Synchronous 1-proof/Add on inbound Add commit.
//!    - Bounded 5-way background backlog catches silent unverified leaf (`fully_verified == false`).
//!    - JIT receive quarantines unverified/conflicting sender (`O12`, never inserts into `messages`).
//! 7. 60-day dormant-leaf batch cleanup removes dormant leaves without removing logical participants.
//! 8. Per-channel push modes (`all | mentions | muted`, default `mentions` >50 members) +
//!    content-free wake handling in `push/processor.rs` for `channel > 100` leaves (zero
//!    `MlsGroup` load / zero `fetch_missing_entries` calls).
//! 9. Workstream C `C-Q1` (`openmls#2316`): damaged Welcome passed to `MLSContext::process_welcome`
//!    fails closed AND preserves Bob's one-time KeyPackage so the real Welcome immediately succeeds.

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
use catbird_mls::client::channel_scaling::{
    channel_committer_spread_ready_key, channel_d1_state_key, channel_join_self_update_due_key,
    channel_last_commit_ct_key, channel_last_path_update_ms_key, channel_leaf_count_key,
    channel_member_count_key, channel_notification_mode_key, channel_own_sent_since_update_key,
    channel_tree_heal_last_ms_key, compute_canonical_roster_hash,
    compute_committer_jitter_delay_ms, evaluate_tree_healing_lottery,
    extract_ratchet_tree_occupancy, occupancy_leaf_has_blank_ancestor,
    parse_welcome_wire_components, plan_membership_fulfillment_batches,
    ratchet_tree_leaf_has_blank_ancestor, rebuild_single_recipient_welcome,
    should_run_channel_pcs_self_update, validate_batch_composition, BatchRecoveryKind,
    ChannelNotificationMode, ChannelRosterParticipant, PendingLeaveCandidate,
    PendingRecoveryCandidate, PlannedBatchKind, CHANNEL_INVITE_DENIAL_AUTO_ROTATE_THRESHOLD,
};
use catbird_mls::client::chat_wire;
use catbird_mls::client::invite_link::{
    self, decode_invite_link_fragment, verified_invite_links_key, VerifiedInviteLinkTable,
};
use catbird_mls::client::{
    account_did_hash_hex, CatbirdMlsClient, CatbirdMlsClientConfig, CreateInviteLinkInput,
    InviteLinkModeDto, PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse,
    PlatformKeyStore, PlatformTransport, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::metadata::{ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding};
use catbird_mls::push::{
    process_push_notification_with_hooks, AuthorizedPeerDeviceKey, PushFetchBundle,
    PushFetchTransport, PushKeystore, PushWakePayload,
};
use catbird_mls::sim_hooks::{OsSimEntropy, SimClientHooks, SimClock};
use catbird_mls::workspaces::{
    build_channels_space_policy, channels_space_uri, JoinChannelInput, CHANNEL_COLLECTION,
    DEFAULT_CHANNELS_SKEY, SPACE_POLICY_COLLECTION,
};
use catbird_mls::MLSError;
#[cfg(feature = "legacy-orchestrator")]
use catbird_mls::{KeyPackageData, KeychainAccess, MLSContext};
use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
use native_archive_auth::NativeArchiveAuthFixture;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::{json, Value};
use tls_codec::{Deserialize as _, Serialize as _};

const DS_DID: &str = "did:web:ds.catbird.blue";
const DS_URL: &str = "https://ds.catbird.blue";
const PDS_URL: &str = "https://pds.catbird.blue";
const WS_GROUP_DID: &str = "did:plc:wsphase2groupaaaaaaaaaaa";
const WS_HOST_ORIGIN: &str = "https://groups.phase2.test";
const WS_HOST_DID: &str = "did:web:groups.phase2.test";

const ALICE_DID: &str = "did:plc:alicephase2aaaaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobphase2bbbbbbbbbbbbbbb";
const CAROL_DID: &str = "did:plc:carolphase2ccccccccccccc";
const DAVE_DID: &str = "did:plc:davephase2dddddddddddddd";
const MALLORY_DID: &str = "did:plc:malloryphase2mmmmmmmmmmm";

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
                getrandom::fill(&mut k).expect("OS CSPRNG");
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

struct NsePushKeystore(Arc<MemKeyStore>);

impl PushKeystore for NsePushKeystore {
    fn load_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        self.0
            .map
            .lock()
            .unwrap()
            .get(&format!("db:{account_did_hash}"))
            .cloned()
            .ok_or_else(|| MLSError::Internal("push DB key missing".into()))
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.0.map.lock().unwrap().get(&key_id).cloned())
    }

    fn load_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        Ok(Some("push-test-dpop-token".into()))
    }
}

struct CountingPushTransport {
    fetch_calls: AtomicUsize,
}

impl CountingPushTransport {
    fn new() -> Self {
        Self {
            fetch_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.fetch_calls.load(Ordering::SeqCst)
    }
}

impl PushFetchTransport for CountingPushTransport {
    fn fetch_missing_entries(
        &self,
        _query: String,
        _headers: Vec<PlatformHttpHeader>,
        _dpop_token: String,
    ) -> Result<PushFetchBundle, MLSError> {
        self.fetch_calls.fetch_add(1, Ordering::SeqCst);
        Err(MLSError::Internal(
            "CountingPushTransport must NOT be called for suppressed or content-free channel wakes"
                .into(),
        ))
    }

    fn get_authorized_device_keys(
        &self,
        _did: String,
        _chat_dpop_token: Option<String>,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        Ok(Vec::new())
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

    fn set_ms(&self, value: i64) {
        self.0.store(value, Ordering::SeqCst);
    }
}

impl SimClock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Phase2DsState {
    receipt_sk: P256SigningKey,
    clock: Arc<TestClock>,
    pds_records: BTreeMap<(String, String, String), Value>,
    dr_keys: BTreeMap<String, Vec<(String, Value, Value)>>,
    device_keys: BTreeMap<(String, String), [u8; 32]>,
    convo_kps: BTreeMap<(String, String), Vec<Value>>,
    conversations: BTreeMap<String, Value>,
    entries: BTreeMap<String, Vec<Value>>,
    pending_welcomes: BTreeMap<(String, String), Vec<Value>>,
    leaf_recoveries: BTreeMap<String, Vec<Value>>,
    leave_requests: BTreeMap<String, Vec<Value>>,
    reset_requests: BTreeMap<String, Vec<Value>>,
    invite_links: BTreeMap<String, Value>,
    public_groups: BTreeMap<(String, i64), PublicGroup>,
    ratchet_trees: BTreeMap<(String, i64, u64, String), Vec<u8>>,
    roster_versions: BTreeMap<String, i64>,
    dormant_leaves: BTreeSet<(String, String)>,
    push_levels: BTreeMap<(String, String), String>,
    // Workspace mock state (for OD-1A `joinAdd` verification on channels).
    ws_members: BTreeSet<String>,
    ws_channel_records: Vec<(String, Value)>,
    // Fault injection & telemetry switches.
    tamper_next_ratchet_tree_bit: bool,
    tamper_next_rebuilt_welcome_for: Option<(String, String)>,
    roster_page_limit_override: Option<usize>,
    inject_snapshot_changed_once: bool,
    tamper_roster_hash: bool,
    force_roster_truncated: bool,
    get_ratchet_tree_calls: usize,
    get_roster_calls: usize,
    batch_fulfillment_commits: usize,
    close_conversation_calls: usize,
    last_reset_manifest_participants: Vec<String>,
    pds_record_reads_by_did: BTreeMap<String, usize>,
}

struct Phase2Network {
    inner: Mutex<Phase2DsState>,
    archive_auth: NativeArchiveAuthFixture,
}

impl Phase2Network {
    fn new(clock: Arc<TestClock>) -> Arc<Self> {
        let clock_for_auth = Arc::clone(&clock);
        let now_fn: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(move || clock_for_auth.now_ms());
        let mut ws_members = BTreeSet::new();
        for did in [ALICE_DID, BOB_DID, CAROL_DID, DAVE_DID, MALLORY_DID] {
            ws_members.insert(did.to_owned());
        }
        Arc::new(Self {
            inner: Mutex::new(Phase2DsState {
                receipt_sk: {
                    let mut seed = [0u8; 32];
                    getrandom::fill(&mut seed).expect("OS CSPRNG");
                    P256SigningKey::from_slice(&seed).expect("valid P-256 seed")
                },
                clock,
                pds_records: BTreeMap::new(),
                dr_keys: BTreeMap::new(),
                device_keys: BTreeMap::new(),
                convo_kps: BTreeMap::new(),
                conversations: BTreeMap::new(),
                entries: BTreeMap::new(),
                pending_welcomes: BTreeMap::new(),
                leaf_recoveries: BTreeMap::new(),
                leave_requests: BTreeMap::new(),
                reset_requests: BTreeMap::new(),
                invite_links: BTreeMap::new(),
                public_groups: BTreeMap::new(),
                ratchet_trees: BTreeMap::new(),
                roster_versions: BTreeMap::new(),
                dormant_leaves: BTreeSet::new(),
                push_levels: BTreeMap::new(),
                ws_members,
                ws_channel_records: Vec::new(),
                tamper_next_ratchet_tree_bit: false,
                tamper_next_rebuilt_welcome_for: None,
                roster_page_limit_override: None,
                inject_snapshot_changed_once: false,
                tamper_roster_hash: false,
                force_roster_truncated: false,
                get_ratchet_tree_calls: 0,
                get_roster_calls: 0,
                batch_fulfillment_commits: 0,
                close_conversation_calls: 0,
                last_reset_manifest_participants: Vec::new(),
                pds_record_reads_by_did: BTreeMap::new(),
            }),
            archive_auth: NativeArchiveAuthFixture::new(ALICE_DID, now_fn),
        })
    }

    fn receipt_did_doc(&self) -> Value {
        let g = self.inner.lock().unwrap();
        let compressed = g
            .receipt_sk
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let mut prefixed = Vec::with_capacity(2 + compressed.len());
        prefixed.extend_from_slice(&[0x80, 0x24]);
        prefixed.extend_from_slice(&compressed);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &prefixed);
        json!({
            "id": DS_DID,
            "verificationMethod": [{
                "id": format!("{DS_DID}#mls-receipt-1"),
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

        if let Some(raw_did) = url.strip_prefix("https://plc.directory/") {
            let did = raw_did.split('?').next().unwrap_or(raw_did).to_owned();
            let pds_endpoint = if did == WS_GROUP_DID {
                WS_HOST_ORIGIN
            } else {
                PDS_URL
            };
            return ok_json(json!({
                "id": did,
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": pds_endpoint,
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
                        "serviceEndpoint": PDS_URL,
                    }]
                }
            }));
        }
        if url.ends_with("/.well-known/did.json") {
            if url.starts_with(WS_HOST_ORIGIN) {
                return ok_json(json!({
                    "id": WS_HOST_DID,
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": WS_HOST_ORIGIN,
                    }]
                }));
            }
            return ok_json(self.receipt_did_doc());
        }
        if url.contains("/xrpc/com.atproto.server.getServiceAuth") {
            let aud = q.get("aud").cloned().unwrap_or_default();
            let lxm = q.get("lxm").cloned().unwrap_or_default();
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
            let pay = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({ "iss": account, "aud": aud, "lxm": lxm })).unwrap(),
            );
            let sig = URL_SAFE_NO_PAD.encode(b"mock-svc-sig");
            return ok_json(json!({ "token": format!("{hdr}.{pay}.{sig}") }));
        }
        if url.contains("/xrpc/com.atproto.space.getDelegationToken") {
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
            let pay = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": account,
                    "aud": q.get("aud").cloned().unwrap_or_default(),
                    "space": q.get("space").cloned().unwrap_or_default(),
                }))
                .unwrap(),
            );
            let sig = URL_SAFE_NO_PAD.encode(b"mock-del-sig");
            return ok_json(json!({ "token": format!("{hdr}.{pay}.{sig}") }));
        }

        let mut g = self.inner.lock().unwrap();

        // PDS repo endpoints (delegated from `archive_auth.execute_for` which mirrors device records).
        if url.contains("/xrpc/com.atproto.repo.createRecord") {
            let repo = body_json["repo"].as_str().unwrap_or_default().to_owned();
            let coll = body_json["collection"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let rkey = body_json["rkey"].as_str().unwrap_or_default().to_owned();
            let rec = body_json["record"].clone();
            g.pds_records
                .insert((repo.clone(), coll.clone(), rkey.clone()), rec);
            return ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rkey}"),
                "cid": "bafyreimock",
            }));
        }
        if url.contains("/xrpc/com.atproto.repo.putRecord") {
            let repo = body_json["repo"].as_str().unwrap_or_default().to_owned();
            let coll = body_json["collection"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let rkey = body_json["rkey"].as_str().unwrap_or_default().to_owned();
            let rec = body_json["record"].clone();
            g.pds_records
                .insert((repo.clone(), coll.clone(), rkey.clone()), rec);
            return ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rkey}"),
                "cid": "bafyreimock",
            }));
        }
        if url.contains("/xrpc/com.atproto.repo.getRecord") {
            let repo = q.get("repo").cloned().unwrap_or_default();
            let coll = q.get("collection").cloned().unwrap_or_default();
            let rkey = q.get("rkey").cloned().unwrap_or_default();
            let Some(val) = g
                .pds_records
                .get(&(repo.clone(), coll.clone(), rkey.clone()))
                .cloned()
            else {
                return xrpc_error(400, "RecordNotFound", "record not found");
            };
            return ok_json(json!({
                "uri": format!("at://{repo}/{coll}/{rkey}"),
                "cid": "bafyreimock",
                "value": val,
            }));
        }
        if url.contains("/xrpc/com.atproto.repo.deleteRecord") {
            let repo = body_json["repo"].as_str().unwrap_or_default().to_owned();
            let coll = body_json["collection"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let rkey = body_json["rkey"].as_str().unwrap_or_default().to_owned();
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
                        "value": val,
                    })
                })
                .collect();
            return ok_json(json!({ "records": records }));
        }
        if url.contains("/xrpc/com.atproto.sync.getRepoStatus") {
            let did = q.get("did").cloned().unwrap_or_default();
            return ok_json(json!({ "did": did, "active": true, "rev": "mock" }));
        }
        if url.contains("/xrpc/blue.catbird.chat.publishDirectRequestKeys") {
            let b = &body_json["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap_or_default().to_owned();
            let dev = b["actorDeviceId"].as_str().unwrap_or_default().to_owned();
            for item in b["keys"].as_array().cloned().unwrap_or_default() {
                g.dr_keys.entry(did.clone()).or_default().push((
                    dev.clone(),
                    item["keyPackage"].clone(),
                    item["grant"].clone(),
                ));
            }
            return ok_json(json!({ "published": true }));
        }

        // Workspace host endpoints (for OD-1A `joinAdd` verification).
        if url.contains("/xrpc/org.atgrp.internal.getGroup") {
            let space_uri = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);
            let policy = serde_json::to_value(
                build_channels_space_policy(DEFAULT_CHANNELS_SKEY, false, &["member".into()], &[])
                    .unwrap(),
            )
            .unwrap();
            return ok_json(json!({
                "group": {
                    "did": WS_GROUP_DID,
                    "handle": "phase2.groups.test",
                    "displayName": "Phase 2 Workspace",
                    "memberCount": g.ws_members.len(),
                    "viewer": { "member": true, "roles": [{ "role": "admin" }], "actions": [] }
                },
                "spaces": [{
                    "uri": space_uri,
                    "spaceType": "blue.catbird.chat.channels",
                    "policy": policy,
                }]
            }));
        }
        if url.contains("/xrpc/org.atgrp.internal.listMembers") {
            let members: Vec<Value> = g
                .ws_members
                .iter()
                .map(|did| {
                    let role = if did == ALICE_DID { "admin" } else { "member" };
                    json!({ "actor": { "did": did }, "roles": [{ "role": role }] })
                })
                .collect();
            return ok_json(json!({ "members": members }));
        }
        if url.contains("/xrpc/org.atgrp.internal.listSpaceRecords")
            || url.contains("/xrpc/com.atproto.space.listRecords")
        {
            let mut recs = Vec::new();
            if url.contains(SPACE_POLICY_COLLECTION) {
                let policy = serde_json::to_value(
                    build_channels_space_policy(
                        DEFAULT_CHANNELS_SKEY,
                        false,
                        &["member".into()],
                        &[],
                    )
                    .unwrap(),
                )
                .unwrap();
                recs.push(json!({
                    "uri": format!("at://{WS_GROUP_DID}/{SPACE_POLICY_COLLECTION}/self"),
                    "cid": "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                    "repo": WS_GROUP_DID,
                    "value": policy,
                    "createdAt": "2026-12-28T00:00:00.000Z",
                }));
            } else if url.contains(CHANNEL_COLLECTION) {
                for (rk, val) in &g.ws_channel_records {
                    recs.push(json!({
                        "uri": format!("at://{WS_GROUP_DID}/{CHANNEL_COLLECTION}/{rk}"),
                        "cid": "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                        "repo": WS_GROUP_DID,
                        "value": val,
                        "createdAt": "2026-12-28T00:00:00.000Z",
                    }));
                }
            }
            return ok_json(json!({ "records": recs }));
        }
        if url.contains("/xrpc/com.atproto.space.getRecord") {
            let rkey = q.get("rkey").cloned().unwrap_or_default();
            if let Some((_, val)) = g.ws_channel_records.iter().find(|(rk, _)| rk == &rkey) {
                return ok_json(json!({
                    "uri": format!("{}/{CHANNEL_COLLECTION}/{rkey}", q.get("space").cloned().unwrap_or_default()),
                    "value": val,
                }));
            }
            return xrpc_error(404, "RecordNotFound", "record not found");
        }

        // MLS DS endpoints
        if url.contains("/xrpc/blue.catbird.chat.enrollDevice") {
            let b = &body_json["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap().to_owned();
            let dev = b["deviceId"].as_str().unwrap().to_owned();
            let key: [u8; 32] = chat_wire::json_bytes(&b["signaturePublicKey"])
                .unwrap()
                .try_into()
                .unwrap();
            let kps = b["keyPackages"].as_array().cloned().unwrap_or_default();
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
                "verificationTier": "verified",
                "createdAt": "2026-12-28T00:00:00.000Z",
                "updatedAt": "2026-12-28T00:00:00.000Z",
                "availablePackageCount": 2,
                "reservedPackageCount": 0,
            }}));
        }

        if url.contains("/xrpc/blue.catbird.chat.replenishKeyPackages") {
            let b = &body_json["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap().to_owned();
            let dev = b["actorDeviceId"].as_str().unwrap().to_owned();
            let kps = b["keyPackages"].as_array().cloned().unwrap_or_default();
            let entry = g.convo_kps.entry((did, dev)).or_default();
            entry.extend(kps);
            return ok_json(json!({ "availablePackageCount": entry.len() }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getOwnDevices") {
            let items: Vec<Value> = g
                .device_keys
                .iter()
                .filter(|((owner, _), _)| owner == account)
                .map(|((owner, dev), key)| {
                    json!({ "device": {
                        "deviceId": dev,
                        "keyId": derive_key_id(key),
                        "signaturePublicKey": { "$bytes": STANDARD.encode(key) },
                        "authGeneration": 1,
                        "status": "active",
                        "verificationTier": "verified",
                        "createdAt": "2026-12-28T00:00:00.000Z",
                        "updatedAt": "2026-12-28T00:00:00.000Z",
                        "availablePackageCount": g.convo_kps.get(&(owner.clone(), dev.clone())).map_or(0, Vec::len),
                        "reservedPackageCount": 0,
                    }})
                })
                .collect();
            return ok_json(json!({
                "items": items,
                "hasMore": false,
                "snapshotExpiresAt": "2099-01-01T00:00:00.000Z",
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.createConversation") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["conversationId"].as_str().unwrap().to_owned();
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
                    "conversationKind": b["conversationKind"].as_str().unwrap_or("group"),
                    "sequencerDid": DS_DID,
                    "coordinates": coords.clone(),
                    "participants": parts,
                    "leaves": [b["manifest"]["actorLeaf"]],
                    "metadataSnapshot": b["metadataSnapshot"],
                    "snapshotSeq": 1,
                }),
            );
            // Track PublicGroup from genesis GroupInfo (`[2, 4]`) for OOB `getRatchetTree`.
            if let Ok(ggi_bytes) = chat_wire::json_bytes(&b["genesisGroupInfo"]["bytes"]) {
                if let Ok(msg) = MlsMessageIn::tls_deserialize_exact(&ggi_bytes) {
                    if let MlsMessageBodyIn::GroupInfo(vgi) = msg.extract() {
                        if let Some(rt_ext) = vgi.extensions().ratchet_tree() {
                            let rt_in = rt_ext.ratchet_tree().clone();
                            let prov = SimClientHooks::system_default()
                                .openmls_provider(openmls_memory_storage::MemoryStorage::default());
                            if let Ok((pg, _)) = PublicGroup::from_external_with_lifetime_policy(
                                prov.crypto(),
                                prov.storage(),
                                rt_in,
                                vgi,
                                ProposalStore::new(),
                                LeafNodeLifetimePolicy::Skip,
                            ) {
                                let th = hex::encode(pg.group_context().tree_hash());
                                let ep = pg.group_context().epoch().as_u64();
                                let gen = coords["generation"].as_i64().unwrap_or(0);
                                if let Ok(bytes) = pg.export_ratchet_tree().tls_serialize_detached()
                                {
                                    g.ratchet_trees.insert((cid.clone(), gen, ep, th), bytes);
                                }
                                g.public_groups.insert((cid.clone(), gen), pg);
                            }
                        }
                    }
                }
            }
            g.roster_versions.insert(cid.clone(), 1);
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#creationEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": 1,
                "signedRequest": sr,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = control_receipt(&g, &entry, &coords);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());
            return ok_json(json!({
                "conversation": {
                    "conversationId": cid,
                    "sequencerDid": DS_DID,
                    "coordinates": coords,
                },
                "entry": entry,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.createInviteLink") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["conversationId"].as_str().unwrap().to_owned();
            let next_coords = b["next"].clone();
            let next_seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let link_id = b["inviteLinkId"].as_str().unwrap().to_owned();
            let view = json!({
                "inviteLinkId": link_id,
                "conversationId": cid,
                "generation": next_coords["generation"],
                "createdSeq": next_seq,
                "createdByDid": b["actorDid"],
                "createdByDeviceId": b["actorDeviceId"],
                "inviteKeyId": b["inviteKeyId"],
                "invitePublicKey": b["invitePublicKey"],
                "mode": b["mode"],
                "allowedDids": b.get("allowedDids"),
                "maxUses": b.get("maxUses"),
                "useCount": 0,
                "expiresAt": b.get("expiresAt"),
                "status": "active",
                "createdAt": b["signedAt"],
                "replacedByInviteLinkId": Value::Null,
            });
            if let Some(replace_id) = b.get("replaceInviteLinkId").and_then(Value::as_str) {
                if let Some(old) = g.invite_links.get_mut(replace_id) {
                    old["view"]["status"] = json!("revoked");
                    old["view"]["replacedByInviteLinkId"] = json!(link_id);
                }
            }
            g.invite_links.insert(
                link_id,
                json!({
                    "view": view.clone(),
                    "encryptedPreview": body_json["encryptedPreview"],
                    "previewNonce": { "$bytes": b["previewNonce"] },
                }),
            );
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#inviteLinkCreatedEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": next_seq,
                "signedRequest": sr,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = control_receipt(&g, &entry, &next_coords);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());
            if let Some(st) = g.conversations.get_mut(&cid) {
                st["coordinates"] = next_coords.clone();
                st["snapshotSeq"] = json!(next_seq);
            }
            return ok_json(json!({
                "inviteLink": view,
                "coordinates": next_coords,
                "entry": entry,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getInviteLinkPreview") {
            let link_id = q.get("inviteLinkId").cloned().unwrap_or_default();
            let Some(rec) = g.invite_links.get(&link_id) else {
                return ok_json(json!({ "active": false, "inactiveReason": "notFound" }));
            };
            let view = &rec["view"];
            if view["status"].as_str() != Some("active") {
                return ok_json(json!({
                    "active": false,
                    "inactiveReason": view["status"].as_str().unwrap_or("revoked"),
                }));
            }
            let cid = view["conversationId"].as_str().unwrap_or_default();
            let member_count = g
                .conversations
                .get(cid)
                .and_then(|st| st["participants"].as_array())
                .map(|a| a.len())
                .unwrap_or(1);
            let mut out = json!({
                "active": true,
                "mode": view["mode"],
                "encryptedPreview": rec["encryptedPreview"],
                "previewNonce": rec["previewNonce"],
                "memberCount": member_count,
                "restrictedByAllowlist": view.get("allowedDids").is_some_and(|v| !v.is_null()),
            });
            if let Some(exp) = view.get("expiresAt").filter(|v| !v.is_null()) {
                out["expiresAt"] = exp.clone();
            }
            return ok_json(out);
        }

        if url.contains("/xrpc/blue.catbird.chat.listInviteLinks") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let include_revoked = q.get("includeRevoked").map(String::as_str) == Some("true");
            let items: Vec<Value> = g
                .invite_links
                .values()
                .filter_map(|rec| {
                    let v = &rec["view"];
                    if v["conversationId"].as_str() != Some(cid.as_str()) {
                        return None;
                    }
                    if !include_revoked && v["status"].as_str() != Some("active") {
                        return None;
                    }
                    Some(v.clone())
                })
                .collect();
            return ok_json(json!({ "items": items }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getEpochHead") {
            return xrpc_error(404, "EpochHeadNotFound", "no archive epoch head");
        }

        if url.contains("/xrpc/blue.catbird.chat.redeemInviteLink") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["conversationId"].as_str().unwrap().to_owned();
            let link_id = b["inviteLinkId"].as_str().unwrap().to_owned();
            let did = b["actorDid"].as_str().unwrap().to_owned();
            let dev = b["actorDeviceId"].as_str().unwrap().to_owned();
            let req_id = b["recoveryRequestId"].as_str().unwrap().to_owned();
            let kp = body_json["keyPackage"].clone();
            let st = g.conversations.get(&cid).unwrap().clone();
            let mut next_coords = st["coordinates"].clone();
            let prior_sv = next_coords["stateVersion"].as_i64().unwrap_or(0);
            next_coords["stateVersion"] = json!(prior_sv + 1);
            let next_seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let recovery_view = json!({
                "conversationId": cid,
                "recoveryRequestId": req_id,
                "requesterDid": did,
                "requesterDeviceId": dev,
                "recoveryKind": "joinAdd",
                "inviteLinkId": link_id,
                "boundCoordinate": next_coords,
                "boundGeneration": next_coords["generation"],
                "status": "open",
                "requestedAt": b["signedAt"],
                "expiresAt": "2099-01-01T00:00:00.000Z",
                "reservation": {
                    "conversationId": cid,
                    "recoveryRequestId": req_id,
                    "boundGeneration": next_coords["generation"],
                    "boundCoordinate": next_coords,
                    "requesterDid": did,
                    "requesterDeviceId": dev,
                    "requesterKeyId": b["keyId"],
                    "requesterAuthGeneration": b["authGeneration"],
                    "keyPackageRef": kp["keyPackageRef"],
                    "cipherSuite": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
                    "purpose": "leafRecovery",
                    "status": "active",
                    "expiresAt": "2099-01-01T00:00:00.000Z",
                    "keyPackage": kp,
                },
            });
            g.leaf_recoveries
                .entry(cid.clone())
                .or_default()
                .push(recovery_view.clone());
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#inviteLinkRedemptionEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": next_seq,
                "signedRequest": sr,
                "next": next_coords,
                "recovery": recovery_view,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = redemption_receipt(&g, &entry, &next_coords);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());
            if let Some(st) = g.conversations.get_mut(&cid) {
                st["coordinates"] = next_coords.clone();
                st["snapshotSeq"] = json!(next_seq);
                let parts = st["participants"].as_array_mut().unwrap();
                if !parts.iter().any(|p| p["userDid"] == did) {
                    parts.push(json!({
                        "userDid": did,
                        "role": "member",
                        "status": "active",
                        "leafCount": 0,
                    }));
                }
            }
            *g.roster_versions.entry(cid.clone()).or_insert(1) += 1;
            return ok_json(json!({
                "outcome": "joinedAwaitingLeaf",
                "conversationId": cid,
                "sequencerDid": DS_DID,
                "inviteLinkId": link_id,
                "coordinates": next_coords,
                "recovery": recovery_view,
                "entry": entry,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.requestLeave") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_owned();
            let next_seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#leaveRequestEntry",
                "entryId": b["leaveRequestId"],
                "conversationId": cid,
                "seq": next_seq,
                "signedRequest": sr,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = control_receipt(&g, &entry, &b["prior"]);
            g.entries.entry(cid.clone()).or_default().push(entry);
            let view = json!({
                "leaveRequestId": b["leaveRequestId"],
                "conversationId": cid,
                "requesterDid": b["actorDid"],
                "requesterDeviceId": b["actorDeviceId"],
                "prior": b["prior"],
                "status": "pending",
                "requestedAt": b["signedAt"],
                "expiresAt": "2099-01-01T00:00:00.000Z",
            });
            g.leave_requests.entry(cid).or_default().push(view.clone());
            return ok_json(json!({
                "result": {
                    "$type": "blue.catbird.chat.defs#durableLeaveRequestResult",
                    "leaveRequest": view,
                }
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.requestLeafRecovery") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_owned();
            let did = b["actorDid"].as_str().unwrap().to_owned();
            let dev = b["actorDeviceId"].as_str().unwrap().to_owned();
            let Some(kp) = g
                .convo_kps
                .get_mut(&(did.clone(), dev.clone()))
                .and_then(Vec::pop)
            else {
                return xrpc_error(400, "KeyPackageUnavailable", "no KP");
            };
            let view = json!({
                "conversationId": cid,
                "recoveryRequestId": b["recoveryRequestId"],
                "requesterDid": did,
                "requesterDeviceId": dev,
                "recoveryKind": b["recoveryKind"],
                "boundCoordinate": b["prior"],
                "boundGeneration": b["prior"]["generation"],
                "status": "open",
                "requestedAt": b["signedAt"],
                "expiresAt": "2099-01-01T00:00:00.000Z",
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
                    "expiresAt": "2099-01-01T00:00:00.000Z",
                    "keyPackage": kp,
                },
                "signedRequest": sr,
            });
            g.leaf_recoveries.entry(cid).or_default().push(view.clone());
            return ok_json(json!({ "recovery": view }));
        }

        if url.contains("/xrpc/blue.catbird.chat.submitTransition") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let btype = b["$type"].as_str().unwrap_or("");
            let cid = b["next"]["conversationId"].as_str().unwrap().to_owned();
            let next_coords = b["next"].clone();
            let next_seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let is_commit = btype.ends_with("commitTransitionBody")
                || btype.ends_with("leafRecoveryFulfillmentBody")
                || btype.ends_with("batchMembershipFulfillmentBody")
                || btype.ends_with("leaveCommitFulfillmentBody");
            let entry_kind = match btype.trim_start_matches("blue.catbird.chat.defs#") {
                "commitTransitionBody" => "commitEntry",
                "leafRecoveryFulfillmentBody" => "leafRecoveryFulfillmentEntry",
                "batchMembershipFulfillmentBody" => {
                    g.batch_fulfillment_commits += 1;
                    "batchMembershipFulfillmentEntry"
                }
                "leaveCommitFulfillmentBody" => "leaveCommitFulfillmentEntry",
                "policyTransitionBody" => "policyEntry",
                "metadataTransitionBody" => "metadataEntry",
                other => panic!("unexpected transition body type: {other}"),
            };

            if is_commit {
                if let Ok(commit_bytes) = chat_wire::json_bytes(&b["commit"]["bytes"]) {
                    let gen = next_coords["generation"].as_i64().unwrap_or(0);
                    if let Some(pg) = g.public_groups.get_mut(&(cid.clone(), gen)) {
                        let prov = SimClientHooks::system_default()
                            .openmls_provider(openmls_memory_storage::MemoryStorage::default());
                        let proto = MlsMessageIn::tls_deserialize_exact(&commit_bytes)
                            .unwrap()
                            .try_into_protocol_message()
                            .unwrap();
                        let processed = pg
                            .process_message_with_lifetime_policy(
                                prov.crypto(),
                                proto,
                                LeafNodeLifetimePolicy::Skip,
                            )
                            .expect("PublicGroup process commit");
                        let ProcessedMessageContent::StagedCommitMessage(staged) =
                            processed.into_content()
                        else {
                            panic!("expected StagedCommit");
                        };
                        pg.merge_commit(prov.storage(), *staged)
                            .expect("PublicGroup merge commit");
                        let th = hex::encode(pg.group_context().tree_hash());
                        let ep = pg.group_context().epoch().as_u64();
                        let bytes = pg
                            .export_ratchet_tree()
                            .tls_serialize_detached()
                            .expect("serialize ratchet tree");
                        g.ratchet_trees.insert((cid.clone(), gen, ep, th), bytes);
                    }
                }
            }

            if btype.ends_with("batchMembershipFulfillmentBody") {
                // Mirror real `mls-ds` `enforce_did_array(object, "participantChanges", "userDid")`:
                // reject unsorted or duplicate `participantChanges` with 400 InvalidRequest.
                if let Some(pcs) = b["manifest"]["participantChanges"].as_array() {
                    let mut prev: Option<&[u8]> = None;
                    for pc in pcs {
                        let did = pc["userDid"].as_str().unwrap_or("").as_bytes();
                        if prev.is_some_and(|p| p >= did) {
                            return xrpc_error(
                                400,
                                "InvalidRequest",
                                "participantChanges must be strictly sorted ascending by userDid",
                            );
                        }
                        prev = Some(did);
                    }
                }
                if let Some(wb) = b["manifest"].get("welcomeBundle").filter(|v| v.is_object()) {
                    let welcome_id = wb["welcomeId"].as_str().unwrap().to_owned();
                    let multi_bytes = chat_wire::json_bytes(&wb["opaqueWelcome"]).unwrap();
                    let parsed = parse_welcome_wire_components(&multi_bytes).unwrap();
                    let snap = b["metadataSnapshot"].clone();
                    for del in wb["deliveries"].as_array().cloned().unwrap_or_default() {
                        let r_did = del["recipientDid"].as_str().unwrap().to_owned();
                        let r_dev = del["recipientDeviceId"].as_str().unwrap().to_owned();
                        let kp_ref = chat_wire::json_bytes(&del["keyPackageRef"]).unwrap();
                        let secret = parsed
                            .secrets
                            .iter()
                            .find(|s| s.key_package_ref == kp_ref)
                            .expect("matching batch secret");
                        let mut egi = parsed.encrypted_group_info.clone();
                        if g.tamper_next_rebuilt_welcome_for.as_ref()
                            == Some(&(r_did.clone(), r_dev.clone()))
                        {
                            g.tamper_next_rebuilt_welcome_for = None;
                            if let Some(byte) = egi.first_mut() {
                                *byte ^= 0x01;
                            }
                        }
                        let rebuilt = rebuild_single_recipient_welcome(
                            parsed.ciphersuite,
                            &secret.raw_tls_bytes,
                            &egi,
                        )
                        .unwrap();
                        g.pending_welcomes
                            .entry((r_did, r_dev))
                            .or_default()
                            .push(json!({
                                "welcomeId": welcome_id,
                                "conversationId": cid,
                                "sequencerDid": DS_DID,
                                "transitionSeq": next_seq,
                                "coordinates": next_coords,
                                "opaqueWelcome": { "$bytes": STANDARD.encode(&rebuilt) },
                                "sharedEncryptedGroupInfoSha256": STANDARD.encode(parsed.shared_encrypted_group_info_sha256),
                                "encryptedGroupSecretsSha256": STANDARD.encode(secret.sha256),
                                "metadataSnapshot": snap,
                            }));
                    }
                }
            } else if btype.ends_with("leafRecoveryFulfillmentBody") {
                let wb = &b["manifest"]["welcomeBundle"];
                let welcome_id = wb["welcomeId"].as_str().unwrap().to_owned();
                let opaque = wb["opaqueWelcome"].clone();
                let snap = b["metadataSnapshot"].clone();
                for del in wb["deliveries"].as_array().cloned().unwrap_or_default() {
                    let r_did = del["recipientDid"].as_str().unwrap().to_owned();
                    let r_dev = del["recipientDeviceId"].as_str().unwrap().to_owned();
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
            entry["sequencerReceipt"] = control_receipt(&g, &entry, &next_coords);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());

            if let Some(st) = g.conversations.get_mut(&cid) {
                st["coordinates"] = next_coords.clone();
                st["snapshotSeq"] = json!(next_seq);
                if let Some(snap) = b.get("metadataSnapshot") {
                    st["metadataSnapshot"] = snap.clone();
                }
                for ch in b["manifest"]["leafChanges"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    let leaves = st["leaves"].as_array_mut().unwrap();
                    if ch["$type"] == "blue.catbird.chat.defs#removeLeaf" {
                        leaves.retain(|l| {
                            l["userDid"] != ch["userDid"] || l["deviceId"] != ch["deviceId"]
                        });
                    } else if ch["$type"] == "blue.catbird.chat.defs#addLeafByRecovery" {
                        leaves.push(json!({
                            "userDid": ch["userDid"],
                            "deviceId": ch["deviceId"],
                            "leafOrigin": "recovery",
                        }));
                    }
                }
                for ch in b["participantChanges"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .chain(
                        b["manifest"]["participantChanges"]
                            .as_array()
                            .into_iter()
                            .flatten(),
                    )
                {
                    if ch["$type"] == "blue.catbird.chat.defs#removeParticipant" {
                        if let Some(parts) = st["participants"].as_array_mut() {
                            parts.retain(|p| p["userDid"] != ch["userDid"]);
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
            let batch_rec_ids: BTreeSet<&str> = b
                .pointer("/manifest/recoveryRequestIds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            for req_row in g.leaf_recoveries.get_mut(&cid).into_iter().flatten() {
                if req_row["status"] == "open"
                    && (req_row["recoveryRequestId"] == b["recoveryRequestId"]
                        || req_row["recoveryRequestId"]
                            .as_str()
                            .is_some_and(|id| batch_rec_ids.contains(id)))
                {
                    req_row["status"] = json!("fulfilled");
                }
            }
            let batch_leave_ids: BTreeSet<&str> = b
                .pointer("/manifest/leaveRequestIds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            for lv in g.leave_requests.get_mut(&cid).into_iter().flatten() {
                if lv["status"] == "pending"
                    && (lv["leaveRequestId"] == b["leaveRequestId"]
                        || lv["leaveRequestId"]
                            .as_str()
                            .is_some_and(|id| batch_leave_ids.contains(id)))
                {
                    lv["status"] = json!("fulfilled");
                }
            }
            *g.roster_versions.entry(cid.clone()).or_insert(1) += 1;
            return ok_json(json!({
                "coordinates": next_coords,
                "entry": entry,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.sendMessage") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_owned();
            let msg_id = b["messageId"].as_str().unwrap().to_owned();
            let next_seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let aad_bytes =
                catbird_mls::canonical_transport::canonical_application_aad_bytes(&b["aad"])
                    .unwrap();
            let (_, commitment) =
                catbird_mls::messaging::receive::verify_application_aad_archive_evidence(
                    &aad_bytes, &cid, &msg_id,
                )
                .map(|(c, _)| ((), c))
                .unwrap();
            let coords = &b["prior"];
            let group_id = chat_wire::json_bytes(&coords["groupId"]).unwrap();
            let epoch = coords["epoch"].as_u64().unwrap_or(0);
            let gen = coords["generation"].as_u64().unwrap_or(0);
            let issued_at_ms = g.clock.now_ms();
            let actor_did = b["actorDid"].as_str().unwrap();
            let actor_dev = b["actorDeviceId"].as_str().unwrap();
            let payload = SequencerReceiptPayload {
                sequencer_did: DS_DID.to_owned(),
                conversation_id: cid.clone(),
                group_id,
                epoch,
                sender_device_did_url: format!("{actor_did}#{actor_dev}"),
                entry_id: msg_id.clone(),
                archive_commitment: commitment,
                seq: next_seq as u64,
                issued_at_ms,
            };
            let signed =
                sign_sequencer_receipt(&g.receipt_sk, &format!("{DS_DID}#mls-receipt-1"), &payload)
                    .unwrap();
            let receipt = json!({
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
            });
            let entry = json!({
                "$type": "blue.catbird.chat.defs#applicationEntry",
                "entryId": msg_id,
                "conversationId": cid,
                "seq": next_seq,
                "signedRequest": sr,
                "sequencerReceipt": receipt,
                "receivedAt": b["signedAt"],
            });
            g.entries.entry(cid).or_default().push(entry.clone());
            return ok_json(json!({
                "entry": entry,
                "sequencerReceipt": receipt,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getConversations") {
            let items: Vec<Value> = g
                .conversations
                .iter()
                .filter(|(_, st)| {
                    st["participants"]
                        .as_array()
                        .is_some_and(|ps| ps.iter().any(|p| p["userDid"] == account))
                })
                .map(|(cid, st)| {
                    json!({
                        "conversationId": cid,
                        "conversationKind": st["conversationKind"],
                        "sequencerDid": DS_DID,
                        "coordinates": st["coordinates"],
                    })
                })
                .collect();
            return ok_json(json!({
                "items": items,
                "hasMore": false,
                "inventorySessionId": "00000000-0000-4000-8000-0000000000a1",
                "snapshotExpiresAt": "2099-01-01T00:00:00.000Z",
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getPendingWelcomes") {
            let dev = q.get("actorDeviceId").cloned().unwrap_or_default();
            let found = g
                .pending_welcomes
                .get(&(account.to_owned(), dev))
                .cloned()
                .unwrap_or_default();
            return ok_json(json!({ "welcomes": found }));
        }

        if url.contains("/xrpc/blue.catbird.chat.acknowledgeWelcome") {
            let b = &body_json["signedRequest"]["body"];
            let wid = b["welcomeId"].as_str().unwrap_or_default();
            let dev = b["actorDeviceId"].as_str().unwrap_or_default().to_owned();
            if let Some(list) = g.pending_welcomes.get_mut(&(account.to_owned(), dev)) {
                list.retain(|w| w["welcomeId"].as_str() != Some(wid));
            }
            return ok_json(json!({ "acknowledged": true }));
        }

        if url.contains("/xrpc/blue.catbird.chat.acknowledgeEntries") {
            return ok_json(json!({ "acknowledged": true }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getEntries") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let after_seq = q
                .get("afterSeq")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let limit = q
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);
            let entries: Vec<Value> = g
                .entries
                .get(&cid)
                .into_iter()
                .flatten()
                .filter(|e| e["seq"].as_i64().unwrap_or(0) > after_seq)
                .take(limit)
                .cloned()
                .collect();
            let state = g.conversations.get(&cid).cloned();
            let dev = q.get("actorDeviceId").cloned().unwrap_or_default();
            let requests: Vec<Value> = g
                .leaf_recoveries
                .get(&cid)
                .into_iter()
                .flatten()
                .filter(|r| r["status"] == "open" && r["requesterDeviceId"] != dev)
                .cloned()
                .collect();
            let leave_reqs: Vec<Value> = g
                .leave_requests
                .get(&cid)
                .into_iter()
                .flatten()
                .filter(|r| r["status"] == "pending")
                .cloned()
                .collect();
            let mut out = json!({ "entries": entries });
            if let Some(st) = state {
                out["conversationState"] = json!({
                    "state": st,
                    "pendingLeafRecoveryRequests": requests,
                    "pendingLeaveRequests": leave_reqs,
                    "pendingResetRequests": [],
                });
            }
            return ok_json(out);
        }

        if url.contains("/xrpc/blue.catbird.chat.closeConversation") {
            g.close_conversation_calls += 1;
            return xrpc_error(
                400,
                "UnexpectedClose",
                "closeConversation called unexpectedly in Phase 2 test",
            );
        }

        if url.contains("/xrpc/blue.catbird.chat.requestReset") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_owned();
            let seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let view = json!({
                "resetRequestId": b["resetRequestId"],
                "conversationId": cid,
                "requesterDid": b["actorDid"],
                "requesterDeviceId": b["actorDeviceId"],
                "prior": b["prior"],
                "reason": b["reason"],
                "status": "pending",
                "requestedAt": b["signedAt"],
                "expiresAt": "2099-01-01T00:00:00.000Z",
            });
            g.reset_requests
                .entry(cid.clone())
                .or_default()
                .push(view.clone());
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#resetRequestEntry",
                "entryId": b["resetRequestId"],
                "conversationId": cid,
                "seq": seq,
                "receivedAt": b["signedAt"],
                "signedRequest": sr,
            });
            entry["sequencerReceipt"] = control_receipt(&g, &entry, &b["prior"]);
            g.entries.entry(cid).or_default().push(entry.clone());
            entry.as_object_mut().unwrap().remove("$type");
            return ok_json(json!({ "resetRequest": view, "entry": entry }));
        }

        if url.contains("/xrpc/blue.catbird.chat.activateReset") {
            let sr = body_json["signedRequest"].clone();
            let b = &sr["body"];
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_owned();
            let seq = g.entries.get(&cid).map_or(0, Vec::len) as i64 + 1;
            let manifest_participants: Vec<String> = b["manifest"]["participants"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| p["userDid"].as_str().map(str::to_owned))
                .collect();
            let mut prev: Option<&[u8]> = None;
            for did in &manifest_participants {
                if prev.is_some_and(|p| p >= did.as_bytes()) {
                    return xrpc_error(
                        400,
                        "InvalidRequest",
                        "resetActivationManifest.participants must be strictly sorted by userDid",
                    );
                }
                prev = Some(did.as_bytes());
            }
            g.last_reset_manifest_participants = manifest_participants;
            for req in g.reset_requests.get_mut(&cid).into_iter().flatten() {
                if req["resetRequestId"] == b["resetRequestId"] && req["status"] == "pending" {
                    req["status"] = json!("consumed");
                }
            }
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#resetActivationEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": seq,
                "receivedAt": b["signedAt"],
                "signedRequest": sr,
            });
            entry["sequencerReceipt"] = control_receipt(&g, &entry, &b["successor"]);
            g.entries
                .entry(cid.clone())
                .or_default()
                .push(entry.clone());
            if let Some(st) = g.conversations.get_mut(&cid) {
                st["coordinates"] = b["successor"].clone();
                st["snapshotSeq"] = json!(seq);
                st["metadataSnapshot"] = b["metadataSnapshot"].clone();
                st["leaves"] = json!([b["manifest"]["actorLeaf"]]);
                if let Some(parts) = st["participants"].as_array_mut() {
                    for p in parts {
                        p["leafCount"] = json!(usize::from(p["userDid"] == b["actorDid"]));
                    }
                }
            }
            entry.as_object_mut().unwrap().remove("$type");
            return ok_json(json!({
                "retiredCoordinates": b["retired"],
                "successorCoordinates": b["successor"],
                "entry": entry,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getConversationState") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let dev = q.get("actorDeviceId").cloned().unwrap_or_default();
            let Some(mut st) = g.conversations.get(&cid).cloned() else {
                return xrpc_error(404, "ConversationNotFound", "not found");
            };
            if g.force_roster_truncated {
                let all_parts = st["participants"].as_array().cloned().unwrap_or_default();
                let all_leaves = st["leaves"].as_array().cloned().unwrap_or_default();
                st["memberCount"] = json!(all_parts.len());
                st["leafCount"] = json!(all_leaves.len());
                st["rosterVersion"] = json!(*g.roster_versions.get(&cid).unwrap_or(&1));
                st["rosterTruncated"] = json!(true);
                st["participants"] = json!(all_parts
                    .into_iter()
                    .filter(|p| p["userDid"].as_str() == Some(account))
                    .collect::<Vec<_>>());
                st["leaves"] = json!(all_leaves
                    .into_iter()
                    .filter(|l| l["userDid"].as_str() == Some(account))
                    .collect::<Vec<_>>());
            }
            let requests: Vec<Value> = g
                .leaf_recoveries
                .get(&cid)
                .into_iter()
                .flatten()
                .filter(|r| r["status"] == "open" && r["requesterDeviceId"] != dev)
                .cloned()
                .collect();
            let leave_reqs: Vec<Value> = g
                .leave_requests
                .get(&cid)
                .into_iter()
                .flatten()
                .filter(|r| r["status"] == "pending")
                .cloned()
                .collect();
            let reset_reqs: Vec<Value> = g
                .reset_requests
                .get(&cid)
                .into_iter()
                .flatten()
                .filter(|r| r["status"] == "pending")
                .cloned()
                .collect();
            return ok_json(json!({
                "state": st,
                "pendingLeafRecoveryRequests": requests,
                "pendingLeaveRequests": leave_reqs,
                "pendingResetRequests": reset_reqs,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getRatchetTree") {
            g.get_ratchet_tree_calls += 1;
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let gen = q
                .get("generation")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let epoch = q
                .get("epoch")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let th = q.get("treeHash").cloned().unwrap_or_default();
            let Some(mut bytes) = g.ratchet_trees.get(&(cid, gen, epoch, th)).cloned() else {
                return xrpc_error(404, "RatchetTreeNotFound", "not found");
            };
            if g.tamper_next_ratchet_tree_bit {
                g.tamper_next_ratchet_tree_bit = false;
                // Flip 1 bit inside a leaf encryption key (leaving TLS framing valid so OpenMLS
                // deserializes cleanly and catches the tamper via tree_hash verification!).
                let mid = bytes.len() / 2;
                bytes[mid] ^= 0x01;
            }
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: vec![PlatformHttpHeader {
                    name: "content-type".to_owned(),
                    value: "application/octet-stream".to_owned(),
                }],
                body: bytes,
            });
        }

        if url.contains("/xrpc/blue.catbird.chat.getConversationRoster") {
            g.get_roster_calls += 1;
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let Some(st) = g.conversations.get(&cid).cloned() else {
                return xrpc_error(404, "ConversationNotFound", "not found");
            };
            let rv = *g.roster_versions.get(&cid).unwrap_or(&1);
            let req_ver = q.get("rosterVersion").and_then(|s| s.parse::<i64>().ok());
            if req_ver.is_some() && g.inject_snapshot_changed_once {
                g.inject_snapshot_changed_once = false;
                *g.roster_versions.entry(cid.clone()).or_insert(1) += 1;
                return xrpc_error(409, "SnapshotChanged", "roster changed mid-pagination");
            }
            if let Some(want_ver) = req_ver {
                if want_ver != rv {
                    return xrpc_error(409, "SnapshotChanged", "stale rosterVersion");
                }
            }
            let mut participants_json = st["participants"].as_array().cloned().unwrap_or_default();
            participants_json.sort_by(|a, b| {
                a["userDid"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["userDid"].as_str().unwrap_or(""))
            });
            let leaves_json: Vec<Value> = st["leaves"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|mut leaf| {
                    let did = leaf["userDid"].as_str().unwrap_or_default().to_owned();
                    let dev = leaf["deviceId"].as_str().unwrap_or_default().to_owned();
                    if g.dormant_leaves.contains(&(did, dev)) {
                        leaf["deviceStatus"] = json!("dormant");
                    } else {
                        leaf["deviceStatus"] = json!("active");
                    }
                    leaf
                })
                .collect();
            let dto_parts: Vec<ChannelRosterParticipant> = participants_json
                .iter()
                .map(|p| {
                    let prov = p.get("invitationProvenance").filter(|v| v.is_object());
                    ChannelRosterParticipant {
                        user_did: p["userDid"].as_str().unwrap_or_default().to_owned(),
                        role: p["role"].as_str().unwrap_or("member").to_owned(),
                        status: p["status"].as_str().unwrap_or("active").to_owned(),
                        leaf_count: p["leafCount"].as_u64().unwrap_or(0) as u32,
                        invitation_transition_id: prov
                            .and_then(|pr| pr["invitationTransitionId"].as_str())
                            .map(str::to_owned),
                        invited_by_did: prov
                            .and_then(|pr| pr["invitedByDid"].as_str())
                            .map(str::to_owned),
                        invited_by_device_id: prov
                            .and_then(|pr| pr["invitedByDeviceId"].as_str())
                            .map(str::to_owned),
                    }
                })
                .collect();
            let mut hash = compute_canonical_roster_hash(&dto_parts).unwrap();
            if g.tamper_roster_hash {
                hash[0] ^= 0xff;
            }
            let limit = g.roster_page_limit_override.unwrap_or(100);
            let offset = q
                .get("cursor")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let page_parts: Vec<Value> = participants_json
                .iter()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect();
            let next_offset = offset + page_parts.len();
            let next_cursor = (next_offset < participants_json.len())
                .then(|| Value::String(next_offset.to_string()));
            let page_leaves = if offset == 0 {
                leaves_json.clone()
            } else {
                Vec::new()
            };
            let mut resp = json!({
                "conversationId": cid,
                "rosterVersion": rv,
                "rosterHash": { "$bytes": STANDARD.encode(hash) },
                "memberCount": participants_json.len(),
                "leafCount": leaves_json.len(),
                "participants": page_parts,
                "leaves": page_leaves,
            });
            if let Some(nc) = next_cursor {
                // Canonical Lexicon (`blue.catbird.chat.getConversationRoster.json`) & `mls-ds` key:
                resp["cursor"] = nc;
            }
            return ok_json(resp);
        }

        if url.contains("/xrpc/blue.catbird.chat.setConversationPushLevel") {
            let cid = body_json["conversationId"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let dev = body_json["deviceId"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let level = body_json["level"].as_str().unwrap_or("all").to_owned();
            g.push_levels
                .insert((cid.clone(), dev.clone()), level.clone());
            return ok_json(json!({
                "conversationId": cid,
                "deviceId": dev,
                "level": level,
                "updatedAt": "2026-12-28T00:00:00.000Z",
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getConversationPushLevel") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let dev = q.get("deviceId").cloned().unwrap_or_default();
            let explicit = g.push_levels.get(&(cid.clone(), dev.clone())).cloned();
            let level = explicit.clone().unwrap_or_else(|| "all".to_owned());
            return ok_json(json!({
                "conversationId": cid,
                "deviceId": dev,
                "level": level,
                "isExplicit": explicit.is_some(),
                "updatedAt": "2026-12-28T00:00:00.000Z",
            }));
        }

        eprintln!("[Phase2Network] UNHANDLED ROUTE: {} {}", req.method, url);
        xrpc_error(404, "UnhandledRoute", &format!("unhandled route: {url}"))
    }
}

struct Phase2Transport {
    net: Arc<Phase2Network>,
    account_did: String,
}

impl PlatformTransport for Phase2Transport {
    fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        if req.url.starts_with(WS_HOST_ORIGIN) {
            return self.net.execute(&self.account_did, req);
        }
        if req.url.contains("/xrpc/com.atproto.sync.getRecord")
            || req.url.contains("/xrpc/com.atproto.repo.listRecords")
        {
            let q = query_map(&req.url);
            if let Some(did) = q.get("did").or_else(|| q.get("repo")) {
                *self
                    .net
                    .inner
                    .lock()
                    .unwrap()
                    .pds_record_reads_by_did
                    .entry(did.clone())
                    .or_insert(0) += 1;
            }
        }
        self.net
            .archive_auth
            .execute_for(&self.account_did, &req, |raw| {
                self.net.execute(&self.account_did, raw.clone())
            })
    }

    fn connect_realtime_stream(&self, _url: String, _cursor: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn ok_json(val: Value) -> Result<PlatformHttpResponse, MLSError> {
    Ok(PlatformHttpResponse {
        status: 200,
        headers: vec![PlatformHttpHeader {
            name: "content-type".to_owned(),
            value: "application/json".to_owned(),
        }],
        body: serde_json::to_vec(&val).unwrap(),
    })
}

fn xrpc_error(status: u16, code: &str, message: &str) -> Result<PlatformHttpResponse, MLSError> {
    Ok(PlatformHttpResponse {
        status,
        headers: vec![PlatformHttpHeader {
            name: "content-type".to_owned(),
            value: "application/json".to_owned(),
        }],
        body: serde_json::to_vec(&json!({ "error": code, "message": message })).unwrap(),
    })
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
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
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (pct_decode(k), pct_decode(v)))
        .collect()
}

fn control_receipt(g: &Phase2DsState, entry: &Value, coords: &Value) -> Value {
    let sr = &entry["signedRequest"];
    let body = &sr["body"];
    let actor_did = body["actorDid"].as_str().unwrap();
    let actor_dev = body["actorDeviceId"].as_str().unwrap();
    let kind = SignedMutationKind::from_type_id(body["$type"].as_str().unwrap()).unwrap();
    let pk = g
        .device_keys
        .get(&(actor_did.to_owned(), actor_dev.to_owned()))
        .expect("enrolled actor key");
    let (_, commitment) = chat_wire::verify_signed_mutation_body_and_digest(sr, kind, pk)
        .expect("valid control mutation");
    let group_id = chat_wire::json_bytes(&coords["groupId"]).unwrap();
    let epoch = coords["epoch"].as_u64().unwrap_or(0);
    let gen = coords["generation"].as_u64().unwrap_or(0);
    let seq = entry["seq"].as_u64().unwrap();
    let entry_id = entry["entryId"].as_str().unwrap().to_owned();
    let issued_at_ms = chrono::DateTime::parse_from_rfc3339(entry["receivedAt"].as_str().unwrap())
        .unwrap()
        .timestamp_millis();
    let payload = SequencerReceiptPayload {
        sequencer_did: DS_DID.to_owned(),
        conversation_id: entry["conversationId"].as_str().unwrap().to_owned(),
        group_id,
        epoch,
        sender_device_did_url: format!("{actor_did}#{actor_dev}"),
        entry_id: entry_id.clone(),
        archive_commitment: commitment,
        seq,
        issued_at_ms,
    };
    let signed =
        sign_sequencer_receipt(&g.receipt_sk, &format!("{DS_DID}#mls-receipt-1"), &payload)
            .unwrap();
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
        "messageId": entry_id,
        "archiveCommitment": { "$bytes": STANDARD.encode(signed.payload.archive_commitment) },
        "issuedAtMs": signed.payload.issued_at_ms,
        "senderDid": actor_did,
        "senderDeviceId": actor_dev,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

fn redemption_receipt(g: &Phase2DsState, entry: &Value, next_coords: &Value) -> Value {
    let sr = &entry["signedRequest"];
    let body = &sr["body"];
    let actor_did = body["actorDid"].as_str().unwrap();
    let actor_dev = body["actorDeviceId"].as_str().unwrap();
    let pk = g
        .device_keys
        .get(&(actor_did.to_owned(), actor_dev.to_owned()))
        .expect("enrolled actor key");
    let (_, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
        sr,
        SignedMutationKind::InviteLinkRedemption,
        pk,
    )
    .expect("valid invite redemption");
    let commitment =
        invite_link::compute_invite_redeem_commitment_from_coordinate(&request_digest, next_coords)
            .unwrap();
    let group_id = chat_wire::json_bytes(&next_coords["groupId"]).unwrap();
    let epoch = next_coords["epoch"].as_u64().unwrap_or(0);
    let gen = next_coords["generation"].as_u64().unwrap_or(0);
    let seq = entry["seq"].as_u64().unwrap();
    let entry_id = entry["entryId"].as_str().unwrap().to_owned();
    let issued_at_ms = chrono::DateTime::parse_from_rfc3339(entry["receivedAt"].as_str().unwrap())
        .unwrap()
        .timestamp_millis();
    let payload = SequencerReceiptPayload {
        sequencer_did: DS_DID.to_owned(),
        conversation_id: entry["conversationId"].as_str().unwrap().to_owned(),
        group_id,
        epoch,
        sender_device_did_url: format!("{actor_did}#{actor_dev}"),
        entry_id: entry_id.clone(),
        archive_commitment: commitment,
        seq,
        issued_at_ms,
    };
    let signed =
        sign_sequencer_receipt(&g.receipt_sk, &format!("{DS_DID}#mls-receipt-1"), &payload)
            .unwrap();
    json!({
        "$type": "blue.catbird.chat.defs#sequencerReceipt",
        "sequencerDid": signed.payload.sequencer_did,
        "kid": signed.key_id,
        "conversationId": signed.payload.conversation_id,
        "groupId": next_coords["groupId"],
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
    })
}

fn open_enrolled_client(
    tmp: &tempfile::TempDir,
    subdir: &str,
    did: &str,
    device_id: &str,
    net: &Arc<Phase2Network>,
    hooks: SimClientHooks,
) -> (Arc<CatbirdMlsClient>, Arc<MemKeyStore>) {
    let ks = Arc::new(MemKeyStore::new());
    let transport: Arc<dyn PlatformTransport> =
        catbird_mls::client::traits::in_memory_public_reads(Arc::new(Phase2Transport {
            net: Arc::clone(net),
            account_did: did.to_owned(),
        }));
    let client = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join(subdir).to_string_lossy().into_owned(),
            account_did: did.to_owned(),
            device_id: device_id.to_owned(),
            home_ds_did: DS_DID.to_owned(),
            home_ds_endpoint: DS_URL.to_owned(),
            pds_endpoint: PDS_URL.to_owned(),
        },
        ks.clone(),
        transport,
        None,
        hooks,
    )
    .expect("open client");
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    client.enroll_device(&scopes).expect("enroll device");
    client
        .cache_workspace_host_hint(WS_GROUP_DID, WS_HOST_ORIGIN, WS_HOST_DID)
        .expect("cache host hint");
    (client, ks)
}

fn create_bound_channel_with_link(
    alice: &Arc<CatbirdMlsClient>,
    net: &Arc<Phase2Network>,
    rkey: &str,
    title: &str,
) -> (String, String, String) {
    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let space_uri = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);
    let binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: space_uri.clone(),
        channel_rkey: rkey.to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
        history_rolling_days: None,
    };
    alice
        .create_channel_conversation(
            &cid,
            DS_DID,
            vec![],
            Some(title.to_owned()),
            Some("Phase 2 scalable channel".to_owned()),
            binding,
        )
        .expect("create channel conversation");
    net.inner.lock().unwrap().ws_channel_records.push((
        rkey.to_owned(),
        json!({
            "$type": CHANNEL_COLLECTION,
            "channelMode": "mls",
            "conversationId": cid,
            "sequencerDid": DS_DID,
            "name": title,
            "order": 10,
            "historyVisibility": { "$type": "blue.catbird.chat.channel#historyFromJoin" },
            "postPolicy": "allMembers",
            "createdAt": "2026-12-28T00:00:00.000Z",
        }),
    ));
    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some(title.to_owned()),
            preview_description: None,
            inviter_handle: None,
        })
        .expect("create invite link");
    let frag = link
        .invite_url
        .as_deref()
        .unwrap()
        .split('#')
        .nth(1)
        .unwrap();
    let decoded = decode_invite_link_fragment(frag).unwrap();
    let secret_b64 = URL_SAFE_NO_PAD.encode(decoded.invite_secret.as_slice());
    (cid, link.invite_link_id, secret_b64)
}

fn redeem_channel_link(
    client: &Arc<CatbirdMlsClient>,
    cid: &str,
    rkey: &str,
    link_id: &str,
    secret_b64: &str,
) {
    client
        .workspace_client()
        .join_channel(JoinChannelInput {
            group_did: WS_GROUP_DID.to_owned(),
            host_origin: WS_HOST_ORIGIN.to_owned(),
            host_did: WS_HOST_DID.to_owned(),
            channel_space_uri: channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY),
            channel_rkey: rkey.to_owned(),
            conversation_id: cid.to_owned(),
            sequencer_did: DS_DID.to_owned(),
            invite_link_id: link_id.to_owned(),
            invite_secret: secret_b64.to_owned(),
        })
        .expect("join_channel redeem");
}

// ============================================================================
// 1. Out-of-Band `getRatchetTree` + 1-Bit Tamper Fail-Closed (`O8`)
// ============================================================================
#[test]
fn test_oob_ratchet_tree_valid_join_and_one_bit_tamper_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let alice_dev = "00000000-0000-4000-8000-00000000a001";
    let bob_dev = "00000000-0000-4000-8000-00000000b001";
    let (alice, _) = open_enrolled_client(&tmp, "alice", ALICE_DID, alice_dev, &net, hooks());
    let (bob, _) = open_enrolled_client(&tmp, "bob", BOB_DID, bob_dev, &net, hooks());

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-oob", "#oob-tree");
    redeem_channel_link(&bob, &cid, "rk-oob", &link_id, &secret);

    alice.sync().expect("alice fulfills channel joinAdd");
    assert_eq!(
        net.inner.lock().unwrap().batch_fulfillment_commits,
        1,
        "channel fulfillment must emit signedBatchMembershipFulfillment"
    );

    // Tamper 1 bit of the out-of-band ratchet tree returned by `getRatchetTree`:
    // Bob MUST fail closed (`O8` tree_hash mismatch) without joining or consuming his KP!
    net.inner.lock().unwrap().tamper_next_ratchet_tree_bit = true;
    let err = bob
        .sync()
        .expect_err("1-bit tampered out-of-band RatchetTree MUST fail closed");
    assert!(
        net.inner.lock().unwrap().get_ratchet_tree_calls >= 1,
        "Bob must have fetched out-of-band RatchetTree (Welcome omitted inline extension 2)"
    );
    assert!(
        bob.list_conversations(None, 20).unwrap().is_empty(),
        "Bob must not install group after tampered RatchetTree ({err})"
    );

    // Retry with untampered out-of-band tree: Bob's KP was preserved by read_tx overlay staging
    // so Bob joins cleanly, verifies compact `0xFF01` rosterHash via `getConversationRoster`,
    // and decrypts Alice's live channel message!
    bob.sync()
        .expect("Bob joins cleanly once untampered OOB RatchetTree is served");
    assert!(
        net.inner.lock().unwrap().get_roster_calls >= 1,
        "Bob must verify compact 0xFF01 rosterHash via getConversationRoster"
    );
    assert_eq!(bob.list_conversations(None, 20).unwrap().len(), 1);

    let msg_id = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &msg_id, "hello over OOB tree!")
        .expect("alice send");
    bob.sync().expect("bob sync message");
    let msgs = bob.list_messages(&cid, None, 20).unwrap();
    assert_eq!(msgs.len(), 1);
    assert!(msgs[0].plaintext_json.contains("hello over OOB tree!"));
}

// ============================================================================
// 2. Paginated `getConversationRoster` (`409 SnapshotChanged` Restart + Tamper)
//    & Auto-Rotate Channel Invite Links at 100 Denial Entries
// ============================================================================
#[test]
fn test_paginated_roster_409_restart_tamper_reject_and_invite_denial_auto_rotate() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let (alice, _) = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "00000000-0000-4000-8000-00000000a002",
        &net,
        hooks(),
    );
    let (bob, _) = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "00000000-0000-4000-8000-00000000b002",
        &net,
        hooks(),
    );
    let (carol, _) = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "00000000-0000-4000-8000-00000000c002",
        &net,
        hooks(),
    );

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-roster", "#roster-test");
    redeem_channel_link(&bob, &cid, "rk-roster", &link_id, &secret);
    redeem_channel_link(&carol, &cid, "rk-roster", &link_id, &secret);
    alice.sync().unwrap();

    // Force 1 participant per page AND inject HTTP 409 `SnapshotChanged` on page 2:
    // client must restart cleanly from page 1 and assemble all 3 participants with valid hash.
    {
        let mut g = net.inner.lock().unwrap();
        g.roster_page_limit_override = Some(1);
        g.inject_snapshot_changed_once = true;
        g.get_roster_calls = 0;
    }
    let complete = alice
        .fetch_complete_conversation_roster(&cid)
        .expect("409 SnapshotChanged restart must succeed cleanly");
    assert_eq!(complete.participants.len(), 3);
    assert!(
        net.inner.lock().unwrap().get_roster_calls >= 5,
        "must have paginated, hit 409 on page 2, and restarted 3-page walk"
    );

    // Tampered `rosterHash` must fail closed (`O8`).
    net.inner.lock().unwrap().tamper_roster_hash = true;
    let err = alice
        .fetch_complete_conversation_roster(&cid)
        .expect_err("tampered rosterHash must fail closed");
    assert!(err.to_string().contains("O8"), "unexpected error: {err}");
    net.inner.lock().unwrap().tamper_roster_hash = false;

    // Seed 100 denial entries on the active channel invite link and trigger auto-rotation.
    alice
        .db()
        .write_tx(|tx| {
            let key = verified_invite_links_key(&cid);
            let mut tbl: VerifiedInviteLinkTable =
                serde_json::from_str(&tx.get_account_meta(&key)?.unwrap()).unwrap();
            let link = tbl.active.get_mut(&link_id).unwrap();
            for i in 0..CHANNEL_INVITE_DENIAL_AUTO_ROTATE_THRESHOLD {
                let mut h = [0u8; 32];
                h[0] = (i & 0xff) as u8;
                h[1] = ((i >> 8) & 0xff) as u8;
                link.denied_did_hashes_after_created_seq.push(h);
            }
            tx.put_account_meta(&key, &serde_json::to_string(&tbl)?, clock.now_ms())
        })
        .unwrap();

    let rotated = alice
        .auto_rotate_channel_invite_links_if_needed(&cid)
        .expect("auto-rotate channel invite links at 100 denials");
    assert_eq!(rotated.len(), 1);
    assert_ne!(rotated[0].invite_link_id, link_id);
    // Old link was replaced by the new link in local verified state with an empty denial list.
    alice
        .db()
        .read_tx(|tx| {
            let tbl: VerifiedInviteLinkTable = serde_json::from_str(
                &tx.get_account_meta(&verified_invite_links_key(&cid))?
                    .unwrap(),
            )
            .unwrap();
            assert!(!tbl.active.contains_key(&link_id));
            let replacement = tbl.active.get(&rotated[0].invite_link_id).unwrap();
            assert!(replacement.denied_did_hashes_after_created_seq.is_empty());
            Ok(())
        })
        .unwrap();
}

// ============================================================================
// 3. `signedBatchMembershipFulfillment`: Strict `D-2`/`O13` Batch Split,
//    Multi-Recipient Welcome Component Hashes, & Generation-Scoped Leave
// ============================================================================
#[test]
fn test_batch_membership_fulfillment_strict_split_component_hashes_and_generation_scoping() {
    // 3a. Pure strict split validation (`D-2`/`O13`): NEVER mix `joinAdd` with `add`/`replace`!
    assert!(matches!(
        validate_batch_composition(&[BatchRecoveryKind::JoinAdd, BatchRecoveryKind::Add]),
        Err(MLSError::InvalidState(ref code)) if code == "BatchMixedRecoveryKinds"
    ));
    assert!(matches!(
        validate_batch_composition(&[BatchRecoveryKind::JoinAdd, BatchRecoveryKind::Replace]),
        Err(MLSError::InvalidState(ref code)) if code == "BatchMixedRecoveryKinds"
    ));
    validate_batch_composition(&[BatchRecoveryKind::JoinAdd, BatchRecoveryKind::JoinAdd]).unwrap();
    validate_batch_composition(&[BatchRecoveryKind::Add, BatchRecoveryKind::Replace]).unwrap();

    let planned = plan_membership_fulfillment_batches(
        vec![
            PendingRecoveryCandidate {
                recovery_request_id: "r1".into(),
                requester_did: BOB_DID.into(),
                requester_device_id: "d1".into(),
                recovery_kind: BatchRecoveryKind::JoinAdd,
                requested_at: "2026-12-28T00:00:01Z".into(),
            },
            PendingRecoveryCandidate {
                recovery_request_id: "r2".into(),
                requester_did: ALICE_DID.into(),
                requester_device_id: "d2".into(),
                recovery_kind: BatchRecoveryKind::Add,
                requested_at: "2026-12-28T00:00:02Z".into(),
            },
            PendingRecoveryCandidate {
                recovery_request_id: "r3".into(),
                requester_did: CAROL_DID.into(),
                requester_device_id: "d3".into(),
                recovery_kind: BatchRecoveryKind::JoinAdd,
                requested_at: "2026-12-28T00:00:03Z".into(),
            },
        ],
        vec![PendingLeaveCandidate {
            leave_request_id: "l1".into(),
            requester_did: DAVE_DID.into(),
            requested_at: "2026-12-28T00:00:04Z".into(),
        }],
        vec![],
        64,
    );
    assert_eq!(planned.len(), 3);
    assert_eq!(planned[0].kind, PlannedBatchKind::JoinAddOnly);
    assert_eq!(planned[0].recoveries.len(), 2);
    assert!(planned[0].leaves.is_empty());
    // Era-rolling leaves are strictly partitioned from Welcome-producing sibling `Add`/`Replace`
    // batches so no Welcome rides an era-rolling Commit (`Spec §7.1`).
    assert_eq!(planned[1].kind, PlannedBatchKind::SiblingAndMaintenance);
    assert!(planned[1].recoveries.is_empty());
    assert_eq!(planned[1].leaves.len(), 1);
    assert_eq!(planned[2].kind, PlannedBatchKind::SiblingAndMaintenance);
    assert_eq!(planned[2].recoveries.len(), 1);
    assert!(planned[2].leaves.is_empty());

    // 3b. Live multi-recipient batch + rebuilt Welcome component hash tamper check +
    //     generation-scoped leave fulfillment on `channel`!
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let alice_dev = "00000000-0000-4000-8000-00000000a003";
    let bob_dev = "00000000-0000-4000-8000-00000000b003";
    let carol_dev = "00000000-0000-4000-8000-00000000c003";
    let (alice, _) = open_enrolled_client(&tmp, "alice", ALICE_DID, alice_dev, &net, hooks());
    let (bob, _) = open_enrolled_client(&tmp, "bob", BOB_DID, bob_dev, &net, hooks());
    let (carol, _) = open_enrolled_client(&tmp, "carol", CAROL_DID, carol_dev, &net, hooks());

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-batch", "#batch-test");
    redeem_channel_link(&bob, &cid, "rk-batch", &link_id, &secret);
    redeem_channel_link(&carol, &cid, "rk-batch", &link_id, &secret);

    // Tamper Carol's server-rebuilt Welcome encrypted_group_info to verify recipient hash check!
    net.inner.lock().unwrap().tamper_next_rebuilt_welcome_for =
        Some((CAROL_DID.to_owned(), carol_dev.to_owned()));

    // ONE Alice sync bundles BOTH Bob and Carol into ONE `signedBatchMembershipFulfillment` Commit!
    alice.sync().expect("alice batches Bob + Carol");
    assert_eq!(net.inner.lock().unwrap().batch_fulfillment_commits, 1);

    // Bob's untampered rebuilt Welcome verifies both component hashes and joins cleanly.
    bob.sync().expect("bob joins via rebuilt batch Welcome");
    assert_eq!(bob.list_conversations(None, 20).unwrap().len(), 1);

    // Carol's tampered rebuilt Welcome fails closed on `sharedEncryptedGroupInfoSha256` mismatch!
    let carol_err = carol
        .sync()
        .expect_err("tampered rebuilt Welcome MUST fail component hash verification");
    assert!(
        carol_err
            .to_string()
            .contains("sharedEncryptedGroupInfoSha256")
            || carol_err.to_string().contains("batch recovery Welcome")
            || carol_err.to_string().contains("Welcome"),
        "unexpected carol error: {carol_err}"
    );
    assert!(carol.list_conversations(None, 20).unwrap().is_empty());

    // Restore untampered rebuilt Welcome for Carol (as server serves genuine bytes) and join.
    {
        let mut g = net.inner.lock().unwrap();
        let entry = g.entries.get(&cid).unwrap().last().unwrap().clone();
        let b = &entry["signedRequest"]["body"];
        let wb = &b["manifest"]["welcomeBundle"];
        let parsed =
            parse_welcome_wire_components(&chat_wire::json_bytes(&wb["opaqueWelcome"]).unwrap())
                .unwrap();
        let del = wb["deliveries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["recipientDid"] == CAROL_DID)
            .unwrap();
        let kp_ref = chat_wire::json_bytes(&del["keyPackageRef"]).unwrap();
        let secret_item = parsed
            .secrets
            .iter()
            .find(|s| s.key_package_ref == kp_ref)
            .unwrap();
        let genuine = rebuild_single_recipient_welcome(
            parsed.ciphersuite,
            &secret_item.raw_tls_bytes,
            &parsed.encrypted_group_info,
        )
        .unwrap();
        let w = g
            .pending_welcomes
            .get_mut(&(CAROL_DID.to_owned(), carol_dev.to_owned()))
            .unwrap()
            .first_mut()
            .unwrap();
        w["opaqueWelcome"] = json!({ "$bytes": STANDARD.encode(&genuine) });
    }
    carol
        .sync()
        .expect("carol joins with untampered rebuilt Welcome");
    assert_eq!(carol.list_conversations(None, 20).unwrap().len(), 1);

    // 3c. Generation-scoped `requestLeave` on `channel`:
    // Carol files `requestLeave` at epoch E; Alice advances to epoch E+1 via `self_update`;
    // Alice then still fulfills Carol's generation-scoped leave in `signedBatchMembershipFulfillment`!
    let leave_out = carol.leave_conversation(&cid).expect("carol requestLeave");
    assert!(!leave_out.left_immediately);
    alice
        .self_update(&cid)
        .expect("intervening self_update advances epoch");
    alice
        .sync()
        .expect("alice fulfills generation-scoped channel leave");
    assert_eq!(
        net.inner.lock().unwrap().batch_fulfillment_commits,
        2,
        "generation-scoped channel leave fulfilled in second signedBatchMembershipFulfillment"
    );
    bob.sync().expect("bob processes batch leave commit");
    let roster_after = alice.fetch_complete_conversation_roster(&cid).unwrap();
    assert!(
        !roster_after
            .participants
            .iter()
            .any(|p| p.user_did == CAROL_DID),
        "Carol must be removed from channel roster after generation-scoped batch leave"
    );
}

// ============================================================================
// 4. Deterministic-Jitter Committer Spreading (0..=3,000 ms, Zero Desktop Priority)
// ============================================================================
#[test]
fn test_committer_spreading_deterministic_jitter_and_zero_desktop_priority() {
    let cid = "11111111-1111-4111-8111-111111111111";
    // <= 10 leaves -> immediate 0 ms.
    assert_eq!(compute_committer_jitter_delay_ms(cid, 5, "dev-1", 10), 0);

    // > 10 leaves -> deterministic in 0..=3000 ms, rotates across epochs, zero platform bias.
    let mut delays_e1 = BTreeSet::new();
    let mut delays_e2 = BTreeSet::new();
    for i in 0..50 {
        let dev = format!("device-{i:03}");
        let d1 = compute_committer_jitter_delay_ms(cid, 1, &dev, 50);
        let d2 = compute_committer_jitter_delay_ms(cid, 2, &dev, 50);
        assert!(d1 <= 3_000);
        assert!(d2 <= 3_000);
        assert_eq!(d1, compute_committer_jitter_delay_ms(cid, 1, &dev, 50));
        delays_e1.insert(d1);
        delays_e2.insert(d2);
    }
    assert!(
        delays_e1.len() > 20,
        "jitter must spread across 0..=3000 ms"
    );
    assert_ne!(delays_e1, delays_e2, "jitter must rotate across epochs");
}

#[test]
fn test_committer_spreading_live_over_10_leaves_idle_sync_never_pre_expires() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    // Create channel with deterministic conversation ID so Alice's epoch-1 jitter delay is
    // strictly > 500 ms and deterministic across runs.
    let alice_dev = "00000000-0000-4000-8000-00000000a042";
    let cid = "44444444-4444-4444-8444-444444444444".to_owned();
    let epoch1_delay_ms = compute_committer_jitter_delay_ms(&cid, 1, alice_dev, 11);
    assert!(
        epoch1_delay_ms > 50,
        "test expects a non-trivial deterministic epoch-1 jitter delay (got {epoch1_delay_ms} ms)"
    );

    let (alice, _) = open_enrolled_client(&tmp, "alice", ALICE_DID, alice_dev, &net, hooks());
    let space_uri = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);
    let binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: space_uri.clone(),
        channel_rkey: "rk-spread".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
        history_rolling_days: None,
    };
    alice
        .create_channel_conversation(
            &cid,
            DS_DID,
            vec![],
            Some("#spread-test".to_owned()),
            Some("Live >10-leaf jitter spreading test".to_owned()),
            binding,
        )
        .expect("create channel conversation");
    net.inner.lock().unwrap().ws_channel_records.push((
        "rk-spread".to_owned(),
        json!({
            "$type": CHANNEL_COLLECTION,
            "channelMode": "mls",
            "conversationId": cid,
            "sequencerDid": DS_DID,
            "name": "#spread-test",
            "order": 10,
            "historyVisibility": { "$type": "blue.catbird.chat.channel#historyFromJoin" },
            "postPolicy": "allMembers",
            "createdAt": "2026-12-28T00:00:00.000Z",
        }),
    ));
    let link = alice
        .create_invite_link(CreateInviteLinkInput {
            conversation_id: cid.clone(),
            mode: InviteLinkModeDto::Open,
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_invite_link_id: None,
            preview_title: Some("#spread-test".to_owned()),
            preview_description: None,
            inviter_handle: None,
        })
        .expect("create channel invite link");
    let frag = link
        .invite_url
        .as_deref()
        .unwrap()
        .split('#')
        .nth(1)
        .unwrap();
    let decoded = decode_invite_link_fragment(frag).unwrap();
    let secret = URL_SAFE_NO_PAD.encode(decoded.invite_secret.as_slice());

    // Bring channel to 11 active leaves in ONE batch commit (Alice + 10 devices of Bob).
    // At epoch 0 Alice holds only 1 leaf (<= 10), so this initial batch fires immediately (0 ms).
    for idx in 0..10u32 {
        let dev = format!("00000000-0000-4000-8000-00000000b1{idx:02}");
        let (bob_dev, _) = open_enrolled_client(
            &tmp,
            &format!("bob-dev-{idx}"),
            BOB_DID,
            &dev,
            &net,
            hooks(),
        );
        redeem_channel_link(&bob_dev, &cid, "rk-spread", &link.invite_link_id, &secret);
    }
    alice
        .sync()
        .expect("epoch-0 initial 10-leaf batch commits immediately");
    assert_eq!(net.inner.lock().unwrap().batch_fulfillment_commits, 1);

    let ready_key_e1 = channel_committer_spread_ready_key(&cid, 1);

    // 1. Idle sync at epoch 1 (11 active leaves, zero pending recoveries/leaves):
    //    MUST NOT arm `channel_committer_spread_ready_ms:{cid}:1`!
    alice.sync().expect("idle sync at epoch 1");
    assert!(
        alice
            .db()
            .read_tx(|tx| tx.get_account_meta(&ready_key_e1))
            .unwrap()
            .is_none(),
        "idle sync with no pending work MUST NOT arm committer spread window"
    );

    // 2. Advance clock by 10,000 ms (> 3,000 ms max jitter!) while still idle, then Carol redeems.
    clock.advance_ms(10_000);
    let carol_dev = "00000000-0000-4000-8000-00000000c042";
    let (carol, _) = open_enrolled_client(&tmp, "carol", CAROL_DID, carol_dev, &net, hooks());
    redeem_channel_link(&carol, &cid, "rk-spread", &link.invite_link_id, &secret);

    // 3. First sync that observes real pending work arms `ready_at = now_ms + epoch1_delay_ms`
    //    and defers committing (`batch_fulfillment_commits` stays 1)!
    let first_seen_ms = clock.now_ms();
    alice.sync().expect("first sync seeing work arms jitter");
    assert_eq!(
        net.inner.lock().unwrap().batch_fulfillment_commits,
        1,
        "live work on >10-leaf channel must defer until ready_at even after earlier idle sync"
    );
    let armed_raw = alice
        .db()
        .read_tx(|tx| tx.get_account_meta(&ready_key_e1))
        .unwrap()
        .expect("spread ready_at must now be armed");
    assert_eq!(
        armed_raw.parse::<i64>().unwrap(),
        first_seen_ms + epoch1_delay_ms as i64
    );

    // 4. Sync 1 ms before `ready_at`: STILL deferred!
    clock.advance_ms(epoch1_delay_ms as i64 - 1);
    alice.sync().expect("sync 1ms before ready_at still defers");
    assert_eq!(net.inner.lock().unwrap().batch_fulfillment_commits, 1);

    // 5. Sync at `ready_at`: commits the batch and clears the spread key!
    clock.advance_ms(1);
    alice.sync().expect("sync at ready_at fulfills batch");
    assert_eq!(net.inner.lock().unwrap().batch_fulfillment_commits, 2);
    assert!(
        alice
            .db()
            .read_tx(|tx| tx.get_account_meta(&ready_key_e1))
            .unwrap()
            .is_none(),
        "committer spread ready key should clear after committing"
    );
    carol
        .sync()
        .expect("carol joins 12-leaf channel after spread commit");
    assert_eq!(carol.list_conversations(None, 20).unwrap().len(), 1);

    // 6. Verify that if pending work disappears before `ready_at` (e.g. fulfilled/cancelled by
    //    a peer), an idle sync in the same epoch clears the armed spread key cleanly.
    let epoch2_delay_ms = compute_committer_jitter_delay_ms(&cid, 2, alice_dev, 12);
    if epoch2_delay_ms > 0 {
        let ready_key_e2 = channel_committer_spread_ready_key(&cid, 2);
        let dave_dev = "00000000-0000-4000-8000-00000000d042";
        let (dave, _) = open_enrolled_client(&tmp, "dave", DAVE_DID, dave_dev, &net, hooks());
        redeem_channel_link(&dave, &cid, "rk-spread", &link.invite_link_id, &secret);
        alice.sync().expect("arms epoch-2 spread window");
        assert!(
            alice
                .db()
                .read_tx(|tx| tx.get_account_meta(&ready_key_e2))
                .unwrap()
                .is_some(),
            "epoch-2 spread key should be armed while Dave's recovery is open"
        );
        // Mark Dave's recovery as cancelled before `ready_at`, then Alice runs an idle sync.
        for r in net
            .inner
            .lock()
            .unwrap()
            .leaf_recoveries
            .get_mut(&cid)
            .into_iter()
            .flatten()
        {
            if r["requesterDid"] == DAVE_DID {
                r["status"] = json!("cancelled");
            }
        }
        alice.sync().expect("idle sync clears stale epoch-2 window");
        assert!(
            alice
                .db()
                .read_tx(|tx| tx.get_account_meta(&ready_key_e2))
                .unwrap()
                .is_none(),
            "idle sync MUST clear stale spread window when no work remains"
        );
    }
}

// ============================================================================
// 5. Tree Healing (24h Join Self-Update + >128-CT Blank-Subtree Lottery) &
//    Relaxed Active-Sender PCS on `channel`
// ============================================================================
#[test]
fn test_tree_healing_join_self_update_blank_subtree_lottery_and_relaxed_pcs() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || {
        SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy)).with_channel_scaling_policy(
            14 * 86_400_000,
            500,
            10 * 60_000,
        )
    };

    let (alice, _) = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "00000000-0000-4000-8000-00000000a005",
        &net,
        hooks(),
    );
    let (bob, _) = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "00000000-0000-4000-8000-00000000b005",
        &net,
        hooks(),
    );

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-heal", "#heal-test");
    redeem_channel_link(&bob, &cid, "rk-heal", &link_id, &secret);
    alice.sync().unwrap();
    bob.sync().unwrap();

    // 5a. 24-hour jittered foreground join self-update was scheduled on Bob's join.
    let due_key = channel_join_self_update_due_key(&cid, 0);
    let due_ms: i64 = bob
        .db()
        .read_tx(|tx| Ok(tx.get_account_meta(&due_key)?.unwrap().parse().unwrap()))
        .unwrap();
    assert!(due_ms >= clock.now_ms() + 60_000 && due_ms <= clock.now_ms() + 86_400_000);

    let epoch_before = bob.list_conversations(None, 20).unwrap()[0].epoch;
    // Before deadline: sync does NOT self-update.
    bob.sync().unwrap();
    assert_eq!(
        bob.list_conversations(None, 20).unwrap()[0].epoch,
        epoch_before
    );

    // Advance past join self-update deadline -> Bob self-updates and clears the marker!
    clock.set_ms(due_ms + 1_000);
    bob.sync().unwrap();
    let epoch_after_join_heal = bob.list_conversations(None, 20).unwrap()[0].epoch;
    assert_eq!(epoch_after_join_heal, epoch_before + 1);
    assert!(bob
        .db()
        .read_tx(|tx| tx.get_account_meta(&due_key))
        .unwrap()
        .is_none());

    // 5b. Relaxed active-sender PCS: passive lurker (0 sent messages) NEVER self-updates
    //     even after 30 days!
    clock.advance_ms(30 * 86_400_000);
    bob.sync().unwrap();
    assert_eq!(
        bob.list_conversations(None, 20).unwrap()[0].epoch,
        epoch_after_join_heal,
        "passive channel lurker with 0 sent messages must NEVER trigger periodic PCS self_update"
    );

    // Active sender (`own_sent >= 1` AND `>= 14 days` since last path update) triggers `self_update`!
    assert!(!should_run_channel_pcs_self_update(
        0,
        0,
        30 * 86_400_000,
        500,
        14 * 86_400_000
    ));
    assert!(should_run_channel_pcs_self_update(
        1,
        0,
        14 * 86_400_000,
        500,
        14 * 86_400_000
    ));
    assert!(should_run_channel_pcs_self_update(
        500,
        1_000,
        2_000,
        500,
        14 * 86_400_000
    ));

    let active_msg = uuid::Uuid::new_v4().hyphenated().to_string();
    bob.send_message(&cid, &active_msg, "active poster message")
        .unwrap();
    // Since Bob's last path update was 30 days ago and Bob has now sent 1 message, sync triggers PCS!
    bob.sync().unwrap();
    let epoch_after_pcs = bob.list_conversations(None, 20).unwrap()[0].epoch;
    assert_eq!(epoch_after_pcs, epoch_after_join_heal + 1);
    assert_eq!(
        bob.db()
            .read_tx(|tx| tx.get_account_meta(&channel_own_sent_since_update_key(&cid)))
            .unwrap()
            .as_deref(),
        Some("0")
    );

    // 5c. Blank-subtree healing hash lottery (>128 HPKE ciphertexts + per-channel rate limit).
    // Seed a blank ancestor via an exported RatchetTree check & verify lottery trigger + rate limit.
    let won = evaluate_tree_healing_lottery(
        &cid,
        epoch_after_pcs as u64,
        "dev-a",
        129,
        true,
        1,
        clock.now_ms(),
        None,
        10 * 60_000,
    );
    assert!(
        won,
        "eligible leaf in pool=1 must win lottery when ct > 128"
    );
    // Rate-limited immediately afterwards:
    assert!(!evaluate_tree_healing_lottery(
        &cid,
        epoch_after_pcs as u64,
        "dev-a",
        129,
        true,
        1,
        clock.now_ms() + 60_000,
        Some(clock.now_ms()),
        10 * 60_000,
    ));
    // Below threshold (<= 128) never triggers:
    assert!(!evaluate_tree_healing_lottery(
        &cid,
        epoch_after_pcs as u64,
        "dev-a",
        128,
        true,
        1,
        clock.now_ms() + 20 * 60_000,
        Some(clock.now_ms()),
        10 * 60_000,
    ));

    // Also test live `maybe_auto_self_update` healing lottery trigger when a newly added member
    // (Carol) joins and has a blank ancestor in the tree + `channel_last_commit_ct > 128`!
    let (carol, _) = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "00000000-0000-4000-8000-00000000c005",
        &net,
        hooks(),
    );
    redeem_channel_link(&carol, &cid, "rk-heal", &link_id, &secret);
    alice.sync().unwrap();
    carol.sync().unwrap();
    // Carol was just added at leaf index 2 (its parent node 5 is blank until Carol commits!).
    // Clear Carol's join-self-update due marker so ONLY the >128-ct blank-subtree lottery can fire!
    let carol_epoch_before = carol.list_conversations(None, 20).unwrap()[0].epoch;
    // Verify zero-DOM occupancy bitmap matches `ratchet_tree_leaf_has_blank_ancestor` on a real tree.
    let (has_blank, occupied_len) = carol
        .db()
        .read_tx(|tx| {
            let convo = tx.get_conversation(&cid)?.unwrap();
            let storage = catbird_mls::storage::OpenMlsKvStorage::new(
                catbird_mls::storage::RusqliteKvBackend(tx.conn()),
            );
            let prov = hooks().openmls_provider(storage);
            let group = MlsGroup::load(prov.storage(), &GroupId::from_slice(&convo.group_id))
                .unwrap()
                .unwrap();
            let tree = group.export_ratchet_tree();
            let occupied = extract_ratchet_tree_occupancy(&tree);
            let own_idx = group.own_leaf_index().u32();
            assert_eq!(
                occupancy_leaf_has_blank_ancestor(&occupied, own_idx),
                ratchet_tree_leaf_has_blank_ancestor(&tree, own_idx)
            );
            Ok((
                occupancy_leaf_has_blank_ancestor(&occupied, own_idx),
                occupied.len(),
            ))
        })
        .unwrap();
    assert!(occupied_len >= 5);
    assert!(
        has_blank,
        "newly added leaf Carol must have a blank ancestor in the ratchet tree"
    );
    carol
        .db()
        .write_tx(|tx| {
            tx.delete_account_meta(&channel_join_self_update_due_key(&cid, 0))?;
            tx.put_account_meta(&channel_last_commit_ct_key(&cid), "150", clock.now_ms())?;
            tx.put_account_meta(
                &channel_last_path_update_ms_key(&cid),
                &clock.now_ms().to_string(),
                clock.now_ms(),
            )
        })
        .unwrap();
    carol.sync().unwrap();
    assert_eq!(
        carol.list_conversations(None, 20).unwrap()[0].epoch,
        carol_epoch_before + 1,
        "blank-subtree healing hash lottery must trigger self_update when ct > 128"
    );
    assert!(carol
        .db()
        .read_tx(|tx| tx.get_account_meta(&channel_tree_heal_last_ms_key(&cid)))
        .unwrap()
        .is_some());
}

// ============================================================================
// 6. Scheduled `D-1` Verification (No Join Storm, Silent Leaf Catch, `O12` Quarantine)
// ============================================================================
#[test]
fn test_scheduled_d1_no_join_storm_silent_leaf_detection_and_o12_quarantine() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let alice_dev = "00000000-0000-4000-8000-00000000a006";
    let bob_dev = "00000000-0000-4000-8000-00000000b006";
    let carol_dev = "00000000-0000-4000-8000-00000000c006";
    let mallory_dev = "00000000-0000-4000-8000-00000000e006";
    let dave_dev = "00000000-0000-4000-8000-00000000d006";

    let (alice, _) = open_enrolled_client(&tmp, "alice", ALICE_DID, alice_dev, &net, hooks());
    let (bob, _) = open_enrolled_client(&tmp, "bob", BOB_DID, bob_dev, &net, hooks());
    let (carol, _) = open_enrolled_client(&tmp, "carol", CAROL_DID, carol_dev, &net, hooks());
    let (mallory, _) =
        open_enrolled_client(&tmp, "mallory", MALLORY_DID, mallory_dev, &net, hooks());
    let (dave, _) = open_enrolled_client(&tmp, "dave", DAVE_DID, dave_dev, &net, hooks());

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-d1", "#d1-scheduled");

    // Bob, Carol, and Mallory join first.
    redeem_channel_link(&bob, &cid, "rk-d1", &link_id, &secret);
    redeem_channel_link(&carol, &cid, "rk-d1", &link_id, &secret);
    redeem_channel_link(&mallory, &cid, "rk-d1", &link_id, &secret);
    alice.sync().unwrap();
    bob.sync().unwrap();
    carol.sync().unwrap();
    mallory.sync().unwrap();

    // Now Mallory's PDS `blue.catbird.chat.device` record is removed (simulating an unverified /
    // revoked silent pre-join leaf whose key is no longer authorized in Mallory's PDS directory!).
    let mallory_del_req = PlatformHttpRequest {
        method: "POST".to_owned(),
        url: format!("{PDS_URL}/xrpc/com.atproto.repo.deleteRecord"),
        headers: vec![PlatformHttpHeader {
            name: "content-type".to_owned(),
            value: "application/json".to_owned(),
        }],
        body: Some(
            serde_json::to_vec(&json!({
                "repo": MALLORY_DID,
                "collection": "blue.catbird.chat.device",
                "rkey": mallory_dev,
            }))
            .unwrap(),
        ),
    };
    let _ = net
        .archive_auth
        .execute_for(MALLORY_DID, &mallory_del_req, |raw| {
            net.execute(MALLORY_DID, raw.clone())
        });

    // Dave redeems invite link & Alice fulfills Dave's `joinAdd`.
    redeem_channel_link(&dave, &cid, "rk-d1", &link_id, &secret);
    alice.sync().unwrap();

    // Clear PDS read counters right before Dave joins so we prove ZERO join storm!
    net.inner.lock().unwrap().pds_record_reads_by_did.clear();
    dave.sync()
        .expect("Dave joins channel without PDS join storm");

    {
        let reads = &net.inner.lock().unwrap().pds_record_reads_by_did;
        assert_eq!(
            reads.get(BOB_DID).copied().unwrap_or(0),
            0,
            "scheduled D-1 MUST NOT fetch Bob's PDS directory on Dave's join"
        );
        assert_eq!(
            reads.get(CAROL_DID).copied().unwrap_or(0),
            0,
            "scheduled D-1 MUST NOT fetch Carol's PDS directory on Dave's join"
        );
        assert_eq!(
            reads.get(MALLORY_DID).copied().unwrap_or(0),
            0,
            "scheduled D-1 MUST NOT fetch Mallory's PDS directory on Dave's join"
        );
    }

    // Channel MUST NOT claim `fully_verified == true` while pre-join leaves are pending!
    let progress_initial = dave.get_channel_verification_progress(&cid).unwrap();
    assert_eq!(progress_initial.total_leaves, 5);
    assert_eq!(progress_initial.verified_leaves, 2); // Dave + Alice (committer + metadataAuthor)
    assert_eq!(progress_initial.pending_leaves, 3); // Bob, Carol, Mallory
    assert_eq!(progress_initial.failed_leaves, 0);
    assert!(!progress_initial.fully_verified);

    // Advance bounded 5-way background D-1 sweep: Bob & Carol verify; silent Mallory is caught!
    let progress_after = dave
        .advance_channel_d1_verification_backlog(&cid, Some(5))
        .expect("advance D-1 backlog");
    assert_eq!(progress_after.verified_leaves, 4);
    assert_eq!(progress_after.pending_leaves, 0);
    assert_eq!(progress_after.failed_leaves, 1);
    assert!(
        !progress_after.fully_verified,
        "channel with failed silent leaf MUST NOT be marked fully_verified"
    );
    assert!(progress_after
        .quarantined_leaf_identities
        .contains(&format!("{MALLORY_DID}#{mallory_dev}")));

    // Mallory syncs to Dave's epoch and sends an application message; Bob also sends a valid message.
    mallory.sync().unwrap();
    bob.sync().unwrap();
    let bad_msg_id = uuid::Uuid::new_v4().hyphenated().to_string();
    mallory
        .send_message(&cid, &bad_msg_id, "spoofed message from unverified leaf")
        .unwrap();
    let good_msg_id = uuid::Uuid::new_v4().hyphenated().to_string();
    bob.send_message(&cid, &good_msg_id, "legitimate message from Bob")
        .unwrap();

    // Dave syncs: JIT D-1 quarantines Mallory's message (`O12`) without inserting it into
    // `messages`, AND advances past it so Bob's legitimate message decrypts cleanly!
    dave.sync()
        .expect("Dave sync quarantines Mallory and receives Bob");
    let dave_msgs = dave.list_messages(&cid, None, 20).unwrap();
    assert_eq!(
        dave_msgs.len(),
        1,
        "only Bob's verified message must appear; Mallory's must be quarantined"
    );
    assert_eq!(dave_msgs[0].sender_did, BOB_DID);
    assert!(dave_msgs[0]
        .plaintext_json
        .contains("legitimate message from Bob"));

    let quarantined = dave.list_channel_d1_quarantined_entries(&cid).unwrap();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].claimed_sender_did, MALLORY_DID);
    assert_eq!(quarantined[0].claimed_device_id, mallory_dev);
    assert!(quarantined[0].reason.contains("O12"));
    // Verify persisted `channel_d1_state` key exists cleanly.
    assert!(dave
        .db()
        .read_tx(|tx| tx.get_account_meta(&channel_d1_state_key(&cid)))
        .unwrap()
        .is_some());
}

// ============================================================================
// 7. 60-Day Dormant-Leaf Batch Cleanup Preserves Logical Participant
// ============================================================================
#[test]
fn test_dormant_leaf_batch_cleanup_preserves_logical_participant() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let alice_dev = "00000000-0000-4000-8000-00000000a007";
    let bob_active_dev = "00000000-0000-4000-8000-00000000b007";
    let bob_dormant_dev = "00000000-0000-4000-8000-00000000b107";

    let (alice, _) = open_enrolled_client(&tmp, "alice", ALICE_DID, alice_dev, &net, hooks());
    let (bob1, _) = open_enrolled_client(&tmp, "bob1", BOB_DID, bob_active_dev, &net, hooks());
    let (bob2, _) = open_enrolled_client(&tmp, "bob2", BOB_DID, bob_dormant_dev, &net, hooks());

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-dormant", "#dormant-test");
    redeem_channel_link(&bob1, &cid, "rk-dormant", &link_id, &secret);
    redeem_channel_link(&bob2, &cid, "rk-dormant", &link_id, &secret);
    alice.sync().unwrap();
    bob1.sync().unwrap();
    bob2.sync().unwrap();

    // Server marks `bob_dormant_dev` as 60-day dormant in `getConversationRoster`.
    net.inner
        .lock()
        .unwrap()
        .dormant_leaves
        .insert((BOB_DID.to_owned(), bob_dormant_dev.to_owned()));

    let dormant = alice.list_dormant_channel_leaves(&cid).unwrap();
    assert_eq!(dormant.len(), 1);
    assert_eq!(dormant[0].device_id, bob_dormant_dev);

    // Seed a pending join self-update marker on Alice so we verify dormant-leaf batch cleanup
    // clears it alongside syncing `channel_d1_state`, `channel_leaf_count`, and send-counter chain.
    alice
        .db()
        .write_tx(|tx| {
            tx.put_account_meta(
                &channel_join_self_update_due_key(&cid, 0),
                &(clock.now_ms() + 60_000).to_string(),
                clock.now_ms(),
            )
        })
        .unwrap();

    let removed = alice
        .cleanup_dormant_channel_leaves(&cid, 64)
        .expect("cleanup dormant leaves");
    assert_eq!(removed, 1);

    // Local metadata on committer (Alice) MUST be updated atomically with the dormant removal:
    // pruned `channel_d1_state`, updated `channel_leaf_count`, cleared join self-update marker.
    let alice_d1_after = alice.get_channel_verification_progress(&cid).unwrap();
    assert_eq!(
        alice_d1_after.total_leaves, 2,
        "dormant leaf must be pruned from committer's channel_d1_state"
    );
    assert_eq!(
        alice
            .db()
            .read_tx(|tx| tx.get_account_meta(&channel_leaf_count_key(&cid)))
            .unwrap()
            .as_deref(),
        Some("2"),
        "channel_leaf_count must decrement after dormant-leaf batch removal"
    );
    assert!(
        alice
            .db()
            .read_tx(|tx| tx.get_account_meta(&channel_join_self_update_due_key(&cid, 0)))
            .unwrap()
            .is_none(),
        "join self-update due marker must clear after dormant-leaf batch commit"
    );

    // Bob's dormant leaf is gone, while Bob remains an active logical participant with `bob_active_dev`!
    let roster_after = alice.fetch_complete_conversation_roster(&cid).unwrap();
    assert!(roster_after
        .participants
        .iter()
        .any(|p| p.user_did == BOB_DID && p.status == "active"));
    assert!(roster_after
        .leaves
        .iter()
        .any(|l| l.user_did == BOB_DID && l.device_id == bob_active_dev));
    assert!(!roster_after
        .leaves
        .iter()
        .any(|l| l.user_did == BOB_DID && l.device_id == bob_dormant_dev));

    // Bob's active device still syncs the dormant-cleanup commit and decrypts Alice's next message!
    bob1.sync()
        .expect("bob active device merges dormant cleanup");
    let mid = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &mid, "bob active still here")
        .unwrap();
    bob1.sync().unwrap();
    assert_eq!(bob1.list_messages(&cid, None, 10).unwrap().len(), 1);
}

// ============================================================================
// 8. Per-Channel Push Modes (`all | mentions | muted`, default `mentions` >50)
//    & Content-Free NSE Wake Handling (`channel > 100` leaves)
// ============================================================================
#[test]
fn test_channel_push_modes_and_content_free_nse_wake() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let alice_dev = "00000000-0000-4000-8000-00000000a008";
    let (alice, ks) =
        open_enrolled_client(&tmp, "alice", ALICE_DID, alice_dev, &net, hooks.clone());
    let (cid, _, _) = create_bound_channel_with_link(&alice, &net, "rk-push", "#push-mode");

    // <= 50 members defaults to `All`; > 50 members defaults to `Mentions`.
    assert_eq!(
        alice.get_channel_notification_mode(&cid).unwrap(),
        ChannelNotificationMode::All
    );
    alice
        .db()
        .write_tx(|tx| tx.put_account_meta(&channel_member_count_key(&cid), "51", clock.now_ms()))
        .unwrap();
    assert_eq!(
        alice.get_channel_notification_mode(&cid).unwrap(),
        ChannelNotificationMode::Mentions
    );

    // Explicit `set_channel_notification_mode` / `fetch_channel_notification_mode` round-trip.
    alice
        .set_channel_notification_mode(&cid, ChannelNotificationMode::Muted)
        .expect("set muted");
    assert_eq!(
        alice.fetch_channel_notification_mode(&cid).unwrap(),
        ChannelNotificationMode::Muted
    );

    let account_hash = account_did_hash_hex(ALICE_DID).unwrap();
    let storage_root = tmp.path().join("alice");
    let wake = PushWakePayload {
        conversation_id: cid.clone(),
        generation: 0,
        entry_seq: 99,
        kind: "application".to_owned(),
        message_id: uuid::Uuid::new_v4().hyphenated().to_string(),
        sender_did: Some(BOB_DID.to_owned()),
        recipient_account_hash: account_hash.clone(),
        inline_ciphertext: None,
        fetch_required: true,
    };

    // Case A: `Muted` suppresses background application wake with ZERO network fetch calls.
    let counting = Arc::new(CountingPushTransport::new());
    let preview_muted = process_push_notification_with_hooks(
        &storage_root,
        &account_hash,
        Arc::new(NsePushKeystore(Arc::clone(&ks))),
        Some(counting.clone()),
        &wake,
        &hooks,
    )
    .expect("muted push handling");
    assert!(!preview_muted.is_displayable);
    assert!(preview_muted.fallback_generic);
    assert_eq!(counting.calls(), 0);

    // Case B: `All` mode on a large channel (`150 > 100` active leaves) handles content-free wake
    // without loading `MlsGroup` or calling `fetch_missing_entries`!
    alice
        .db()
        .write_tx(|tx| {
            tx.put_account_meta(
                &channel_notification_mode_key(&cid),
                ChannelNotificationMode::All.as_wire_str(),
                clock.now_ms(),
            )?;
            tx.put_account_meta(&channel_leaf_count_key(&cid), "150", clock.now_ms())
        })
        .unwrap();
    let preview_cf = process_push_notification_with_hooks(
        &storage_root,
        &account_hash,
        Arc::new(NsePushKeystore(Arc::clone(&ks))),
        Some(counting.clone()),
        &wake,
        &hooks,
    )
    .expect("content-free large-channel push handling");
    assert!(preview_cf.is_displayable);
    assert!(preview_cf.fallback_generic);
    assert_eq!(preview_cf.body, "New channel message");
    assert_eq!(
        counting.calls(),
        0,
        "content-free wake on channel > 100 leaves MUST NOT call fetch_missing_entries"
    );
}

// ============================================================================
// 9. Workstream C `C-Q1` (`openmls#2316`): Damaged Welcome Preserves One-Time KP
// ============================================================================
#[cfg(feature = "legacy-orchestrator")]
struct TestKeychain(Mutex<HashMap<String, Vec<u8>>>);

#[cfg(feature = "legacy-orchestrator")]
#[async_trait::async_trait]
impl KeychainAccess for TestKeychain {
    async fn read(&self, key: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.0.lock().unwrap().get(&key).cloned())
    }

    async fn write(&self, key: String, value: Vec<u8>) -> Result<(), MLSError> {
        self.0.lock().unwrap().insert(key, value);
        Ok(())
    }

    async fn delete(&self, key: String) -> Result<(), MLSError> {
        self.0.lock().unwrap().remove(&key);
        Ok(())
    }
}

#[cfg(feature = "legacy-orchestrator")]
type EpochSecretMap = HashMap<(String, u64), Vec<u8>>;

#[cfg(feature = "legacy-orchestrator")]
#[derive(Clone, Default)]
struct TestEpochSecrets(Arc<Mutex<EpochSecretMap>>);

#[cfg(feature = "legacy-orchestrator")]
#[async_trait::async_trait]
impl catbird_mls::EpochSecretStorage for TestEpochSecrets {
    async fn store_epoch_secret(&self, group: String, epoch: u64, secret: Vec<u8>) -> bool {
        self.0.lock().unwrap().insert((group, epoch), secret);
        true
    }
    async fn get_epoch_secret(&self, group: String, epoch: u64) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(&(group, epoch)).cloned()
    }
    async fn delete_epoch_secret(&self, group: String, epoch: u64) -> bool {
        self.0.lock().unwrap().remove(&(group, epoch));
        true
    }
    async fn delete_epochs_before(&self, group: String, cutoff: u64) -> u32 {
        let mut secrets = self.0.lock().unwrap();
        let before = secrets.len();
        secrets.retain(|(key, epoch), _| key != &group || *epoch >= cutoff);
        (before - secrets.len()) as u32
    }
}

#[cfg(feature = "legacy-orchestrator")]
#[test]
fn test_c_q1_damaged_welcome_preserves_one_time_key_package() {
    let tmp = tempfile::tempdir().unwrap();
    let alice_db = tmp.path().join("alice_cq1.sqlite");
    let bob_db = tmp.path().join("bob_cq1.sqlite");
    let key_hex = "01".repeat(32);

    let alice_ctx = MLSContext::new(
        alice_db.to_string_lossy().into_owned(),
        key_hex.clone(),
        Box::new(TestKeychain(Mutex::new(HashMap::new()))),
    )
    .expect("alice MLSContext");
    alice_ctx
        .set_epoch_secret_storage(Box::new(TestEpochSecrets::default()))
        .expect("alice epoch storage");
    let bob_ctx = MLSContext::new(
        bob_db.to_string_lossy().into_owned(),
        key_hex,
        Box::new(TestKeychain(Mutex::new(HashMap::new()))),
    )
    .expect("bob MLSContext");
    bob_ctx
        .set_epoch_secret_storage(Box::new(TestEpochSecrets::default()))
        .expect("bob epoch storage");

    let alice_id = format!("{ALICE_DID}#cq1-alice").into_bytes();
    let bob_id = format!("{BOB_DID}#cq1-bob").into_bytes();

    // Bob generates a single one-time KeyPackage.
    let bob_kp = bob_ctx
        .create_key_package(bob_id.clone())
        .expect("bob create one-time KP");

    // Alice creates a group and adds Bob, producing a valid Welcome targeting Bob's one-time KP.
    let created = alice_ctx
        .create_group(alice_id, None)
        .expect("alice create group");
    let added = alice_ctx
        .add_members(
            created.group_id.clone(),
            vec![KeyPackageData {
                data: bob_kp.key_package_data,
            }],
        )
        .expect("alice add Bob");
    let real_welcome = added.welcome_data;

    // Construct a damaged Welcome reproducing `openmls#2316`: EXACT valid `EncryptedGroupSecrets`
    // (so OpenMLS finds and deletes Bob's one-time `KeyPackageBundle` inside `StagedWelcome::new_from_welcome`)
    // paired with corrupted `encrypted_group_info` bytes so Welcome staging fails right after!
    let parsed = parse_welcome_wire_components(&real_welcome).expect("parse real Welcome");
    assert_eq!(parsed.secrets.len(), 1);
    let mut corrupted_egi = parsed.encrypted_group_info.clone();
    corrupted_egi[0] ^= 0xff;
    let damaged_welcome = rebuild_single_recipient_welcome(
        parsed.ciphersuite,
        &parsed.secrets[0].raw_tls_bytes,
        &corrupted_egi,
    )
    .expect("build damaged Welcome");

    // Step 1: damaged Welcome MUST fail cleanly.
    let damaged_err = match bob_ctx.process_welcome(damaged_welcome, bob_id.clone(), None) {
        Ok(_) => panic!("damaged Welcome must fail"),
        Err(err) => err,
    };
    assert!(
        !damaged_err.to_string().is_empty(),
        "damaged Welcome must return an error"
    );

    // Step 2: real Welcome MUST STILL SUCCEED because `C-Q1`'s temporary staging overlay
    // rolled back the KeyPackage deletion on the failed Welcome!
    let joined = bob_ctx
        .process_welcome(real_welcome, bob_id, None)
        .expect("C-Q1: real Welcome MUST succeed after damaged Welcome preserved one-time KP");
    assert_eq!(joined.group_id, created.group_id);
}

// ============================================================================
// 10. Batch Fulfillment Sorts Out-of-Order `participantChanges` (`mls-ds` Rule)
// ============================================================================
#[test]
fn test_batch_membership_fulfillment_sorts_out_of_order_participant_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let (alice, _) = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "00000000-0000-4000-8000-00000000a010",
        &net,
        hooks(),
    );
    let (bob, _) = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "00000000-0000-4000-8000-00000000b010",
        &net,
        hooks(),
    );
    let (carol, _) = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "00000000-0000-4000-8000-00000000c010",
        &net,
        hooks(),
    );
    let (dave, _) = open_enrolled_client(
        &tmp,
        "dave",
        DAVE_DID,
        "00000000-0000-4000-8000-00000000d010",
        &net,
        hooks(),
    );

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-sort-pc", "#sort-pc");
    redeem_channel_link(&bob, &cid, "rk-sort-pc", &link_id, &secret);
    redeem_channel_link(&carol, &cid, "rk-sort-pc", &link_id, &secret);
    redeem_channel_link(&dave, &cid, "rk-sort-pc", &link_id, &secret);
    alice.sync().unwrap();
    bob.sync().unwrap();
    carol.sync().unwrap();
    dave.sync().unwrap();

    // Dave (`did:plc:dave...`) requests leave FIRST; Carol (`did:plc:carol...`) SECOND.
    // `requestedAt` order is `[dave, carol]`, which is REVERSE UTF-8 order (`carol < dave`)!
    assert!(CAROL_DID.as_bytes() < DAVE_DID.as_bytes());
    let dave_leave = dave.leave_conversation(&cid).expect("dave requestLeave");
    assert!(!dave_leave.left_immediately);
    clock.advance_ms(1_000);
    let carol_leave = carol.leave_conversation(&cid).expect("carol requestLeave");
    assert!(!carol_leave.left_immediately);

    // Alice bundles BOTH leaves in one `signedBatchMembershipFulfillment`. `Phase2Network`
    // rejects unsorted `participantChanges` with 400 InvalidRequest just like real `mls-ds`.
    alice
        .sync()
        .expect("batch fulfillment MUST sort participantChanges strictly ascending by userDid");
    assert_eq!(net.inner.lock().unwrap().batch_fulfillment_commits, 2);

    let pc_dids: Vec<String> = {
        let g = net.inner.lock().unwrap();
        let entry = g.entries.get(&cid).unwrap().last().unwrap();
        entry["signedRequest"]["body"]["manifest"]["participantChanges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["userDid"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(pc_dids, vec![CAROL_DID.to_owned(), DAVE_DID.to_owned()]);
}

// ============================================================================
// 11. `getConversationState` `rosterTruncated: true` (>100-Member Channels)
//     Leave, Single-Leave Fulfillment, and Reset All Paginate Full Roster
// ============================================================================
#[test]
fn test_roster_truncated_leave_fulfill_and_reset_use_full_paginated_roster() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_767_000_000_000);
    let net = Phase2Network::new(Arc::clone(&clock));
    let hooks = || SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let (alice, _) = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "00000000-0000-4000-8000-00000000a011",
        &net,
        hooks(),
    );
    let (bob, _) = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "00000000-0000-4000-8000-00000000b011",
        &net,
        hooks(),
    );
    let (carol, _) = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "00000000-0000-4000-8000-00000000c011",
        &net,
        hooks(),
    );
    let (dave, _) = open_enrolled_client(
        &tmp,
        "dave",
        DAVE_DID,
        "00000000-0000-4000-8000-00000000d011",
        &net,
        hooks(),
    );

    let (cid, link_id, secret) =
        create_bound_channel_with_link(&alice, &net, "rk-trunc", "#truncated-channel");
    redeem_channel_link(&bob, &cid, "rk-trunc", &link_id, &secret);
    redeem_channel_link(&carol, &cid, "rk-trunc", &link_id, &secret);
    redeem_channel_link(&dave, &cid, "rk-trunc", &link_id, &secret);
    alice.sync().unwrap();
    bob.sync().unwrap();
    carol.sync().unwrap();
    dave.sync().unwrap();

    // Enable `rosterTruncated: true` on `getConversationState` (returning ONLY `[own]`) AND
    // force 2-item pages on `getConversationRoster` (exercising canonical `"cursor"` pagination).
    {
        let mut g = net.inner.lock().unwrap();
        g.force_roster_truncated = true;
        g.roster_page_limit_override = Some(2);
        g.get_roster_calls = 0;
    }

    // (a) `leave_conversation`: sole admin Alice MUST get `LastAdminCannotLeave` and MUST NOT
    //     mistake 1-element truncated `[Alice]` for a 1-member channel and call `closeConversation`!
    let admin_leave_err = alice.leave_conversation(&cid).expect_err(
        "sole admin leaving truncated multi-member channel must fail LastAdminCannotLeave",
    );
    assert!(
        admin_leave_err.to_string().contains("LastAdminCannotLeave"),
        "expected LastAdminCannotLeave, got: {admin_leave_err}"
    );
    assert_eq!(
        net.inner.lock().unwrap().close_conversation_calls,
        0,
        "truncated roster MUST NEVER trigger CloseConversation"
    );
    assert!(
        net.inner.lock().unwrap().get_roster_calls >= 2,
        "leave_conversation must paginate getConversationRoster across multiple cursor pages"
    );

    // (b) `fulfill_pending_group_leave_from_state`: Bob files `requestLeave` under truncated state,
    //     and Alice fulfills Bob's single leave directly via `fulfill_pending_group_leaves` even
    //     though `getConversationState.state.participants` only lists `[Alice]`.
    let bob_leave = bob
        .leave_conversation(&cid)
        .expect("bob files requestLeave under truncated roster");
    assert!(!bob_leave.left_immediately);
    alice.sync().unwrap();
    carol.sync().unwrap();
    // Verify `fulfill_pending_group_leaves` directly on Carol's leave BEFORE `alice.sync()`!
    let carol_leave = carol
        .leave_conversation(&cid)
        .expect("carol files requestLeave under truncated roster");
    assert!(!carol_leave.left_immediately);
    let fulfilled = alice
        .fulfill_pending_group_leaves()
        .expect("fulfill_pending_group_leaves must paginate full roster when rosterTruncated=true");
    assert_eq!(
        fulfilled, 1,
        "single-leave fulfiller must find Carol in paginated full roster when truncated"
    );

    // (c) `reset_conversation`: Alice resets the channel while `rosterTruncated: true` and
    //     `resetActivationManifest.participants` MUST carry ALL remaining participants
    //     (`[ALICE_DID, DAVE_DID]`), NOT truncated `[ALICE_DID]`!
    alice
        .reset_conversation(&cid)
        .expect("reset_conversation must resolve full paginated roster when rosterTruncated=true");
    let reset_participants = net
        .inner
        .lock()
        .unwrap()
        .last_reset_manifest_participants
        .clone();
    assert_eq!(
        reset_participants,
        vec![ALICE_DID.to_owned(), DAVE_DID.to_owned()],
        "resetActivationManifest.participants must preserve all participants despite rosterTruncated=true"
    );
}
