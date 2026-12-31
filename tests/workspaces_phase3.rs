//! Phase 3 Integration Tests for Partridge v2 $O(1)$ Channel Archives (`Wave 3`, Tasks W3-1b + W3-3).
//!
//! Exercises the real `CatbirdMlsClient`, real OpenMLS `0x0010`, real CARv1 PDS `blue.catbird.chat.device`
//! proofs (`NativeArchiveAuthFixture`), real ES256 `I13` sequencer receipts, real `atproto-spaces`
//! Ed25519 per-era read-capability JWT verification (`verify_space_read_cap_jwt`), real sharded
//! `OwnerMailbox` `channelKeyring` records, and real Archive Indexer wire endpoints:
//!
//! 1. Golden vector parity vs `labyrinth/vectors/partridge_v2_channel_eras.json` (plus non-vacuous
//!    tamper check) through both Rust core and UniFFI helper.
//! 2. Planted fault `ReusePreKickSpaceReadCapOnPostKickEraShard`: pre-kick read-cap fails on
//!    post-kick era shard (HTTP 403) + AEAD decryption fails + non-vacuous negative check proving
//!    enabling the planted fault causes pre-kick read-cap to pass `authorizeSpaceSync`.
//! 3. `test_lying_server_clock_never_forks_era_id`: wildly conflicting server `receivedAt` clocks
//!    (+45d vs -10d) across non-rolling commits NEVER fork `eraId`; committer advisory threshold
//!    (30d / 4,096 epochs) and explicit signed `eraRoll: true` advance all members in lockstep with
//!    byte-identical `eraLink` records.
//! 4. `test_voluntary_leave_preserves_channel_media_and_history`: departing member's messages &
//!    encrypted media attachments survive voluntary leave (`clearRecords` / `deleteRecord` NEVER
//!    called on `channel`; still called on `group`), while leave fulfillment rolls the channel to
//!    the next era so the leaver loses post-leave access.
//! 5. Mode B (`Shared` / `RollingDays`) vs Mode A (`FromJoin`) Welcomes (`0xFF01` + bounded
//!    `0xFF03`), `D-2`/`O13` guard, and `0xFF01` `mekId` cross-check failure + self-heal via
//!    `request_channel_era_roll`.
//! 6. Sharded `channelKeyring` (`>256` entries -> `-0000` / `-0001` shards), `ChannelKeyringFlushBuffer`
//!    (Mode B immediate vs Mode A 15m / 32-epoch coalescing + sibling reconcile), and `OwnerMailbox`
//!    roundtrip via `Labyrinth`.
//! 7. Archive Indexer 1-request `getChannelArchivePage` scrollback, `<300s` cached
//!    `getChannelArchiveToken` + refresh, `putChannelArchiveBatch` (ZERO MEK records written),
//!    tampered AEAD / `I13` / `originalSenderAttestation` / `D-1` rejection (`O11`/`O12`),
//!    transparent per-era owner shard fallback on `seq` gap & tamper (`IndexerWithShardFallback`),
//!    and transparent outage fallback (`PerEraOwnerShards`) with backward `eraLink` walking.
//! 8. Deterministic `k=2` recent-sender witness sampling (64-entry lookback, recent joiner abstains,
//!    non-selected peer abstains), witness recovery when original sender shard AND Indexer are both
//!    offline, and `0xFF02` (`partridge_epoch_floor`) strictly non-gating on `channel` (while still
//!    gating `group`).

#![cfg(feature = "labyrinth")]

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
use catbird_mls::client::channel_archive::{
    channel_era_space_uri, channel_keyring_rkey, compute_channel_archive_batch_sha256,
    derive_channel_epoch_mek_id, derive_era_read_secret, open_channel_keyring_chunk,
    open_channel_message, parse_channel_keyring_rkey, seal_channel_keyring_chunk,
    select_channel_witnesses, shard_channel_keyring_entries,
    should_clear_shard_records_on_voluntary_leave, should_committer_request_era_roll,
    verify_partridge_v2_golden_vectors_json, ChannelEraShardFaultConfig,
    ChannelHistoryVisibilityDto, ChannelKeyringEntry, ChannelKeyringFlushBuffer,
    ChannelScrollbackSource, EraKeyMaterial, EraRoot, EraState, IndexedEraLinkWire,
    WitnessLookbackWindow, WitnessSelection, CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK,
    CHANNEL_WITNESS_COUNT, ERA_ROLL_ADVISORY_AGE_MS, ERA_ROLL_ADVISORY_EPOCHS,
    MODE_A_FLUSH_EPOCH_THRESHOLD, MODE_A_FLUSH_WINDOW_MS,
};
use catbird_mls::client::channel_scaling::{
    compute_canonical_roster_hash, parse_welcome_wire_components, rebuild_single_recipient_welcome,
    ChannelRosterParticipant,
};
use catbird_mls::client::chat_wire;
use catbird_mls::client::invite_link::{self, decode_invite_link_fragment};
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, CreateInviteLinkInput, InviteLinkModeDto, MemberRole,
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore,
    PlatformTransport, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::ffi::workspaces_ffi::ffi_verify_partridge_v2_golden_vectors;
use catbird_mls::messaging::attachments::execute_leave_with_rearchive_for_kind;
use catbird_mls::metadata::{ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding};
use catbird_mls::planted::PlantedBug;
use catbird_mls::sim_hooks::{OsSimEntropy, SimClientHooks, SimClock};
use catbird_mls::workspaces::{
    build_channels_space_policy, channels_space_uri, JoinChannelInput, CHANNEL_COLLECTION,
    DEFAULT_CHANNELS_SKEY, SPACE_POLICY_COLLECTION,
};
use catbird_mls::MLSError;
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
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
const PDS_HOST_DID: &str = "did:web:pds.catbird.blue";
const WS_GROUP_DID: &str = "did:plc:wsphase3groupaaaaaaaaaaa";
const WS_HOST_ORIGIN: &str = "https://groups.phase3.test";
const WS_HOST_DID: &str = "did:web:groups.phase3.test";
const INDEXER_DID: &str = "did:web:archive.phase3.test";
const INDEXER_URL: &str = "https://archive.phase3.test";

const ALICE_DID: &str = "did:plc:alicephase3aaaaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobphase3bbbbbbbbbbbbbbb";
const CAROL_DID: &str = "did:plc:carolphase3ccccccccccccc";
const DAVE_DID: &str = "did:plc:davephase3dddddddddddddd";
const ERIN_DID: &str = "did:plc:erinphase3eeeeeeeeeeeeee";
const MALLORY_DID: &str = "did:plc:malloryphase3mmmmmmmmmmm";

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

#[derive(Clone)]
struct StoredIndexedEntry {
    conversation_id: String,
    generation: u64,
    era_id: u64,
    epoch: u64,
    first_seq: u64,
    seq: u64,
    writer_did: String,
    writer_device_id: String,
    is_witness: bool,
    batch_sha256: Value,
    writer_signature: Value,
    item: Value,
}

#[derive(Clone)]
struct StoredIndexedEraLink {
    conversation_id: String,
    generation: u64,
    era_id: u64,
    opening_epoch: u64,
    ciphertext: Value,
}

struct Phase3State {
    receipt_sk: P256SigningKey,
    clock: Arc<TestClock>,
    pds_records: BTreeMap<(String, String, String), Value>,
    dr_keys: BTreeMap<String, Vec<(String, Value, Value)>>,
    device_keys: BTreeMap<(String, String), [u8; 32]>,
    revoked_devices: BTreeSet<(String, String)>,
    labyrinth_epochs: BTreeMap<String, Vec<Value>>,
    convo_kps: BTreeMap<(String, String), Vec<Value>>,
    conversations: BTreeMap<String, Value>,
    entries: BTreeMap<String, Vec<Value>>,
    pending_welcomes: BTreeMap<(String, String), Vec<Value>>,
    leaf_recoveries: BTreeMap<String, Vec<Value>>,
    leave_requests: BTreeMap<String, Vec<Value>>,
    invite_links: BTreeMap<String, Value>,
    public_groups: BTreeMap<(String, i64), PublicGroup>,
    ratchet_trees: BTreeMap<(String, i64, u64, String), Vec<u8>>,
    roster_versions: BTreeMap<String, i64>,
    ws_members: BTreeSet<String>,
    ws_channel_records: Vec<(String, Value)>,

    // Lying server clock offset (in ms) applied when signing new entries/receipts on the DS:
    lying_server_clock_override_ms: Option<i64>,

    // Per-era owner Space shards (`atproto-spacesd` mock with REAL Ed25519 read-cap verification):
    registered_space_caps: BTreeMap<String, [u8; 32]>,
    space_records: BTreeMap<(String, String), Vec<Value>>,
    offline_writer_shards: BTreeSet<String>,
    register_cap_calls: usize,
    authorize_space_sync_calls: usize,
    authorize_space_sync_denials: usize,
    mek_records_written: usize,
    clear_records_calls: usize,
    delete_record_calls: usize,

    // Standalone Archive Indexer mock + fault toggles:
    archive_token_calls: usize,
    put_archive_batch_calls: usize,
    get_archive_page_calls: usize,
    indexed_entries: Vec<StoredIndexedEntry>,
    indexed_era_links: Vec<StoredIndexedEraLink>,
    indexer_outage: bool,
    indexer_drop_seqs: BTreeSet<u64>,
    indexer_tamper_ciphertext_seq: Option<u64>,
    indexer_tamper_receipt_sig_seq: Option<u64>,
    indexer_tamper_osa_sig_seq: Option<u64>,
    indexer_tamper_d1_rogue_seq: Option<u64>,
    shard_list_page_size: Option<usize>,
    shard_list_pages_served: usize,
    era_link_put_failures: usize,
    era_link_put_calls: usize,
    era_link_list_outage: bool,
    apply_writes_refused_space: Option<String>,
}

struct Phase3Network {
    inner: Mutex<Phase3State>,
    archive_auth: NativeArchiveAuthFixture,
}

impl Phase3Network {
    fn new(clock: Arc<TestClock>) -> Arc<Self> {
        let clock_for_auth = Arc::clone(&clock);
        let now_fn: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(move || clock_for_auth.now_ms());
        let mut ws_members = BTreeSet::new();
        for did in [
            ALICE_DID,
            BOB_DID,
            CAROL_DID,
            DAVE_DID,
            ERIN_DID,
            MALLORY_DID,
        ] {
            ws_members.insert(did.to_owned());
        }
        Arc::new(Self {
            inner: Mutex::new(Phase3State {
                receipt_sk: {
                    let mut seed = [0u8; 32];
                    getrandom::fill(&mut seed).expect("OS CSPRNG");
                    P256SigningKey::from_slice(&seed).expect("valid P-256 seed")
                },
                clock,
                pds_records: BTreeMap::new(),
                dr_keys: BTreeMap::new(),
                device_keys: BTreeMap::new(),
                revoked_devices: BTreeSet::new(),
                labyrinth_epochs: BTreeMap::new(),
                convo_kps: BTreeMap::new(),
                conversations: BTreeMap::new(),
                entries: BTreeMap::new(),
                pending_welcomes: BTreeMap::new(),
                leaf_recoveries: BTreeMap::new(),
                leave_requests: BTreeMap::new(),
                invite_links: BTreeMap::new(),
                public_groups: BTreeMap::new(),
                ratchet_trees: BTreeMap::new(),
                roster_versions: BTreeMap::new(),
                ws_members,
                ws_channel_records: Vec::new(),
                lying_server_clock_override_ms: None,
                registered_space_caps: BTreeMap::new(),
                space_records: BTreeMap::new(),
                offline_writer_shards: BTreeSet::new(),
                register_cap_calls: 0,
                authorize_space_sync_calls: 0,
                authorize_space_sync_denials: 0,
                mek_records_written: 0,
                clear_records_calls: 0,
                delete_record_calls: 0,
                archive_token_calls: 0,
                put_archive_batch_calls: 0,
                get_archive_page_calls: 0,
                indexed_entries: Vec::new(),
                indexed_era_links: Vec::new(),
                indexer_outage: false,
                indexer_drop_seqs: BTreeSet::new(),
                indexer_tamper_ciphertext_seq: None,
                indexer_tamper_receipt_sig_seq: None,
                indexer_tamper_osa_sig_seq: None,
                indexer_tamper_d1_rogue_seq: None,
                shard_list_page_size: None,
                shard_list_pages_served: 0,
                era_link_put_failures: 0,
                era_link_put_calls: 0,
                era_link_list_outage: false,
                apply_writes_refused_space: None,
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
            return ok_json(json!({
                "id": did,
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": PDS_URL,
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

        // ── Per-era Owner Space Shard Endpoints (`atproto-spacesd` mock) ──
        if url.contains("/xrpc/com.atproto.space.registerCapability") {
            let space = body_json["space"].as_str().unwrap_or_default().to_owned();
            let pk_hex = body_json["capPubkeyHex"].as_str().unwrap_or_default();
            let pk_bytes: [u8; 32] = hex::decode(pk_hex)
                .expect("valid hex capPubkeyHex")
                .try_into()
                .expect("32-byte capPubkeyHex");
            g.register_cap_calls += 1;
            g.registered_space_caps.insert(space, pk_bytes);
            return ok_json(json!({ "registered": true }));
        }

        if url.contains("/xrpc/com.atproto.space.authorizeSpaceSync") {
            g.authorize_space_sync_calls += 1;
            let space = body_json["space"].as_str().unwrap_or_default().to_owned();
            let owner_did = space
                .strip_prefix("at:space/")
                .and_then(|rest| rest.split('/').next())
                .unwrap_or_default()
                .to_owned();
            if g.offline_writer_shards.contains(&owner_did) {
                return xrpc_error(503, "ShardOffline", "writer shard offline");
            }
            let Some(expected_pk) = g.registered_space_caps.get(&space).copied() else {
                g.authorize_space_sync_denials += 1;
                return xrpc_error(403, "Forbidden", "no capability registered for space");
            };
            let cap_jwt = body_json["capabilityProof"].as_str().unwrap_or_default();
            let now_secs = g.clock.now_secs();
            match labyrinth_protocol::capability::verify_space_read_cap_jwt(
                cap_jwt,
                &expected_pk,
                PDS_HOST_DID,
                &space,
                now_secs,
            ) {
                Ok(_claims) => {
                    return ok_json(json!({
                        "credential": format!("verified-space-cred:{space}"),
                    }));
                }
                Err(err) => {
                    g.authorize_space_sync_denials += 1;
                    return xrpc_error(
                        403,
                        "InvalidCapability",
                        &format!("read-cap verification failed: {err}"),
                    );
                }
            }
        }

        if url.contains("/xrpc/com.atproto.space.applyWrites") {
            let space = body_json["space"].as_str().unwrap_or_default().to_owned();
            let writes = body_json["writes"].as_array().cloned().unwrap_or_default();
            if g.apply_writes_refused_space.as_deref() == Some(space.as_str()) {
                return xrpc_error(400, "InvalidRequest", "simulated refused batch");
            }
            for w in writes {
                let wtype = w["$type"].as_str().unwrap_or_default();
                if !wtype.starts_with("com.atproto.space.applyWrites#") {
                    return xrpc_error(
                        400,
                        "InvalidRequest",
                        &format!("expected com.atproto.space.applyWrites#* $type, got `{wtype}`"),
                    );
                }
                let coll = w["collection"].as_str().unwrap_or_default().to_owned();
                if coll == "blue.catbird.partridge.mek" {
                    g.mek_records_written += 1;
                }
                if wtype.ends_with("#delete") {
                    g.delete_record_calls += 1;
                } else {
                    let rkey = w["rkey"].as_str().unwrap_or_default().to_owned();
                    let val = w["value"].clone();
                    let entry = g
                        .space_records
                        .entry((space.clone(), coll.clone()))
                        .or_default();
                    let rec_uri = format!("{space}/{coll}/{rkey}");
                    if wtype.ends_with("#create")
                        && entry
                            .iter()
                            .any(|r| r["uri"].as_str() == Some(rec_uri.as_str()))
                    {
                        return xrpc_error(
                            400,
                            "RecordAlreadyExists",
                            &format!("record already exists at {rec_uri}"),
                        );
                    }
                    // Real Space hosts refuse `#update` of a record that does not exist yet.
                    if wtype.ends_with("#update")
                        && !entry
                            .iter()
                            .any(|r| r["uri"].as_str() == Some(rec_uri.as_str()))
                    {
                        return xrpc_error(
                            400,
                            "InvalidRequest",
                            &format!("cannot update a missing record at {rec_uri}"),
                        );
                    }
                    entry.retain(|r| r["uri"].as_str() != Some(rec_uri.as_str()));
                    entry.push(json!({
                        "uri": rec_uri,
                        "cid": "bafyreishardmock",
                        "rkey": rkey,
                        "value": val,
                    }));
                }
            }
            return ok_json(json!({ "committed": true }));
        }

        if url.contains("/xrpc/com.atproto.space.putRecord") {
            let space = body_json["space"].as_str().unwrap_or_default().to_owned();
            let coll = body_json["collection"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let rkey = body_json["rkey"].as_str().unwrap_or_default().to_owned();
            if coll == labyrinth::records::nsid::ERA_LINK {
                g.era_link_put_calls += 1;
                if g.era_link_put_failures > 0 {
                    g.era_link_put_failures -= 1;
                    return xrpc_error(500, "InternalError", "simulated eraLink write failure");
                }
            }
            let rec_uri = format!("{space}/{coll}/{rkey}");
            let entry = g.space_records.entry((space, coll)).or_default();
            entry.retain(|r| r["uri"].as_str() != Some(rec_uri.as_str()));
            entry.push(json!({
                "uri": rec_uri,
                "cid": "bafyreishardmock",
                "rkey": rkey,
                "value": body_json["record"].clone(),
            }));
            return ok_json(json!({ "uri": rec_uri, "cid": "bafyreishardmock" }));
        }

        if url.contains("/xrpc/com.atproto.space.clearRecords") {
            g.clear_records_calls += 1;
            return ok_json(json!({ "cleared": true }));
        }
        if url.contains("/xrpc/com.atproto.space.deleteRecord") {
            g.delete_record_calls += 1;
            return ok_json(json!({ "deleted": true }));
        }

        // ── Archive Indexer Endpoints (`blue.catbird.partridge.*`) ──
        if url.contains("/xrpc/blue.catbird.chat.getChannelArchiveToken") {
            g.archive_token_calls += 1;
            let aud = q
                .get("archiveIndexerDid")
                .cloned()
                .unwrap_or_else(|| INDEXER_DID.to_owned());
            let exp_ms = g.clock.now_ms() + 240_000; // <300s (240s)
            let exp_rfc = chrono::DateTime::from_timestamp_millis(exp_ms)
                .unwrap()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let hdr =
                URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"catbird-archive-token+jwt"}"#);
            let pay = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": DS_DID,
                    "aud": aud,
                    "sub": account,
                    "cid": q.get("conversationId").cloned().unwrap_or_default(),
                    "exp": exp_ms / 1_000,
                }))
                .unwrap(),
            );
            let sig = URL_SAFE_NO_PAD.encode(b"mock-archive-token-sig");
            return ok_json(json!({
                "token": format!("{hdr}.{pay}.{sig}"),
                "sequencerDid": DS_DID,
                "kid": format!("{DS_DID}#mls-receipt-1"),
                "audience": aud,
                "expiresAt": exp_rfc,
            }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.putChannelArchiveBatch") {
            let has_bearer = req.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("authorization") && h.value.starts_with("Bearer ")
            });
            if !has_bearer {
                return xrpc_error(401, "AuthRequired", "missing bearer archive token");
            }
            if g.indexer_outage {
                return xrpc_error(503, "IndexerUnavailable", "archive indexer offline");
            }
            g.put_archive_batch_calls += 1;
            let cid = body_json["conversationId"].as_str().unwrap().to_owned();
            let gen = body_json["generation"].as_u64().unwrap();
            let era_id = body_json["eraId"].as_u64().unwrap();
            let epoch = body_json["epoch"].as_u64().unwrap();
            let first_seq = body_json["firstSeq"].as_u64().unwrap();
            let writer_did = body_json["writerDid"].as_str().unwrap().to_owned();
            let writer_device_id = body_json["writerDeviceId"].as_str().unwrap().to_owned();
            let is_witness = body_json["isWitness"].as_bool().unwrap_or(false);
            let batch_sha256_val = body_json["batchSha256"].clone();
            let writer_sig_val = body_json["writerSignature"].clone();

            // Verify batchSha256 + writerSignature on ingest (mirroring real archive-indexer)!
            let items_arr = body_json["items"].as_array().cloned().unwrap_or_default();
            let parsed_msgs: Vec<labyrinth::message::SealedMessage> = items_arr
                .iter()
                .map(|it| {
                    catbird_mls::sealed_message_from_atproto_json(it).expect("valid item JSON")
                })
                .collect();
            let era_link_wire: Option<IndexedEraLinkWire> = body_json
                .get("eraLink")
                .filter(|v| v.is_object())
                .map(|el| IndexedEraLinkWire {
                    era_id: el["eraId"].as_u64().unwrap_or(era_id),
                    opening_epoch: el["openingEpoch"].as_u64().unwrap_or(0),
                    ciphertext: chat_wire::json_bytes(&el["ciphertext"]).unwrap(),
                });
            let computed_sha =
                compute_channel_archive_batch_sha256(&parsed_msgs, era_link_wire.as_ref());
            let wire_sha = chat_wire::json_bytes(&batch_sha256_val).unwrap();
            assert_eq!(
                computed_sha.as_slice(),
                wire_sha.as_slice(),
                "putChannelArchiveBatch batchSha256 must match canonical items hash"
            );

            for item in items_arr {
                let seq = item["seq"]
                    .as_u64()
                    .or_else(|| item["sequencerReceipt"]["seq"].as_u64())
                    .unwrap_or(first_seq);
                g.indexed_entries.push(StoredIndexedEntry {
                    conversation_id: cid.clone(),
                    generation: gen,
                    era_id,
                    epoch,
                    first_seq,
                    seq,
                    writer_did: writer_did.clone(),
                    writer_device_id: writer_device_id.clone(),
                    is_witness,
                    batch_sha256: batch_sha256_val.clone(),
                    writer_signature: writer_sig_val.clone(),
                    item,
                });
            }
            if let Some(el) = body_json.get("eraLink").filter(|v| v.is_object()) {
                let link_era = el["eraId"].as_u64().unwrap();
                if !g.indexed_era_links.iter().any(|l| {
                    l.conversation_id == cid && l.generation == gen && l.era_id == link_era
                }) {
                    g.indexed_era_links.push(StoredIndexedEraLink {
                        conversation_id: cid,
                        generation: gen,
                        era_id: link_era,
                        opening_epoch: el["openingEpoch"].as_u64().unwrap_or(0),
                        ciphertext: el["ciphertext"].clone(),
                    });
                }
            }
            return ok_json(json!({ "accepted": true }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getChannelArchivePage") {
            g.get_archive_page_calls += 1;
            if g.indexer_outage {
                return xrpc_error(503, "IndexerUnavailable", "archive indexer offline");
            }
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let gen = q
                .get("generation")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let before_seq = q.get("beforeSeq").and_then(|s| s.parse::<u64>().ok());
            let after_seq = q.get("afterSeq").and_then(|s| s.parse::<u64>().ok());
            let era_filter = q.get("eraId").and_then(|s| s.parse::<u64>().ok());
            let limit = q
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);

            let mut matched: Vec<StoredIndexedEntry> = g
                .indexed_entries
                .iter()
                .filter(|e| e.conversation_id == cid && e.generation == gen)
                .filter(|e| era_filter.is_none_or(|ef| e.era_id == ef))
                .filter(|e| before_seq.is_none_or(|b| e.seq < b))
                .filter(|e| after_seq.is_none_or(|a| e.seq > a))
                .filter(|e| !g.indexer_drop_seqs.contains(&e.seq))
                .cloned()
                .collect();
            matched.sort_by_key(|a| std::cmp::Reverse(a.seq));
            let has_more = matched.len() > limit;
            matched.truncate(limit);

            let mut out_entries = Vec::with_capacity(matched.len());
            for mut e in matched {
                let mut parsed = catbird_mls::sealed_message_from_atproto_json(&e.item)
                    .expect("valid stored item");
                let mut mutated = false;
                if g.indexer_tamper_ciphertext_seq == Some(e.seq) {
                    if let Some(b) = parsed.signed_enc_message.last_mut() {
                        *b ^= 0xFF;
                    }
                    mutated = true;
                }
                if g.indexer_tamper_receipt_sig_seq == Some(e.seq) {
                    if let Some(ref mut r) = parsed.sequencer_receipt {
                        r.signed.signature[0] ^= 0xFF;
                    }
                    mutated = true;
                }
                if g.indexer_tamper_osa_sig_seq == Some(e.seq) {
                    if let Some(ref mut r) = parsed.sequencer_receipt {
                        r.original_sender_attestation.signature[0] ^= 0xFF;
                    }
                    mutated = true;
                }
                if g.indexer_tamper_d1_rogue_seq == Some(e.seq) {
                    // Replace originalSenderAttestation with a valid Ed25519 signature from a ROGUE
                    // keypair that is NOT registered in PDS device keys -> tests O12 D-1 rejection!
                    let rogue_sk = Ed25519SigningKey::from_bytes(&[0xE5u8; 32]);
                    let rogue_pk = rogue_sk.verifying_key().to_bytes();
                    if let Some(ref mut r) = parsed.sequencer_receipt {
                        let osa_signable =
                            labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                                &r.original_sender_attestation.sender_did,
                                &r.original_sender_attestation.sender_device_id,
                                &rogue_pk,
                                &r.signed.payload.conversation_id,
                                &r.signed.payload.entry_id,
                                &r.signed.payload.archive_commitment,
                            );
                        r.original_sender_attestation.sender_transport_public_key = rogue_pk;
                        r.original_sender_attestation.signature =
                            rogue_sk.sign(&osa_signable).to_bytes();
                    }
                    mutated = true;
                }
                if mutated {
                    e.item = catbird_mls::sealed_message_to_atproto_json(&parsed)
                        .expect("re-serialize tampered item");
                }
                out_entries.push(json!({
                    "conversationId": e.conversation_id,
                    "generation": e.generation,
                    "eraId": e.era_id,
                    "epoch": e.epoch,
                    "firstSeq": e.first_seq,
                    "writerDid": e.writer_did,
                    "writerDeviceId": e.writer_device_id,
                    "isWitness": e.is_witness,
                    "batchSha256": e.batch_sha256,
                    "writerSignature": e.writer_signature,
                    "item": e.item,
                }));
            }
            let out_links: Vec<Value> = g
                .indexed_era_links
                .iter()
                .filter(|l| l.conversation_id == cid && l.generation == gen)
                .map(|l| {
                    json!({
                        "generation": l.generation,
                        "eraId": l.era_id,
                        "openingEpoch": l.opening_epoch,
                        "ciphertext": l.ciphertext,
                    })
                })
                .collect();
            return ok_json(json!({
                "entries": out_entries,
                "eraLinks": out_links,
                "hasMore": has_more,
            }));
        }

        // ── PDS repo endpoints ──
        if url.contains("/xrpc/com.atproto.repo.createRecord")
            || url.contains("/xrpc/com.atproto.repo.putRecord")
        {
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

        // ── Workspace & Per-Era Shard `listRecords` ──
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
                    "handle": "phase3.groups.test",
                    "displayName": "Phase 3 Workspace",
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
            let space = q.get("space").cloned().unwrap_or_default();
            if space.contains("/blue.catbird.partridge.conversation/") {
                let has_header = |name: &str| {
                    req.headers
                        .iter()
                        .any(|h| h.name.eq_ignore_ascii_case(name) && !h.value.is_empty())
                };
                if !has_header("authorization")
                    || !has_header("atproto-space-audience")
                    || !has_header("signature-input")
                    || !has_header("signature")
                {
                    return xrpc_error(
                        401,
                        "AuthMissing",
                        "per-era shard listRecords requires RFC 9421 signed credential headers",
                    );
                }
                let owner_did = space
                    .strip_prefix("at:space/")
                    .and_then(|rest| rest.split('/').next())
                    .unwrap_or_default()
                    .to_owned();
                if g.offline_writer_shards.contains(&owner_did) {
                    return xrpc_error(503, "ShardOffline", "writer shard offline");
                }
                let coll = q.get("collection").cloned().unwrap_or_default();
                if g.era_link_list_outage && coll == labyrinth::records::nsid::ERA_LINK {
                    return xrpc_error(503, "Unavailable", "simulated eraLink listing outage");
                }
                let recs = g
                    .space_records
                    .get(&(space, coll))
                    .cloned()
                    .unwrap_or_default();
                if let Some(page_size) = g.shard_list_page_size {
                    let offset = q
                        .get("cursor")
                        .and_then(|c| c.parse::<usize>().ok())
                        .unwrap_or(0);
                    let end = (offset + page_size).min(recs.len());
                    let slice = if offset < recs.len() {
                        recs[offset..end].to_vec()
                    } else {
                        Vec::new()
                    };
                    g.shard_list_pages_served += 1;
                    if end < recs.len() {
                        return ok_json(json!({
                            "records": slice,
                            "cursor": end.to_string(),
                        }));
                    }
                    return ok_json(json!({ "records": slice }));
                }
                return ok_json(json!({ "records": recs }));
            }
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

        // ── MLS DS Endpoints ──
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
                    let status = if g.revoked_devices.contains(&(owner.clone(), dev.clone())) {
                        "revoked"
                    } else {
                        "active"
                    };
                    json!({ "device": {
                        "deviceId": dev,
                        "keyId": derive_key_id(key),
                        "signaturePublicKey": { "$bytes": STANDARD.encode(key) },
                        "authGeneration": 1,
                        "status": status,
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
            let cid = view["conversationId"].as_str().unwrap_or_default();
            let member_count = g
                .conversations
                .get(cid)
                .and_then(|st| st["participants"].as_array())
                .map(|a| a.len())
                .unwrap_or(1);
            return ok_json(json!({
                "active": true,
                "mode": view["mode"],
                "encryptedPreview": rec["encryptedPreview"],
                "previewNonce": rec["previewNonce"],
                "memberCount": member_count,
                "restrictedByAllowlist": false,
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.listInviteLinks") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let items: Vec<Value> = g
                .invite_links
                .values()
                .filter_map(|rec| {
                    let v = &rec["view"];
                    (v["conversationId"].as_str() == Some(cid.as_str())
                        && v["status"].as_str() == Some("active"))
                    .then(|| v.clone())
                })
                .collect();
            return ok_json(json!({ "items": items }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getEpochHead") {
            let did = q.get("did").cloned().unwrap_or_default();
            let chain = g.labyrinth_epochs.get(&did).cloned().unwrap_or_default();
            let end = match q.get("epochNumber") {
                Some(n) => n.parse::<u64>().ok().and_then(|n| {
                    chain
                        .iter()
                        .position(|e| e["epochNumber"].as_u64() == Some(n))
                }),
                None => chain.len().checked_sub(1),
            };
            let Some(end) = end else {
                return xrpc_error(404, "EpochNotFound", "no archive epoch head");
            };
            let slice = &chain[..=end];
            return ok_json(json!({
                "epoch": slice[end],
                "chain": slice,
                "floorSeq": slice[0]["epochNumber"],
            }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.publishEpochHead") {
            let epoch_json = body_json["epoch"].clone();
            let chain = g.labyrinth_epochs.entry(account.to_owned()).or_default();
            if !chain
                .iter()
                .any(|e| e["epochNumber"] == epoch_json["epochNumber"])
            {
                chain.push(epoch_json);
            }
            return ok_json(json!({}));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getChatDeviceKeys") {
            let did = q.get("did").cloned().unwrap_or_default();
            let items: Vec<Value> = g
                .device_keys
                .iter()
                .filter(|((owner, _), _)| *owner == did)
                .map(|((owner, dev), key)| {
                    let status = if g.revoked_devices.contains(&(owner.clone(), dev.clone())) {
                        "revoked"
                    } else {
                        "active"
                    };
                    json!({
                        "deviceId": dev,
                        "keyId": derive_key_id(key),
                        "signingPublicKey": { "$bytes": STANDARD.encode(key) },
                        "createdAt": "2026-12-28T00:00:00.000Z",
                        "status": status,
                        "verificationTier": "verified",
                    })
                })
                .collect();
            return ok_json(json!({ "items": items }));
        }

        if url.contains("/xrpc/blue.catbird.partridge.getRecoveryShareCapabilities") {
            return ok_json(json!({
                "supported": false,
            }));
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

        if url.contains("/xrpc/blue.catbird.chat.revokeDevice") {
            let b = &body_json["signedRequest"]["body"];
            let did = b["actorDid"].as_str().unwrap_or_default().to_owned();
            let target_dev = b["targetDeviceId"].as_str().unwrap_or_default().to_owned();
            g.revoked_devices.insert((did, target_dev));
            return ok_json(json!({ "revoked": true }));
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
                    "boundGeneration": b["prior"]["generation"],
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
                "batchMembershipFulfillmentBody" => "batchMembershipFulfillmentEntry",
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
                        let rebuilt = rebuild_single_recipient_welcome(
                            parsed.ciphersuite,
                            &secret.raw_tls_bytes,
                            &parsed.encrypted_group_info,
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

            let entry_received_at = if let Some(lying_ms) = g.lying_server_clock_override_ms {
                chrono::DateTime::from_timestamp_millis(lying_ms)
                    .unwrap()
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            } else {
                b["signedAt"]
                    .as_str()
                    .unwrap_or("2026-12-28T00:00:00.000Z")
                    .to_owned()
            };
            let mut entry = json!({
                "$type": format!("blue.catbird.chat.defs#{entry_kind}"),
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": next_seq,
                "signedRequest": sr,
                "receivedAt": entry_received_at,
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
                        "participants": st["participants"],
                        "leaves": st["leaves"],
                        "metadataSnapshot": st["metadataSnapshot"],
                    })
                })
                .collect();
            return ok_json(json!({
                "items": items,
                "hasMore": false,
                "inventorySessionId": "00000000-0000-4000-8000-0000000000a3",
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

        if url.contains("/xrpc/blue.catbird.chat.getConversationState") {
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let dev = q.get("actorDeviceId").cloned().unwrap_or_default();
            let Some(st) = g.conversations.get(&cid).cloned() else {
                return xrpc_error(404, "ConversationNotFound", "not found");
            };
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
            return ok_json(json!({
                "state": st,
                "pendingLeafRecoveryRequests": requests,
                "pendingLeaveRequests": leave_reqs,
                "pendingResetRequests": [],
            }));
        }

        if url.contains("/xrpc/blue.catbird.chat.getRatchetTree") {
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
            let Some(bytes) = g.ratchet_trees.get(&(cid, gen, epoch, th)).cloned() else {
                return xrpc_error(404, "RatchetTreeNotFound", "not found");
            };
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
            let cid = q.get("conversationId").cloned().unwrap_or_default();
            let Some(st) = g.conversations.get(&cid).cloned() else {
                return xrpc_error(404, "ConversationNotFound", "not found");
            };
            let rv = *g.roster_versions.get(&cid).unwrap_or(&1);
            let mut participants_json = st["participants"].as_array().cloned().unwrap_or_default();
            participants_json.sort_by(|a, b| {
                a["userDid"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["userDid"].as_str().unwrap_or(""))
            });
            let leaves_json = st["leaves"].as_array().cloned().unwrap_or_default();
            let dto_parts: Vec<ChannelRosterParticipant> = participants_json
                .iter()
                .map(|p| ChannelRosterParticipant {
                    user_did: p["userDid"].as_str().unwrap_or_default().to_owned(),
                    role: p["role"].as_str().unwrap_or("member").to_owned(),
                    status: p["status"].as_str().unwrap_or("active").to_owned(),
                    leaf_count: p["leafCount"].as_u64().unwrap_or(0) as u32,
                    invitation_transition_id: None,
                    invited_by_did: None,
                    invited_by_device_id: None,
                })
                .collect();
            let hash = compute_canonical_roster_hash(&dto_parts).unwrap();
            return ok_json(json!({
                "conversationId": cid,
                "rosterVersion": rv,
                "rosterHash": { "$bytes": STANDARD.encode(hash) },
                "memberCount": participants_json.len(),
                "leafCount": leaves_json.len(),
                "participants": participants_json,
                "leaves": leaves_json,
            }));
        }

        eprintln!("[Phase3Network] UNHANDLED ROUTE: {} {}", req.method, url);
        xrpc_error(404, "UnhandledRoute", &format!("unhandled route: {url}"))
    }
}

struct Phase3Transport {
    net: Arc<Phase3Network>,
    account_did: String,
}

impl PlatformTransport for Phase3Transport {
    fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let is_channel_shard_space = req.url.contains("blue.catbird.partridge.conversation")
            || req
                .body
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Value>(b).ok())
                .and_then(|v| {
                    v.get("space")
                        .and_then(Value::as_str)
                        .map(|s| s.contains("blue.catbird.partridge.conversation"))
                })
                .unwrap_or(false);
        if req.url.starts_with(WS_HOST_ORIGIN)
            || req.url.starts_with(INDEXER_URL)
            || (is_channel_shard_space
                && (req
                    .url
                    .contains("/xrpc/com.atproto.space.registerCapability")
                    || req
                        .url
                        .contains("/xrpc/com.atproto.space.authorizeSpaceSync")
                    || req.url.contains("/xrpc/com.atproto.space.applyWrites")
                    || req.url.contains("/xrpc/com.atproto.space.putRecord")
                    || req.url.contains("/xrpc/com.atproto.space.clearRecords")
                    || req.url.contains("/xrpc/com.atproto.space.deleteRecord")
                    || req.url.contains("/xrpc/com.atproto.space.listRecords")))
        {
            return self.net.execute(&self.account_did, req);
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

fn control_receipt(g: &Phase3State, entry: &Value, coords: &Value) -> Value {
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

fn redemption_receipt(g: &Phase3State, entry: &Value, next_coords: &Value) -> Value {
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
    net: &Arc<Phase3Network>,
    hooks: SimClientHooks,
) -> Arc<CatbirdMlsClient> {
    let ks = Arc::new(MemKeyStore::new());
    open_enrolled_client_with_keys(tmp, subdir, did, device_id, net, hooks, ks)
}

fn open_enrolled_client_with_keys(
    tmp: &tempfile::TempDir,
    subdir: &str,
    did: &str,
    device_id: &str,
    net: &Arc<Phase3Network>,
    hooks: SimClientHooks,
    ks: Arc<MemKeyStore>,
) -> Arc<CatbirdMlsClient> {
    let transport: Arc<dyn PlatformTransport> =
        catbird_mls::client::traits::in_memory_public_reads(Arc::new(Phase3Transport {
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
        ks,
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
    client
}

fn create_bound_channel(
    alice: &Arc<CatbirdMlsClient>,
    net: &Arc<Phase3Network>,
    rkey: &str,
    title: &str,
    visibility: ChannelHistoryVisibilityDto,
) -> (String, String, String) {
    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    let space_uri = channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY);
    let history_policy = match visibility {
        ChannelHistoryVisibilityDto::FromJoin => ChannelHistoryPolicy::FromJoin,
        ChannelHistoryVisibilityDto::Shared | ChannelHistoryVisibilityDto::RollingDays { .. } => {
            ChannelHistoryPolicy::Shared
        }
    };
    let history_rolling_days = match visibility {
        ChannelHistoryVisibilityDto::RollingDays { rolling_days } => Some(rolling_days),
        _ => None,
    };
    let binding = WorkspaceBinding {
        group_did: WS_GROUP_DID.to_owned(),
        channel_space_uri: space_uri,
        channel_rkey: rkey.to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
        history_rolling_days,
    };
    alice
        .create_channel_conversation(
            &cid,
            DS_DID,
            vec![],
            Some(title.to_owned()),
            Some("Phase 3 channel".to_owned()),
            binding,
        )
        .expect("create channel");
    let vis_json = match visibility {
        ChannelHistoryVisibilityDto::FromJoin => {
            json!({ "$type": "blue.catbird.chat.channel#historyFromJoin" })
        }
        ChannelHistoryVisibilityDto::Shared => {
            json!({ "$type": "blue.catbird.chat.channel#historyShared" })
        }
        ChannelHistoryVisibilityDto::RollingDays { rolling_days } => {
            json!({ "$type": "blue.catbird.chat.channel#historyShared", "rollingDays": rolling_days })
        }
    };
    net.inner.lock().unwrap().ws_channel_records.push((
        rkey.to_owned(),
        json!({
            "$type": CHANNEL_COLLECTION,
            "channelMode": "mls",
            "conversationId": cid,
            "sequencerDid": DS_DID,
            "name": title,
            "order": 10,
            "historyVisibility": vis_json,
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

fn join_via_invite(
    joiner: &Arc<CatbirdMlsClient>,
    fulfiller: &Arc<CatbirdMlsClient>,
    cid: &str,
    rkey: &str,
    link_id: &str,
    secret_b64: &str,
) {
    joiner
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
    fulfiller.sync().expect("fulfiller fulfills joinAdd");
    joiner.sync().expect("joiner ingests Welcome");
}

// ============================================================================
// 1. Golden Vector Parity vs `labyrinth/vectors/partridge_v2_channel_eras.json`
// ============================================================================
#[test]
fn test_partridge_v2_golden_vectors_parity() {
    let vector_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../labyrinth/vectors/partridge_v2_channel_eras.json");
    let raw = std::fs::read_to_string(&vector_path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", vector_path.display()));

    let report = verify_partridge_v2_golden_vectors_json(&raw)
        .expect("catbird-mls must match labyrinth golden vectors 100%");
    assert!(report.checks_passed >= 15);
    assert_eq!(report.schema_version, 1);

    let ffi_report = ffi_verify_partridge_v2_golden_vectors(raw.clone())
        .expect("UniFFI golden vector helper must succeed");
    assert_eq!(ffi_report, report);

    // Non-vacuous negative check: flip 1 hex nibble in `era0.eraRootHex` and verify failure.
    let mut doc: Value = serde_json::from_str(&raw).unwrap();
    let orig = doc["era0"]["eraRootHex"].as_str().unwrap().to_owned();
    let mut bytes = orig.into_bytes();
    bytes[0] = if bytes[0] == b'a' { b'b' } else { b'a' };
    doc["era0"]["eraRootHex"] = Value::String(String::from_utf8(bytes).unwrap());
    assert!(
        verify_partridge_v2_golden_vectors_json(&serde_json::to_string(&doc).unwrap()).is_err(),
        "mutating eraRootHex MUST fail golden vector verification"
    );
}

// ============================================================================
// 2. Planted Fault: `ReusePreKickSpaceReadCapOnPostKickEraShard`
// ============================================================================
#[test]
fn test_planted_fault_reuse_pre_kick_space_read_cap_on_post_kick_era_shard() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111101",
        &net,
        hooks.clone(),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222201",
        &net,
        hooks.clone(),
    );
    let mallory = open_enrolled_client(
        &tmp,
        "mallory",
        MALLORY_DID,
        "66666666-6666-4666-8666-666666666601",
        &net,
        hooks,
    );

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-kick-fault",
        "Security Channel",
        ChannelHistoryVisibilityDto::Shared,
    );
    join_via_invite(&bob, &alice, &cid, "chan-kick-fault", &link_id, &secret_b64);
    join_via_invite(
        &mallory,
        &alice,
        &cid,
        "chan-kick-fault",
        &link_id,
        &secret_b64,
    );
    bob.sync().unwrap();

    // Era 0 message flushed by Alice -> per-era owner shard `...-0-0`.
    let m0 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m0, "Era 0 public-to-members message")
        .unwrap();
    let flush0 = alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(flush0.era_id, 0);
    assert_eq!(flush0.mek_records_written, 0);
    assert!(flush0.capability_registered);
    assert_eq!(
        net.inner.lock().unwrap().mek_records_written,
        0,
        "Partridge v2 MUST write ZERO blue.catbird.partridge.mek records"
    );

    // Mallory legitimately reads Era 0 shard while a member!
    let mallory_era0_secret = mallory
        .channel_era_read_secret(&cid, 0, 0)
        .unwrap()
        .expect("Mallory holds Era 0 eraReadSecret");
    let (era0_items, _) = mallory
        .read_channel_era_owner_shard(ALICE_DID, &cid, 0, 0, None, None)
        .expect("Mallory can read Era 0 shard before kick");
    assert_eq!(era0_items.len(), 1);

    // Alice kicks Mallory -> channel deterministically rolls to Era 1!
    alice
        .remove_group_member(MemberRole::Admin, &cid, MALLORY_DID)
        .expect("Alice kicks Mallory");
    bob.sync().expect("Bob merges kick commit");

    let alice_era1 = alice.get_channel_era_state(&cid).unwrap();
    let bob_era1 = bob.get_channel_era_state(&cid).unwrap();
    assert_eq!(alice_era1.era_id, 1, "kick MUST advance channel to Era 1");
    assert_eq!(bob_era1.era_id, 1, "Bob MUST advance to Era 1 in lockstep");
    assert_eq!(alice_era1.opening_epoch, bob_era1.opening_epoch);

    // Alice sends post-kick secret M1 in Era 1 and flushes to Era 1 shard `...-0-1`.
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m1, "Post-kick confidential Era 1 message")
        .unwrap();
    let flush1 = alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(flush1.era_id, 1);
    assert!(flush1.capability_registered);
    assert!(flush1.era_link_published);

    // Verify Era 0 and Era 1 shards registered DISTINCT Ed25519 capability pubkeys.
    let space0 = channel_era_space_uri(ALICE_DID, &cid, 0, 0);
    let space1 = channel_era_space_uri(ALICE_DID, &cid, 0, 1);
    {
        let g = net.inner.lock().unwrap();
        let cap0 = g.registered_space_caps.get(&space0).expect("cap0");
        let cap1 = g.registered_space_caps.get(&space1).expect("cap1");
        assert_ne!(cap0, cap1, "post-kick era shard MUST have fresh read-cap");
    }

    // ── Normal check (fault OFF): Mallory's pre-kick Era 0 read-cap FAILS on Era 1 shard! ──
    let err_era0_id = mallory
        .read_channel_era_owner_shard(ALICE_DID, &cid, 0, 1, Some(&mallory_era0_secret), Some(0))
        .unwrap_err();
    assert!(
        matches!(err_era0_id, MLSError::NotAuthorized { .. }),
        "Mallory pre-kick cap (era=0) MUST be denied (403) on Era 1 shard: {err_era0_id:?}"
    );
    let err_era1_id = mallory
        .read_channel_era_owner_shard(ALICE_DID, &cid, 0, 1, Some(&mallory_era0_secret), Some(1))
        .unwrap_err();
    assert!(
        matches!(err_era1_id, MLSError::NotAuthorized { .. }),
        "Mallory pre-kick secret derived with era=1 MUST be denied (403) on Era 1 shard: {err_era1_id:?}"
    );

    // Bob reads Era 1 shard cleanly and decrypts M1; Mallory's Era 0 key CANNOT decrypt M1!
    let (era1_items, _) = bob
        .read_channel_era_owner_shard(ALICE_DID, &cid, 0, 1, None, None)
        .expect("Bob reads Era 1 shard");
    assert_eq!(era1_items.len(), 1);
    let bob_key_e1 = bob
        .channel_era_epoch_archive_key(&cid, 0, 1, alice_era1.opening_epoch)
        .unwrap();
    let (_, opened_plain, _) = open_channel_message(
        &era1_items[0],
        &bob_key_e1,
        &cid,
        0,
        1,
        alice_era1.opening_epoch,
        ALICE_DID,
    )
    .expect("Bob opens Era 1 batch");
    assert!(String::from_utf8_lossy(&opened_plain).contains("Post-kick confidential"));

    let mallory_key_e0 = mallory
        .channel_era_epoch_archive_key(&cid, 0, 0, 0)
        .unwrap();
    assert!(
        open_channel_message(
            &era1_items[0],
            &mallory_key_e0,
            &cid,
            0,
            1,
            alice_era1.opening_epoch,
            ALICE_DID,
        )
        .is_err(),
        "Mallory Era 0 key MUST fail AEAD decryption on Era 1 ciphertext"
    );

    // ── NON-VACUOUS NEGATIVE CHECK (Planted Fault ON) ──
    // Verify the `PlantedBug` enum variant exists and toggling the fault causes Alice to
    // mistakenly reuse Era 0's pre-kick read-cap on Era 2's shard, so Mallory's pre-kick cap
    // DOES pass `authorizeSpaceSync`!
    let _variant = PlantedBug::ReusePreKickSpaceReadCapOnPostKickEraShard;
    alice.set_channel_era_shard_fault_config(ChannelEraShardFaultConfig {
        reuse_pre_kick_space_read_cap_on_post_kick_era_shard: true,
    });
    let era2 = alice.request_channel_era_roll(&cid).unwrap();
    assert_eq!(era2.era_id, 2);
    let m2 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m2, "Era 2 message under planted fault")
        .unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();

    let (fault_items, _) = mallory
        .read_channel_era_owner_shard(ALICE_DID, &cid, 0, 2, Some(&mallory_era0_secret), Some(0))
        .expect("NON-VACUOUS: with planted fault active, Mallory's pre-kick read-cap MUST succeed on Era 2 shard");
    assert_eq!(fault_items.len(), 1);
    // Reset fault config cleanly.
    alice.set_channel_era_shard_fault_config(ChannelEraShardFaultConfig::default());
}

// ============================================================================
// 3. Lying Server Clock NEVER Forks `eraId` + Explicit Signed `eraRoll: true`
// ============================================================================
#[test]
fn test_lying_server_clock_never_forks_era_id() {
    let tmp = tempfile::tempdir().unwrap();
    // Distinct local wall clocks (within KP lifetime during join, then skewed wildly +45d / -10d /
    // +90d after join) AND a lying server clock that jumps +45d forward, -10d backward, and +180d
    // forward across non-rolling commits!
    let base_ms = 1_766_900_000_000i64;
    let ds_clock = TestClock::new(base_ms);
    let alice_clock = TestClock::new(base_ms);
    let bob_clock = TestClock::new(base_ms);
    let carol_clock = TestClock::new(base_ms);
    let net = Phase3Network::new(Arc::clone(&ds_clock));

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111102",
        &net,
        SimClientHooks::new(
            Arc::clone(&alice_clock) as Arc<dyn SimClock>,
            Arc::new(OsSimEntropy),
        ),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222202",
        &net,
        SimClientHooks::new(
            Arc::clone(&bob_clock) as Arc<dyn SimClock>,
            Arc::new(OsSimEntropy),
        ),
    );
    let carol = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "33333333-3333-4333-8333-333333333302",
        &net,
        SimClientHooks::new(
            Arc::clone(&carol_clock) as Arc<dyn SimClock>,
            Arc::new(OsSimEntropy),
        ),
    );

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-lying-clock",
        "Clock Immunity",
        ChannelHistoryVisibilityDto::Shared,
    );
    join_via_invite(
        &bob,
        &alice,
        &cid,
        "chan-lying-clock",
        &link_id,
        &secret_b64,
    );

    // Server lies wildly across non-rolling transitions: +45d on Alice's SelfUpdate, +7d on
    // Carol's JoinAdd (within KP lifetime), -10d backward on Bob's SelfUpdate, and +180d on
    // MetadataTransition — while client local clocks are skewed by >12 days (within 30d advisory).
    net.inner.lock().unwrap().lying_server_clock_override_ms = Some(base_ms + 45 * 86_400_000);
    alice.self_update(&cid).expect("Alice self_update");
    bob.sync().unwrap();

    net.inner.lock().unwrap().lying_server_clock_override_ms = Some(base_ms + 7 * 86_400_000);
    join_via_invite(
        &carol,
        &alice,
        &cid,
        "chan-lying-clock",
        &link_id,
        &secret_b64,
    );
    bob.sync().unwrap();

    // Skew client local clocks (still < 30d advisory so none voluntarily requests eraRoll yet).
    alice_clock.advance_ms(5 * 86_400_000);
    bob_clock.advance_ms(-2 * 86_400_000);
    carol_clock.advance_ms(10 * 86_400_000);

    net.inner.lock().unwrap().lying_server_clock_override_ms = Some(base_ms - 10 * 86_400_000);
    bob.self_update(&cid)
        .expect("Bob self_update under backward server clock");
    alice.sync().unwrap();
    carol.sync().unwrap();
    // Sync any join-heal self-update Carol may have emitted so Alice holds latest coordinates.
    alice.sync().unwrap();
    bob.sync().unwrap();

    net.inner.lock().unwrap().lying_server_clock_override_ms = Some(base_ms + 180 * 86_400_000);
    alice
        .update_group_metadata(
            &cid,
            "Clock Immunity Renamed".into(),
            "Still Era 0".into(),
            None,
        )
        .expect("metadata transition");
    bob.sync().unwrap();
    carol.sync().unwrap();
    net.inner.lock().unwrap().lying_server_clock_override_ms = None;

    // All three MUST still agree on Era 0 with IDENTICAL keys & mekId despite +180d/-10d server lies!
    let sa = alice.get_channel_era_state(&cid).unwrap();
    let sb = bob.get_channel_era_state(&cid).unwrap();
    let sc = carol.get_channel_era_state(&cid).unwrap();
    assert_eq!((sa.era_id, sa.opening_epoch), (0, 0));
    assert_eq!((sb.era_id, sb.opening_epoch), (0, 0));
    assert_eq!((sc.era_id, sc.opening_epoch), (0, 0));

    let current_epoch = alice.list_conversations(None, 10).unwrap()[0].epoch as u64;
    let ka = alice
        .channel_era_epoch_archive_key(&cid, 0, 0, current_epoch)
        .unwrap();
    let kb = bob
        .channel_era_epoch_archive_key(&cid, 0, 0, current_epoch)
        .unwrap();
    let kc = carol
        .channel_era_epoch_archive_key(&cid, 0, 0, current_epoch)
        .unwrap();
    assert_eq!(ka.as_bytes(), kb.as_bytes());
    assert_eq!(kb.as_bytes(), kc.as_bytes());

    // Verify committer advisory thresholds (30d OR 4,096 epochs):
    let opened_ms = 1_000_000u64;
    let state0 = EraState {
        era_id: 0,
        opening_epoch: 0,
    };
    assert!(!should_committer_request_era_roll(
        state0,
        ERA_ROLL_ADVISORY_EPOCHS - 1,
        Some(opened_ms),
        opened_ms + ERA_ROLL_ADVISORY_AGE_MS - 1,
    ));
    assert!(should_committer_request_era_roll(
        state0,
        ERA_ROLL_ADVISORY_EPOCHS,
        Some(opened_ms),
        opened_ms + 1,
    ));
    assert!(should_committer_request_era_roll(
        state0,
        1,
        Some(opened_ms),
        opened_ms + ERA_ROLL_ADVISORY_AGE_MS,
    ));

    // Advance ONLY Alice's local clock past 30d -> Alice's next Commit automatically sets explicit
    // signed `eraRoll: true` via committer advisory, rolling Bob & Carol (whose clocks are <30d!)
    // in lockstep to Era 1 with BYTE-IDENTICAL `eraLink(1)`!
    alice_clock.advance_ms(30 * 86_400_000);
    alice
        .self_update(&cid)
        .expect("Alice committer-advisory self_update triggers eraRoll: true");
    bob.sync().unwrap();
    carol.sync().unwrap();

    let sa1 = alice.get_channel_era_state(&cid).unwrap();
    let sb1 = bob.get_channel_era_state(&cid).unwrap();
    let sc1 = carol.get_channel_era_state(&cid).unwrap();
    assert_eq!(sa1.era_id, 1, "30d committer advisory MUST roll to Era 1");
    assert_eq!((sb1.era_id, sb1.opening_epoch), (1, sa1.opening_epoch));
    assert_eq!((sc1.era_id, sc1.opening_epoch), (1, sa1.opening_epoch));

    let link_a1 = alice
        .channel_persisted_era_link_ciphertext(&cid, 0, 1)
        .unwrap()
        .expect("Alice eraLink(1)");
    let link_b1 = bob
        .channel_persisted_era_link_ciphertext(&cid, 0, 1)
        .unwrap()
        .expect("Bob eraLink(1)");
    let link_c1 = carol
        .channel_persisted_era_link_ciphertext(&cid, 0, 1)
        .unwrap()
        .expect("Carol eraLink(1)");
    assert_eq!(
        link_a1, link_b1,
        "eraLink(1) MUST be byte-identical across members"
    );
    assert_eq!(
        link_b1, link_c1,
        "eraLink(1) MUST be byte-identical across members"
    );

    // Explicit `request_channel_era_roll` ALSO advances ALL THREE in lockstep to Era 2 with
    // BYTE-IDENTICAL `eraLink(2)`!
    let rolled = alice.request_channel_era_roll(&cid).unwrap();
    assert_eq!(rolled.era_id, 2);
    bob.sync().unwrap();
    carol.sync().unwrap();

    let sb2 = bob.get_channel_era_state(&cid).unwrap();
    let sc2 = carol.get_channel_era_state(&cid).unwrap();
    assert_eq!((sb2.era_id, sb2.opening_epoch), (2, rolled.opening_epoch));
    assert_eq!((sc2.era_id, sc2.opening_epoch), (2, rolled.opening_epoch));

    let link_a2 = alice
        .channel_persisted_era_link_ciphertext(&cid, 0, 2)
        .unwrap()
        .expect("Alice eraLink(2)");
    let link_b2 = bob
        .channel_persisted_era_link_ciphertext(&cid, 0, 2)
        .unwrap()
        .expect("Bob eraLink(2)");
    let link_c2 = carol
        .channel_persisted_era_link_ciphertext(&cid, 0, 2)
        .unwrap()
        .expect("Carol eraLink(2)");
    assert_eq!(
        link_a2, link_b2,
        "eraLink(2) MUST be byte-identical across members"
    );
    assert_eq!(
        link_b2, link_c2,
        "eraLink(2) MUST be byte-identical across members"
    );
}

// ============================================================================
// 4. Voluntary Leave Preserves Channel Media & History (`clearRecords` NEVER called)
// ============================================================================
#[test]
fn test_voluntary_leave_preserves_channel_media_and_history() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111103",
        &net,
        hooks.clone(),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222203",
        &net,
        hooks.clone(),
    );
    let carol = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "33333333-3333-4333-8333-333333333303",
        &net,
        hooks,
    );

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-voluntary-leave",
        "Media Preservation",
        ChannelHistoryVisibilityDto::Shared,
    );
    join_via_invite(
        &bob,
        &alice,
        &cid,
        "chan-voluntary-leave",
        &link_id,
        &secret_b64,
    );

    // Bob sends both a text message AND an encrypted media attachment manifest message in Era 0.
    let m_text = uuid::Uuid::new_v4().hyphenated().to_string();
    let m_media = uuid::Uuid::new_v4().hyphenated().to_string();
    bob.send_message(&cid, &m_text, "Bob's channel message before leaving")
        .unwrap();
    bob.send_message(
        &cid,
        &m_media,
        r#"{"kind":"media_manifest","blobCid":"bafyreibobmedia123456","keyHex":"deadbeef"}"#,
    )
    .unwrap();
    let bob_flush = bob.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(bob_flush.items_archived, 2);
    let bob_era0_secret = bob.channel_era_read_secret(&cid, 0, 0).unwrap().unwrap();

    // Verify helper contract: `channel` NEVER invokes `clear_records_step`; `group` DOES!
    assert!(!should_clear_shard_records_on_voluntary_leave("channel"));
    assert!(should_clear_shard_records_on_voluntary_leave("group"));
    assert!(should_clear_shard_records_on_voluntary_leave("direct"));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let chan_clear_hits = Arc::new(AtomicUsize::new(0));
    let chan_clear_clone = Arc::clone(&chan_clear_hits);
    rt.block_on(execute_leave_with_rearchive_for_kind(
        &cid,
        "channel",
        |_| async { Ok((2, vec!["bafyreibobmedia123456".to_owned()])) },
        move |_| async move {
            chan_clear_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        |_| async { Ok(()) },
    ))
    .unwrap();
    assert_eq!(
        chan_clear_hits.load(Ordering::SeqCst),
        0,
        "channel voluntary leave MUST NEVER invoke clear_records_step"
    );

    let group_clear_hits = Arc::new(AtomicUsize::new(0));
    let group_clear_clone = Arc::clone(&group_clear_hits);
    rt.block_on(execute_leave_with_rearchive_for_kind(
        &cid,
        "group",
        |_| async { Ok((2, vec![])) },
        move |_| async move {
            group_clear_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        |_| async { Ok(()) },
    ))
    .unwrap();
    assert_eq!(
        group_clear_hits.load(Ordering::SeqCst),
        1,
        "Partridge v1 group leave MUST still invoke clear_records_step (non-vacuous)"
    );

    // Bob performs a real voluntary leave via `leave_conversation`, and Alice fulfills it!
    let outcome = bob.leave_conversation(&cid).expect("Bob requests leave");
    assert!(outcome.leave_request_id.is_some());
    assert_eq!(
        net.inner.lock().unwrap().clear_records_calls,
        0,
        "ZERO clearRecords calls allowed on channel voluntary leave"
    );
    assert_eq!(
        net.inner.lock().unwrap().delete_record_calls,
        0,
        "ZERO deleteRecord calls allowed on channel voluntary leave"
    );

    alice
        .fulfill_pending_group_leaves()
        .expect("Alice fulfills Bob's voluntary leave");
    let alice_after_leave = alice.get_channel_era_state(&cid).unwrap();
    assert_eq!(
        alice_after_leave.era_id, 1,
        "voluntary leave fulfillment MUST roll channel to Era 1"
    );

    // Alice posts a post-leave message in Era 1 and flushes.
    let m_post_leave = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m_post_leave, "Alice post-leave Era 1 message")
        .unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();

    // Late-joining Carol joins in Era 1 -> receives Era 0 + Era 1 via 0xFF01 + 0xFF03 ->
    // STILL reads Bob's Era 0 messages & media manifest intact from Bob's Era 0 owner shard!
    join_via_invite(
        &carol,
        &alice,
        &cid,
        "chan-voluntary-leave",
        &link_id,
        &secret_b64,
    );
    carol
        .record_channel_known_writer(&cid, 0, 0, BOB_DID)
        .unwrap();
    let page = carol
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .expect("Carol scrollback via per-era shards");
    assert_eq!(page.source, ChannelScrollbackSource::PerEraOwnerShards);
    let texts: Vec<&str> = page
        .messages
        .iter()
        .map(|m| m.plaintext_json.as_str())
        .collect();
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Bob's channel message before leaving")),
        "Carol MUST recover Bob's pre-leave message: {texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains("bafyreibobmedia123456")),
        "Carol MUST recover Bob's encrypted media manifest: {texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Alice post-leave Era 1 message")),
        "Carol MUST recover Alice's Era 1 message: {texts:?}"
    );

    // Meanwhile Bob's Era 0 read-cap is DENIED on Alice's post-leave Era 1 shard!
    let bob_denied = bob
        .read_channel_era_owner_shard(ALICE_DID, &cid, 0, 1, Some(&bob_era0_secret), Some(0))
        .unwrap_err();
    assert!(matches!(bob_denied, MLSError::NotAuthorized { .. }));
}

// ============================================================================
// 5. Mode B (`Shared` / `RollingDays`) vs Mode A (`FromJoin`) Welcomes & `mekId` Self-Heal
// ============================================================================
#[test]
fn test_channel_welcome_ff01_ff03_d2_guard_and_mode_a_vs_mode_b() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111104",
        &net,
        hooks.clone(),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222204",
        &net,
        hooks.clone(),
    );
    let carol = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "33333333-3333-4333-8333-333333333304",
        &net,
        hooks,
    );

    // ── A. Mode A (`FromJoin`): pre-join epochs remain cryptographically UNDECRYPTABLE ──
    let (cid_a, link_a, sec_a) = create_bound_channel(
        &alice,
        &net,
        "chan-mode-a",
        "Mode A FromJoin",
        ChannelHistoryVisibilityDto::FromJoin,
    );
    let pre_join_mid = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid_a, &pre_join_mid, "Secret before Bob joined Mode A")
        .unwrap();
    let pre_flush = alice.flush_channel_archive_v2(&cid_a).unwrap();
    assert!(
        !pre_flush.era_link_published,
        "FromJoin MUST NOT publish eraLink"
    );

    // Advance epoch before Bob joins.
    alice.self_update(&cid_a).unwrap();
    join_via_invite(&bob, &alice, &cid_a, "chan-mode-a", &link_a, &sec_a);

    let bob_a_state = bob.get_channel_era_state(&cid_a).unwrap();
    assert_eq!(
        bob_a_state.history_visibility,
        ChannelHistoryVisibilityDto::FromJoin
    );
    assert!(bob_a_state.known_mode_a_epoch_count >= 1);
    // Bob MUST NOT have Epoch 0's Mode A archive key!
    assert!(
        bob.channel_era_epoch_archive_key(&cid_a, 0, 0, 0).is_err(),
        "Mode A joiner MUST NOT be able to derive pre-join Epoch 0 archive key"
    );
    // Bob CAN archive & decrypt post-join epoch messages!
    let post_join_mid = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid_a, &post_join_mid, "Post-join Mode A message")
        .unwrap();
    alice.flush_channel_archive_v2(&cid_a).unwrap();
    let bob_page_a = bob
        .fetch_channel_scrollback_page(&cid_a, None, None, None, Some(20))
        .unwrap();
    assert_eq!(bob_page_a.messages.len(), 1);
    assert!(bob_page_a.messages[0]
        .plaintext_json
        .contains("Post-join Mode A message"));

    // ── B. Mode B `RollingDays { rolling_days: 7 }`: NO `eraLink`s published ──
    let (cid_r, link_r, sec_r) = create_bound_channel(
        &alice,
        &net,
        "chan-rolling",
        "Rolling 7 Days",
        ChannelHistoryVisibilityDto::RollingDays { rolling_days: 7 },
    );
    let m_r0 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid_r, &m_r0, "Rolling era 0 msg")
        .unwrap();
    alice.flush_channel_archive_v2(&cid_r).unwrap();
    alice.request_channel_era_roll(&cid_r).unwrap();
    let m_r1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid_r, &m_r1, "Rolling era 1 msg")
        .unwrap();
    let flush_r1 = alice.flush_channel_archive_v2(&cid_r).unwrap();
    assert!(
        !flush_r1.era_link_published,
        "RollingDays channels MUST NOT publish eraLink records"
    );
    assert!(alice
        .channel_persisted_era_link_ciphertext(&cid_r, 0, 1)
        .unwrap()
        .is_none());

    // Carol joins within 7 days -> receives Era 0 + Era 1 via 0xFF03!
    join_via_invite(&carol, &alice, &cid_r, "chan-rolling", &link_r, &sec_r);
    let carol_r_state = carol.get_channel_era_state(&cid_r).unwrap();
    assert_eq!(carol_r_state.era_id, 1);
    assert!(carol_r_state.known_era_count >= 2);

    // ── C. `0xFF01` `mekId` Cross-Check Mismatch -> `era_archive_unavailable` -> Self-Heal ──
    let valid_key = carol
        .channel_era_epoch_archive_key(&cid_r, 0, 1, carol_r_state.opening_epoch)
        .unwrap();
    let good_mek =
        derive_channel_epoch_mek_id(&valid_key, &cid_r, 0, carol_r_state.opening_epoch).unwrap();
    assert!(carol
        .verify_channel_era_cross_check_mek_id(&cid_r, carol_r_state.opening_epoch, &good_mek)
        .unwrap());
    assert!(
        !carol
            .get_channel_era_state(&cid_r)
            .unwrap()
            .era_archive_unavailable
    );

    let mut bogus_mek = good_mek;
    bogus_mek[0] ^= 0xFF;
    assert!(!carol
        .verify_channel_era_cross_check_mek_id(&cid_r, carol_r_state.opening_epoch, &bogus_mek)
        .unwrap());
    assert!(
        carol
            .get_channel_era_state(&cid_r)
            .unwrap()
            .era_archive_unavailable,
        "mekId mismatch MUST mark era_archive_unavailable = true"
    );

    // Self-heal by issuing an explicit `eraRoll: true` Commit!
    let healed = carol.request_channel_era_roll(&cid_r).unwrap();
    assert_eq!(healed.era_id, 2);
    assert!(
        !healed.era_archive_unavailable,
        "explicit eraRoll MUST clear era_archive_unavailable"
    );
}

// ============================================================================
// 6. Sharded `channelKeyring` (`>256` entries), Coalescing Buffer & `OwnerMailbox` Restore
// ============================================================================
#[test]
fn test_channel_keyring_sharding_coalescing_and_mailbox_restore() {
    let cid = uuid::Uuid::new_v4().hyphenated().to_string();

    // 1. Mode B flush buffer -> IMMEDIATE flush on first entry.
    let mut buf_b = ChannelKeyringFlushBuffer::new();
    let era0_root = EraRoot::from_bytes([0x11u8; 32]);
    let era0_rs = derive_era_read_secret(&era0_root);
    let entry_b0 = ChannelKeyringEntry::Era {
        generation: 0,
        era_id: 0,
        opening_epoch: 0,
        key_material: EraKeyMaterial::EraRoot {
            era_root: era0_root.clone(),
        },
        era_read_secret: era0_rs.clone(),
        opened_at: "2026-12-28T00:00:00.000Z".into(),
    };
    buf_b.push(entry_b0.clone(), 1_000);
    assert!(
        buf_b.should_flush(1_000),
        "Mode B channelKeyring buffer MUST flush immediately"
    );

    // 2. Mode A flush buffer -> coalesces up to 15 min OR 32 epochs + sibling reconcile!
    let mut buf_a = ChannelKeyringFlushBuffer::new();
    let t0 = 10_000u64;
    for ep in 0..(MODE_A_FLUSH_EPOCH_THRESHOLD as u64 - 1) {
        buf_a.push(
            ChannelKeyringEntry::Epoch {
                generation: 0,
                era_id: 0,
                opening_epoch: 0,
                epoch: ep,
                epoch_archive_key:
                    catbird_mls::client::channel_archive::EpochArchiveKey::from_bytes(
                        [(ep & 0xff) as u8; 32],
                    ),
                era_read_secret: era0_rs.clone(),
                opened_at: "2026-12-28T00:00:00.000Z".into(),
            },
            t0 + ep * 1_000,
        );
    }
    assert!(
        !buf_a.should_flush(t0 + MODE_A_FLUSH_WINDOW_MS - 1),
        "Mode A MUST NOT flush at 31 epochs & <15m"
    );
    // At 15m boundary -> flushes!
    assert!(buf_a.should_flush(t0 + MODE_A_FLUSH_WINDOW_MS));
    // Reconcile sibling device entries (sibling already flushed epochs 0..10):
    let sibling_entries: Vec<ChannelKeyringEntry> = (0..10u64)
        .map(|ep| ChannelKeyringEntry::Epoch {
            generation: 0,
            era_id: 0,
            opening_epoch: 0,
            epoch: ep,
            epoch_archive_key: catbird_mls::client::channel_archive::EpochArchiveKey::from_bytes(
                [(ep & 0xff) as u8; 32],
            ),
            era_read_secret: era0_rs.clone(),
            opened_at: "2026-12-28T00:00:00.000Z".into(),
        })
        .collect();
    buf_a.reconcile_sibling_entries(&sibling_entries);
    assert_eq!(buf_a.len(), MODE_A_FLUSH_EPOCH_THRESHOLD - 1 - 10);

    // Push back up to 32 pending epochs -> flushes immediately on epoch-count trigger!
    for ep in 100..(100 + 11u64) {
        buf_a.push(
            ChannelKeyringEntry::Epoch {
                generation: 0,
                era_id: 0,
                opening_epoch: 0,
                epoch: ep,
                epoch_archive_key:
                    catbird_mls::client::channel_archive::EpochArchiveKey::from_bytes([0x77u8; 32]),
                era_read_secret: era0_rs.clone(),
                opened_at: "2026-12-28T00:00:00.000Z".into(),
            },
            t0 + 5_000,
        );
    }
    assert!(
        buf_a.should_flush(t0 + 5_000),
        "Mode A MUST flush once >=32 epochs accumulate"
    );

    // 3. Sharding `>256` entries (`300` entries -> `-0000` with 256, `-0001` with 44) + AEAD roundtrip!
    let mut entries_300 = Vec::with_capacity(300);
    for era in 0..300u64 {
        let mut root_bytes = [0u8; 32];
        root_bytes[0..8].copy_from_slice(&era.to_le_bytes());
        let root = EraRoot::from_bytes(root_bytes);
        let rs = derive_era_read_secret(&root);
        entries_300.push(ChannelKeyringEntry::Era {
            generation: 0,
            era_id: era,
            opening_epoch: era * 5,
            key_material: EraKeyMaterial::EraRoot { era_root: root },
            era_read_secret: rs,
            opened_at: "2026-12-28T00:00:00.000Z".into(),
        });
    }
    let chunks = shard_channel_keyring_entries(&cid, 0, entries_300.clone()).unwrap();
    assert_eq!(chunks.len(), 2, "300 entries MUST shard across 2 chunks");
    assert_eq!(chunks[0].chunk_index, 0);
    assert_eq!(
        chunks[0].entries.len(),
        CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK
    );
    assert_eq!(chunks[1].chunk_index, 1);
    assert_eq!(
        chunks[1].entries.len(),
        300 - CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK
    );

    let rkey0 = channel_keyring_rkey(&cid, 0, 0).unwrap();
    let rkey1 = channel_keyring_rkey(&cid, 0, 1).unwrap();
    assert!(rkey0.ends_with("-0-0000"));
    assert!(rkey1.ends_with("-0-0001"));
    assert_eq!(
        parse_channel_keyring_rkey(&rkey1).unwrap(),
        (cid.clone(), 0, 1)
    );

    // Seal & open both chunks under OwnerMailbox key material.
    let vault_key = [0x99u8; 32];
    let mut recovered = Vec::new();
    for chunk in &chunks {
        let rec = seal_channel_keyring_chunk(
            &vault_key,
            1,
            ALICE_DID,
            chunk,
            1,
            "2026-12-28T00:00:00.000Z".into(),
        )
        .unwrap();
        let opened = open_channel_keyring_chunk(&vault_key, ALICE_DID, &rec, 1).unwrap();
        recovered.extend(opened.entries);
    }
    assert_eq!(recovered.len(), 300);
    assert_eq!(recovered[0], entries_300[0]);
    assert_eq!(recovered[299], entries_300[299]);
}

// ============================================================================
// 7. Archive Indexer 1-Request Scrollback, Tamper Rejection (`O11`/`O12`) & Shard Fallback
// ============================================================================
#[test]
fn test_channel_indexer_scrollback_tamper_rejection_and_shard_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111105",
        &net,
        hooks.clone(),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222205",
        &net,
        hooks,
    );

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-indexer",
        "Indexed Channel",
        ChannelHistoryVisibilityDto::Shared,
    );
    alice
        .set_channel_archive_indexer_config(
            &cid,
            Some(INDEXER_DID.to_owned()),
            Some(INDEXER_URL.to_owned()),
        )
        .unwrap();
    join_via_invite(&bob, &alice, &cid, "chan-indexer", &link_id, &secret_b64);
    bob.set_channel_archive_indexer_config(
        &cid,
        Some(INDEXER_DID.to_owned()),
        Some(INDEXER_URL.to_owned()),
    )
    .unwrap();

    // Send 3 messages in Era 0, roll to Era 1, send 1 more message -> flush to shard + Indexer.
    let mut seqs = Vec::new();
    for (idx, body) in [
        "Indexed Era 0 msg #1",
        "Indexed Era 0 msg #2",
        "Indexed Era 0 msg #3",
    ]
    .iter()
    .enumerate()
    {
        let mid = uuid::Uuid::new_v4().hyphenated().to_string();
        if idx % 2 == 0 {
            let row = alice.send_message(&cid, &mid, body).unwrap();
            seqs.push(row.seq as u64);
        } else {
            bob.sync().unwrap();
            let row = bob.send_message(&cid, &mid, body).unwrap();
            seqs.push(row.seq as u64);
        }
    }
    alice.sync().unwrap();
    bob.sync().unwrap();
    let fa0 = alice.flush_channel_archive_v2(&cid).unwrap();
    let fb0 = bob.flush_channel_archive_v2(&cid).unwrap();
    assert!(fa0.batches_pushed_to_indexer >= 1);
    assert!(fb0.batches_pushed_to_indexer >= 1);
    assert_eq!(fa0.mek_records_written, 0);

    alice.request_channel_era_roll(&cid).unwrap();
    bob.sync().unwrap();
    let mid_e1 = uuid::Uuid::new_v4().hyphenated().to_string();
    let row_e1 = alice
        .send_message(&cid, &mid_e1, "Indexed Era 1 msg #4")
        .unwrap();
    seqs.push(row_e1.seq as u64);
    let fa1 = alice.flush_channel_archive_v2(&cid).unwrap();
    assert!(fa1.era_link_published);
    assert!(fa1.batches_pushed_to_indexer >= 1);

    // 1. Verify `<300s` cached `getChannelArchiveToken` (only 1 call per member until TTL - 30s)!
    let t_before = net.inner.lock().unwrap().archive_token_calls;
    let tok1 = bob
        .get_channel_archive_token(&cid, 0, Some(INDEXER_DID))
        .unwrap();
    let tok2 = bob
        .get_channel_archive_token(&cid, 0, Some(INDEXER_DID))
        .unwrap();
    assert_eq!(tok1.token, tok2.token);
    assert_eq!(
        net.inner.lock().unwrap().archive_token_calls,
        t_before,
        "cached token MUST be reused without hitting DS"
    );
    assert!(
        tok1.expires_at_ms - clock.now_ms() <= 300_000,
        "archive token TTL MUST stay <= 300s"
    );
    // Advance past 215s (within 30s of 240s expiry) -> triggers exactly 1 refresh!
    clock.advance_ms(215_000);
    let _tok3 = bob
        .get_channel_archive_token(&cid, 0, Some(INDEXER_DID))
        .unwrap();
    assert_eq!(
        net.inner.lock().unwrap().archive_token_calls,
        t_before + 1,
        "expired/expiring token MUST refresh once"
    );

    // 2. Clean 1-request scrollback from Archive Indexer!
    let page_calls_before = net.inner.lock().unwrap().get_archive_page_calls;
    let auth_sync_before = net.inner.lock().unwrap().authorize_space_sync_calls;
    let page = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(page.source, ChannelScrollbackSource::ArchiveIndexer);
    assert_eq!(page.messages.len(), 4);
    assert_eq!(page.rejected_item_count, 0);
    assert_eq!(
        net.inner.lock().unwrap().get_archive_page_calls,
        page_calls_before + 1,
        "scrollback MUST complete in 1 Indexer request"
    );
    assert_eq!(
        net.inner.lock().unwrap().authorize_space_sync_calls,
        auth_sync_before,
        "clean Indexer scrollback MUST NOT hit per-era owner shards"
    );

    // 3. Tampered AEAD ciphertext on Indexer -> rejected (`O11`) + transparent shard recovery!
    let target_seq = seqs[1];
    net.inner.lock().unwrap().indexer_tamper_ciphertext_seq = Some(target_seq);
    let page_ct = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(
        page_ct.source,
        ChannelScrollbackSource::IndexerWithShardFallback
    );
    assert!(page_ct.rejected_item_count >= 1);
    assert_eq!(page_ct.messages.len(), 4);
    net.inner.lock().unwrap().indexer_tamper_ciphertext_seq = None;

    // 4. Tampered `I13` sequencer receipt signature -> rejected (`O11`) + transparent shard recovery!
    net.inner.lock().unwrap().indexer_tamper_receipt_sig_seq = Some(target_seq);
    let page_i13 = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(
        page_i13.source,
        ChannelScrollbackSource::IndexerWithShardFallback
    );
    assert!(page_i13.rejected_item_count >= 1);
    assert_eq!(page_i13.messages.len(), 4);
    net.inner.lock().unwrap().indexer_tamper_receipt_sig_seq = None;

    // 5. Tampered `originalSenderAttestation` signature -> rejected (`O11`) + shard recovery!
    net.inner.lock().unwrap().indexer_tamper_osa_sig_seq = Some(target_seq);
    let page_osa = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(
        page_osa.source,
        ChannelScrollbackSource::IndexerWithShardFallback
    );
    assert!(page_osa.rejected_item_count >= 1);
    assert_eq!(page_osa.messages.len(), 4);
    net.inner.lock().unwrap().indexer_tamper_osa_sig_seq = None;

    // 6. Unauthorized `D-1` rogue key signing valid OSA -> rejected (`O12`) + shard recovery!
    net.inner.lock().unwrap().indexer_tamper_d1_rogue_seq = Some(target_seq);
    let page_d1 = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(
        page_d1.source,
        ChannelScrollbackSource::IndexerWithShardFallback
    );
    assert!(page_d1.rejected_item_count >= 1);
    assert_eq!(page_d1.messages.len(), 4);
    net.inner.lock().unwrap().indexer_tamper_d1_rogue_seq = None;

    // 7. Silent `seq` gap on Indexer -> detected + transparent shard fallback!
    net.inner
        .lock()
        .unwrap()
        .indexer_drop_seqs
        .insert(target_seq);
    let page_gap = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(
        page_gap.source,
        ChannelScrollbackSource::IndexerWithShardFallback
    );
    assert_eq!(
        page_gap.messages.len(),
        4,
        "dropped seq MUST be transparently recovered from per-era owner shards"
    );
    net.inner.lock().unwrap().indexer_drop_seqs.clear();

    // 8. Full Archive Indexer HTTP 503 outage -> transparent `PerEraOwnerShards` fallback!
    net.inner.lock().unwrap().indexer_outage = true;
    let page_outage = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(
        page_outage.source,
        ChannelScrollbackSource::PerEraOwnerShards
    );
    assert_eq!(page_outage.messages.len(), 4);
}

// ============================================================================
// 8. Deterministic `k=2` Witness Recovery When Sender Offline & `0xFF02` Non-Gating
// ============================================================================
#[test]
fn test_k2_deterministic_witness_recovery_when_sender_offline_and_ff02_non_gating() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111106",
        &net,
        hooks.clone(),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222206",
        &net,
        hooks.clone(),
    );
    let carol = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "33333333-3333-4333-8333-333333333306",
        &net,
        hooks.clone(),
    );
    let dave = open_enrolled_client(
        &tmp,
        "dave",
        DAVE_DID,
        "44444444-4444-4444-8444-444444444406",
        &net,
        hooks.clone(),
    );
    let erin = open_enrolled_client(
        &tmp,
        "erin",
        ERIN_DID,
        "55555555-5555-4555-8555-555555555506",
        &net,
        hooks,
    );

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-witness",
        "Witness Channel",
        ChannelHistoryVisibilityDto::Shared,
    );
    // Bob, Carol, and Dave join first; Erin will join LATE after 64 messages so Bob/Carol/Dave
    // hold a complete 64-entry lookback window while late-joining Erin MUST abstain (`Spec §7.3`)!
    for peer in [&bob, &carol, &dave] {
        join_via_invite(peer, &alice, &cid, "chan-witness", &link_id, &secret_b64);
    }
    for peer in [&alice, &bob, &carol, &dave] {
        peer.sync().unwrap();
    }

    // Populate a full 64-entry lookback window across Bob, Carol, and Dave!
    let mut preceding_senders: Vec<&str> = Vec::with_capacity(64);
    let senders = [(BOB_DID, &bob), (CAROL_DID, &carol), (DAVE_DID, &dave)];
    for i in 0..64usize {
        let (did, client) = senders[i % senders.len()];
        let mid = uuid::Uuid::new_v4().hyphenated().to_string();
        client
            .send_message(&cid, &mid, &format!("warmup #{i}"))
            .unwrap();
        preceding_senders.push(did);
    }
    for peer in [&alice, &bob, &carol, &dave] {
        peer.sync().unwrap();
        let _ = peer.flush_channel_archive_v2(&cid).unwrap();
    }

    // Now Erin joins LATE (<64 observed entries, `observed_from_channel_start = false`)!
    join_via_invite(&erin, &alice, &cid, "chan-witness", &link_id, &secret_b64);
    for peer in [&bob, &carol, &dave] {
        peer.sync().unwrap();
    }

    // Now Alice sends the target message whose shard will go offline!
    let target_mid = uuid::Uuid::new_v4().hyphenated().to_string();
    let target_row = alice
        .send_message(&cid, &target_mid, "Alice offline-sender message")
        .unwrap();
    let target_seq = target_row.seq as u64;
    let window = WitnessLookbackWindow {
        preceding_app_senders: &preceding_senders,
        observed_from_channel_start: false,
    };
    let WitnessSelection::Selected(expected_witnesses) =
        select_channel_witnesses(&cid, target_seq, ALICE_DID, &window).unwrap()
    else {
        panic!("expected Selected with 64-entry lookback window");
    };
    assert_eq!(
        expected_witnesses.len(),
        CHANNEL_WITNESS_COUNT,
        "must deterministically pick k=2 recent senders"
    );
    assert!(
        !expected_witnesses.iter().any(|d| d == ERIN_DID),
        "Erin (0 recent sends) MUST NOT be selected as witness"
    );

    // Every peer syncs Alice's message and flushes its channel archive queue.
    let mut witness_flush_counts = BTreeMap::new();
    for (did, client) in [
        (BOB_DID, &bob),
        (CAROL_DID, &carol),
        (DAVE_DID, &dave),
        (ERIN_DID, &erin),
    ] {
        client.sync().unwrap();
        let rep = client.flush_channel_archive_v2(&cid).unwrap();
        witness_flush_counts.insert(did, rep.witness_items_archived);
    }
    assert_eq!(
        witness_flush_counts[ERIN_DID], 0,
        "Erin (late joiner with <64 lookback entries) MUST abstain from witnessing"
    );
    let actual_witnesses: Vec<&str> = witness_flush_counts
        .iter()
        .filter_map(|(did, &cnt)| (cnt >= 1).then_some(*did))
        .collect();
    assert_eq!(
        actual_witnesses.len(),
        CHANNEL_WITNESS_COUNT,
        "EXACTLY k=2 recent senders must witness Alice's message (got {witness_flush_counts:?})"
    );
    for did in &actual_witnesses {
        assert!(
            expected_witnesses.iter().any(|d| d == did),
            "unexpected witness {did}; expected {expected_witnesses:?}"
        );
    }

    // Now take BOTH Alice's owner shard AND Archive Indexer OFFLINE (503)!
    // Erin recovers Alice's message from a selected k=2 witness's per-era owner shard with FULL
    // I13 + originalSenderAttestation + D-1 verification!
    {
        let mut g = net.inner.lock().unwrap();
        g.offline_writer_shards.insert(ALICE_DID.to_owned());
        g.indexer_outage = true;
    }
    for &w_did in &actual_witnesses {
        erin.record_channel_known_writer(&cid, 0, 0, w_did).unwrap();
    }
    let recovered = erin
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(100))
        .expect("Erin recovers offline sender's message via k=2 witness shard");
    assert_eq!(recovered.source, ChannelScrollbackSource::PerEraOwnerShards);
    let target_msg = recovered
        .messages
        .iter()
        .find(|m| m.seq == target_seq)
        .expect("Alice's message MUST be recovered via witness shard");
    assert!(target_msg
        .plaintext_json
        .contains("Alice offline-sender message"));
    assert_eq!(target_msg.sender_did, ALICE_DID);
    assert!(target_msg.is_witness);
    assert!(expected_witnesses
        .iter()
        .any(|d| d == &target_msg.writer_did));
    assert!(recovered.witness_recovered_count >= 1);

    // ── Verify `0xFF02` (`partridge_epoch_floor`) is strictly NON-GATING on `channel` ──
    // Verify `extract_peer_mls_tree_epoch_floor_across_groups` ignores `channel` conversations
    // (unit test `unit_ff02_leaf_refresh_marker_skips_channel_and_marks_group` additionally verifies
    // `mark_active_conversations_for_leaf_refresh_tx` marks `group` while skipping `channel`).
    let floor_from_channel_only = alice
        .extract_peer_mls_tree_epoch_floor_across_groups(BOB_DID)
        .expect("extract floor across groups");
    assert!(
        floor_from_channel_only.is_none(),
        "0xFF02 MUST ignore channel ratchet trees"
    );
}

// ============================================================================
// 9. Regression (Defect #3): Revoked-Device Leaf Removal Rolls Era In Lockstep
// ============================================================================
#[test]
fn test_revoked_device_leaf_removal_rolls_era_in_lockstep() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice1_dev = "11111111-1111-4111-8111-111111111109";
    let alice2_dev = "11111111-1111-4111-8111-111111111209";
    let bob_dev = "22222222-2222-4222-8222-222222222209";
    let alice1 = open_enrolled_client(&tmp, "alice1", ALICE_DID, alice1_dev, &net, hooks.clone());
    let alice2 = open_enrolled_client(&tmp, "alice2", ALICE_DID, alice2_dev, &net, hooks.clone());
    let bob = open_enrolled_client(&tmp, "bob", BOB_DID, bob_dev, &net, hooks);

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice1,
        &net,
        "chan-revoke-leaf",
        "Revoked Device Era Roll",
        ChannelHistoryVisibilityDto::Shared,
    );
    join_via_invite(
        &bob,
        &alice1,
        &cid,
        "chan-revoke-leaf",
        &link_id,
        &secret_b64,
    );

    // Enable personal Labyrinth archive on `alice1` so `revoke_device` exercises the full
    // unified flow (DS revoke + MLS channel leaf removal w/ `eraRoll: true` + Labyrinth rotation).
    alice1
        .prepare_labyrinth_archive()
        .expect("alice1 prepare labyrinth archive");

    // Add Alice's second device (`alice2`) via verified `#siblingLeafApproval` `add` recovery at Era 0.
    let alice2_pk = net
        .inner
        .lock()
        .unwrap()
        .device_keys
        .get(&(ALICE_DID.to_owned(), alice2_dev.to_owned()))
        .copied()
        .expect("alice2 enrolled key");
    alice1
        .approve_device(alice2_dev)
        .expect("alice1 confirms alice2 sibling device");
    let alice2_approval = alice1
        .sign_sibling_leaf_approval(alice2_dev, &alice2_pk, 1)
        .expect("alice1 signs siblingLeafApproval for alice2");
    alice2
        .store_own_admission_proof(&alice2_approval)
        .expect("alice2 stores siblingLeafApproval");
    alice2.sync().expect("alice2 requests sibling add");
    alice1.sync().expect("alice1 fulfills alice2 sibling add");
    alice2.sync().expect("alice2 ingests sibling Welcome");
    bob.sync().expect("bob merges alice2 add commit");
    assert_eq!(alice1.get_channel_era_state(&cid).unwrap().era_id, 0);
    assert_eq!(
        alice2.get_channel_era_state(&cid).unwrap().era_id,
        0,
        "alice2 MUST hold an active MLS leaf at Era 0 prior to revocation"
    );
    assert_eq!(bob.get_channel_era_state(&cid).unwrap().era_id, 0);

    // Alice1 revokes `alice2` -> `remove_specific_device_from_active_groups` sets `eraRoll: true`
    // AND passes `is_revoked_device_leaf = true`, rolling BOTH committer (`alice1`) and peer
    // (`bob`) to Era 1 in lockstep!
    let report = alice1
        .revoke_device(alice2_dev)
        .expect("alice1 revokes alice2");
    assert!(
        report.groups_updated >= 1,
        "revoke_device MUST remove alice2's leaf from the channel"
    );
    bob.sync().expect("bob merges revoked-leaf removal commit");

    let sa = alice1.get_channel_era_state(&cid).unwrap();
    let sb = bob.get_channel_era_state(&cid).unwrap();
    assert_eq!(
        sa.era_id, 1,
        "committer MUST roll to Era 1 on revoked-device leaf removal"
    );
    assert_eq!(
        sb.era_id, 1,
        "peer MUST roll to Era 1 in lockstep on revoked-device leaf removal"
    );
    assert_eq!(sa.opening_epoch, sb.opening_epoch);

    let ka = alice1
        .channel_era_epoch_archive_key(&cid, 0, 1, sa.opening_epoch)
        .unwrap();
    let kb = bob
        .channel_era_epoch_archive_key(&cid, 0, 1, sb.opening_epoch)
        .unwrap();
    assert_eq!(ka.as_bytes(), kb.as_bytes());
    let link_a = alice1
        .channel_persisted_era_link_ciphertext(&cid, 0, 1)
        .unwrap()
        .expect("alice1 eraLink(1)");
    let link_b = bob
        .channel_persisted_era_link_ciphertext(&cid, 0, 1)
        .unwrap()
        .expect("bob eraLink(1)");
    assert_eq!(link_a, link_b);
}

// ============================================================================
// 10. Regression (Defect #4): Mixed Sibling `Add` + Voluntary `Leave`
//     Partitions Batches & Keeps Sibling at Lockstep Era
// ============================================================================
#[test]
fn test_mixed_sibling_add_and_voluntary_leave_partitions_batches_and_preserves_lockstep_era() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111110",
        &net,
        hooks.clone(),
    );
    let bob1 = open_enrolled_client(
        &tmp,
        "bob1",
        BOB_DID,
        "22222222-2222-4222-8222-222222222110",
        &net,
        hooks.clone(),
    );
    let bob2 = open_enrolled_client(
        &tmp,
        "bob2",
        BOB_DID,
        "22222222-2222-4222-8222-222222222210",
        &net,
        hooks.clone(),
    );
    let carol = open_enrolled_client(
        &tmp,
        "carol",
        CAROL_DID,
        "33333333-3333-4333-8333-333333333110",
        &net,
        hooks,
    );

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-mixed-batch",
        "Mixed Sibling Add + Leave",
        ChannelHistoryVisibilityDto::Shared,
    );
    join_via_invite(
        &bob1,
        &alice,
        &cid,
        "chan-mixed-batch",
        &link_id,
        &secret_b64,
    );
    join_via_invite(
        &carol,
        &alice,
        &cid,
        "chan-mixed-batch",
        &link_id,
        &secret_b64,
    );
    bob1.sync().unwrap();

    // Issue `#siblingLeafApproval` from `bob1` for `bob2`, then queue BOTH Carol's voluntary
    // leave AND Bob's sibling device `Add` BEFORE Alice syncs!
    let bob2_dev = "22222222-2222-4222-8222-222222222210";
    let bob2_pk = net
        .inner
        .lock()
        .unwrap()
        .device_keys
        .get(&(BOB_DID.to_owned(), bob2_dev.to_owned()))
        .copied()
        .expect("bob2 enrolled key");
    let bob2_approval = bob1
        .sign_sibling_leaf_approval(bob2_dev, &bob2_pk, 1)
        .expect("bob1 signs siblingLeafApproval for bob2");
    bob2.store_own_admission_proof(&bob2_approval)
        .expect("bob2 stores siblingLeafApproval");
    carol
        .leave_conversation(&cid)
        .expect("carol requests voluntary leave");
    bob2.sync().expect("bob2 requests sibling add");

    // Batch 1 fulfills Carol's voluntary leave (rolling Era 0 -> Era 1 with zero Welcomes);
    // Batch 2 fulfills `bob2`'s sibling `Add` Welcome with `0xFF01` `channelEra` at Era 1!
    alice.sync().expect("alice sync batch 1 (leave -> Era 1)");
    assert_eq!(
        alice.get_channel_era_state(&cid).unwrap().era_id,
        1,
        "batch 1 MUST fulfill Carol's leave and roll to Era 1"
    );
    assert!(
        net.inner
            .lock()
            .unwrap()
            .leaf_recoveries
            .get(&cid)
            .is_some_and(|rs| rs
                .iter()
                .any(|r| r["requesterDeviceId"] == bob2_dev && r["status"] == "open")),
        "batch 1 MUST partition out bob2's sibling Add rather than mixing it with Carol's leave"
    );
    alice
        .sync()
        .expect("alice sync batch 2 (sibling add at Era 1)");
    bob1.sync().expect("bob1 sync");
    bob2.sync().expect("bob2 ingests sibling Welcome at Era 1");

    let sa = alice.get_channel_era_state(&cid).unwrap();
    let sb1 = bob1.get_channel_era_state(&cid).unwrap();
    let sb2 = bob2.get_channel_era_state(&cid).unwrap();
    assert_eq!(sa.era_id, 1);
    assert_eq!((sb1.era_id, sb1.opening_epoch), (1, sa.opening_epoch));
    assert_eq!(
        (sb2.era_id, sb2.opening_epoch),
        (1, sa.opening_epoch),
        "sibling device added alongside pending voluntary leave MUST join at lockstep Era 1"
    );

    // Alice sends a message in Era 1 and flushes -> `bob2` reads & decrypts it cleanly!
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m1, "Era 1 message readable by sibling bob2")
        .unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();
    let page = bob2
        .fetch_channel_scrollback_page(&cid, None, None, Some(1), Some(20))
        .expect("bob2 reads Era 1 shard");
    assert_eq!(page.messages.len(), 1);
    assert!(page.messages[0]
        .plaintext_json
        .contains("Era 1 message readable by sibling bob2"));
}

// ============================================================================
// 11. Regression (Defect #5): Same-Batch Multi-Device `JoinAddOnly` Accepts `0xFF03`
// ============================================================================
#[test]
fn test_same_batch_multi_device_join_add_accepts_ff03_without_false_o13() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );

    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111111",
        &net,
        hooks.clone(),
    );
    let carol1 = open_enrolled_client(
        &tmp,
        "carol1",
        CAROL_DID,
        "33333333-3333-4333-8333-333333333111",
        &net,
        hooks.clone(),
    );
    let carol2 = open_enrolled_client(
        &tmp,
        "carol2",
        CAROL_DID,
        "33333333-3333-4333-8333-333333333211",
        &net,
        hooks,
    );

    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-multi-join",
        "Multi-Device JoinAdd",
        ChannelHistoryVisibilityDto::Shared,
    );
    let m0 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m0, "Historical Era 0 message for multi-device Carol")
        .unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();

    // Brand-new member Carol redeems the invite link from TWO devices BEFORE Alice syncs, so
    // both devices land in the SAME `JoinAddOnly` fulfillment batch!
    for dev in [&carol1, &carol2] {
        dev.workspace_client()
            .join_channel(JoinChannelInput {
                group_did: WS_GROUP_DID.to_owned(),
                host_origin: WS_HOST_ORIGIN.to_owned(),
                host_did: WS_HOST_DID.to_owned(),
                channel_space_uri: channels_space_uri(WS_GROUP_DID, DEFAULT_CHANNELS_SKEY),
                channel_rkey: "chan-multi-join".to_owned(),
                conversation_id: cid.clone(),
                sequencer_did: DS_DID.to_owned(),
                invite_link_id: link_id.clone(),
                invite_secret: secret_b64.clone(),
            })
            .expect("carol device redeem");
    }

    // Single fulfillment pass bundles both Carol devices into one `JoinAddOnly` batch with 0xFF03.
    alice
        .sync()
        .expect("alice fulfills both Carol devices in one JoinAddOnly batch");
    carol1
        .sync()
        .expect("carol1 MUST accept valid 0xFF03 Welcome without false O13/D-2 rejection");
    carol2
        .sync()
        .expect("carol2 MUST accept valid 0xFF03 Welcome without false O13/D-2 rejection");

    // Both devices decrypt Era 0 history via the 0xFF03-delivered Era 0 key!
    for (label, dev) in [("carol1", &carol1), ("carol2", &carol2)] {
        let state = dev.get_channel_era_state(&cid).unwrap();
        assert_eq!(state.era_id, 0);
        assert!(state.known_era_count >= 1);
        let page = dev
            .fetch_channel_scrollback_page(&cid, None, None, None, Some(20))
            .unwrap_or_else(|e| panic!("{label} scrollback failed: {e}"));
        assert_eq!(page.messages.len(), 1);
        assert!(page.messages[0]
            .plaintext_json
            .contains("Historical Era 0 message for multi-device Carol"));
    }
}

#[test]
fn test_preseeded_deterministic_era_link_flushes_idempotently() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111301",
        &net,
        hooks,
    );
    let (cid, _, _) = create_bound_channel(
        &alice,
        &net,
        "chan-b1-eralink",
        "EraLink Idempotency",
        ChannelHistoryVisibilityDto::Shared,
    );
    let m0 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid, &m0, "era 0 msg").unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();

    alice.request_channel_era_roll(&cid).unwrap();
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid, &m1, "era 1 msg").unwrap();

    // Pre-seed a record at the exact deterministic eraLink rkey in Alice's Era 1 shard.
    let space_uri = channel_era_space_uri(ALICE_DID, &cid, 0, 1);
    let era_link_coll = labyrinth::records::nsid::ERA_LINK.to_owned();
    let rkey = "0-1".to_owned();
    net.inner
        .lock()
        .unwrap()
        .space_records
        .entry((space_uri.clone(), era_link_coll.clone()))
        .or_default()
        .push(json!({
            "uri": format!("{space_uri}/{era_link_coll}/{rkey}"),
            "cid": "bafyreipreseeded",
            "rkey": rkey,
            "value": { "$type": era_link_coll },
        }));

    let flush1 = alice
        .flush_channel_archive_v2(&cid)
        .expect("a pre-existing deterministic eraLink must be replaced in place");
    assert!(flush1.batches_written_to_shard >= 1);
    assert!(flush1.era_link_published);
    let links = shard_record_values(&net, &cid, 1, labyrinth::records::nsid::ERA_LINK);
    assert_eq!(links.len(), 1, "one deterministic rkey, one record");
    assert_eq!(links[0]["eraId"].as_u64(), Some(1));
    assert!(links[0].get("ciphertext").is_some());
}

fn shard_record_values(net: &Phase3Network, cid: &str, era_id: u64, coll: &str) -> Vec<Value> {
    net.inner
        .lock()
        .unwrap()
        .space_records
        .get(&(
            channel_era_space_uri(ALICE_DID, cid, 0, era_id),
            coll.to_owned(),
        ))
        .into_iter()
        .flatten()
        .map(|r| r["value"].clone())
        .collect()
}

/// Alice alone in a `shared` channel, with one Era 0 message already archived.
fn alice_in_shared_channel(
    tmp: &tempfile::TempDir,
    net: &Arc<Phase3Network>,
    clock: &Arc<TestClock>,
    device_id: &str,
    rkey: &str,
) -> (Arc<CatbirdMlsClient>, String) {
    let keys = Arc::new(MemKeyStore::new());
    alice_in_shared_channel_with_keys(tmp, net, clock, device_id, rkey, keys)
}

fn alice_in_shared_channel_with_keys(
    tmp: &tempfile::TempDir,
    net: &Arc<Phase3Network>,
    clock: &Arc<TestClock>,
    device_id: &str,
    rkey: &str,
    keys: Arc<MemKeyStore>,
) -> (Arc<CatbirdMlsClient>, String) {
    let hooks = SimClientHooks::new(
        Arc::clone(clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let alice =
        open_enrolled_client_with_keys(tmp, "alice", ALICE_DID, device_id, net, hooks, keys);
    let (cid, _, _) = create_bound_channel(
        &alice,
        net,
        rkey,
        "Archive faults",
        ChannelHistoryVisibilityDto::Shared,
    );
    send_text(&alice, &cid, "era 0 msg");
    alice.flush_channel_archive_v2(&cid).unwrap();
    (alice, cid)
}

fn send_text(client: &Arc<CatbirdMlsClient>, cid: &str, text: &str) {
    let mid = uuid::Uuid::new_v4().hyphenated().to_string();
    client.send_message(cid, &mid, text).unwrap();
}

/// Changes Alice's database underneath the running client.
fn edit_alice_db(
    tmp: &tempfile::TempDir,
    keys: &MemKeyStore,
    edit: impl FnOnce(&catbird_mls::storage::SqlTx<'_>) -> Result<(), MLSError>,
) {
    let key: [u8; 32] = keys
        .map
        .lock()
        .unwrap()
        .iter()
        .find(|(id, _)| id.starts_with("db:"))
        .map(|(_, key)| key.as_slice().try_into().unwrap())
        .expect("database key");
    let path = catbird_mls::client::account_db_path(&tmp.path().join("alice"), ALICE_DID).unwrap();
    catbird_mls::storage::MlsAccountDb::open_native(
        &path,
        &key,
        catbird_mls::storage::OpenMode::App,
    )
    .unwrap()
    .write_tx(edit)
    .unwrap();
}

#[test]
fn test_rolling_history_window_reaches_joiners_and_cannot_change_later() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111321",
        &net,
        hooks.clone(),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222321",
        &net,
        hooks,
    );
    let rolling = |days| ChannelHistoryVisibilityDto::RollingDays { rolling_days: days };
    let (cid, link_id, secret_b64) =
        create_bound_channel(&alice, &net, "chan-rolling", "Rolling history", rolling(30));
    join_via_invite(&bob, &alice, &cid, "chan-rolling", &link_id, &secret_b64);
    for client in [&alice, &bob] {
        assert_eq!(
            client.get_channel_history_visibility(&cid).unwrap(),
            rolling(30)
        );
        client
            .set_channel_history_visibility(&cid, rolling(30))
            .expect("repeating the signed setting changes nothing");
        for other in [
            rolling(7),
            ChannelHistoryVisibilityDto::Shared,
            ChannelHistoryVisibilityDto::FromJoin,
        ] {
            assert!(client.set_channel_history_visibility(&cid, other).is_err());
        }
        assert_eq!(
            client.get_channel_history_visibility(&cid).unwrap(),
            rolling(30)
        );
    }
}

#[test]
fn test_flush_splits_a_long_epoch_and_archives_every_message() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let (alice, cid) = alice_in_shared_channel(
        &tmp,
        &net,
        &clock,
        "11111111-1111-4111-8111-111111111322",
        "chan-long-epoch",
    );
    let total = labyrinth::records::MAX_BATCH_ITEMS + 4;
    for n in 0..total {
        send_text(&alice, &cid, &format!("long epoch {n}"));
    }
    let batches = || shard_record_values(&net, &cid, 0, labyrinth::records::nsid::BATCH).len();
    let before = batches();
    let flush = alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(flush.items_archived as usize, total);
    assert_eq!(flush.batches_written_to_shard, 2);
    assert_eq!(batches(), before + 2);
    let again = alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(again.items_archived, 0);
}

#[test]
fn test_queued_message_without_a_key_does_not_block_the_ones_after_it() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let keys = Arc::new(MemKeyStore::new());
    let (alice, cid) = alice_in_shared_channel_with_keys(
        &tmp,
        &net,
        &clock,
        "11111111-1111-4111-8111-111111111323",
        "chan-no-key",
        Arc::clone(&keys),
    );
    for text in ["unreadable row", "no covering key", "fine"] {
        send_text(&alice, &cid, text);
    }
    edit_alice_db(&tmp, &keys, |tx| {
        let rows = tx.list_labyrinth_queue_after(&cid, None, 10)?;
        assert_eq!(rows.len(), 3);
        let mut unreadable = rows[0].clone();
        unreadable.payload_bytes = b"{not json".to_vec();
        tx.dequeue_conversation_item(&cid, &unreadable.item_id)?;
        tx.enqueue_labyrinth_item(&unreadable)?;
        // Same row, but from a generation this device holds no archive key for.
        let mut keyless = rows[1].clone();
        let mut payload: Value = serde_json::from_slice(&keyless.payload_bytes).unwrap();
        let field = "sequencer_receipt_json";
        let mut receipt: Value =
            serde_json::from_str(payload[field].as_str().expect("queued receipt")).unwrap();
        receipt["generation"] = json!(7);
        payload[field] = Value::String(receipt.to_string());
        keyless.payload_bytes = serde_json::to_vec(&payload).unwrap();
        tx.dequeue_conversation_item(&cid, &keyless.item_id)?;
        tx.enqueue_labyrinth_item(&keyless)?;
        Ok(())
    });
    let flush = alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(flush.items_archived, 1, "only the last message has a key");
    edit_alice_db(&tmp, &keys, |tx| {
        let left = tx.list_labyrinth_queue_after(&cid, None, 10)?;
        assert_eq!(left.len(), 1, "the row without a key waits for one");
        Ok(())
    });
}

#[test]
fn test_messages_queued_before_a_reset_are_archived_under_their_own_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let keys = Arc::new(MemKeyStore::new());
    let (alice, cid) = alice_in_shared_channel_with_keys(
        &tmp,
        &net,
        &clock,
        "11111111-1111-4111-8111-111111111324",
        "chan-old-generation",
        Arc::clone(&keys),
    );
    send_text(&alice, &cid, "queued before the reset");
    edit_alice_db(&tmp, &keys, |tx| {
        tx.conn()
            .execute("UPDATE conversations SET generation = 1", [])
            .map_err(|e| MLSError::Internal(e.to_string()))?;
        Ok(())
    });
    let batches = || shard_record_values(&net, &cid, 0, labyrinth::records::nsid::BATCH).len();
    let before = batches();
    let flush = alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(flush.items_archived, 1);
    assert_eq!(batches(), before + 1);
    assert!(!net.inner.lock().unwrap().space_records.contains_key(&(
        channel_era_space_uri(ALICE_DID, &cid, 1, 0),
        labyrinth::records::nsid::BATCH.to_owned(),
    )));
}

#[test]
fn test_refused_era_link_keeps_messages_archived_and_is_retried_without_new_messages() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let (alice, cid) = alice_in_shared_channel(
        &tmp,
        &net,
        &clock,
        "11111111-1111-4111-8111-111111111311",
        "chan-link-refused",
    );
    alice.request_channel_era_roll(&cid).unwrap();
    send_text(&alice, &cid, "era 1 msg");

    net.inner.lock().unwrap().era_link_put_failures = 1;
    let refused = alice
        .flush_channel_archive_v2(&cid)
        .expect("a refused eraLink must not fail the message archive");
    assert_eq!(refused.batches_written_to_shard, 1);
    assert!(!refused.era_link_published);
    assert_eq!(
        shard_record_values(&net, &cid, 1, labyrinth::records::nsid::BATCH).len(),
        1
    );
    assert!(shard_record_values(&net, &cid, 1, labyrinth::records::nsid::ERA_LINK).is_empty());

    // The channel moves on to Era 2, so nothing in Era 1 will ever be queued again.
    alice.request_channel_era_roll(&cid).unwrap();
    send_text(&alice, &cid, "era 2 msg");
    let retried = alice.flush_channel_archive_v2(&cid).unwrap();
    assert!(retried.era_link_published);
    for era_id in [1, 2] {
        assert_eq!(
            shard_record_values(&net, &cid, era_id, labyrinth::records::nsid::ERA_LINK).len(),
            1,
            "Era {era_id} eraLink"
        );
        assert_eq!(
            shard_record_values(&net, &cid, era_id, labyrinth::records::nsid::BATCH).len(),
            1,
            "Era {era_id} batch"
        );
    }

    // Published links are not written again.
    let calls = net.inner.lock().unwrap().era_link_put_calls;
    send_text(&alice, &cid, "era 2 msg b");
    alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(net.inner.lock().unwrap().era_link_put_calls, calls);
}

#[test]
fn test_refused_batch_does_not_rearchive_groups_that_were_written() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let (alice, cid) = alice_in_shared_channel(
        &tmp,
        &net,
        &clock,
        "11111111-1111-4111-8111-111111111312",
        "chan-batch-refused",
    );
    // Queue one message in each of Eras 0 and 1 so that one flush writes two groups.
    send_text(&alice, &cid, "era 0 second msg");
    alice.request_channel_era_roll(&cid).unwrap();
    send_text(&alice, &cid, "era 1 msg");
    let era_0_before = shard_record_values(&net, &cid, 0, labyrinth::records::nsid::BATCH).len();

    // Each group in turn is refused; the other one must still commit exactly once.
    net.inner.lock().unwrap().apply_writes_refused_space =
        Some(channel_era_space_uri(ALICE_DID, &cid, 0, 1));
    let err = alice
        .flush_channel_archive_v2(&cid)
        .expect_err("a refused batch must be reported");
    assert!(matches!(
        err,
        MLSError::Transport {
            status: Some(400),
            ..
        }
    ));
    let batches = |era| shard_record_values(&net, &cid, era, labyrinth::records::nsid::BATCH).len();
    let era_0_after = batches(0);
    assert!(era_0_after >= era_0_before);
    assert_eq!(batches(1), 0);

    net.inner.lock().unwrap().apply_writes_refused_space = None;
    let retried = alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(
        retried.batches_written_to_shard, 1,
        "only the refused group"
    );
    assert_eq!(batches(0), era_0_after, "Era 0 must not be archived twice");
    assert_eq!(batches(1), 1);

    // A refused group does not hold back the ones after it either.
    send_text(&alice, &cid, "era 1 second msg");
    alice.request_channel_era_roll(&cid).unwrap();
    send_text(&alice, &cid, "era 2 msg");
    net.inner.lock().unwrap().apply_writes_refused_space =
        Some(channel_era_space_uri(ALICE_DID, &cid, 0, 1));
    let _ = alice.flush_channel_archive_v2(&cid);
    assert_eq!(batches(2), 1);
    net.inner.lock().unwrap().apply_writes_refused_space = None;
    alice.flush_channel_archive_v2(&cid).unwrap();
    assert_eq!(batches(2), 1);
}

#[test]
fn test_unreadable_era_links_are_reported_and_keep_the_messages() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let (alice, cid) = alice_in_shared_channel(
        &tmp,
        &net,
        &clock,
        "11111111-1111-4111-8111-111111111313",
        "chan-links-unreadable",
    );
    alice.request_channel_era_roll(&cid).unwrap();
    send_text(&alice, &cid, "era 1 msg");
    alice.flush_channel_archive_v2(&cid).unwrap();

    let note = "older-history links unreadable";
    let healthy = alice
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(healthy.messages.len(), 2);
    assert!(!healthy.fallback_reason.unwrap_or_default().contains(note));

    net.inner.lock().unwrap().era_link_list_outage = true;
    let page = alice
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(50))
        .unwrap();
    assert_eq!(page.messages.len(), 2, "messages stay readable");
    let reason = page.fallback_reason.unwrap_or_default();
    assert!(reason.contains(note), "{reason}");

    let direct = alice
        .read_channel_era_owner_shard(ALICE_DID, &cid, 0, 1, None, None)
        .expect_err("a shard read without its links must not look complete");
    assert!(matches!(
        direct,
        MLSError::Transport {
            status: Some(503),
            retryable: true,
            ..
        }
    ));
}

#[test]
fn test_ejection_reports_a_link_that_could_not_be_replaced_on_an_unjoined_channel() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let (_alice, cid) = alice_in_shared_channel(
        &tmp,
        &net,
        &clock,
        "11111111-1111-4111-8111-111111111314",
        "chan-eject-unjoined",
    );
    for (_, rec) in &mut net.inner.lock().unwrap().ws_channel_records {
        rec["joinAccess"] = json!({
            "$type": "blue.catbird.chat.channel#inviteLinkAccess",
            "inviteLinkId": uuid::Uuid::new_v4().hyphenated().to_string(),
            "inviteSecret": URL_SAFE_NO_PAD.encode([9u8; 32]),
            "mode": "open",
        });
    }
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222314",
        &net,
        hooks,
    );
    let workspaces = bob.workspace_client();
    workspaces.set_od1c_enforcement(true);
    // This host serves no group write grants, so the old link stays in the channel record.
    let err = workspaces
        .reconcile_workspace_ejection(
            WS_GROUP_DID,
            WS_HOST_ORIGIN,
            WS_HOST_DID,
            MALLORY_DID,
            Some(&["member".to_owned()]),
        )
        .expect_err("a link that is still live after an ejection must be reported");
    assert!(
        !err.to_string().contains("UnverifiedWorkspaceBinding"),
        "expected the rotation failure for {cid}, got: {err}"
    );
}

#[test]
fn test_paginated_shard_list_records_reads_all_pages() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111302",
        &net,
        hooks.clone(),
    );
    let bob = open_enrolled_client(
        &tmp,
        "bob",
        BOB_DID,
        "22222222-2222-4222-8222-222222222302",
        &net,
        hooks,
    );
    let (cid, link_id, secret_b64) = create_bound_channel(
        &alice,
        &net,
        "chan-b8-page",
        "Paginated Shard",
        ChannelHistoryVisibilityDto::Shared,
    );
    join_via_invite(&bob, &alice, &cid, "chan-b8-page", &link_id, &secret_b64);

    // Flush 2 separate single-epoch batches into Alice's Era 0 shard so listRecords has >= 2 records.
    let m1 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid, &m1, "Shard page msg 1").unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();
    let m2 = uuid::Uuid::new_v4().hyphenated().to_string();
    alice.send_message(&cid, &m2, "Shard page msg 2").unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();

    // Force 1 record per page + indexer outage so scrollback MUST paginate shard listRecords.
    {
        let mut g = net.inner.lock().unwrap();
        g.indexer_outage = true;
        g.shard_list_page_size = Some(1);
        g.shard_list_pages_served = 0;
    }

    let page = bob
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(20))
        .expect("paginated shard fallback must succeed across multiple cursor pages");
    assert_eq!(page.messages.len(), 2);
    assert!(
        net.inner.lock().unwrap().shard_list_pages_served >= 2,
        "must issue >= 2 cursor-paginated listRecords requests"
    );
}

#[test]
fn test_scrollback_filters_locally_erased_messages() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = TestClock::new(1_766_900_000_000);
    let net = Phase3Network::new(Arc::clone(&clock));
    let hooks = SimClientHooks::new(
        Arc::clone(&clock) as Arc<dyn SimClock>,
        Arc::new(OsSimEntropy),
    );
    let alice = open_enrolled_client(
        &tmp,
        "alice",
        ALICE_DID,
        "11111111-1111-4111-8111-111111111303",
        &net,
        hooks,
    );
    let (cid, _, _) = create_bound_channel(
        &alice,
        &net,
        "chan-a7-erase",
        "Scrollback Erase Filter",
        ChannelHistoryVisibilityDto::Shared,
    );
    alice
        .set_channel_archive_indexer_config(
            &cid,
            Some(INDEXER_DID.to_owned()),
            Some(INDEXER_URL.to_owned()),
        )
        .unwrap();
    let m_keep = uuid::Uuid::new_v4().hyphenated().to_string();
    let m_drop = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .send_message(&cid, &m_keep, "Visible message")
        .unwrap();
    alice.send_message(&cid, &m_drop, "Erased message").unwrap();
    alice.flush_channel_archive_v2(&cid).unwrap();

    alice.delete_message_for_me(&cid, &m_drop).unwrap();
    let page = alice
        .fetch_channel_scrollback_page(&cid, None, None, None, Some(20))
        .expect("scrollback after local delete");
    assert_eq!(page.messages.len(), 1);
    assert_eq!(page.messages[0].message_id, m_keep);
}
