//! Account-bound, in-process PDS/Space host for native archive integration tests.
//! Fixed test-only DID keys and sequence JTIs keep complete HTTP transcripts reproducible.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use http::{HeaderMap, HeaderName, HeaderValue};
use petrel_core::{
    AtUri, Cid as PetrelCid, Did, Nsid, RecordKey as PetrelRecordKey, SpaceRef, Tid,
};
use petrel_spaces::http_signature::verify_credential_request;
use petrel_spaces::kem::{decapsulate_p256, decode_p256_did_key, encode_p256_did_key};
use petrel_spaces::mac_header::{
    parse_accept_signature_for_profile, MacProfile, NamedMacRequest, SpaceMacHeaders,
};
use petrel_spaces::star::write_star_repo;
use petrel_spaces::{
    mint_credential_token, mint_delegation_token, verify_delegation_token, LtHash, SigningKeyPair,
    SigningKeyResolver, LTHASH_BYTES,
};

struct SpaceRequestHeaders {
    authorization: String,
    atproto_space_audience: String,
    signature_input: String,
    signature: String,
}

const ACCEPT_SIGNATURE_HEADER: &str = "accept-signature";
const SIGNATURE_HEADER: &str = "signature";
const SIGNATURE_INPUT_HEADER: &str = "signature-input";
const WRITER_INVENTORY_DOMAIN: &str = "atproto-space-writer-inventory-v1";

fn signing_key_for(did: &str) -> SigningKeyPair {
    SigningKeyPair::from_p256_bytes(&key(did, b"sign").to_bytes()).expect("valid p256 key")
}

fn space_record_uri(
    space: &SpaceRef,
    writer: &str,
    collection: &str,
    rkey: &str,
) -> Result<String, MLSError> {
    let author = Did::parse(writer).map_err(failure)?;
    let collection = Nsid::parse(collection).map_err(failure)?;
    let key = PetrelRecordKey::parse(rkey).map_err(failure)?;
    space
        .record_uri(&author, &collection, &key)
        .map(|uri| uri.as_str().to_owned())
        .map_err(failure)
}

fn lthash_add_inventory_entry(
    hash: &mut LtHash,
    did: &str,
    repo_rev: &str,
    space_rev: &str,
    data: &[u8; 32],
) {
    let mut hasher = petrel_crypto::blake3::Hasher::new();
    hasher.update(WRITER_INVENTORY_DOMAIN.as_bytes());
    for field in [did, repo_rev, space_rev] {
        let length = u16::try_from(field.len()).expect("inventory field length");
        hasher.update(&length.to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(data);
    let mut mask = [0u8; LTHASH_BYTES];
    hasher.finalize_xof().fill(&mut mask);
    let mut state = *hash.state();
    for offset in (0..LTHASH_BYTES).step_by(2) {
        let cur = u16::from_le_bytes([state[offset], state[offset + 1]]);
        let delta = u16::from_le_bytes([mask[offset], mask[offset + 1]]);
        let next = cur.wrapping_add(delta).to_le_bytes();
        state[offset] = next[0];
        state[offset + 1] = next[1];
    }
    *hash = LtHash::from_state(state);
}

fn headers_to_map(headers: &SpaceRequestHeaders) -> Result<HeaderMap, MLSError> {
    let mut map = HeaderMap::new();
    for (k, v) in [
        ("authorization", headers.authorization.as_str()),
        (
            "atproto-space-audience",
            headers.atproto_space_audience.as_str(),
        ),
        ("signature-input", headers.signature_input.as_str()),
        ("signature", headers.signature.as_str()),
    ] {
        map.insert(
            HeaderName::from_static(k),
            HeaderValue::from_str(v).map_err(failure)?,
        );
    }
    Ok(map)
}
use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_mls::{MLSError, PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type RecordKey = (String, String, String, String);

#[derive(Clone)]
struct Record {
    value: Value,
    dagcbor: Vec<u8>,
    cid: String,
}

#[derive(Default)]
struct World {
    records: BTreeMap<RecordKey, Record>,
    mailbox_keys: BTreeMap<(String, String), Record>,
    chat_devices: BTreeMap<(String, String), Record>,
    chat_device_revocations: BTreeMap<(String, String), Record>,
    ops: BTreeMap<(String, String), Vec<Value>>,
    repo_revisions: BTreeMap<(String, String), String>,
    blobs: BTreeMap<(String, String), Vec<u8>>,
    /// Space URIs created through `createSpace`.
    created_spaces: BTreeSet<String>,
    spent_delegations: BTreeSet<String>,
    sequence: u64,
    committed_space_writes: usize,
    inventory_fault: Option<&'static str>,
    directory_outage: bool,
    write_outage: bool,
    unsigned_space_not_found: Option<(&'static str, u16)>,
    /// `(did, collection, fault_kind)` fault injected on `com.atproto.sync.getRecord`.
    repo_proof_fault: Option<(String, String, &'static str)>,
    omit_atproto_key_for: Option<String>,
    /// `(account, space)` refused, with the MLS group the authority signs into its denial.
    denied_spaces: BTreeMap<(String, String), Vec<u8>>,
    /// Per-collection `com.atproto.space.getRecord` call counts.
    get_record_counts: BTreeMap<String, usize>,
    /// One-shot record replacement applied immediately after serving `com.atproto.space.getRecord`
    /// for the matching key.
    after_get_record_swap: Option<(RecordKey, Record)>,
}

impl World {
    fn next(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }
}

type BeforeApplyHook = Arc<dyn Fn(&str, &Value) + Send + Sync>;

#[allow(dead_code)]
#[derive(Clone)]
pub struct SpaceStateSnapshot {
    records: BTreeMap<RecordKey, Record>,
    ops: BTreeMap<(String, String), Vec<Value>>,
    repo_revisions: BTreeMap<(String, String), String>,
    sequence: u64,
    committed_space_writes: usize,
}

#[allow(dead_code)]
pub struct NativeArchiveAuthFixture {
    account: String,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    world: Mutex<World>,
    before_apply: Mutex<Option<BeforeApplyHook>>,
    apply_log: Mutex<Vec<(String, Value)>>,
}

struct Keys;

impl SigningKeyResolver for Keys {
    fn resolve_signing_key<'a>(
        &'a self,
        did: &'a Did,
        _kid: &'a str,
        _force_refresh: bool,
    ) -> petrel_spaces::BoxFuture<'a, petrel_spaces::Result<petrel_crypto::ATProtoJWTVerificationKey>>
    {
        Box::pin(async move {
            let sk = signing_key_for(did.as_str());
            Ok(petrel_crypto::ATProtoJWTVerificationKey::from_public_key(
                &sk.public_key(),
            ))
        })
    }
}

impl NativeArchiveAuthFixture {
    pub fn new(account_did: impl Into<String>, now_ms: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self {
            account: account_did.into(),
            now_ms,
            world: Mutex::new(World::default()),
            before_apply: Mutex::new(None),
            apply_log: Mutex::new(Vec::new()),
        }
    }

    #[allow(dead_code)]
    pub fn set_before_apply_hook(&self, hook: Option<BeforeApplyHook>) {
        *self.before_apply.lock().unwrap() = hook;
    }

    #[allow(dead_code)]
    pub fn snapshot_space_state(&self) -> SpaceStateSnapshot {
        let world = self.world.lock().unwrap();
        SpaceStateSnapshot {
            records: world.records.clone(),
            ops: world.ops.clone(),
            repo_revisions: world.repo_revisions.clone(),
            sequence: world.sequence,
            committed_space_writes: world.committed_space_writes,
        }
    }

    #[allow(dead_code)]
    pub fn restore_space_state(&self, snap: SpaceStateSnapshot) {
        let mut world = self.world.lock().unwrap();
        world.records = snap.records;
        world.ops = snap.ops;
        world.repo_revisions = snap.repo_revisions;
        world.sequence = world.sequence.max(snap.sequence);
        world.committed_space_writes = snap.committed_space_writes;
    }

    #[allow(dead_code)]
    pub fn drain_apply_calls(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut *self.apply_log.lock().unwrap())
    }

    #[allow(dead_code)]
    pub fn replay_apply(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<PlatformHttpResponse, MLSError> {
        self.apply_without_hook(account, body)
    }

    #[allow(dead_code)]
    pub fn space_record_rkeys(&self, space: &str, repo: &str, collection: &str) -> Vec<String> {
        self.world
            .lock()
            .unwrap()
            .records
            .keys()
            .filter(|(s, r, c, _)| s == space && r == repo && c == collection)
            .map(|(_, _, _, k)| k.clone())
            .collect()
    }

    #[allow(dead_code)]
    pub fn committed_space_write_count(&self) -> usize {
        self.world.lock().unwrap().committed_space_writes
    }

    #[allow(dead_code)]
    pub fn set_inventory_fault(&self, fault: Option<&'static str>) {
        self.world.lock().unwrap().inventory_fault = fault;
    }
    #[allow(dead_code)]
    pub fn set_directory_outage(&self, outage: bool) {
        self.world.lock().unwrap().directory_outage = outage;
    }
    /// Every Space write (`applyWrites`, `deleteRecord`) answers 503 until lifted.
    #[allow(dead_code)]
    pub fn set_write_outage(&self, outage: bool) {
        self.world.lock().unwrap().write_outage = outage;
    }
    /// Make one conversation-Space operation return an unsigned `SpaceNotFound`.
    #[allow(dead_code)]
    pub fn set_unsigned_space_not_found(&self, operation: Option<&'static str>, status: u16) {
        self.world.lock().unwrap().unsigned_space_not_found =
            operation.map(|operation| (operation, status));
    }
    /// Refuse `account` a credential for `space` with the authority's signed denial binding
    /// `group` (the Space's MLS group, as mls-ds signs it); `None` admits the account again.
    #[allow(dead_code)]
    pub fn set_space_denied(&self, account: &str, space: &str, group: Option<&[u8]>) {
        let key = (account.to_owned(), space.to_owned());
        let mut world = self.world.lock().unwrap();
        match group {
            Some(group) => world.denied_spaces.insert(key, group.to_vec()),
            None => world.denied_spaces.remove(&key),
        };
    }

    #[allow(dead_code)]
    pub fn space_blob(&self, writer: &str, cid: &str) -> Option<Vec<u8>> {
        self.world
            .lock()
            .unwrap()
            .blobs
            .get(&(writer.to_owned(), cid.to_owned()))
            .cloned()
    }

    #[allow(dead_code)]
    pub fn overwrite_space_blob(&self, writer: &str, cid: &str, bytes: Vec<u8>) {
        self.world
            .lock()
            .unwrap()
            .blobs
            .insert((writer.to_owned(), cid.to_owned()), bytes);
    }

    #[allow(dead_code)]
    pub fn space_record_value(
        &self,
        space: &str,
        writer: &str,
        collection: &str,
        rkey: &str,
    ) -> Option<Value> {
        self.world
            .lock()
            .unwrap()
            .records
            .get(&(
                space.to_owned(),
                writer.to_owned(),
                collection.to_owned(),
                rkey.to_owned(),
            ))
            .map(|r| r.value.clone())
    }

    #[allow(dead_code)]
    pub fn space_get_record_count(&self, collection: &str) -> usize {
        self.world
            .lock()
            .unwrap()
            .get_record_counts
            .get(collection)
            .copied()
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    pub fn reset_space_get_record_counts(&self) {
        self.world.lock().unwrap().get_record_counts.clear();
    }

    #[allow(dead_code)]
    pub fn set_after_get_record_swap(
        &self,
        space: &str,
        writer: &str,
        collection: &str,
        rkey: &str,
        replacement: Value,
    ) {
        let swapped = record(&replacement).expect("valid replacement record");
        self.world.lock().unwrap().after_get_record_swap = Some((
            (
                space.to_owned(),
                writer.to_owned(),
                collection.to_owned(),
                rkey.to_owned(),
            ),
            swapped,
        ));
    }

    #[allow(dead_code)]
    pub fn set_repo_proof_fault(&self, fault: Option<(&str, &str, &'static str)>) {
        self.world.lock().unwrap().repo_proof_fault =
            fault.map(|(did, collection, kind)| (did.to_owned(), collection.to_owned(), kind));
    }

    #[allow(dead_code)]
    pub fn set_omit_atproto_key_for(&self, did: Option<&str>) {
        self.world.lock().unwrap().omit_atproto_key_for = did.map(str::to_owned);
    }

    #[allow(dead_code)]
    pub fn build_signed_car_response(
        &self,
        did: &str,
        collection: &str,
        rkey: &str,
        value: Option<&Value>,
    ) -> Result<PlatformHttpResponse, MLSError> {
        self.build_signed_car_response_in_repo(did, collection, rkey, value, &[])
    }

    /// Like [`Self::build_signed_car_response`], for a mock PDS that keeps its own record store.
    /// `repo_records` (`(collection, rkey, value)` of `did`'s repository) are committed beside the
    /// world's records, so every device-directory proof for one account names one commit, as a
    /// real PDS does while the repository is unchanged.
    pub fn build_signed_car_response_in_repo(
        &self,
        did: &str,
        collection: &str,
        rkey: &str,
        value: Option<&Value>,
        repo_records: &[(String, String, Value)],
    ) -> Result<PlatformHttpResponse, MLSError> {
        let fault = self
            .world
            .lock()
            .unwrap()
            .repo_proof_fault
            .as_ref()
            .filter(|(f_did, f_coll, _)| f_did == did && f_coll == collection)
            .map(|(_, _, kind)| *kind);
        if fault == Some("http_404") {
            return Ok(reply(404, json!({"error": "RecordNotFound"})));
        }
        if fault == Some("http_429") {
            return Ok(reply(429, json!({"error": "RateLimitExceeded"})));
        }
        if fault == Some("malformed_car") {
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: vec![PlatformHttpHeader {
                    name: "content-type".into(),
                    value: "application/vnd.ipld.car".into(),
                }],
                body: vec![0xff; 20],
            });
        }
        let signing_did = if fault == Some("wrong_signer") {
            "did:plc:wrongsigner0000000000000"
        } else {
            did
        };
        let signing_key = signing_key_for(signing_did);
        let mut entries = BTreeMap::new();
        if matches!(
            collection,
            "blue.catbird.chat.device" | "blue.catbird.chat.deviceRevocation"
        ) {
            let world = self.world.lock().unwrap();
            for (coll, rows) in [
                ("blue.catbird.chat.device", &world.chat_devices),
                (
                    "blue.catbird.chat.deviceRevocation",
                    &world.chat_device_revocations,
                ),
            ] {
                for ((owner, id), rec) in rows {
                    if owner == did {
                        entries.insert(format!("{coll}/{id}"), rec.dagcbor.clone());
                    }
                }
            }
            drop(world);
            for (coll, id, val) in repo_records {
                if matches!(
                    coll.as_str(),
                    "blue.catbird.chat.device" | "blue.catbird.chat.deviceRevocation"
                ) {
                    entries.insert(format!("{coll}/{id}"), record(val)?.dagcbor);
                }
            }
        }
        let path = format!("{collection}/{rkey}");
        if fault == Some("exclusion") {
            entries.remove(&path);
        } else if let Some(val) = value {
            let mut effective = val.clone();
            if fault == Some("tampered_value") {
                if let Some(obj) = effective.as_object_mut() {
                    obj.insert("createdAt".into(), json!("1999-01-01T00:00:00.000Z"));
                }
            }
            entries.insert(path, record(&effective)?.dagcbor);
        } else {
            return Ok(reply(404, json!({"error": "RecordNotFound"})));
        }
        let entries: Vec<_> = entries.into_iter().collect();
        let commit_rev = if fault == Some("rev_rollback") {
            "3la2zzzzzzzzz"
        } else {
            "3lb2zzzzzzzzz"
        };
        let (_, car_bytes) = catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1(
            did,
            commit_rev,
            &entries,
            &signing_key,
        )
        .map_err(failure)?;
        Ok(PlatformHttpResponse {
            status: 200,
            headers: vec![PlatformHttpHeader {
                name: "content-type".into(),
                value: "application/vnd.ipld.car".into(),
            }],
            body: car_bytes,
        })
    }

    /// A signed repository proof that holds no record (a proven absence).
    fn build_signed_exclusion_response(&self, did: &str) -> Result<PlatformHttpResponse, MLSError> {
        let signing_key = signing_key_for(did);
        let (_, car_bytes) = catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1(
            did,
            "3lb2zzzzzzzzz",
            &[],
            &signing_key,
        )
        .map_err(failure)?;
        Ok(PlatformHttpResponse {
            status: 200,
            headers: vec![PlatformHttpHeader {
                name: "content-type".into(),
                value: "application/vnd.ipld.car".into(),
            }],
            body: car_bytes,
        })
    }

    #[allow(dead_code)]
    pub fn mailbox_keys_record(&self, did: &str, rkey: &str) -> Option<(Value, String)> {
        self.world
            .lock()
            .unwrap()
            .mailbox_keys
            .get(&(did.to_owned(), rkey.to_owned()))
            .map(|record| (record.value.clone(), record.cid.clone()))
    }

    /// The rkeys of every public `mailboxKeys` record stored in the repository of `did`.
    #[allow(dead_code)]
    pub fn mailbox_keys_rkeys(&self, did: &str) -> Vec<String> {
        self.world
            .lock()
            .unwrap()
            .mailbox_keys
            .keys()
            .filter(|(owner, _)| owner == did)
            .map(|(_, rkey)| rkey.clone())
            .collect()
    }

    #[allow(dead_code)]
    pub fn did_document(&self, did: &str, pds_endpoint: &str) -> Result<Value, MLSError> {
        let mut doc = json!({
            "id": did,
            "service": [{
                "id": format!("{did}#atproto_pds"),
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds_endpoint,
            }],
        });
        let fake_url = format!(
            "{}/xrpc/com.atproto.identity.resolveDid",
            pds_endpoint.trim_end_matches('/')
        );
        self.augment_document(did, &mut doc, &fake_url)?;
        Ok(doc)
    }

    #[allow(dead_code)]
    pub fn execute(
        &self,
        request: &PlatformHttpRequest,
        raw: impl FnOnce(&PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError>,
    ) -> Result<PlatformHttpResponse, MLSError> {
        self.execute_for(&self.account, request, raw)
    }

    /// A shared mock server must call this with its per-client OAuth session DID.
    pub fn execute_for(
        &self,
        account: &str,
        request: &PlatformHttpRequest,
        raw: impl FnOnce(&PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError>,
    ) -> Result<PlatformHttpResponse, MLSError> {
        if let Some(did) = request.url.strip_prefix("https://plc.directory/") {
            if self.world.lock().unwrap().directory_outage {
                return Ok(reply(503, json!({"error": "DirectoryUnavailable"})));
            }
            let original = raw(request)?;
            if original.status == 404 {
                return Ok(original);
            }
            let mut root = if original.status == 200 {
                parse(&original.body).unwrap_or_else(|_| json!({"id": did}))
            } else {
                json!({"id": did})
            };
            let document = if root.get("didDoc").is_some() {
                &mut root["didDoc"]
            } else {
                &mut root
            };
            if document["id"].as_str() != Some(did) {
                document["id"] = json!(did);
            }
            self.augment_document(
                did,
                document,
                "https://pds.catbird.test/xrpc/com.atproto.identity.resolveDid",
            )?;
            return Ok(reply(200, document.clone()));
        }
        if let Some(host) = request
            .url
            .strip_prefix("https://")
            .and_then(|s| s.strip_suffix("/.well-known/did.json"))
            .filter(|s| !s.contains('/'))
        {
            let original = raw(request)?;
            if original.status != 200 {
                return Ok(original);
            }
            let mut doc = parse(&original.body)?;
            let did = format!("did:web:{host}");
            if doc["id"].as_str() == Some(&did) {
                self.augment_document(
                    &did,
                    &mut doc,
                    "https://pds.catbird.test/xrpc/com.atproto.identity.resolveDid",
                )?;
                return Ok(reply(200, doc));
            }
            return Ok(original);
        }
        let Some((_, target)) = request.url.split_once("/xrpc/") else {
            return raw(request);
        };
        let (nsid, query) = target.split_once('?').unwrap_or((target, ""));
        // Only the routes this host serves are parsed strictly; pass-through XRPC
        // keeps repeated array keys (`supportedProtocolVersions=1&...=2`).
        if nsid == "com.atproto.sync.getBlocks" {
            return Ok(reply(501, json!({"error":"MethodNotImplemented"})));
        }
        let served = nsid == "com.atproto.identity.resolveDid"
            || matches!(
                nsid,
                "com.atproto.sync.getRecord"
                    | "com.atproto.sync.getLatestCommit"
                    | "com.atproto.sync.getRepo"
            )
            || nsid.starts_with("com.atproto.repo.")
            || nsid.starts_with("com.atproto.space.")
            || matches!(
                nsid,
                "blue.catbird.chat.relaySpaceCredential" | "blue.catbird.chat.relaySpaceRead"
            );
        if !served {
            return raw(request);
        }
        let params = query_params(query)?;
        if matches!(
            nsid,
            "com.atproto.sync.getLatestCommit" | "com.atproto.sync.getRepo"
        ) {
            let did = required(&params, "did")?;
            let base = request.url.split("/xrpc/").next().unwrap_or_default();
            let list = raw(&PlatformHttpRequest {
                method: "GET".into(),
                url: format!("{base}/xrpc/com.atproto.repo.listRecords?repo={did}&collection=blue.catbird.chat.deviceRevocation&limit=100"),
                headers: Vec::new(), body: None,
            })?;
            if list.status != 200 {
                return Ok(list);
            }
            let world = self.world.lock().unwrap();
            let mut entries = Vec::new();
            for ((repo, rkey), record) in &world.chat_device_revocations {
                if repo == did {
                    entries.push((
                        format!("blue.catbird.chat.deviceRevocation/{rkey}"),
                        record.dagcbor.clone(),
                    ));
                }
            }
            let signing_key = signing_key_for(did);
            let rev = "3lb2zzzzzzzzz";
            let (root, car) = catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1(
                did,
                rev,
                &entries,
                &signing_key,
            )
            .map_err(failure)?;
            return if nsid == "com.atproto.sync.getLatestCommit" {
                Ok(reply(200, json!({"cid": root.to_string(), "rev": rev})))
            } else {
                Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: car,
                })
            };
        }
        if nsid == "com.atproto.sync.getRecord" {
            let did = required(&params, "did")?;
            let collection = required(&params, "collection")?;
            let rkey = required(&params, "rkey")?;
            if matches!(
                collection,
                "blue.catbird.chat.declaration"
                    | "blue.catbird.chat.device"
                    | "blue.catbird.chat.deviceRevocation"
            ) {
                let stored = {
                    let world = self.world.lock().unwrap();
                    if collection == "blue.catbird.chat.device" {
                        world
                            .chat_devices
                            .get(&(did.to_owned(), rkey.to_owned()))
                            .map(|r| r.value.clone())
                    } else if collection == "blue.catbird.chat.deviceRevocation" {
                        world
                            .chat_device_revocations
                            .get(&(did.to_owned(), rkey.to_owned()))
                            .map(|r| r.value.clone())
                    } else {
                        None
                    }
                };
                if let Some(value) = stored {
                    return self.build_signed_car_response(did, collection, rkey, Some(&value));
                }
                // Fall back to the underlying mock PDS store when a test pre-seeded `pds_records` directly.
                let base = request.url.split("/xrpc/").next().unwrap_or_default();
                let read = raw(&PlatformHttpRequest {
                    method: "GET".into(),
                    url: format!(
                        "{base}/xrpc/com.atproto.repo.getRecord?repo={did}&collection={collection}&rkey={rkey}"
                    ),
                    headers: Vec::new(),
                    body: None,
                })?;
                let fallback = if read.status == 200 {
                    parse(&read.body)?.get("value").cloned()
                } else {
                    None
                };
                return match fallback {
                    Some(value) => {
                        self.build_signed_car_response(did, collection, rkey, Some(&value))
                    }
                    // A missing declaration is proven absent; device/revocation returns 404.
                    None if collection == "blue.catbird.chat.declaration" => {
                        self.build_signed_exclusion_response(did)
                    }
                    None => Ok(reply(404, json!({"error": "RecordNotFound"}))),
                };
            }
            let stored = {
                let world = self.world.lock().unwrap();
                if collection == labyrinth::records::nsid::MAILBOX_KEYS {
                    world
                        .mailbox_keys
                        .get(&(did.to_owned(), rkey.to_owned()))
                        .map(|r| r.value.clone())
                } else {
                    None
                }
            };
            return self.build_signed_car_response(did, collection, rkey, stored.as_ref());
        }
        if nsid == "com.atproto.identity.resolveDid" {
            if self.world.lock().unwrap().directory_outage {
                return Ok(reply(503, json!({"error": "DirectoryUnavailable"})));
            }
            let did = required(&params, "did")?;
            let original = raw(request)?;
            let mut root = if original.status == 200 {
                parse(&original.body)?
            } else {
                json!({"id": did})
            };
            let document = if root.get("didDoc").is_some() {
                &mut root["didDoc"]
            } else {
                &mut root
            };
            if document["id"].as_str() != Some(did) {
                return Err(failure("DID document identity mismatch"));
            }
            self.augment_document(did, document, &request.url)?;
            return Ok(reply(200, root));
        }
        let mailbox_collection = labyrinth::records::nsid::MAILBOX_KEYS;
        if nsid.starts_with("com.atproto.repo.") && nsid != "com.atproto.repo.uploadBlob" {
            let body = request.body.as_deref().map(parse).transpose()?;
            let collection = body
                .as_ref()
                .and_then(|v| v["collection"].as_str())
                .or_else(|| params.get("collection").map(String::as_str));
            if matches!(
                collection,
                Some("blue.catbird.chat.device" | "blue.catbird.chat.deviceRevocation")
            ) {
                let is_revocation = collection == Some("blue.catbird.chat.deviceRevocation");
                let mut resp = raw(request)?;
                if (200..300).contains(&resp.status) {
                    match nsid {
                        "com.atproto.repo.createRecord" | "com.atproto.repo.putRecord" => {
                            if let Some(b) = body.as_ref() {
                                if let (Some(repo), Some(rkey), Some(val)) =
                                    (b["repo"].as_str(), b["rkey"].as_str(), b.get("record"))
                                {
                                    if let Ok(rec) = record(val) {
                                        let mut world = self.world.lock().unwrap();
                                        let map = if is_revocation {
                                            &mut world.chat_device_revocations
                                        } else {
                                            &mut world.chat_devices
                                        };
                                        map.insert((repo.to_owned(), rkey.to_owned()), rec);
                                    }
                                }
                            }
                        }
                        "com.atproto.repo.deleteRecord" => {
                            if let Some(b) = body.as_ref() {
                                if let (Some(repo), Some(rkey)) =
                                    (b["repo"].as_str(), b["rkey"].as_str())
                                {
                                    let mut world = self.world.lock().unwrap();
                                    let map = if is_revocation {
                                        &mut world.chat_device_revocations
                                    } else {
                                        &mut world.chat_devices
                                    };
                                    map.remove(&(repo.to_owned(), rkey.to_owned()));
                                }
                            }
                        }
                        "com.atproto.repo.getRecord" => {
                            if let Ok(mut parsed) = parse(&resp.body) {
                                if let Some(val) = parsed.get("value").cloned() {
                                    if let Ok(rec) = record(&val) {
                                        parsed["cid"] = json!(rec.cid);
                                        resp.body = serde_json::to_vec(&parsed).map_err(failure)?;
                                    }
                                }
                            }
                        }
                        "com.atproto.repo.listRecords" => {
                            if let Ok(mut parsed) = parse(&resp.body) {
                                let repo = params.get("repo").cloned().unwrap_or_default();
                                if let Some(arr) =
                                    parsed.get_mut("records").and_then(Value::as_array_mut)
                                {
                                    let mut world = self.world.lock().unwrap();
                                    let map = if is_revocation {
                                        &mut world.chat_device_revocations
                                    } else {
                                        &mut world.chat_devices
                                    };
                                    for entry in arr.iter_mut() {
                                        let rkey_opt = entry["uri"]
                                            .as_str()
                                            .and_then(|u| u.rsplit('/').next())
                                            .map(str::to_owned);
                                        if let (Some(rkey), Some(val)) =
                                            (rkey_opt, entry.get("value").cloned())
                                        {
                                            if let Ok(rec) = record(&val) {
                                                entry["cid"] = json!(rec.cid);
                                                map.insert((repo.clone(), rkey), rec);
                                            }
                                        }
                                    }
                                }
                                resp.body = serde_json::to_vec(&parsed).map_err(failure)?;
                            }
                        }
                        _ => {}
                    }
                }
                return Ok(resp);
            }
            if collection != Some(mailbox_collection) {
                return raw(request);
            }
            return self.mailbox_keys(account, nsid, &params, body.as_ref());
        }
        if !(nsid.starts_with("com.atproto.space.")
            || nsid == "com.atproto.repo.uploadBlob"
            || matches!(
                nsid,
                "blue.catbird.chat.relaySpaceCredential" | "blue.catbird.chat.relaySpaceRead"
            ))
        {
            return raw(request);
        }
        let now = ((self.now_ms)().max(0) as u64) / 1000;
        match nsid {
            "com.atproto.space.getDelegationToken" => {
                let space = SpaceRef::parse(required(&params, "space")?).map_err(failure)?;
                let sequence = self.world.lock().unwrap().next();
                let jti = format!("delegation-{sequence}");
                let token = mint_delegation_token(
                    &signing_key_for(account),
                    &Did::parse(account).map_err(failure)?,
                    space.space_did(),
                    &space,
                    now as i64,
                    (now + 60) as i64,
                    Some(&jti),
                    Some("#atproto"),
                )
                .map_err(failure)?;
                Ok(reply(200, json!({"token": token})))
            }
            "com.atproto.space.authorizeSpaceSync" | "blue.catbird.chat.relaySpaceCredential" => {
                let body = parse(
                    request
                        .body
                        .as_deref()
                        .ok_or_else(|| failure("credential body missing"))?,
                )?;
                let space = SpaceRef::parse(text(&body, "space")?).map_err(failure)?;
                let relayed = nsid.starts_with("blue.");
                if relayed && text(&body, "authorityDid")? != space.space_did().as_str() {
                    return Err(failure("relay authority mismatch"));
                }
                let kid = text(&body, if relayed { "cnfKey" } else { "credentialKey" })?;
                decode_p256_did_key(kid).map_err(failure)?;
                let delegation = complete(verify_delegation_token(
                    text(&body, "delegationToken")?,
                    space.space_did().as_str(),
                    now as i64,
                    &Keys,
                ))
                .map_err(failure)?;
                let delegation_space = SpaceRef::parse(&delegation.sub).map_err(failure)?;
                if delegation.iss != account
                    || delegation_space.as_str() != space.as_str()
                    || delegation.exp <= now as i64
                {
                    return Err(failure("delegation account/Space/expiry mismatch"));
                }
                let mut world = self.world.lock().unwrap();
                if let Some(group) = world
                    .denied_spaces
                    .get(&(account.to_owned(), space.as_str().to_owned()))
                {
                    let denial = signed_denial(&space, account, kid, group, now);
                    return Ok(reply(
                        403,
                        json!({"error": "NotAuthorized", "message": "not a Space member", "denial": denial}),
                    ));
                }
                let del_jti = delegation.jti.as_str();
                if !world
                    .spent_delegations
                    .insert(format!("{}:{}", delegation.iss, del_jti))
                {
                    return Err(failure("delegation replay"));
                }
                let cred_exp = now + 600;
                let cred_jti = format!("credential-{}", world.next());
                let credential = mint_credential_token(
                    &signing_key_for(space.space_did().as_str()),
                    space.space_did(),
                    &space,
                    kid,
                    now as i64,
                    cred_exp as i64,
                    Some(&cred_jti),
                    Some("#atproto"),
                )
                .map_err(failure)?;
                let expires = chrono::DateTime::from_timestamp(cred_exp as i64, 0)
                    .unwrap()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                Ok(reply(
                    200,
                    json!({"credential": credential, "expiresAt": expires}),
                ))
            }
            "blue.catbird.chat.relaySpaceRead" => {
                let body = parse(
                    request
                        .body
                        .as_deref()
                        .ok_or_else(|| failure("read relay body missing"))?,
                )?;
                let nsid = text(&body, "nsid")?;
                let params = query_params(body["query"].as_str().unwrap_or(""))?;
                let audience = text(&body, "spaceAudience")?;
                if text(&body, "targetDid")? != audience {
                    return Err(failure("relay target/audience mismatch"));
                }
                let headers = SpaceRequestHeaders {
                    authorization: format!(
                        "Atproto-Space-Credential {}",
                        text(&body, "credential")?
                    ),
                    atproto_space_audience: audience.into(),
                    signature_input: text(&body, "signatureInput")?.into(),
                    signature: text(&body, "signature")?.into(),
                };
                self.read(
                    account,
                    nsid,
                    &params,
                    &headers,
                    body["acceptSignature"].as_str(),
                    now,
                )
            }
            "com.atproto.space.applyWrites" => self.apply(
                account,
                &parse(
                    request
                        .body
                        .as_deref()
                        .ok_or_else(|| failure("applyWrites body missing"))?,
                )?,
            ),
            "com.atproto.space.createSpace" => {
                let body = parse(
                    request
                        .body
                        .as_deref()
                        .ok_or_else(|| failure("createSpace body missing"))?,
                )?;
                let (Some(space_type), Some(skey), Some(_policy)) = (
                    body["spaceType"].as_str(),
                    body["skey"].as_str(),
                    body["policy"]["$type"].as_str(),
                ) else {
                    return Ok(reply(400, json!({"error": "InvalidRequest"})));
                };
                let space = format!("at:space/{account}/{space_type}/{skey}");
                if !self
                    .world
                    .lock()
                    .unwrap()
                    .created_spaces
                    .insert(space.clone())
                {
                    return Ok(reply(400, json!({"error": "SpaceAlreadyExists"})));
                }
                Ok(reply(200, json!({"space": space})))
            }
            "com.atproto.space.deleteSpace" => {
                let body = parse(
                    request
                        .body
                        .as_deref()
                        .ok_or_else(|| failure("deleteSpace body missing"))?,
                )?;
                let Some(raw_space) = body["space"].as_str() else {
                    return Ok(reply(400, json!({"error": "InvalidRequest"})));
                };
                let space = SpaceRef::parse(raw_space).map_err(failure)?;
                let mut world = self.world.lock().unwrap();
                let had_created = world.created_spaces.remove(space.as_str());
                let had_records = world.records.keys().any(|(s, _, _, _)| s == space.as_str());
                if !had_created && !had_records {
                    return Ok(reply(404, json!({"error": "SpaceNotFound"})));
                }
                world.records.retain(|(s, _, _, _), _| s != space.as_str());
                world.ops.retain(|(s, _), _| s != space.as_str());
                world.repo_revisions.retain(|(s, _), _| s != space.as_str());
                Ok(reply(200, json!({})))
            }
            "com.atproto.space.deleteRecord" => {
                let body = parse(
                    request
                        .body
                        .as_deref()
                        .ok_or_else(|| failure("deleteRecord body missing"))?,
                )?;
                let converted = json!({"space": body["space"], "repo": body["repo"], "writes": [{
                    "$type": "com.atproto.space.applyWrites#delete", "collection": body["collection"], "rkey": body["rkey"],
                }]});
                self.apply(account, &converted)
            }
            "com.atproto.repo.uploadBlob" => {
                let bytes = request
                    .body
                    .as_deref()
                    .ok_or_else(|| failure("blob bytes missing"))?;
                let mut cid = vec![1, 0x55, 0x12, 0x20];
                cid.extend_from_slice(&Sha256::digest(bytes));
                let cid = multibase::encode(multibase::Base::Base32Lower, cid);
                self.world
                    .lock()
                    .unwrap()
                    .blobs
                    .insert((account.into(), cid.clone()), bytes.to_vec());
                Ok(reply(
                    200,
                    json!({"blob": {"$type": "blob", "ref": {"$link": cid}, "mimeType": "application/octet-stream", "size": bytes.len()}}),
                ))
            }
            "com.atproto.space.listSpaces" => {
                // A session's grants name concrete space types, so a PDS refuses a listing
                // that names neither a type nor an authority (Swan 401, the reference 403).
                let space_type = params.get("spaceType");
                let space_did = params.get("spaceDid");
                if space_type.is_none() && space_did.is_none() {
                    return Ok(reply(401, json!({"error": "Unauthorized"})));
                }
                let world = self.world.lock().unwrap();
                let spaces: BTreeSet<_> = world
                    .records
                    .keys()
                    .filter(|(_, repo, _, _)| repo == account)
                    .map(|(space, _, _, _)| space)
                    .filter(|space| {
                        space_type.is_none_or(|t| space.split('/').nth(2) == Some(t.as_str()))
                            && space_did.is_none_or(|d| space.split('/').nth(1) == Some(d.as_str()))
                    })
                    .collect();
                Ok(reply(
                    200,
                    json!({"spaces": spaces.into_iter().map(|uri| json!({"uri": uri})).collect::<Vec<_>>()}),
                ))
            }
            "com.atproto.space.getSpace" if !params.contains_key("space") => Ok(reply(
                400,
                json!({"error": "InvalidRequest", "message": "space required"}),
            )),
            _ if request.method == "GET" => {
                let headers = SpaceRequestHeaders {
                    authorization: request_header(request, "authorization")?.into(),
                    atproto_space_audience: request_header(request, "atproto-space-audience")?
                        .into(),
                    signature_input: request_header(request, "signature-input")?.into(),
                    signature: request_header(request, "signature")?.into(),
                };
                let accept_sig = optional_header(request, ACCEPT_SIGNATURE_HEADER)?;
                self.read(account, nsid, &params, &headers, accept_sig, now)
            }
            _ => Err(failure(format!(
                "unsupported native Space fixture endpoint: {nsid}"
            ))),
        }
    }

    fn augment_document(
        &self,
        did: &str,
        document: &mut Value,
        request_url: &str,
    ) -> Result<(), MLSError> {
        let methods = document
            .as_object_mut()
            .ok_or_else(|| failure("DID document not object"))?
            .entry("verificationMethod")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| failure("DID methods not array"))?;
        let omit_atproto = self.world.lock().unwrap().omit_atproto_key_for.as_deref() == Some(did);
        for (fragment, purpose) in [
            ("atproto", b"sign".as_slice()),
            ("atproto_kem", b"kem".as_slice()),
        ] {
            let id = format!("{did}#{fragment}");
            use p256::elliptic_curve::sec1::ToSec1Point as _;
            let public = encode_p256_did_key(
                key(did, purpose)
                    .public_key()
                    .to_sec1_point(true)
                    .as_bytes(),
            )
            .map_err(failure)?;
            // Other fragments, including immutable receipt-key documents, stay intact.
            methods.retain(|method| {
                method["id"].as_str() != Some(&id)
                    && method["id"].as_str() != Some(&format!("#{fragment}"))
            });
            if !(omit_atproto && fragment == "atproto") {
                methods.push(json!({"id": id, "controller": did, "type": "Multikey", "publicKeyMultibase": public.strip_prefix("did:key:").unwrap()}));
            }
        }
        let base = request_url.split_once("/xrpc/").unwrap().0;
        let services = document
            .as_object_mut()
            .unwrap()
            .entry("service")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| failure("DID services not array"))?;
        if !services.iter().any(|service| {
            service["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#atproto_pds"))
        }) {
            services.push(json!({"id": format!("{did}#atproto_pds"), "type": "AtprotoPersonalDataServer", "serviceEndpoint": base}));
        }
        Ok(())
    }

    fn mailbox_keys(
        &self,
        account: &str,
        nsid: &str,
        params: &BTreeMap<String, String>,
        body: Option<&Value>,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let repo = body
            .and_then(|v| v["repo"].as_str())
            .or_else(|| params.get("repo").map(String::as_str))
            .ok_or_else(|| failure("mailbox repo missing"))?;
        let rkey = body
            .and_then(|v| v["rkey"].as_str())
            .or_else(|| params.get("rkey").map(String::as_str));
        let mut world = self.world.lock().unwrap();
        match nsid {
            // Epoch snapshots are immutable: created once, never overwritten.
            "com.atproto.repo.createRecord" => {
                if account != repo {
                    return Ok(reply(403, json!({"error": "NotAuthorized"})));
                }
                let body = body.unwrap();
                let rkey = rkey.ok_or_else(|| failure("mailbox rkey missing"))?;
                if world.mailbox_keys.contains_key(&(repo.into(), rkey.into())) {
                    return Ok(reply(
                        400,
                        json!({"error": "InvalidRequest", "message": "Record already exists"}),
                    ));
                }
                let record = record(
                    body.get("record")
                        .ok_or_else(|| failure("mailbox record missing"))?,
                )?;
                let cid = record.cid.clone();
                world
                    .mailbox_keys
                    .insert((repo.into(), rkey.into()), record);
                Ok(reply(
                    200,
                    json!({"uri": format!("at://{repo}/{}/{rkey}", labyrinth::records::nsid::MAILBOX_KEYS), "cid": cid}),
                ))
            }
            "com.atproto.repo.putRecord" => {
                if account != repo {
                    return Ok(reply(403, json!({"error": "NotAuthorized"})));
                }
                let body = body.unwrap();
                let rkey = rkey.ok_or_else(|| failure("mailbox rkey missing"))?;
                // The production gateway's `Y-6` / `B4` rule: only the `self` pointer may be
                // overwritten; an epoch snapshot must be made with `createRecord`.
                if rkey != "self" {
                    return Ok(reply(
                        403,
                        json!({"error": "Forbidden", "message": "Overwriting immutable blue.catbird.partridge.mailboxKeys epoch snapshots is forbidden"}),
                    ));
                }
                let current = world.mailbox_keys.get(&(repo.into(), rkey.into()));
                if body
                    .get("swapRecord")
                    .is_some_and(|swap| swap.as_str() != current.map(|record| record.cid.as_str()))
                {
                    return Ok(reply(400, json!({"error": "InvalidSwap"})));
                }
                let record = record(
                    body.get("record")
                        .ok_or_else(|| failure("mailbox record missing"))?,
                )?;
                let cid = record.cid.clone();
                world
                    .mailbox_keys
                    .insert((repo.into(), rkey.into()), record);
                Ok(reply(
                    200,
                    json!({"uri": format!("at://{repo}/{}/{rkey}", labyrinth::records::nsid::MAILBOX_KEYS), "cid": cid}),
                ))
            }
            "com.atproto.repo.getRecord" => {
                let rkey = rkey.ok_or_else(|| failure("mailbox rkey missing"))?;
                match world.mailbox_keys.get(&(repo.into(), rkey.into())) {
                    Some(record) => Ok(reply(
                        200,
                        json!({"uri": format!("at://{repo}/{}/{rkey}", labyrinth::records::nsid::MAILBOX_KEYS), "cid": record.cid, "value": record.value}),
                    )),
                    None => Ok(reply(404, json!({"error": "RecordNotFound"}))),
                }
            }
            "com.atproto.repo.listRecords" => {
                let cursor = params.get("cursor");
                let limit = limit(params, 100)?;
                let mut records: Vec<_> = world.mailbox_keys.iter().filter(|((owner, key), _)| owner == repo && cursor.is_none_or(|cursor| key > cursor)).map(|((_, key), record)| json!({
                    "uri": format!("at://{repo}/{}/{key}", labyrinth::records::nsid::MAILBOX_KEYS), "cid": record.cid, "value": record.value,
                })).collect();
                let more = records.len() > limit;
                records.truncate(limit);
                let next = more.then(|| {
                    records.last().unwrap()["uri"]
                        .as_str()
                        .unwrap()
                        .rsplit('/')
                        .next()
                        .unwrap()
                        .to_owned()
                });
                Ok(reply(200, json!({"records": records, "cursor": next})))
            }
            "com.atproto.repo.deleteRecord" => {
                if account != repo {
                    return Ok(reply(403, json!({"error": "NotAuthorized"})));
                }
                rkey.ok_or_else(|| failure("mailbox rkey missing"))?;
                // Model a PDS that refuses `deleteRecord` on this collection for every rkey,
                // the `self` pointer included (for example a session whose OAuth grant does not
                // cover deletes), so account deletion must continue past unretractable keys.
                Ok(reply(
                    403,
                    json!({"error": "Forbidden", "message": "Deleting blue.catbird.partridge.mailboxKeys records is forbidden"}),
                ))
            }
            _ => Err(failure(format!("unsupported mailbox endpoint: {nsid}"))),
        }
    }

    fn apply(&self, account: &str, body: &Value) -> Result<PlatformHttpResponse, MLSError> {
        let hook = self.before_apply.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(account, body);
        }
        self.apply_log
            .lock()
            .unwrap()
            .push((account.to_owned(), body.clone()));
        self.apply_without_hook(account, body)
    }

    fn apply_without_hook(
        &self,
        account: &str,
        body: &Value,
    ) -> Result<PlatformHttpResponse, MLSError> {
        if self.world.lock().unwrap().write_outage {
            return Ok(reply(503, json!({"error": "ServiceUnavailable"})));
        }
        let space = SpaceRef::parse(text(body, "space")?).map_err(failure)?;
        let unsigned_space_not_found = self.world.lock().unwrap().unsigned_space_not_found;
        if space.space_type().as_str() == "blue.catbird.partridge.conversation" {
            if let Some((_, status)) = unsigned_space_not_found
                .filter(|(operation, _)| *operation == "com.atproto.space.applyWrites")
            {
                return Ok(reply(status, json!({"error": "SpaceNotFound"})));
            }
        }
        let repo = text(body, "repo")?;
        if repo != account {
            return Ok(reply(403, json!({"error": "NotAuthorized"})));
        }
        let writes = body["writes"]
            .as_array()
            .ok_or_else(|| failure("writes missing"))?;
        let mut world = self.world.lock().unwrap();
        let mut records = world.records.clone();
        let rev = tid(world.next());
        let mut results = Vec::with_capacity(writes.len());
        let mut ops = Vec::with_capacity(writes.len());
        for (index, write) in writes.iter().enumerate() {
            let collection = text(write, "collection")?;
            let rkey = write["rkey"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| tid(world.sequence + index as u64 + 1));
            let uri = space_record_uri(&space, repo, collection, &rkey)?;
            let key = (
                space.as_str().to_owned(),
                repo.into(),
                collection.into(),
                rkey.clone(),
            );
            let current = records.get(&key);
            let previous = current.map(|record| record.cid.clone());
            if write
                .get("swapRecord")
                .is_some_and(|swap| swap.as_str() != current.map(|record| record.cid.as_str()))
            {
                return Ok(reply(400, json!({"error": "InvalidSwap"})));
            }
            let action = text(write, "$type")?.rsplit('#').next().unwrap();
            let cid = match action {
                "create" if current.is_some() => {
                    return Ok(reply(400, json!({"error": "RecordAlreadyExists"})))
                }
                "update" | "delete" if current.is_none() => {
                    return Ok(reply(400, json!({"error": "RecordNotFound"})))
                }
                "create" | "update" => {
                    let record = record(
                        write
                            .get("value")
                            .ok_or_else(|| failure("write value missing"))?,
                    )?;
                    let cid = record.cid.clone();
                    records.insert(key, record);
                    Some(cid)
                }
                "delete" => {
                    records.remove(&key);
                    None
                }
                _ => return Err(failure("unsupported Space write action")),
            };
            let mut result =
                json!({"$type": format!("com.atproto.space.applyWrites#{action}Result")});
            if let Some(cid) = &cid {
                result["uri"] = uri.into();
                result["cid"] = cid.clone().into();
            }
            results.push(result);
            ops.push(json!({"collection": collection, "rkey": rkey, "rev": rev, "cid": cid, "prev": previous}));
        }
        world.records = records;
        world.committed_space_writes += writes.len();
        world
            .repo_revisions
            .insert((space.as_str().to_owned(), repo.into()), rev);
        world
            .ops
            .entry((space.as_str().to_owned(), repo.into()))
            .or_default()
            .extend(ops);
        Ok(reply(200, json!({"results": results})))
    }

    fn read(
        &self,
        account: &str,
        nsid: &str,
        params: &BTreeMap<String, String>,
        headers: &SpaceRequestHeaders,
        accept_signature: Option<&str>,
        now: u64,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let space = SpaceRef::parse(required(params, "space")?).map_err(failure)?;
        let authority_read = matches!(
            nsid,
            "com.atproto.space.getSpace" | "com.atproto.space.listWriters"
        );
        let writer = if authority_read {
            space.space_did().as_str()
        } else {
            required(params, "repo")?
        };
        if headers.atproto_space_audience != writer {
            return Err(failure("Space audience mismatch"));
        }
        let header_map = headers_to_map(headers)?;
        let verified = complete(verify_credential_request(
            &header_map,
            writer,
            now as i64,
            &Keys,
        ))
        .map_err(failure)?;
        let claims = verified.claims;
        let claims_space = SpaceRef::parse(&claims.sub).map_err(failure)?;
        if claims.iss != space.space_did().as_str()
            || claims_space.as_str() != space.as_str()
            || claims.exp <= now as i64
        {
            return Err(failure("Space credential binding mismatch"));
        }
        if space.space_type().as_str() == "blue.catbird.partridge.mailbox"
            && (space.space_did().as_str() != account
                || writer != account
                || space.skey().as_str() != "self")
        {
            return Ok(reply(403, json!({"error": "NotAuthorized"})));
        }
        let unsigned_space_not_found = self.world.lock().unwrap().unsigned_space_not_found;
        if space.space_type().as_str() == "blue.catbird.partridge.conversation" {
            if let Some((_, status)) =
                unsigned_space_not_found.filter(|(operation, _)| *operation == nsid)
            {
                return Ok(reply(status, json!({"error": "SpaceNotFound"})));
            }
        }
        let mut world = self.world.lock().unwrap();
        let entries: Vec<_> = world
            .records
            .iter()
            .filter(|((s, repo, _, _), _)| s == space.as_str() && repo == writer)
            .collect();
        let rev = world
            .repo_revisions
            .get(&(space.as_str().to_owned(), writer.into()))
            .cloned()
            .unwrap_or_else(|| tid(0));
        let commit = commitment(&entries)?;
        let commit_json = json!({"space": space.as_str(), "repo": writer, "ver": 1, "rev": rev, "data": {"$bytes": STANDARD.encode(commit)}});
        match nsid {
            "com.atproto.space.getRecord" => {
                let collection = required(params, "collection")?;
                let rkey = required(params, "rkey")?;
                *world
                    .get_record_counts
                    .entry(collection.to_owned())
                    .or_insert(0) += 1;
                let key = (
                    space.as_str().to_owned(),
                    writer.into(),
                    collection.into(),
                    rkey.into(),
                );
                let Some(record) = world.records.get(&key).cloned() else {
                    return Ok(reply(404, json!({"error": "RecordNotFound"})));
                };
                if world
                    .after_get_record_swap
                    .as_ref()
                    .is_some_and(|(swap_key, _)| swap_key == &key)
                {
                    if let Some((swap_key, replacement)) = world.after_get_record_swap.take() {
                        world.records.insert(swap_key, replacement);
                    }
                }
                let uri = space_record_uri(&space, writer, collection, rkey)?;
                let (mac_req, secret) =
                    shared_secret(writer, accept_signature, MacProfile::Record)?;
                let mac_headers = mac_req
                    .sign_record(
                        &secret,
                        &AtUri::parse(&uri).map_err(failure)?,
                        &PetrelCid::parse(&record.cid).map_err(failure)?,
                    )
                    .map_err(failure)?;
                Ok(with_mac(
                    reply(
                        200,
                        json!({"uri": uri, "cid": record.cid, "value": record.value}),
                    ),
                    "atproto-space-record",
                    mac_headers,
                ))
            }
            "com.atproto.space.listRecords" => {
                let collection = params.get("collection");
                let reverse = params.get("reverse").map(String::as_str) == Some("true");
                let mut matching: Vec<_> = entries
                    .into_iter()
                    .filter(|((_, _, c, rkey), _)| {
                        let path = format!("{c}/{rkey}");
                        collection.is_none_or(|wanted| c == wanted)
                            && params.get("cursor").is_none_or(|cursor| {
                                if reverse {
                                    &path < cursor
                                } else {
                                    &path > cursor
                                }
                            })
                    })
                    .collect();
                if reverse {
                    matching.reverse();
                }
                let limit = limit(params, 50)?;
                let more = matching.len() > limit;
                matching.truncate(limit);
                let cursor = more.then(|| {
                    let ((_, _, c, rkey), _) = matching.last().unwrap();
                    format!("{c}/{rkey}")
                });
                let records: Vec<_> = matching
                    .into_iter()
                    .map(|((_, _, collection, rkey), record)| {
                        let mut item =
                            json!({"collection": collection, "rkey": rkey, "cid": record.cid});
                        if params.get("excludeValues").map(String::as_str) != Some("true") {
                            item["value"] = record.value.clone();
                        }
                        item
                    })
                    .collect();
                Ok(reply(200, json!({"records": records, "cursor": cursor})))
            }
            "com.atproto.space.listWriters" => {
                let dids: BTreeSet<_> = world
                    .records
                    .keys()
                    .filter(|(stored_space, _, _, _)| stored_space == space.as_str())
                    .map(|(_, did, _, _)| did)
                    .collect();
                let mut inventory = LtHash::new();
                let mut repos = Vec::new();
                for did in dids {
                    let records: Vec<_> = world
                        .records
                        .iter()
                        .filter(|((stored_space, repo, _, _), _)| {
                            stored_space == space.as_str() && repo == did
                        })
                        .collect();
                    let repo_rev = world
                        .repo_revisions
                        .get(&(space.as_str().to_owned(), did.clone()))
                        .cloned()
                        .unwrap_or_else(|| tid(0));
                    let data = commitment(&records)?;
                    lthash_add_inventory_entry(&mut inventory, did, &repo_rev, &repo_rev, &data);
                    repos.push((did.clone(), repo_rev, data));
                }
                let inventory_data = inventory.digest();
                let snapshot_rev = tid(world.sequence);
                let offset = params
                    .get("cursor")
                    .map(|cursor| cursor.parse::<usize>().map_err(failure))
                    .transpose()?
                    .unwrap_or(0);
                if offset > repos.len() {
                    return Ok(reply(400, json!({"error": "InvalidCursor"})));
                }
                let page_limit = limit(params, 100)?;
                let end = offset.saturating_add(page_limit).min(repos.len());
                let complete = end == repos.len();
                let mut page: Vec<_> = repos[offset..end]
                    .iter()
                    .map(|(did, repo_rev, data)| {
                        json!({
                            "$type": "com.atproto.space.defs#repoWrite",
                            "repo": did,
                            "repoRev": repo_rev,
                            "spaceRev": repo_rev,
                            "data": {"$bytes": STANDARD.encode(data)}
                        })
                    })
                    .collect();
                if world.inventory_fault == Some("truncate") && complete {
                    page.pop();
                }
                let commit = json!({
                    "space": space.as_str(),
                    "repo": space.space_did().as_str(),
                    "rev": snapshot_rev,
                    "ver": 1,
                    "data": {"$bytes": STANDARD.encode(inventory_data)}
                });
                let mut body = json!({"repos": page, "complete": complete, "commit": commit});
                if !complete {
                    body["cursor"] = end.to_string().into();
                }
                let (mac_req, secret) = shared_secret(
                    space.space_did().as_str(),
                    accept_signature,
                    MacProfile::Commit,
                )?;
                let mac_headers = mac_req
                    .sign_commit(
                        &secret,
                        &space,
                        space.space_did(),
                        &Tid::parse(&snapshot_rev).map_err(failure)?,
                        &inventory_data,
                    )
                    .map_err(failure)?;
                Ok(with_mac(
                    reply(200, body),
                    "atproto-space-commit",
                    mac_headers,
                ))
            }
            "com.atproto.space.getSpace" => Ok(reply(
                200,
                json!({"uri": space.as_str(), "policy": {"$type": "blue.catbird.partridge.conversationPolicy", "authority": space.space_did().as_str()}}),
            )),
            "com.atproto.space.getLatestCommit"
            | "com.atproto.space.getRepo"
            | "com.atproto.space.listRepoOps" => {
                let (mac_req, secret) =
                    shared_secret(writer, accept_signature, MacProfile::Commit)?;
                let writer_did = Did::parse(writer).map_err(failure)?;
                let rev_tid = Tid::parse(&rev).map_err(failure)?;
                let mac_headers = mac_req
                    .sign_commit(&secret, &space, &writer_did, &rev_tid, &commit)
                    .map_err(failure)?;
                if nsid == "com.atproto.space.getRepo" {
                    let mut owned: Vec<(String, petrel_core::Value)> =
                        Vec::with_capacity(entries.len());
                    for ((_, _, collection, rkey), record) in entries {
                        let val: petrel_core::Value =
                            petrel_core::from_dag_cbor(&record.dagcbor).map_err(failure)?;
                        owned.push((format!("{collection}/{rkey}"), val));
                    }
                    owned.sort_by(|a, b| a.0.cmp(&b.0));
                    let refs: Vec<(&str, &petrel_core::Value)> =
                        owned.iter().map(|(p, v)| (p.as_str(), v)).collect();
                    return Ok(with_mac(
                        PlatformHttpResponse {
                            status: 200,
                            headers: vec![PlatformHttpHeader {
                                name: "content-type".into(),
                                value: "application/vnd.dasl.star".into(),
                            }],
                            body: write_star_repo(&space, &writer_did, &rev_tid, &refs)
                                .map_err(failure)?,
                        },
                        "atproto-space-commit",
                        mac_headers,
                    ));
                }
                if nsid == "com.atproto.space.getLatestCommit" {
                    return Ok(with_mac(
                        reply(200, json!({"commit": commit_json})),
                        "atproto-space-commit",
                        mac_headers,
                    ));
                }
                let mut ops = world
                    .ops
                    .get(&(space.as_str().to_owned(), writer.into()))
                    .cloned()
                    .unwrap_or_default();
                ops.retain(|op| {
                    params
                        .get("since")
                        .is_none_or(|since| op["rev"].as_str().unwrap() > since.as_str())
                });
                let start = params
                    .get("cursor")
                    .map(|s| s.parse::<usize>())
                    .transpose()
                    .map_err(failure)?
                    .unwrap_or(0);
                let limit = limit(params, 100)?;
                let end = start.saturating_add(limit).min(ops.len());
                if start > end {
                    return Err(failure("oplog cursor out of range"));
                }
                let mut selected = ops[start..end].to_vec();
                if params.get("excludeValues").map(String::as_str) != Some("true") {
                    for op in &mut selected {
                        if let Some(record) = world.records.get(&(
                            space.as_str().to_owned(),
                            writer.into(),
                            text(op, "collection")?.into(),
                            text(op, "rkey")?.into(),
                        )) {
                            if op["cid"].as_str() == Some(record.cid.as_str()) {
                                op["value"] = record.value.clone();
                            }
                        }
                    }
                }
                if end < ops.len() {
                    Ok(reply(
                        200,
                        json!({"ops": selected, "cursor": end.to_string()}),
                    ))
                } else {
                    Ok(with_mac(
                        reply(200, json!({"ops": selected, "commit": commit_json})),
                        "atproto-space-commit",
                        mac_headers,
                    ))
                }
            }
            "com.atproto.space.getBlob" => match world
                .blobs
                .get(&(writer.into(), required(params, "cid")?.into()))
            {
                Some(bytes) => Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: bytes.clone(),
                }),
                None => Ok(reply(404, json!({"error": "BlobNotFound"}))),
            },
            _ => Err(failure(format!("unsupported Space read: {nsid}"))),
        }
    }
}

fn commitment(entries: &[(&RecordKey, &Record)]) -> Result<[u8; 32], MLSError> {
    let mut hash = LtHash::new();
    for ((_, _, collection, rkey), record) in entries {
        hash.add_entry(&format!("{collection}/{rkey}"), &record.cid);
    }
    Ok(hash.digest())
}

fn record(value: &Value) -> Result<Record, MLSError> {
    let raw = serde_json::to_vec(value).map_err(failure)?;
    let typed: petrel_core::Value = petrel_core::from_json(&raw).map_err(failure)?;
    let dagcbor = petrel_core::to_dag_cbor(&typed).map_err(failure)?;
    // Served exactly as written, never re-rendered from the decoded value.
    Ok(Record {
        value: value.clone(),
        cid: PetrelCid::for_dag_cbor(&dagcbor).to_string(),
        dagcbor,
    })
}

fn shared_secret(
    writer: &str,
    accept_signature: Option<&str>,
    profile: MacProfile,
) -> Result<(NamedMacRequest, [u8; 32]), MLSError> {
    let header = accept_signature.ok_or_else(|| failure("Accept-Signature missing"))?;
    let parsed = parse_accept_signature_for_profile(header, profile).map_err(failure)?;
    let sk_bytes: [u8; 32] = key(writer, b"kem").to_bytes().into();
    let secret = decapsulate_p256(&sk_bytes, parsed.keyid()).map_err(failure)?;
    Ok((parsed, *secret))
}

fn key(did: &str, purpose: &[u8]) -> p256::SecretKey {
    for attempt in 0u32..128 {
        let mut hash = Sha256::new();
        hash.update(b"catbird-native-archive-fixture-only\0");
        hash.update(purpose);
        hash.update(did.as_bytes());
        hash.update(attempt.to_be_bytes());
        if let Ok(secret) = p256::SecretKey::from_slice(&hash.finalize()) {
            return secret;
        }
    }
    panic!("fixture key derivation exhausted");
}

/// The authority's signed refusal of `requester`'s credential request under PoP key `kid`,
/// exactly as mls-ds `space_host` mints it.
fn signed_denial(space: &SpaceRef, requester: &str, kid: &str, group: &[u8], now: u64) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (conversation, generation) = space
        .skey()
        .as_str()
        .rsplit_once('-')
        .expect("conversation Space key");
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap());
    let input = format!(
        "{}.{}",
        encode(json!({"alg": "ES256", "typ": "catbird-space-denial+jwt", "kid": "#atproto"})),
        encode(json!({
            "iss": space.space_did().as_str(), "sub": space.as_str(), "aud": requester, "iat": now, "exp": now + 60,
            "jti": format!("denial-{now}"), "cnf": {"kid": kid},
            "conversationId": conversation, "generation": generation.parse::<u64>().unwrap(),
            "groupId": hex::encode(group), "reason": "notActiveMember",
        })),
    );
    let signature = signing_key_for(space.space_did().as_str())
        .sign(input.as_bytes())
        .expect("sign denial");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn tid(sequence: u64) -> String {
    const ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
    let value = (1u64 << 62) | sequence;
    (0..13)
        .rev()
        .map(|i| ALPHABET[((value >> (5 * i)) & 31) as usize] as char)
        .collect()
}

fn limit(params: &BTreeMap<String, String>, default: usize) -> Result<usize, MLSError> {
    let limit = params
        .get("limit")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(failure)?
        .unwrap_or(default);
    if !(1..=1000).contains(&limit) {
        return Err(failure("invalid page limit"));
    }
    Ok(limit)
}

fn query_params(query: &str) -> Result<BTreeMap<String, String>, MLSError> {
    let mut params = BTreeMap::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| failure("invalid query pair"))?;
        let key = decode(key)?;
        if params.insert(key.clone(), decode(value)?).is_some() {
            return Err(failure(format!(
                "duplicate query parameter {key} in {query}"
            )));
        }
    }
    Ok(params)
}

fn decode(value: &str) -> Result<String, MLSError> {
    let mut bytes = value.bytes();
    let mut decoded = Vec::with_capacity(value.len());
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'%' => {
                let high = bytes
                    .next()
                    .and_then(|b| (b as char).to_digit(16))
                    .ok_or_else(|| failure("bad percent encoding"))?;
                let low = bytes
                    .next()
                    .and_then(|b| (b as char).to_digit(16))
                    .ok_or_else(|| failure("bad percent encoding"))?;
                ((high << 4) | low) as u8
            }
            b'+' => b' ',
            _ => byte,
        });
    }
    String::from_utf8(decoded).map_err(failure)
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, MLSError> {
    value[field]
        .as_str()
        .ok_or_else(|| failure(format!("missing {field}")))
}
fn required<'a>(params: &'a BTreeMap<String, String>, field: &str) -> Result<&'a str, MLSError> {
    params
        .get(field)
        .map(String::as_str)
        .ok_or_else(|| failure(format!("missing {field}")))
}
fn parse(bytes: &[u8]) -> Result<Value, MLSError> {
    serde_json::from_slice(bytes).map_err(failure)
}
fn failure(error: impl std::fmt::Display) -> MLSError {
    MLSError::Internal(format!("native archive test host: {error}"))
}
fn reply(status: u16, body: Value) -> PlatformHttpResponse {
    PlatformHttpResponse {
        status,
        headers: vec![PlatformHttpHeader {
            name: "content-type".into(),
            value: "application/json".into(),
        }],
        body: serde_json::to_vec(&body).unwrap(),
    }
}
fn with_mac(
    mut response: PlatformHttpResponse,
    covered_header_name: &str,
    mac: SpaceMacHeaders,
) -> PlatformHttpResponse {
    response.headers.push(PlatformHttpHeader {
        name: covered_header_name.into(),
        value: mac.covered_signature,
    });
    response.headers.push(PlatformHttpHeader {
        name: SIGNATURE_INPUT_HEADER.into(),
        value: mac.signature_input,
    });
    response.headers.push(PlatformHttpHeader {
        name: SIGNATURE_HEADER.into(),
        value: mac.signature,
    });
    response.headers.push(PlatformHttpHeader {
        name: "vary".into(),
        value: ACCEPT_SIGNATURE_HEADER.into(),
    });
    response
}
fn optional_header<'a>(
    request: &'a PlatformHttpRequest,
    name: &str,
) -> Result<Option<&'a str>, MLSError> {
    let mut values = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name));
    let value = values.next().map(|h| h.value.as_str());
    if values.next().is_some() {
        return Err(failure(format!("duplicate {name}")));
    }
    Ok(value)
}
fn request_header<'a>(request: &'a PlatformHttpRequest, name: &str) -> Result<&'a str, MLSError> {
    optional_header(request, name)?.ok_or_else(|| failure(format!("missing {name}")))
}

fn complete<F: Future>(future: F) -> F::Output {
    let mut context = Context::from_waker(Waker::noop());
    let mut future = std::pin::pin!(future);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture key resolver unexpectedly suspended"),
    }
}
