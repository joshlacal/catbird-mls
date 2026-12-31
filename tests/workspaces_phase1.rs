//! Phase 1 Integration Tests for Atmosphere Groups Workspaces & MLS Channels (`Task W1-2`).
//!
//! Covers all Review Focus #1 & #3 pinned test requirements:
//! - `test_two_way_binding_spoof_fails_closed`
//! - `test_moderator_cannot_move_workspace_binding_space`
//! - `test_group_session_never_enrolls_group_did_and_routes_to_member`
//! - `AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret`
//! - `test_post_policy_historical_role_preserved_after_demotion_and_live_violation_advances_ratchet`
//! - `test_create_group_and_get_group_auth_against_local_group_host`

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, PlatformHttpHeader, PlatformHttpRequest,
    PlatformHttpResponse, PlatformKeyStore, PlatformTransport, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::groups::lifecycle::MemberRole;
use catbird_mls::metadata::{
    validate_workspace_binding_transition, verify_two_way_workspace_binding, ChannelHistoryPolicy,
    ChannelPostPolicy, WorkspaceBinding, WorkspaceBindingStatus, WorkspaceSpaceRecordObservation,
};
use catbird_mls::planted::{with_planted_bug, PlantedBug};
use catbird_mls::workspaces::{
    build_channels_space_policy, channels_space_uri, guard_against_group_did_mls_enrollment,
    members_space_uri, workspace_space_uri, ChannelJoinAccessRecord, ChannelRecord,
    ChannelRoleTimeline, CreateAtmosphereGroupParams, GroupRosterReconciler,
    JoinAddAdmissionDecision, LocalChannelBindingInfo, MlsSessionRouting, PostPolicyCheckOutcome,
    ReconcilerFaultConfig, SessionIdentityContext, UpdateChannelCategoryInput, WorkspaceClient,
    WorkspaceHostTransport, ATGRP_DECLARATION_COLLECTION, CHANNEL_COLLECTION,
    DEFAULT_CHANNELS_SKEY, SPACE_POLICY_COLLECTION,
};
use catbird_mls::MLSError;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::Sec1Point;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PDS_URL: &str = "https://pds.example.test";
const DS_URL: &str = "https://ds.catbird.blue";
const DS_DID: &str = "did:web:ds.catbird.blue";
const GROUP_HOST_ORIGIN: &str = "https://groups.example.test";
const GROUP_HOST_DID: &str = "did:web:groups.example.test";
const ALICE_DID: &str = "did:plc:aliceworkspaceaaaaaaaaaa";
const BOB_DID: &str = "did:plc:bobworkspacebbbbbbbbbbbb";
const EVE_DID: &str = "did:plc:eveworkspaceeeeeeeeeeeee";
const GROUP_A_DID: &str = "did:plc:groupaworkspaceaaaaaaaaa";
const GROUP_B_DID: &str = "did:plc:groupbworkspacebbbbbbbbb";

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

/// Deterministic in-memory Atmosphere `group-host` + PDS mock verifying real ES256 DPoP proofs,
/// `use_dpop_nonce` challenge retries, `ath` token binding, Option 5A `redeemAdmission`,
/// `org.atgrp.internal.{createGroup,getGroupAuth}`, Spaces CRUD, and `org.atgrp.declaration`.
#[derive(Default)]
struct MockGroupHostState {
    require_admission_token: bool,
    valid_admission_token: Option<String>,
    admitted_actors: BTreeSet<String>,
    /// `group_did -> { handle, displayName, description, host_origin, host_did }`
    groups: BTreeMap<String, MockGroupInfo>,
    /// `group_did -> member_did -> roles`
    members: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// `group_did -> space_uri -> space_type`
    spaces: BTreeMap<String, BTreeMap<String, String>>,
    /// `space_uri -> (collection, rkey) -> record JSON`
    space_records: BTreeMap<String, BTreeMap<(String, String), Value>>,
    /// DIDs publishing `org.atgrp.declaration/self` in their public repo.
    atgrp_declared_dids: BTreeSet<String>,
    /// Issued DPoP-bound group auth tokens: `access_token -> (group_did, space_uri, jwk_thumbprint)`.
    issued_tokens: BTreeMap<String, (String, String, String)>,
    dpop_nonce: String,
    nonce_challenges_issued: AtomicUsize,
    dpop_verified_requests: AtomicUsize,
    enroll_device_http_calls: AtomicUsize,
    put_record_pds_calls: AtomicUsize,
    next_group_seq: usize,
    next_token_seq: usize,
    fail_put_record_status: Option<u16>,
    fail_list_records_status: Option<u16>,
}

#[derive(Clone)]
struct MockGroupInfo {
    group_did: String,
    handle: String,
    display_name: String,
    description: Option<String>,
    host_origin: String,
}

struct MockGroupHostTransport {
    actor_did: String,
    state: Arc<Mutex<MockGroupHostState>>,
}

impl MockGroupHostTransport {
    fn new(actor_did: &str, state: Arc<Mutex<MockGroupHostState>>) -> Self {
        Self {
            actor_did: actor_did.to_owned(),
            state,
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

fn verify_dpop_proof(
    proof: &str,
    expected_htm: &str,
    expected_htu: &str,
    expected_nonce: Option<&str>,
    expected_access_token: Option<&str>,
) -> Result<String, String> {
    let parts: Vec<&str> = proof.split('.').collect();
    if parts.len() != 3 {
        return Err("DPoP proof must have 3 segments".into());
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| format!("header b64: {e}"))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| format!("payload b64: {e}"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| format!("sig b64: {e}"))?;

    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("header json: {e}"))?;
    let payload: Value =
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("payload json: {e}"))?;

    if header["typ"].as_str() != Some("dpop+jwt") || header["alg"].as_str() != Some("ES256") {
        return Err(format!("invalid DPoP header: {header}"));
    }
    let jwk = &header["jwk"];
    let x = URL_SAFE_NO_PAD
        .decode(jwk["x"].as_str().ok_or("jwk.x missing")?)
        .map_err(|e| format!("jwk.x b64: {e}"))?;
    let y = URL_SAFE_NO_PAD
        .decode(jwk["y"].as_str().ok_or("jwk.y missing")?)
        .map_err(|e| format!("jwk.y b64: {e}"))?;
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let point = Sec1Point::from_bytes(&sec1).map_err(|e| format!("sec1: {e}"))?;
    let vk = P256VerifyingKey::from_sec1_point(&point).map_err(|e| format!("vk: {e}"))?;
    let sig = P256Signature::from_slice(&sig_bytes).map_err(|e| format!("sig: {e}"))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify(signing_input.as_bytes(), &sig)
        .map_err(|e| format!("DPoP ES256 signature verify failed: {e}"))?;

    if payload["htm"].as_str() != Some(expected_htm) {
        return Err(format!(
            "htm mismatch: {:?} != {expected_htm}",
            payload["htm"]
        ));
    }
    let base_htu = expected_htu.split('?').next().unwrap_or(expected_htu);
    if payload["htu"].as_str() != Some(base_htu) {
        return Err(format!("htu mismatch: {:?} != {base_htu}", payload["htu"]));
    }
    if let Some(nonce) = expected_nonce {
        if payload["nonce"].as_str() != Some(nonce) {
            return Err("nonce_mismatch".into());
        }
    }
    if let Some(tok) = expected_access_token {
        let expected_ath = URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()));
        if payload["ath"].as_str() != Some(expected_ath.as_str()) {
            return Err(format!(
                "ath mismatch: {:?} != {expected_ath}",
                payload["ath"]
            ));
        }
    }

    // RFC 7638 thumbprint over canonical JWK JSON.
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
}

impl PlatformTransport for MockGroupHostTransport {
    fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        let query = parse_query(&req.url);
        let path = req.url.split('?').next().unwrap_or(&req.url);

        // Track MLS enrollDevice / PDS putRecord calls for Review Focus #3 assertions.
        if path.ends_with("/xrpc/blue.catbird.chat.enrollDevice") {
            self.state
                .lock()
                .unwrap()
                .enroll_device_http_calls
                .fetch_add(1, Ordering::SeqCst);
            return Ok(err_json(500, vec![], json!({"error": "UnexpectedEnroll"})));
        }
        if path.ends_with("/xrpc/com.atproto.repo.putRecord") {
            self.state
                .lock()
                .unwrap()
                .put_record_pds_calls
                .fetch_add(1, Ordering::SeqCst);
            return Ok(err_json(
                500,
                vec![],
                json!({"error": "UnexpectedPutRecord"}),
            ));
        }

        // 1. PDS `com.atproto.server.getServiceAuth`
        if path.ends_with("/xrpc/com.atproto.server.getServiceAuth") {
            let aud = query.get("aud").cloned().unwrap_or_default();
            let lxm = query.get("lxm").cloned().unwrap_or_default();
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
            let pay = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": self.actor_did,
                    "aud": aud,
                    "lxm": lxm,
                }))
                .unwrap(),
            );
            let sig = URL_SAFE_NO_PAD.encode(b"mock-service-auth-sig");
            return Ok(ok_json(json!({ "token": format!("{hdr}.{pay}.{sig}") })));
        }

        // 2. PDS `com.atproto.space.getDelegationToken`
        if path.ends_with("/xrpc/com.atproto.space.getDelegationToken") {
            let space = query.get("space").cloned().unwrap_or_default();
            let aud = query.get("aud").cloned().unwrap_or_default();
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#);
            let pay = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": self.actor_did,
                    "aud": aud,
                    "space": space,
                }))
                .unwrap(),
            );
            let sig = URL_SAFE_NO_PAD.encode(b"mock-delegation-sig");
            return Ok(ok_json(json!({ "token": format!("{hdr}.{pay}.{sig}") })));
        }

        // 3. PDS `com.atproto.repo.getRecord` (used for `org.atgrp.declaration/self` guard)
        if path.ends_with("/xrpc/com.atproto.repo.getRecord") {
            let repo = query.get("repo").cloned().unwrap_or_default();
            let collection = query.get("collection").cloned().unwrap_or_default();
            let rkey = query.get("rkey").cloned().unwrap_or_default();
            let st = self.state.lock().unwrap();
            if collection == ATGRP_DECLARATION_COLLECTION
                && rkey == "self"
                && st.atgrp_declared_dids.contains(&repo)
            {
                return Ok(ok_json(json!({
                    "uri": format!("at://{repo}/{ATGRP_DECLARATION_COLLECTION}/self"),
                    "value": {
                        "$type": ATGRP_DECLARATION_COLLECTION,
                        "groupHost": GROUP_HOST_DID,
                    }
                })));
            }
            return Ok(err_json(400, vec![], json!({"error": "RecordNotFound"})));
        }

        // 4. PLC / did:web DID document resolution for group DIDs
        if let Some(did) = path.strip_prefix("https://plc.directory/") {
            let st = self.state.lock().unwrap();
            if let Some(info) = st.groups.get(did) {
                return Ok(ok_json(json!({
                    "id": did,
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": info.host_origin,
                    }]
                })));
            }
            return Ok(err_json(404, vec![], json!({"error": "DidNotFound"})));
        }
        if path.ends_with("/.well-known/did.json") {
            return Ok(ok_json(json!({
                "id": GROUP_HOST_DID,
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": GROUP_HOST_ORIGIN,
                }]
            })));
        }

        // 5. `com.atproto.space.listSpaces` (member discovery via `spaceType=org.atgrp.members`)
        if path.ends_with("/xrpc/com.atproto.space.listSpaces") {
            let st = self.state.lock().unwrap();
            let space_type = query.get("spaceType").cloned().unwrap_or_default();
            let mut spaces_out = Vec::new();
            for (group_did, members_map) in &st.members {
                if space_type == "org.atgrp.members" && members_map.contains_key(&self.actor_did) {
                    spaces_out.push(json!({
                        "uri": members_space_uri(group_did),
                        "spaceType": "org.atgrp.members",
                        "skey": "self",
                    }));
                }
            }
            return Ok(ok_json(json!({ "spaces": spaces_out })));
        }

        // 6. Option 5A `org.atgrp.internal.redeemAdmission`
        if path.ends_with("/xrpc/org.atgrp.internal.redeemAdmission") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or_default())
                .unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            let tok = body["token"].as_str().unwrap_or_default();
            if st.valid_admission_token.as_deref() == Some(tok) {
                st.admitted_actors.insert(self.actor_did.clone());
                return Ok(ok_json(json!({
                    "issuer": "did:web:catbird.blue",
                })));
            }
            return Ok(err_json(
                403,
                vec![],
                json!({"error": "InvalidAdmissionToken", "message": "bad admission token"}),
            ));
        }

        // 7. `org.atgrp.internal.createGroup`
        if path.ends_with("/xrpc/org.atgrp.internal.createGroup") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or_default())
                .unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            if st.require_admission_token && !st.admitted_actors.contains(&self.actor_did) {
                return Ok(err_json(
                    403,
                    vec![],
                    json!({"error": "AdmissionRequired", "message": "Option 5A admission token required"}),
                ));
            }
            st.next_group_seq += 1;
            let seq = st.next_group_seq;
            let suffix = (b'a' + (seq as u8 % 26)) as char;
            let group_did = format!("did:plc:createdgroupaaaaaaaaaaa{suffix}");
            let handle = body["handle"]
                .as_str()
                .unwrap_or("test.groups.example.test")
                .to_owned();
            let display_name = body["displayName"]
                .as_str()
                .unwrap_or("Created Group")
                .to_owned();
            let description = body["description"].as_str().map(str::to_owned);
            st.groups.insert(
                group_did.clone(),
                MockGroupInfo {
                    group_did: group_did.clone(),
                    handle: handle.clone(),
                    display_name: display_name.clone(),
                    description: description.clone(),
                    host_origin: GROUP_HOST_ORIGIN.to_owned(),
                },
            );
            st.atgrp_declared_dids.insert(group_did.clone());
            st.members
                .entry(group_did.clone())
                .or_default()
                .insert(self.actor_did.clone(), vec!["admin".to_owned()]);
            let meta_uri = format!("at:space/{group_did}/org.atgrp.meta/self");
            let mem_uri = members_space_uri(&group_did);
            st.spaces
                .entry(group_did.clone())
                .or_default()
                .insert(meta_uri.clone(), "org.atgrp.meta".to_owned());
            st.spaces
                .entry(group_did.clone())
                .or_default()
                .insert(mem_uri.clone(), "org.atgrp.members".to_owned());
            return Ok(ok_json(json!({
                "did": group_did,
                "meta": meta_uri,
                "members": mem_uri,
            })));
        }

        // 8. `org.atgrp.internal.getGroupAuth` (with real ES256 DPoP + `use_dpop_nonce` retry!)
        if path.ends_with("/xrpc/org.atgrp.internal.getGroupAuth") {
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or_default())
                .unwrap_or(Value::Null);
            let group_did = body["group"].as_str().unwrap_or_default().to_owned();
            let space_uri = body["space"].as_str().unwrap_or_default().to_owned();
            let proof = header_val(&req, "DPoP").unwrap_or_default();
            let mut st = self.state.lock().unwrap();
            let expected_nonce = st.dpop_nonce.clone();
            match verify_dpop_proof(proof, "POST", &req.url, Some(&expected_nonce), None) {
                Ok(jkt) => {
                    st.dpop_verified_requests.fetch_add(1, Ordering::SeqCst);
                    st.next_token_seq += 1;
                    let tok = format!("grp-tok-{}-{}-{}", st.next_token_seq, group_did, space_uri);
                    st.issued_tokens
                        .insert(tok.clone(), (group_did.clone(), space_uri, jkt));
                    return Ok(ok_json(json!({
                        "did": group_did,
                        "accessJwt": tok,
                        "pds": GROUP_HOST_ORIGIN,
                        "collections": [],
                        "expiresAt": "2026-12-28T16:00:00.000Z",
                    })));
                }
                Err(e) if e == "nonce_mismatch" => {
                    st.nonce_challenges_issued.fetch_add(1, Ordering::SeqCst);
                    return Ok(err_json(
                        400,
                        vec![PlatformHttpHeader {
                            name: "DPoP-Nonce".into(),
                            value: expected_nonce,
                        }],
                        json!({"error": "use_dpop_nonce", "message": "DPoP nonce required"}),
                    ));
                }
                Err(e) => {
                    return Ok(err_json(
                        401,
                        vec![],
                        json!({"error": "InvalidDpopProof", "message": e}),
                    ));
                }
            }
        }

        // 9. `org.atgrp.internal.getGroup`
        if path.ends_with("/xrpc/org.atgrp.internal.getGroup") {
            let group_did = query.get("group").cloned().unwrap_or_default();
            let st = self.state.lock().unwrap();
            let Some(info) = st.groups.get(&group_did) else {
                return Ok(err_json(404, vec![], json!({"error": "GroupNotFound"})));
            };
            let members_map = st.members.get(&group_did);
            let viewer_roles: Vec<Value> = members_map
                .and_then(|m| m.get(&self.actor_did))
                .into_iter()
                .flatten()
                .map(|r| json!({ "role": r }))
                .collect();
            let member_count = members_map.map(|m| m.len() as i64).unwrap_or(0);
            let spaces_arr: Vec<Value> = st
                .spaces
                .get(&group_did)
                .into_iter()
                .flat_map(|m| m.iter())
                .map(|(uri, stype)| {
                    let mut obj = json!({
                        "uri": uri,
                        "spaceType": stype,
                    });
                    if let Some(policy) = st.space_records.get(uri).and_then(|r| {
                        r.get(&(SPACE_POLICY_COLLECTION.to_owned(), "self".to_owned()))
                    }) {
                        obj["policy"] = policy.clone();
                    }
                    obj
                })
                .collect();
            return Ok(ok_json(json!({
                "group": {
                    "did": info.group_did,
                    "handle": info.handle,
                    "displayName": info.display_name,
                    "description": info.description,
                    "memberCount": member_count,
                    "viewer": {
                        "member": !viewer_roles.is_empty(),
                        "roles": viewer_roles,
                        "actions": [],
                    },
                },
                "spaces": spaces_arr,
            })));
        }

        // 10. `org.atgrp.internal.listMembers`
        if path.ends_with("/xrpc/org.atgrp.internal.listMembers") {
            let group_did = query.get("group").cloned().unwrap_or_default();
            let st = self.state.lock().unwrap();
            let members_arr: Vec<Value> = st
                .members
                .get(&group_did)
                .into_iter()
                .flat_map(|m| m.iter())
                .map(|(did, roles)| {
                    json!({
                        "actor": { "did": did },
                        "roles": roles.iter().map(|r| json!({ "role": r })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            return Ok(ok_json(json!({ "members": members_arr })));
        }

        // 11. `com.atproto.space.createSpace` (requires DPoP-bound group auth with `ath`)
        if path.ends_with("/xrpc/com.atproto.space.createSpace") {
            let auth = header_val(&req, "Authorization").unwrap_or_default();
            let tok = auth.strip_prefix("DPoP ").unwrap_or_default();
            let proof = header_val(&req, "DPoP").unwrap_or_default();
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or_default())
                .unwrap_or(Value::Null);
            // Stock `group-host` `com.atproto.space.createSpace` schema accepts only
            // `{ spaceType, skey?, policy }` — never an extra `"space"` URI field.
            assert!(
                body.get("space").is_none(),
                "com.atproto.space.createSpace must not send non-lexicon `space` field: {body}"
            );
            let mut st = self.state.lock().unwrap();
            let Some((group_did, _space, expected_jkt)) = st.issued_tokens.get(tok).cloned() else {
                return Ok(err_json(401, vec![], json!({"error": "InvalidToken"})));
            };
            let jkt = verify_dpop_proof(proof, "POST", &req.url, None, Some(tok))
                .map_err(|e| MLSError::NotAuthorized { reason: e })?;
            if jkt != expected_jkt {
                return Ok(err_json(401, vec![], json!({"error": "DpopKeyMismatch"})));
            }
            st.dpop_verified_requests.fetch_add(1, Ordering::SeqCst);
            let space_type = body["spaceType"].as_str().unwrap_or_default().to_owned();
            let skey = body["skey"].as_str().unwrap_or("self").to_owned();
            let uri = format!("at:space/{group_did}/{space_type}/{skey}");
            st.spaces
                .entry(group_did)
                .or_default()
                .insert(uri.clone(), space_type);
            if let Some(policy) = body.get("policy") {
                st.space_records.entry(uri.clone()).or_default().insert(
                    (SPACE_POLICY_COLLECTION.to_owned(), "self".to_owned()),
                    policy.clone(),
                );
            }
            return Ok(ok_json(json!({ "uri": uri })));
        }

        // 12. `com.atproto.space.putRecord` (requires DPoP-bound group auth with `ath`)
        if path.ends_with("/xrpc/com.atproto.space.putRecord") {
            let auth = header_val(&req, "Authorization").unwrap_or_default();
            let tok = auth.strip_prefix("DPoP ").unwrap_or_default();
            let proof = header_val(&req, "DPoP").unwrap_or_default();
            let body: Value = serde_json::from_slice(req.body.as_deref().unwrap_or_default())
                .unwrap_or(Value::Null);
            let mut st = self.state.lock().unwrap();
            if let Some(status) = st.fail_put_record_status.take() {
                return Ok(err_json(
                    status,
                    vec![],
                    json!({"error": "ServiceUnavailable", "message": "injected putRecord fault"}),
                ));
            }
            let Some((_group_did, _space, expected_jkt)) = st.issued_tokens.get(tok).cloned()
            else {
                return Ok(err_json(401, vec![], json!({"error": "InvalidToken"})));
            };
            let jkt = verify_dpop_proof(proof, "POST", &req.url, None, Some(tok))
                .map_err(|e| MLSError::NotAuthorized { reason: e })?;
            if jkt != expected_jkt {
                return Ok(err_json(401, vec![], json!({"error": "DpopKeyMismatch"})));
            }
            st.dpop_verified_requests.fetch_add(1, Ordering::SeqCst);
            let space = body["space"].as_str().unwrap_or_default().to_owned();
            let collection = body["collection"].as_str().unwrap_or_default().to_owned();
            let rkey = body["rkey"].as_str().unwrap_or_default().to_owned();
            let record = body["record"].clone();
            st.space_records
                .entry(space.clone())
                .or_default()
                .insert((collection.clone(), rkey.clone()), record);
            return Ok(ok_json(json!({
                "uri": format!("{space}/{collection}/{rkey}"),
                "cid": "bafyreimockspacecid0000000000000000000000000000000000000000",
            })));
        }

        // 13. `org.atgrp.internal.listSpaceRecords` & `com.atproto.space.listRecords`
        if path.ends_with("/xrpc/org.atgrp.internal.listSpaceRecords")
            || path.ends_with("/xrpc/com.atproto.space.listRecords")
        {
            let group = query
                .get("group")
                .cloned()
                .unwrap_or_else(|| GROUP_A_DID.to_owned());
            let space = query.get("space").cloned().unwrap_or_default();
            let collection = query.get("collection").cloned();
            let st = self.state.lock().unwrap();
            if let Some(status) = st.fail_list_records_status {
                return Ok(err_json(
                    status,
                    vec![],
                    json!({"error": "InternalServerError", "message": "injected listRecords 500"}),
                ));
            }
            let recs: Vec<Value> = st
                .space_records
                .get(&space)
                .into_iter()
                .flat_map(|m| m.iter())
                .filter(|((c, _), _)| collection.as_deref().is_none_or(|want| c == want))
                .map(|((c, rk), val)| {
                    json!({
                        "uri": format!("at://{group}/{c}/{rk}"),
                        "cid": "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                        "repo": group,
                        "value": val,
                        "createdAt": "2026-12-28T00:00:00.000Z",
                    })
                })
                .collect();
            return Ok(ok_json(json!({ "records": recs })));
        }

        // 14. `com.atproto.space.getRecord`
        if path.ends_with("/xrpc/com.atproto.space.getRecord") {
            let space = query.get("space").cloned().unwrap_or_default();
            let collection = query.get("collection").cloned().unwrap_or_default();
            let rkey = query.get("rkey").cloned().unwrap_or_default();
            let st = self.state.lock().unwrap();
            if let Some(val) = st
                .space_records
                .get(&space)
                .and_then(|m| m.get(&(collection.clone(), rkey.clone())))
            {
                return Ok(ok_json(json!({
                    "uri": format!("{space}/{collection}/{rkey}"),
                    "value": val,
                })));
            }
            return Ok(err_json(404, vec![], json!({"error": "RecordNotFound"})));
        }

        Ok(err_json(
            404,
            vec![],
            json!({"error": "UnhandledMockRoute", "url": req.url}),
        ))
    }

    fn connect_realtime_stream(&self, _url: String, _cursor: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn new_state_with_nonce() -> Arc<Mutex<MockGroupHostState>> {
    Arc::new(Mutex::new(MockGroupHostState {
        dpop_nonce: "group-host-nonce-v1".to_owned(),
        ..Default::default()
    }))
}

fn oauth_scopes() -> Vec<String> {
    REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn open_test_client(
    tmp: &tempfile::TempDir,
    subdir: &str,
    account_did: &str,
    approving_member_did: Option<String>,
    transport: Arc<dyn PlatformTransport>,
) -> Arc<CatbirdMlsClient> {
    CatbirdMlsClient::open_for_session(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join(subdir).to_string_lossy().into_owned(),
            account_did: account_did.to_owned(),
            device_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            home_ds_did: DS_DID.to_owned(),
            home_ds_endpoint: DS_URL.to_owned(),
            pds_endpoint: PDS_URL.to_owned(),
        },
        approving_member_did,
        Arc::new(MemKeyStore::new()),
        transport,
        None,
    )
    .expect("open CatbirdMlsClient")
}

// ============================================================================
// Required Pinned Test 1: `test_two_way_binding_spoof_fails_closed`
// ============================================================================
#[test]
fn test_two_way_binding_spoof_fails_closed() {
    let cid = "11111111-1111-4111-8111-111111111111";
    let group_a_space = channels_space_uri(GROUP_A_DID, DEFAULT_CHANNELS_SKEY);
    let group_b_space = channels_space_uri(GROUP_B_DID, DEFAULT_CHANNELS_SKEY);

    let binding_a = WorkspaceBinding {
        group_did: GROUP_A_DID.to_owned(),
        channel_space_uri: group_a_space.clone(),
        channel_rkey: "chan-general".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
        history_rolling_days: None,
    };

    // 1. Legitimate two-way match verifies cleanly.
    assert_eq!(
        verify_two_way_workspace_binding(
            cid,
            DS_DID,
            Some(&binding_a),
            Some("admin"),
            WorkspaceSpaceRecordObservation::Found {
                group_did: GROUP_A_DID,
                channel_space_uri: &group_a_space,
                channel_rkey: "chan-general",
                record_conversation_id: cid,
                record_sequencer_did: DS_DID,
            },
        ),
        WorkspaceBindingStatus::Verified
    );

    // 2. Malicious Group B creates a Space record pointing at Group A's conversationId:
    // MUST fail closed with UnverifiedWorkspaceBinding.
    let spoofed = verify_two_way_workspace_binding(
        cid,
        DS_DID,
        Some(&binding_a),
        Some("admin"),
        WorkspaceSpaceRecordObservation::Found {
            group_did: GROUP_B_DID,
            channel_space_uri: &group_b_space,
            channel_rkey: "chan-general",
            record_conversation_id: cid,
            record_sequencer_did: DS_DID,
        },
    );
    assert!(
        matches!(
            spoofed,
            WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. }
        ),
        "expected fail-closed UnverifiedWorkspaceBinding on cross-group spoof, got {spoofed:?}"
    );

    // 3. Full WorkspaceClient discovery over mock group-host flags Group B's spoofed channel
    //    record as UnverifiedWorkspaceBinding while verifying Group A's legitimate channel.
    let state = new_state_with_nonce();
    {
        let mut st = state.lock().unwrap();
        for (gdid, handle, name) in [
            (GROUP_A_DID, "groupa.example.test", "Group A"),
            (GROUP_B_DID, "groupb.example.test", "Group B"),
        ] {
            st.groups.insert(
                gdid.to_owned(),
                MockGroupInfo {
                    group_did: gdid.to_owned(),
                    handle: handle.to_owned(),
                    display_name: name.to_owned(),
                    description: None,
                    host_origin: GROUP_HOST_ORIGIN.to_owned(),
                },
            );
            st.members
                .entry(gdid.to_owned())
                .or_default()
                .insert(ALICE_DID.to_owned(), vec!["admin".to_owned()]);
            let ws_uri = workspace_space_uri(gdid);
            let ch_uri = channels_space_uri(gdid, DEFAULT_CHANNELS_SKEY);
            st.spaces
                .entry(gdid.to_owned())
                .or_default()
                .insert(ws_uri.clone(), "blue.catbird.chat.workspace".to_owned());
            st.spaces
                .entry(gdid.to_owned())
                .or_default()
                .insert(ch_uri.clone(), "blue.catbird.chat.channels".to_owned());
            st.space_records.entry(ws_uri).or_default().insert(
                (
                    "blue.catbird.chat.workspaceConfig".to_owned(),
                    "self".to_owned(),
                ),
                json!({
                    "$type": "blue.catbird.chat.workspaceConfig",
                    "defaultSequencerDid": DS_DID,
                    "defaultChannelSpace": ch_uri,
                    "createdAt": "2026-12-28T00:00:00.000Z"
                }),
            );
            st.space_records.entry(ch_uri).or_default().insert(
                (CHANNEL_COLLECTION.to_owned(), "chan-general".to_owned()),
                json!({
                    "$type": CHANNEL_COLLECTION,
                    "channelMode": "mls",
                    "conversationId": cid,
                    "sequencerDid": DS_DID,
                    "name": "general",
                    "order": 100,
                    "historyVisibility": { "$type": "blue.catbird.chat.channel#historyFromJoin" },
                    "postPolicy": "allMembers",
                    "createdAt": "2026-12-28T00:00:00.000Z"
                }),
            );
        }
    }

    let transport = Arc::new(MockGroupHostTransport::new(ALICE_DID, Arc::clone(&state)));
    let ws_client = WorkspaceClient::new(transport, ALICE_DID, PDS_URL);
    let mut local_bindings = BTreeMap::new();
    local_bindings.insert(
        cid.to_owned(),
        LocalChannelBindingInfo {
            workspace_binding: Some(binding_a),
            role_at_origin: Some("admin".to_owned()),
            sequencer_did: DS_DID.to_owned(),
        },
    );
    let (workspaces, without) = ws_client
        .discover_joined_groups_partitioned(&local_bindings)
        .expect("discover workspaces");
    assert!(without.is_empty());
    assert_eq!(workspaces.len(), 2);

    let ws_a = workspaces
        .iter()
        .find(|w| w.group_did == GROUP_A_DID)
        .unwrap();
    let ws_b = workspaces
        .iter()
        .find(|w| w.group_did == GROUP_B_DID)
        .unwrap();
    assert_eq!(
        ws_a.channels[0].binding_status,
        WorkspaceBindingStatus::Verified
    );
    assert!(
        matches!(
            ws_b.channels[0].binding_status,
            WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. }
        ),
        "Group B spoofed channel MUST fail closed, got {:?}",
        ws_b.channels[0].binding_status
    );

    // 4. Non-blocking statuses when host unreachable or channel record deleted.
    assert!(matches!(
        verify_two_way_workspace_binding(
            cid,
            DS_DID,
            local_bindings[cid].workspace_binding.as_ref(),
            Some("admin"),
            WorkspaceSpaceRecordObservation::HostUnreachable {
                reason: "503 unavailable",
            },
        ),
        WorkspaceBindingStatus::HostUnreachable { .. }
    ));
    assert!(matches!(
        verify_two_way_workspace_binding(
            cid,
            DS_DID,
            local_bindings[cid].workspace_binding.as_ref(),
            Some("admin"),
            WorkspaceSpaceRecordObservation::RecordDeleted,
        ),
        WorkspaceBindingStatus::ChannelUnlinked
    ));
}

// ============================================================================
// Required Pinned Test 2: `test_moderator_cannot_move_workspace_binding_space`
// ============================================================================
#[test]
fn test_moderator_cannot_move_workspace_binding_space() {
    let prior = WorkspaceBinding {
        group_did: GROUP_A_DID.to_owned(),
        channel_space_uri: channels_space_uri(GROUP_A_DID, DEFAULT_CHANNELS_SKEY),
        channel_rkey: "chan-general".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
        history_rolling_days: None,
    };
    let moved_space = WorkspaceBinding {
        channel_space_uri: channels_space_uri(GROUP_A_DID, "private-mods"),
        channel_rkey: "chan-mods".to_owned(),
        ..prior.clone()
    };
    let moved_group = WorkspaceBinding {
        group_did: GROUP_B_DID.to_owned(),
        channel_space_uri: channels_space_uri(GROUP_B_DID, DEFAULT_CHANNELS_SKEY),
        ..prior.clone()
    };

    // Moderator MUST NOT move channel_space_uri or channel_rkey.
    let err = validate_workspace_binding_transition(Some(&prior), Some(&moved_space), "moderator")
        .expect_err("moderator must not move workspaceBinding");
    assert!(
        err.to_string().contains("admin") || err.to_string().contains("Moderator"),
        "unexpected error: {err}"
    );

    // Moderator MUST NOT clear workspaceBinding either.
    assert!(
        validate_workspace_binding_transition(Some(&prior), None, "moderator").is_err(),
        "moderator must not strip workspaceBinding"
    );

    // Even an admin MUST NOT change immutable group_did once set.
    assert!(
        validate_workspace_binding_transition(Some(&prior), Some(&moved_group), "admin").is_err(),
        "immutable group_did must never change even by admin"
    );

    // Admin MAY move channel_space_uri / channel_rkey within the same immutable group_did.
    assert!(
        validate_workspace_binding_transition(Some(&prior), Some(&moved_space), "admin").is_ok(),
        "admin must be allowed to move channel_space_uri/channel_rkey within same group_did"
    );
}

// ============================================================================
// Required Pinned Test 3: `test_group_session_never_enrolls_group_did_and_routes_to_member`
// ============================================================================
#[test]
fn test_group_session_never_enrolls_group_did_and_routes_to_member() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_state_with_nonce();
    state
        .lock()
        .unwrap()
        .atgrp_declared_dids
        .insert(GROUP_A_DID.to_owned());

    let group_transport = Arc::new(MockGroupHostTransport::new(GROUP_A_DID, Arc::clone(&state)));

    // Case A: Group session ("Acting as @group via @alice" -> Session.member == Some(ALICE_DID)).
    let group_session_client = open_test_client(
        &tmp,
        "group-session",
        GROUP_A_DID,
        Some(ALICE_DID.to_owned()),
        group_transport.clone(),
    );
    assert!(group_session_client.is_group_session());
    assert_eq!(
        group_session_client.session_mls_routing().unwrap(),
        MlsSessionRouting::RouteToApprovingMember {
            group_did: GROUP_A_DID.to_owned(),
            member_did: ALICE_DID.to_owned(),
        }
    );

    let enroll_err = group_session_client
        .enroll_device(&oauth_scopes())
        .expect_err("group session MUST NEVER enroll group DID in MLS");
    assert!(
        enroll_err.to_string().contains("GroupSessionMlsForbidden"),
        "expected GroupSessionMlsForbidden, got {enroll_err}"
    );
    assert_eq!(
        state
            .lock()
            .unwrap()
            .enroll_device_http_calls
            .load(Ordering::SeqCst),
        0,
        "group session MUST NOT hit enrollDevice endpoint"
    );
    assert_eq!(
        state
            .lock()
            .unwrap()
            .put_record_pds_calls
            .load(Ordering::SeqCst),
        0,
        "group session MUST NOT publish blue.catbird.chat.device record"
    );

    // All MLS leaf ops on group session must also refuse immediately.
    let fake_cid = uuid::Uuid::new_v4().hyphenated().to_string();
    assert!(group_session_client
        .create_group(&fake_cid, DS_DID, vec![], Some("x".into()), None)
        .is_err());
    assert!(group_session_client.self_update(&fake_cid).is_err());
    assert!(group_session_client.close_conversation(&fake_cid).is_err());

    // Case B: Even if a buggy host omits `approving_member_did`, a DID publishing
    // `org.atgrp.declaration/self` MUST STILL be refused by `enroll_device`.
    let undeclared_session_group_client = open_test_client(
        &tmp,
        "group-did-no-member-hint",
        GROUP_A_DID,
        None,
        group_transport,
    );
    let decl_err = undeclared_session_group_client
        .enroll_device(&oauth_scopes())
        .expect_err("DID publishing org.atgrp.declaration MUST NOT enroll in MLS");
    assert!(
        decl_err.to_string().contains("GroupDidCannotEnrollInMls"),
        "expected GroupDidCannotEnrollInMls, got {decl_err}"
    );
    assert_eq!(
        state
            .lock()
            .unwrap()
            .enroll_device_http_calls
            .load(Ordering::SeqCst),
        0
    );

    // Case C: Personal approving member `@alice` (no org.atgrp.declaration, Session.member == None)
    // passes the enrollment guard cleanly and routes to PersonalAccount.
    let alice_transport = Arc::new(MockGroupHostTransport::new(ALICE_DID, Arc::clone(&state)));
    let ws_transport = WorkspaceHostTransport::new(alice_transport, ALICE_DID, PDS_URL);
    let routing = guard_against_group_did_mls_enrollment(
        &ws_transport,
        &SessionIdentityContext {
            session_did: ALICE_DID.to_owned(),
            approving_member_did: None,
        },
        None,
    )
    .expect("personal member must pass MLS enrollment guard");
    assert_eq!(
        routing,
        MlsSessionRouting::PersonalAccount {
            actor_did: ALICE_DID.to_owned(),
        }
    );
}

// ============================================================================
// Required Pinned Test 4: `AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret`
// ============================================================================
#[allow(non_snake_case)]
#[test]
fn AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret() {
    // Workspace with 3 channel Spaces:
    // - `channels/default` (#general): readable by admin + member; Eve joined before ejection.
    // - `channels/eng` (#engineering): readable by admin + member; Eve NEVER joined, but
    //   harvested `{ inviteLinkId, inviteSecret }` before being ejected from org.atgrp.members.
    // - `channels/mods` (#mods): unlisted, readable ONLY by admin + moderator; Eve could NEVER read.
    let state = new_state_with_nonce();
    let general_space = channels_space_uri(GROUP_A_DID, DEFAULT_CHANNELS_SKEY);
    let eng_space = channels_space_uri(GROUP_A_DID, "eng");
    let mods_space = channels_space_uri(GROUP_A_DID, "mods");

    let general_cid = "22222222-2222-4222-8222-222222222201";
    let eng_cid = "22222222-2222-4222-8222-222222222202";
    let mods_cid = "22222222-2222-4222-8222-222222222203";

    let general_policy = serde_json::to_value(
        build_channels_space_policy(DEFAULT_CHANNELS_SKEY, false, &["member".into()], &[]).unwrap(),
    )
    .unwrap();
    let eng_policy = serde_json::to_value(
        build_channels_space_policy("eng", false, &["member".into()], &[]).unwrap(),
    )
    .unwrap();
    let mods_policy = serde_json::to_value(
        build_channels_space_policy("mods", true, &["moderator".into()], &[]).unwrap(),
    )
    .unwrap();

    let mk_channel_rec = |cid: &str, name: &str, link_id: &str| {
        serde_json::to_value(ChannelRecord {
            record_type: CHANNEL_COLLECTION.to_owned(),
            channel_mode: "mls".to_owned(),
            conversation_id: cid.to_owned(),
            sequencer_did: DS_DID.to_owned(),
            category_rkey: None,
            name: name.to_owned(),
            topic: None,
            order: 100,
            history_visibility: catbird_mls::workspaces::ChannelHistoryVisibilityRecord::FromJoin {},
            post_policy: ChannelPostPolicy::AllMembers,
            join_access: Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: link_id.to_owned(),
                invite_secret: Some("harvested-secret-0123456789abcdef0123456789ab".to_owned()),
                mode: Some("open".to_owned()),
            }),
            archived: Some(false),
            created_at: "2026-12-28T00:00:00.000Z".to_owned(),
        })
        .unwrap()
    };

    {
        let mut st = state.lock().unwrap();
        st.groups.insert(
            GROUP_A_DID.to_owned(),
            MockGroupInfo {
                group_did: GROUP_A_DID.to_owned(),
                handle: "acme.groups.example.test".to_owned(),
                display_name: "Acme".to_owned(),
                description: None,
                host_origin: GROUP_HOST_ORIGIN.to_owned(),
            },
        );
        // Eve has ALREADY been ejected from `org.atgrp.members` (only Alice & Bob remain).
        let members = st.members.entry(GROUP_A_DID.to_owned()).or_default();
        members.insert(ALICE_DID.to_owned(), vec!["admin".to_owned()]);
        members.insert(BOB_DID.to_owned(), vec!["member".to_owned()]);

        let spaces = st.spaces.entry(GROUP_A_DID.to_owned()).or_default();
        spaces.insert(
            general_space.clone(),
            "blue.catbird.chat.channels".to_owned(),
        );
        spaces.insert(eng_space.clone(), "blue.catbird.chat.channels".to_owned());
        spaces.insert(mods_space.clone(), "blue.catbird.chat.channels".to_owned());

        for (uri, policy, rkey, cid, name, link_id) in [
            (
                &general_space,
                &general_policy,
                "rk-general",
                general_cid,
                "general",
                "link-general-1",
            ),
            (
                &eng_space,
                &eng_policy,
                "rk-eng",
                eng_cid,
                "engineering",
                "link-eng-1",
            ),
            (
                &mods_space,
                &mods_policy,
                "rk-mods",
                mods_cid,
                "mods",
                "link-mods-1",
            ),
        ] {
            let recs = st.space_records.entry(uri.clone()).or_default();
            recs.insert(
                (SPACE_POLICY_COLLECTION.to_owned(), "self".to_owned()),
                policy.clone(),
            );
            recs.insert(
                (CHANNEL_COLLECTION.to_owned(), rkey.to_owned()),
                mk_channel_rec(cid, name, link_id),
            );
        }
    }

    let transport = Arc::new(MockGroupHostTransport::new(ALICE_DID, Arc::clone(&state)));
    let ws_client = WorkspaceClient::new(transport.clone(), ALICE_DID, PDS_URL);
    let host_transport = WorkspaceHostTransport::new(transport, ALICE_DID, PDS_URL);

    let eng_binding = WorkspaceBinding {
        group_did: GROUP_A_DID.to_owned(),
        channel_space_uri: eng_space.clone(),
        channel_rkey: "rk-eng".to_owned(),
        channel_mode: "mls".to_owned(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
        history_rolling_days: None,
    };

    // Build workspace snapshot & joined MLS rosters (Eve only held a leaf in #general, NOT #engineering).
    let snapshot = ws_client
        .fetch_workspace_snapshot(GROUP_HOST_ORIGIN, GROUP_HOST_DID, GROUP_A_DID, &[])
        .expect("fetch workspace snapshot");
    let mut joined_rosters: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    joined_rosters.insert(
        general_cid.to_owned(),
        [ALICE_DID.to_owned(), BOB_DID.to_owned(), EVE_DID.to_owned()]
            .into_iter()
            .collect(),
    );
    joined_rosters.insert(
        eng_cid.to_owned(),
        [ALICE_DID.to_owned(), BOB_DID.to_owned()]
            .into_iter()
            .collect(),
    );
    joined_rosters.insert(
        mods_cid.to_owned(),
        [ALICE_DID.to_owned()].into_iter().collect(),
    );

    // 1. HEALTHY (UNPLANTED) BEHAVIOR:
    //    (a) Fulfiller REFUSES Eve's joinAdd on #engineering because Eve is no longer in org.atgrp.members.
    let healthy_reconciler = GroupRosterReconciler::new();
    let decision = healthy_reconciler.verify_join_add_admission(
        &host_transport,
        GROUP_HOST_ORIGIN,
        GROUP_HOST_DID,
        &eng_binding,
        Some("admin"),
        eng_cid,
        DS_DID,
        EVE_DID,
    );
    assert!(
        matches!(decision, JoinAddAdmissionDecision::Refused { .. }),
        "§5.5 Check (a) MUST refuse ejected Eve's joinAdd on #engineering, got {decision:?}"
    );
    // Sanity check: active Bob IS allowed on #engineering, and refused on #mods (role-gated).
    assert!(
        matches!(
            healthy_reconciler.verify_join_add_admission(
                &host_transport,
                GROUP_HOST_ORIGIN,
                GROUP_HOST_DID,
                &eng_binding,
                Some("admin"),
                eng_cid,
                DS_DID,
                BOB_DID,
            ),
            JoinAddAdmissionDecision::Admitted { .. }
        ),
        "active member Bob must be admitted to #engineering"
    );
    let mods_binding = WorkspaceBinding {
        channel_space_uri: mods_space.clone(),
        channel_rkey: "rk-mods".to_owned(),
        ..eng_binding.clone()
    };
    assert!(
        matches!(
            healthy_reconciler.verify_join_add_admission(
                &host_transport,
                GROUP_HOST_ORIGIN,
                GROUP_HOST_DID,
                &mods_binding,
                Some("admin"),
                mods_cid,
                DS_DID,
                BOB_DID,
            ),
            JoinAddAdmissionDecision::Refused { .. }
        ),
        "§5.5 Check (a) MUST refuse Bob (plain member) on moderator-only #mods Space"
    );

    //    (b) On workspace ejection, reconciler removes Eve from #general AND rotates invite links
    //        across EVERY channel Space Eve could read (#general AND unjoined #engineering!),
    //        while NOT touching unreadable unlisted #mods.
    let ejection_plan = healthy_reconciler.plan_workspace_ejection(
        &snapshot,
        EVE_DID,
        Some(&["member".to_owned()]),
        &joined_rosters,
    );
    let general_action = ejection_plan
        .channel_actions
        .iter()
        .find(|a| a.conversation_id == general_cid)
        .expect("#general must be in ejection plan");
    assert!(general_action.remove_from_mls_roster);
    assert!(general_action.rotate_invite_link);

    let eng_action = ejection_plan
        .channel_actions
        .iter()
        .find(|a| a.conversation_id == eng_cid)
        .expect("unjoined readable #engineering MUST be in ejection plan");
    assert!(!eng_action.remove_from_mls_roster);
    assert!(
        eng_action.rotate_invite_link,
        "§5.5 Check (b) MUST rotate open invite link on unjoined readable #engineering"
    );
    assert!(
        !ejection_plan
            .channel_actions
            .iter()
            .any(|a| a.conversation_id == mods_cid),
        "unreadable #mods must NOT be rotated on plain member ejection"
    );

    //    (c) Archiving a channel hides it but does not close its MLS group: Eve's leaf in an
    //        archived #general still has to go, while an archived channel she never joined is left
    //        alone.
    let mut archived_snapshot = snapshot.clone();
    for (_, rec) in archived_snapshot
        .channel_spaces
        .iter_mut()
        .flat_map(|space| space.channels.iter_mut())
    {
        rec.archived = Some(true);
    }
    let archived_plan = healthy_reconciler.plan_workspace_ejection(
        &archived_snapshot,
        EVE_DID,
        Some(&["member".to_owned()]),
        &joined_rosters,
    );
    assert_eq!(archived_plan.channel_actions.len(), 1);
    assert_eq!(
        archived_plan.channel_actions[0].conversation_id,
        general_cid
    );
    assert!(archived_plan.channel_actions[0].remove_from_mls_roster);
    assert!(!archived_plan.channel_actions[0].rotate_invite_link);

    //    (d) A Space switched to public read admits nobody new, but that must not empty the
    //        channel: only the ejected member is removed.
    let mut public_snapshot = snapshot.clone();
    for space in &mut public_snapshot.channel_spaces {
        space.policy.public_read = Some(true);
    }
    let public_drift = healthy_reconciler
        .diff_channel(
            &public_snapshot,
            &eng_binding,
            Some("admin"),
            eng_cid,
            DS_DID,
            &BTreeMap::from([
                (ALICE_DID.to_owned(), MemberRole::Admin),
                (BOB_DID.to_owned(), MemberRole::Member),
                (EVE_DID.to_owned(), MemberRole::Member),
            ]),
        )
        .expect("diff a channel in a public-read Space");
    assert_eq!(public_drift.members_to_remove, vec![EVE_DID.to_owned()]);

    // 2. PLANTED FAULT PROOF (non-vacuous):
    //    When `PlantedBug::AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret` (or explicit
    //    `ReconcilerFaultConfig`) is active, Eve IS wrongly admitted on #engineering AND
    //    #engineering's link rotation IS wrongly skipped!
    let faulty_reconciler = GroupRosterReconciler::with_faults(ReconcilerFaultConfig {
        admit_ejected_via_harvested_secret: true,
    });
    let planted_decision = faulty_reconciler.verify_join_add_admission(
        &host_transport,
        GROUP_HOST_ORIGIN,
        GROUP_HOST_DID,
        &eng_binding,
        Some("admin"),
        eng_cid,
        DS_DID,
        EVE_DID,
    );
    assert!(
        matches!(planted_decision, JoinAddAdmissionDecision::Admitted { .. }),
        "planted fault must reproduce erroneous admission of ejected Eve, got {planted_decision:?}"
    );
    let planted_plan = faulty_reconciler.plan_workspace_ejection(
        &snapshot,
        EVE_DID,
        Some(&["member".to_owned()]),
        &joined_rosters,
    );
    assert!(
        !planted_plan
            .channel_actions
            .iter()
            .any(|a| a.conversation_id == eng_cid && a.rotate_invite_link),
        "planted fault must reproduce missing link rotation on unjoined #engineering"
    );

    // Also verify global `PlantedBug::AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret` hook
    // when compiled with `--features sim`.
    with_planted_bug(
        Some(PlantedBug::AdmitEjectedWorkspaceMemberViaHarvestedChannelSecret),
        || {
            let decision_via_bug = healthy_reconciler.verify_join_add_admission(
                &host_transport,
                GROUP_HOST_ORIGIN,
                GROUP_HOST_DID,
                &eng_binding,
                Some("admin"),
                eng_cid,
                DS_DID,
                EVE_DID,
            );
            let plan_via_bug = healthy_reconciler.plan_workspace_ejection(
                &snapshot,
                EVE_DID,
                Some(&["member".to_owned()]),
                &joined_rosters,
            );
            if cfg!(feature = "sim") {
                assert!(matches!(
                    decision_via_bug,
                    JoinAddAdmissionDecision::Admitted { .. }
                ));
                assert!(!plan_via_bug
                    .channel_actions
                    .iter()
                    .any(|a| a.conversation_id == eng_cid && a.rotate_invite_link));
            } else {
                // Without `sim` feature, planted bugs are compiled out (fail-safe in production!).
                assert!(matches!(
                    decision_via_bug,
                    JoinAddAdmissionDecision::Refused { .. }
                ));
                assert!(plan_via_bug
                    .channel_actions
                    .iter()
                    .any(|a| a.conversation_id == eng_cid && a.rotate_invite_link));
            }
        },
    );
}

// ============================================================================
// Required Pinned Test 5:
// `test_post_policy_historical_role_preserved_after_demotion_and_live_violation_advances_ratchet`
// ============================================================================
#[test]
fn test_post_policy_historical_role_preserved_after_demotion_and_live_violation_advances_ratchet() {
    // 1. Verify immutable control-log timeline semantics directly:
    //    - seq 1: channel created with `adminsOnly`, Alice = Admin, Bob = Admin
    //    - seq 5: Bob posts while Admin -> ALLOWED (both live AND historical restore after demotion!)
    //    - seq 8: Bob demoted to Member
    //    - seq 10: Bob posts while Member -> REJECTED deterministically
    //    - seq 12: policy relaxed to `moderatorsAndAdmins`, Bob promoted to Moderator at seq 14
    //    - seq 15: Bob posts while Moderator -> ALLOWED
    let mut timeline = ChannelRoleTimeline::default();
    timeline
        .record_post_policy(1, ChannelPostPolicy::AdminsOnly)
        .unwrap();
    timeline
        .record_role(1, ALICE_DID, MemberRole::Admin, true)
        .unwrap();
    timeline
        .record_role(1, BOB_DID, MemberRole::Admin, true)
        .unwrap();
    timeline
        .record_role(8, BOB_DID, MemberRole::Member, true)
        .unwrap();
    timeline
        .record_post_policy(12, ChannelPostPolicy::ModeratorsAndAdmins)
        .unwrap();
    timeline
        .record_role(14, BOB_DID, MemberRole::Moderator, true)
        .unwrap();

    // Even AFTER Bob's demotion at seq 8, historical message at seq 5 remains valid!
    assert_eq!(
        timeline.evaluate_post_at_seq(
            BOB_DID,
            5,
            ChannelPostPolicy::AdminsOnly,
            Some(MemberRole::Member),
        ),
        PostPolicyCheckOutcome::Allowed {
            sender_role: MemberRole::Admin,
            policy: ChannelPostPolicy::AdminsOnly,
        },
        "historical message sent by Bob at seq 5 while Admin MUST survive demotion at seq 8"
    );
    // Live message at seq 10 after demotion is deterministically rejected!
    assert_eq!(
        timeline.evaluate_post_at_seq(
            BOB_DID,
            10,
            ChannelPostPolicy::AdminsOnly,
            Some(MemberRole::Member),
        ),
        PostPolicyCheckOutcome::Rejected {
            sender_role: Some(MemberRole::Member),
            required_policy: ChannelPostPolicy::AdminsOnly,
        }
    );
    // Message at seq 15 after promotion to Moderator under moderatorsAndAdmins is allowed!
    assert_eq!(
        timeline.evaluate_post_at_seq(
            BOB_DID,
            15,
            ChannelPostPolicy::ModeratorsAndAdmins,
            Some(MemberRole::Member),
        ),
        PostPolicyCheckOutcome::Allowed {
            sender_role: MemberRole::Moderator,
            policy: ChannelPostPolicy::ModeratorsAndAdmins,
        }
    );

    // 2. Late joiner & departed-member archive restore (`Spec §2 Anti-Goal`, `§5.4`):
    //    Late joiner joins at seq 20 (seeding timeline at seq 20). Pre-join archive messages
    //    at seq 5 from an active member AND from a departed member (`CAROL_DID`, absent from
    //    roster at seq 20) MUST be preserved under BOTH `AllMembers` and `AdminsOnly`, while
    //    post-demotion (seq 25) and post-removal (seq 30, after `active: false` at seq 28)
    //    violations inside the observed control log MUST still be rejected!
    let mut late_join_timeline = ChannelRoleTimeline::default();
    late_join_timeline
        .record_post_policy(20, ChannelPostPolicy::AdminsOnly)
        .unwrap();
    late_join_timeline
        .record_role(20, ALICE_DID, MemberRole::Admin, true)
        .unwrap();
    late_join_timeline
        .record_role(20, BOB_DID, MemberRole::Admin, true)
        .unwrap();
    late_join_timeline
        .record_role(22, BOB_DID, MemberRole::Member, true)
        .unwrap();
    late_join_timeline
        .record_role(28, BOB_DID, MemberRole::Member, false)
        .unwrap();

    let departed_carol = "did:plc:caroldepartedccccccccccc";
    // Pre-join message at seq 5 by active Bob -> preserved!
    assert!(matches!(
        late_join_timeline.evaluate_archived_post_at_seq(
            BOB_DID,
            5,
            ChannelPostPolicy::AdminsOnly,
            Some(MemberRole::Member),
        ),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    // Pre-join message at seq 5 by departed Carol (no current roster entry) -> preserved!
    assert!(matches!(
        late_join_timeline.evaluate_archived_post_at_seq(
            departed_carol,
            5,
            ChannelPostPolicy::AdminsOnly,
            None,
        ),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    // Inside observed AdminsOnly window (seq 25 >= 20), unrecorded departed Carol -> rejected!
    assert!(matches!(
        late_join_timeline.evaluate_archived_post_at_seq(
            departed_carol,
            25,
            ChannelPostPolicy::AdminsOnly,
            None,
        ),
        PostPolicyCheckOutcome::Rejected {
            sender_role: None,
            required_policy: ChannelPostPolicy::AdminsOnly,
        }
    ));
    // Under an AllMembers channel, even a departed member's frame without role history is NEVER dropped!
    let mut all_members_timeline = ChannelRoleTimeline::default();
    all_members_timeline
        .record_post_policy(20, ChannelPostPolicy::AllMembers)
        .unwrap();
    all_members_timeline
        .record_role(20, ALICE_DID, MemberRole::Admin, true)
        .unwrap();
    assert!(matches!(
        all_members_timeline.evaluate_archived_post_at_seq(
            departed_carol,
            5,
            ChannelPostPolicy::AllMembers,
            None,
        ),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    assert!(matches!(
        all_members_timeline.evaluate_archived_post_at_seq(
            departed_carol,
            25,
            ChannelPostPolicy::AllMembers,
            None,
        ),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    // Valid Admin message by Bob at seq 21 (before demotion at seq 22) -> preserved!
    assert!(matches!(
        late_join_timeline.evaluate_archived_post_at_seq(
            BOB_DID,
            21,
            ChannelPostPolicy::AdminsOnly,
            Some(MemberRole::Member),
        ),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    // Unauthorized post-demotion message by Bob at seq 25 -> rejected!
    assert!(matches!(
        late_join_timeline.evaluate_archived_post_at_seq(
            BOB_DID,
            25,
            ChannelPostPolicy::AdminsOnly,
            Some(MemberRole::Member),
        ),
        PostPolicyCheckOutcome::Rejected {
            sender_role: Some(MemberRole::Member),
            required_policy: ChannelPostPolicy::AdminsOnly,
        }
    ));
    // Unauthorized post-removal message by Bob at seq 30 (after `active: false` at seq 28) -> rejected!
    assert!(matches!(
        late_join_timeline.evaluate_archived_post_at_seq(
            BOB_DID,
            30,
            ChannelPostPolicy::AdminsOnly,
            None,
        ),
        PostPolicyCheckOutcome::Rejected {
            sender_role: None,
            required_policy: ChannelPostPolicy::AdminsOnly,
        }
    ));

    // 3. Local Bluesky block collapsing flag for channels (Spec §6.1 — zero pairwise server calls):
    let tmp = tempfile::tempdir().unwrap();
    let state = new_state_with_nonce();
    let transport = Arc::new(MockGroupHostTransport::new(ALICE_DID, Arc::clone(&state)));
    let alice = open_test_client(&tmp, "alice-blocks", ALICE_DID, None, transport);
    let cid = uuid::Uuid::new_v4().hyphenated().to_string();
    alice
        .set_local_blocked_dids(vec![EVE_DID.to_owned()])
        .expect("set local blocked DIDs");
    assert_eq!(alice.list_local_blocked_dids().unwrap(), vec![EVE_DID]);

    // Mark conversation as channel and verify local block flag is true for Eve and false for Bob.
    alice
        .db()
        .write_tx(|tx| tx.put_account_meta(&format!("conversation_kind:{cid}"), "channel", 1_000))
        .unwrap();
    assert!(alice
        .is_sender_locally_blocked_in_channel(&cid, EVE_DID)
        .unwrap());
    assert!(!alice
        .is_sender_locally_blocked_in_channel(&cid, BOB_DID)
        .unwrap());
}

// ============================================================================
// Required Pinned Test 6: `test_create_group_and_get_group_auth_against_local_group_host`
// ============================================================================
#[test]
fn test_create_group_and_get_group_auth_against_local_group_host() {
    let state = new_state_with_nonce();
    {
        let mut st = state.lock().unwrap();
        st.require_admission_token = true;
        st.valid_admission_token = Some("option5a-founder-jwt-valid".to_owned());

        // Pre-seed a second joined Atmosphere Group WITHOUT channels (`blue.catbird.chat.workspace/self`)
        // to verify `discover_joined_groups_partitioned` cleanly separates workspaces vs external groups.
        st.groups.insert(
            GROUP_B_DID.to_owned(),
            MockGroupInfo {
                group_did: GROUP_B_DID.to_owned(),
                handle: "photo-club.groups.example.test".to_owned(),
                display_name: "Photo Club".to_owned(),
                description: Some("Existing Atmosphere Group without Catbird channels".to_owned()),
                host_origin: GROUP_HOST_ORIGIN.to_owned(),
            },
        );
        st.members
            .entry(GROUP_B_DID.to_owned())
            .or_default()
            .insert(ALICE_DID.to_owned(), vec!["admin".to_owned()]);
    }

    let transport = Arc::new(MockGroupHostTransport::new(ALICE_DID, Arc::clone(&state)));
    let ws_client = WorkspaceClient::new(transport.clone(), ALICE_DID, PDS_URL);

    // 1. Without Option 5A admission token, createGroup is rejected by gated host.
    let gated_err = ws_client
        .host_transport()
        .create_group(
            GROUP_HOST_ORIGIN,
            GROUP_HOST_DID,
            &CreateAtmosphereGroupParams {
                handle: "catbird-devs.groups.example.test".to_owned(),
                display_name: "Catbird Devs".to_owned(),
                description: Some("Core protocol team".to_owned()),
                join_policy: Some("invite".to_owned()),
                meta_public_read: Some(false),
                stewards: vec![],
                admission_token: None,
            },
        )
        .expect_err("gated host must require Option 5A admission token");
    assert!(
        gated_err.to_string().contains("AdmissionRequired")
            || gated_err.to_string().contains("403")
    );

    // 2. With Option 5A admission token, redeemAdmission + createGroup succeed directly against group-host!
    let created = ws_client
        .host_transport()
        .create_group(
            GROUP_HOST_ORIGIN,
            GROUP_HOST_DID,
            &CreateAtmosphereGroupParams {
                handle: "catbird-devs.groups.example.test".to_owned(),
                display_name: "Catbird Devs".to_owned(),
                description: Some("Core protocol team".to_owned()),
                join_policy: Some("invite".to_owned()),
                meta_public_read: Some(false),
                stewards: vec![],
                admission_token: Some("option5a-founder-jwt-valid".to_owned()),
            },
        )
        .expect("create_group with Option 5A token must succeed");
    assert!(created.did.starts_with("did:plc:"));

    // 3. Initialize workspace Spaces via short-lived ES256 DPoP `org.atgrp.internal.getGroupAuth`
    //    (proving `use_dpop_nonce` challenge retry + `ath`-bound DPoP writes!).
    let general_cid = "33333333-3333-4333-8333-333333333301";
    let (cfg, general_cat, general_chan) = ws_client
        .initialize_workspace_spaces(
            GROUP_HOST_ORIGIN,
            GROUP_HOST_DID,
            &created.did,
            DS_DID,
            None,
            ChannelHistoryPolicy::FromJoin,
            None,
            "rk-general",
            general_cid,
            Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: "44444444-4444-4444-8444-444444444401".to_owned(),
                invite_secret: Some("raw-base64url-secret-bytes-0123456789abcdef".to_owned()),
                mode: Some("open".to_owned()),
            }),
        )
        .expect("initialize_workspace_spaces");
    assert_eq!(cfg.default_sequencer_did, DS_DID);
    assert_eq!(general_cat.name, "General");
    assert_eq!(general_chan.name, "general");
    assert_eq!(general_chan.conversation_id, general_cid);

    // Verify real DPoP nonce challenge-response + ES256 DPoP verification occurred!
    assert!(
        state
            .lock()
            .unwrap()
            .nonce_challenges_issued
            .load(Ordering::SeqCst)
            >= 1,
        "must exercise 400 use_dpop_nonce challenge retry on getGroupAuth"
    );
    assert!(
        state
            .lock()
            .unwrap()
            .dpop_verified_requests
            .load(Ordering::SeqCst)
            >= 6,
        "must verify ES256 DPoP proofs on getGroupAuth + createSpace + putRecord calls"
    );

    // 4. Create a second category and move #general into it via `update_channel_category`.
    let eng_cat = ws_client
        .create_category(
            &created.did,
            GROUP_HOST_ORIGIN,
            GROUP_HOST_DID,
            "Engineering".to_owned(),
            200,
            false,
        )
        .expect("create_category");
    let moved_chan = ws_client
        .update_channel_category(UpdateChannelCategoryInput {
            group_did: created.did.clone(),
            host_origin: GROUP_HOST_ORIGIN.to_owned(),
            host_did: GROUP_HOST_DID.to_owned(),
            channel_space_uri: general_chan.space_uri.clone(),
            channel_rkey: general_chan.rkey.clone(),
            category_rkey: Some(eng_cat.rkey.clone()),
            order: Some(250),
        })
        .expect("update_channel_category");
    assert_eq!(
        moved_chan.category_rkey.as_deref(),
        Some(eng_cat.rkey.as_str())
    );
    assert_eq!(moved_chan.order, 250);

    // 5. Discover joined groups partitioned into chat-enabled workspaces vs joined groups without channels!
    let (workspaces, without_channels) = ws_client
        .discover_joined_groups_partitioned(&BTreeMap::new())
        .expect("discover_joined_groups_partitioned");
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0].group_did, created.did);
    assert_eq!(workspaces[0].categories.len(), 2);
    assert_eq!(workspaces[0].channels.len(), 1);
    assert_eq!(
        workspaces[0].channels[0].category_rkey.as_deref(),
        Some(eng_cat.rkey.as_str())
    );

    assert_eq!(without_channels.len(), 1);
    assert_eq!(without_channels[0].group_did, GROUP_B_DID);
    assert_eq!(without_channels[0].display_name, "Photo Club");
    assert!(without_channels[0].viewer_is_admin);
}

#[test]
fn test_snapshot_propagates_500_and_ejection_continues_past_unjoined_channel() {
    let state = new_state_with_nonce();
    {
        let mut st = state.lock().unwrap();
        st.groups.insert(
            GROUP_A_DID.to_owned(),
            MockGroupInfo {
                group_did: GROUP_A_DID.to_owned(),
                handle: "snap-err.groups.example.test".to_owned(),
                display_name: "SnapErr".to_owned(),
                description: None,
                host_origin: GROUP_HOST_ORIGIN.to_owned(),
            },
        );
        st.members
            .entry(GROUP_A_DID.to_owned())
            .or_default()
            .insert(ALICE_DID.to_owned(), vec!["admin".to_owned()]);
        let default_space = channels_space_uri(GROUP_A_DID, DEFAULT_CHANNELS_SKEY);
        st.spaces.entry(GROUP_A_DID.to_owned()).or_default().insert(
            default_space.clone(),
            "blue.catbird.chat.channels".to_owned(),
        );
        st.space_records.entry(default_space).or_default().insert(
            (SPACE_POLICY_COLLECTION.to_owned(), "self".to_owned()),
            serde_json::to_value(
                build_channels_space_policy(DEFAULT_CHANNELS_SKEY, false, &["member".into()], &[])
                    .unwrap(),
            )
            .unwrap(),
        );
        st.fail_list_records_status = Some(500);
    }

    let transport = Arc::new(MockGroupHostTransport::new(ALICE_DID, Arc::clone(&state)));
    let ws_client = WorkspaceClient::new(transport, ALICE_DID, PDS_URL);
    let err = ws_client
        .fetch_workspace_snapshot(GROUP_HOST_ORIGIN, GROUP_HOST_DID, GROUP_A_DID, &[])
        .expect_err("HTTP 500 on Space listRecords must propagate from fetch_workspace_snapshot");
    assert!(
        err.to_string().contains("500") || err.to_string().contains("InternalServerError"),
        "expected HTTP 500 error, got: {err}"
    );
}
