// Included beside native_archive.rs in native_client. Authentication stays request-scoped.
#[cfg(feature = "labyrinth")]
mod native_archive_space_auth {
    use super::{
        NativeArchiveGateway, PlatformHttpResponse, VerifiedArchiveInventory, VerifiedArchiveRecord,
    };
    use crate::labyrinth::decoupled::{
        extract_atproto_public_key, parse_did_document, verify_delegated_space_credential_with_key,
    };
    use crate::client::live_sync::prefetch::{bounded_parallel_map, READ_AHEAD_CONCURRENCY};
    use crate::labyrinth::{LabyrinthSpaceRequest, LabyrinthSpaceResponse};
    use http::{HeaderMap, HeaderName, HeaderValue};
    use labyrinth_protocol::capability::{
        derive_space_read_capability_keypair, mint_space_read_cap_jwt, SpaceReadCapClaims,
        SPACE_READ_CAP_MAX_LIFETIME_SECS,
    };
    use petrel_spaces::http_signature::sign_credential_request_minimal;
    use petrel_spaces::kem::encapsulate_p256_with_ephemeral;
    use petrel_spaces::mac_header::{
        format_accept_signature, verify_commit_mac, verify_record_mac, MacProfile,
    };
    use petrel_spaces::star::{read_star_repo_authenticated, StarRepo};
    use petrel_spaces::{
        extract_kem_key, Did, LtHash, Nsid, RecordKey, SigningKeyPair, SpaceDidDocument,
        SpaceDidService, SpaceError, SpaceRef, SpaceVerificationMethod, LTHASH_BYTES,
    };
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};
    use zeroize::Zeroizing;

    const ACCEPT_SIGNATURE_HEADER: &str = "accept-signature";
    const COMMIT_MAC_HEADER: &str = "atproto-space-commit";
    const RECORD_MAC_HEADER: &str = "atproto-space-record";
    const SIGNATURE_HEADER: &str = "signature";
    const SIGNATURE_INPUT_HEADER: &str = "signature-input";
    const MAX_COMPACT_JWT_BYTES: usize = 8 * 1024;
    const ATPROTO_KEY_ID: &str = "#atproto";
    const MAX_JTI_BYTES: usize = 128;
    const MAX_IAT_LEAD_SECS: u64 = 15;
    const WRITER_INVENTORY_DOMAIN: &str = "atproto-space-writer-inventory-v1";

    fn compute_dagcbor_cid(bytes: &[u8]) -> cid::Cid {
        petrel_core::Cid::for_dag_cbor(bytes)
            .to_string()
            .parse()
            .expect("petrel-core CID is valid cid::Cid")
    }

    fn validate_canonical_dagcbor_record(bytes: &[u8]) -> Result<(), String> {
        let value: petrel_core::Value =
            petrel_core::from_dag_cbor(bytes).map_err(|e| e.to_string())?;
        let reencoded = petrel_core::to_dag_cbor(&value).map_err(|e| e.to_string())?;
        if reencoded != bytes {
            return Err("non-canonical DAG-CBOR record".into());
        }
        Ok(())
    }

    fn space_record_uri(
        space: &SpaceRef,
        writer: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<String, String> {
        let author = Did::parse(writer).map_err(|e| e.to_string())?;
        let collection = Nsid::parse(collection).map_err(|e| e.to_string())?;
        let key = RecordKey::parse(rkey).map_err(|e| e.to_string())?;
        space
            .record_uri(&author, &collection, &key)
            .map(|uri| uri.as_str().to_owned())
            .map_err(|e| e.to_string())
    }

    fn doc_kem_key(doc: &SpaceDidDocument) -> Option<String> {
        extract_kem_key(doc).ok().map(|(_, k)| k)
    }

    fn owner_cfg_did_document(
        cfg: &super::OwnerSpaceAuthConfig,
    ) -> Result<SpaceDidDocument, String> {
        let host_did = Did::parse(&cfg.host_did)
            .map_err(|e| format!("native_space_invalid_owner_host_did: {e}"))?;
        let mut verification_methods = Vec::new();
        if let Some(ref pk) = cfg.host_atproto_key {
            verification_methods.push(SpaceVerificationMethod {
                id: format!("{}#atproto", host_did.as_str()),
                kind: "Multikey".to_owned(),
                controller: host_did.clone(),
                public_key_multibase: Some(pk.multikey()),
                public_key_jwk: None,
            });
        }
        if let Some(ref kem_did_key) = cfg.host_kem_did_key {
            if let Some(mb) = kem_did_key.strip_prefix("did:key:") {
                verification_methods.push(SpaceVerificationMethod {
                    id: format!("{}#atproto_kem", host_did.as_str()),
                    kind: "Multikey".to_owned(),
                    controller: host_did.clone(),
                    public_key_multibase: Some(mb.to_owned()),
                    public_key_jwk: None,
                });
            }
        }
        Ok(SpaceDidDocument {
            id: host_did.clone(),
            context: Vec::new(),
            also_known_as: Vec::new(),
            services: vec![
                SpaceDidService {
                    id: format!("{}#atproto_spaces", host_did.as_str()),
                    kind: "AtprotoSpaces".to_owned(),
                    service_endpoint: Some(cfg.host_endpoint.clone()),
                },
                SpaceDidService {
                    id: format!("{}#atproto_space_host", host_did.as_str()),
                    kind: "AtprotoSpaceHost".to_owned(),
                    service_endpoint: Some(cfg.host_endpoint.clone()),
                },
            ],
            verification_methods,
        })
    }

    /// Adds one `listWriters` row to the inventory commitment. This must match the Space hosts
    /// byte for byte (mls-ds `space_host::wire::add_inventory_entry`): the domain, then each text
    /// field behind its big-endian `u16` length, then the 32-byte repository commitment.
    fn lthash_add_inventory_entry(
        hash: &mut LtHash,
        did: &str,
        repo_rev: &str,
        space_rev: &str,
        data: &[u8; 32],
    ) -> Result<(), String> {
        let mut hasher = petrel_crypto::blake3::Hasher::new();
        hasher.update(WRITER_INVENTORY_DOMAIN.as_bytes());
        for field in [did, repo_rev, space_rev] {
            let length = u16::try_from(field.len())
                .map_err(|_| "native_space_inventory_field_too_long".to_owned())?;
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
        Ok(())
    }

    struct WriterSyncState {
        latest_rev: Option<String>,
        cid_by_path: BTreeMap<String, cid::Cid>,
        lt_hash: LtHash,
    }

    impl WriterSyncState {
        fn empty() -> Self {
            Self {
                latest_rev: None,
                cid_by_path: BTreeMap::new(),
                lt_hash: LtHash::new(),
            }
        }
    }

    const GET_RECORD: &str = "com.atproto.space.getRecord";
    const GET_REPO: &str = "com.atproto.space.getRepo";
    const LIST_RECORDS: &str = "com.atproto.space.listRecords";
    const LIST_WRITERS: &str = "com.atproto.space.listWriters";
    const LIST_OPS: &str = "com.atproto.space.listRepoOps";
    const MAX_BODY: usize = crate::labyrinth::space::MAX_SPACE_XRPC_RESPONSE_BYTES;
    const MAX_INVENTORY_PAGES: usize = 1_000;
    const MAX_INVENTORY_WRITERS: usize = 100_000;
    const MAX_INVENTORY_BYTES: usize = 64 * 1024 * 1024;
    #[cfg(test)]
    thread_local! {
        static TEST_MAX_INVENTORY_BYTES: std::cell::Cell<Option<usize>> =
            const { std::cell::Cell::new(None) };
    }

    fn effective_max_inventory_bytes() -> usize {
        #[cfg(test)]
        {
            TEST_MAX_INVENTORY_BYTES.with(|cell| cell.get().unwrap_or(MAX_INVENTORY_BYTES))
        }
        #[cfg(not(test))]
        {
            MAX_INVENTORY_BYTES
        }
    }
    /// mls-ds `space_host`: the authority's signed refusal of a credential request.
    const SPACE_DENIAL_TYP: &str = "catbird-space-denial+jwt";
    const SPACE_DENIAL_REASON: &str = "notActiveMember";
    const SPACE_DENIAL_MAX_LIFETIME_SECS: u64 = 60;
    /// Reuse a verified PoP Space credential until 30 s before its JWT `exp`.
    const SPACE_CREDENTIAL_EXPIRY_MARGIN_SECS: u64 = 30;
    /// In-memory TTL for resolved Space DID documents (preserves D1 PDS routing).
    const SPACE_DID_DOC_CACHE_TTL_SECS: u64 = 60;
    const MAX_CACHED_SPACE_CREDENTIALS: usize = 256;
    const MAX_CACHED_SPACE_DOCUMENTS: usize = 256;

    type NegotiatedMacSecret = (String, Zeroizing<[u8; 32]>);

    pub(in crate::client) struct Credential {
        jwt: Zeroizing<String>,
        key: SigningKeyPair,
        expires_at: u64,
    }

    struct ReadContext {
        space: SpaceRef,
        writer: String,
        personal: bool,
        kem_key: Option<String>,
        credential: std::sync::Arc<Credential>,
        owner_cfg: Option<super::OwnerSpaceAuthConfig>,
    }

    #[derive(Deserialize)]
    struct TokenOutput {
        token: String,
    }
    #[derive(Deserialize)]
    struct CredentialOutput {
        credential: String,
    }
    #[derive(Deserialize)]
    struct RecordEnvelope {
        uri: String,
        cid: String,
    }
    #[derive(Deserialize)]
    struct ListedRecord {
        collection: String,
        rkey: String,
        cid: String,
        uri: Option<String>,
        repo: Option<String>,
        space: Option<String>,
    }
    #[derive(Deserialize)]
    struct ListedPage {
        records: Vec<ListedRecord>,
        cursor: Option<String>,
    }
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    struct Commit {
        space: String,
        repo: String,
        rev: String,
        ver: u64,
        #[serde(with = "crate::atproto_bytes")]
        data: Vec<u8>,
    }

    // Read shapes of `com.atproto.space.{getRecord,listRecords,listRepoOps}` as the
    // deployed Space hosts serve them. Petrel's generated outputs follow the newer
    // lexicon (`at:space/` Space refs, a required nullable `prev`), which deployed
    // hosts do not send yet, so these mirror the pre-Petrel decoding: unknown
    // fields are dropped and record values are AT Protocol data-model values.
    #[derive(Clone, Debug, Deserialize)]
    struct GetRecordOutput {
        uri: String,
        cid: String,
        value: petrel_core::Value,
    }
    #[derive(Clone, Debug, Deserialize)]
    struct ListRecordsOutput {
        records: Vec<ListRecordsRecord>,
    }
    #[derive(Clone, Debug, Deserialize)]
    struct ListRecordsRecord {
        #[serde(default)]
        value: Option<petrel_core::Value>,
    }
    #[derive(Clone, Debug, Deserialize, Serialize)]
    struct ListRepoOpsOutput {
        commit: Commit,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        ops: Vec<ListRepoOpsEntry>,
    }
    #[derive(Clone, Debug, Deserialize, Serialize)]
    struct ListRepoOpsEntry {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cid: Option<String>,
        collection: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prev: Option<String>,
        rev: String,
        rkey: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<petrel_core::Value>,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(tag = "$type")]
    enum InventoryWriterItem {
        #[serde(rename = "com.atproto.space.defs#repoWrite", rename_all = "camelCase")]
        RepoWrite {
            repo: String,
            repo_rev: String,
            space_rev: String,
            #[serde(with = "crate::atproto_bytes")]
            data: Vec<u8>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            prev_space_rev: Option<String>,
        },
        #[serde(
            rename = "com.atproto.space.defs#repoRemoved",
            rename_all = "camelCase"
        )]
        RepoRemoved {
            repo: String,
            space_rev: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            prev_space_rev: Option<String>,
        },
    }

    impl InventoryWriterItem {
        fn repo_did(&self) -> &str {
            match self {
                Self::RepoWrite { repo, .. } | Self::RepoRemoved { repo, .. } => repo,
            }
        }
    }

    #[derive(Clone, Debug)]
    struct ActiveInventoryRepo {
        did: String,
        repo_rev: String,
        space_rev: String,
        data: [u8; 32],
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    struct InventoryPage {
        #[serde(default)]
        repos: Vec<InventoryWriterItem>,
        complete: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        commit: Commit,
    }

    #[derive(Deserialize)]
    struct CommitEnvelope {
        commit: Option<Commit>,
        cursor: Option<String>,
    }
    #[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
    struct OpStub {
        collection: String,
        rkey: String,
        rev: String,
        cid: Option<String>,
        prev: Option<String>,
    }
    #[derive(Deserialize)]
    struct OpsPage {
        ops: Vec<OpStub>,
    }
    /// Record JSON exactly as served. Re-rendering jacquard `Data` pads atproto `$bytes`,
    /// which labyrinth's strict codec rejects; it is released only after verification.
    #[derive(Deserialize)]
    struct ServedValue {
        value: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct ServedOps {
        ops: Vec<ServedValue>,
    }

    impl NativeArchiveGateway {
        pub(super) async fn execute_authenticated_space(
            &self,
            request: LabyrinthSpaceRequest,
        ) -> Result<LabyrinthSpaceResponse, String> {
            let params = parse_query(&request)?;
            // The platform callback owns the account's OAuth/DPoP session, including
            // refresh. Never replace OAuth writes with a Space credential presentation.
            if request.method == "POST"
                || (request.method == "GET"
                    && request.nsid == "com.atproto.space.listSpaces"
                    && request.body.is_none())
            {
                let mut target_endpoint = self.config.pds_endpoint.clone();
                if request.method == "POST" {
                    if let Some(raw) = request.body.as_deref() {
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(raw) {
                            if request.nsid == "com.atproto.space.createSpace"
                                && v.get("spaceType").and_then(serde_json::Value::as_str)
                                    == Some("blue.catbird.partridge.mailbox")
                                && matches!(self.account_has_atproto_kem(), Ok(false))
                            {
                                return Err("native_space_writer_missing_atproto_kem".into());
                            }
                            if let Some(sp_str) = v.get("space").and_then(serde_json::Value::as_str)
                            {
                                if let Ok(parsed_sp) = SpaceRef::parse(sp_str) {
                                    if let Some(cfg) =
                                        self.auth_cache.get_owner_space(parsed_sp.as_str())
                                    {
                                        target_endpoint = cfg.host_endpoint;
                                    }
                                }
                            }
                        }
                    }
                    // Any write can change a cached snapshot: the next listing takes a fresh one.
                    self.star_snapshots
                        .lock()
                        .map_err(|_| "native_space_star_snapshot_cache_poisoned")?
                        .clear();
                }
                let mut headers = request.headers;
                if let Some(content_type) = request.content_type {
                    headers.push(("content-type".into(), content_type));
                }
                return self
                    .execute(
                        &target_endpoint,
                        request.method,
                        request.path,
                        headers,
                        request.body,
                    )
                    .and_then(bounded)
                    .map(into_response);
            }
            if request.method != "GET" || request.body.is_some() {
                return Err("native_space_invalid_read_method".into());
            }
            let writer_endpoint = match request.nsid.as_str() {
                GET_RECORD
                | LIST_RECORDS
                | LIST_OPS
                | "com.atproto.space.getRepo"
                | "com.atproto.space.getLatestCommit"
                | "com.atproto.space.getBlob" => true,
                "com.atproto.space.getSpace" | LIST_WRITERS => false,
                _ => return Err(format!("native_space_unsupported_read: {}", request.nsid)),
            };
            if request.headers.iter().any(|(name, _)| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "authorization"
                        | "atproto-space-audience"
                        | "atproto-space-want-mac"
                        | "accept-signature"
                        | "signature"
                        | "signature-input"
                )
            }) {
                return Err("native_space_conflicting_auth_headers".into());
            }
            let space = SpaceRef::parse(required(&params, "space")?)
                .map_err(|e| format!("native_space_invalid_space: {e}"))?;
            let writer = if writer_endpoint {
                required(&params, "repo")?.to_owned()
            } else {
                space.space_did().as_str().to_owned()
            };
            if Did::parse(&writer).is_err() {
                return Err("native_space_invalid_writer".into());
            }
            let personal = space.space_type().as_str() == "blue.catbird.partridge.mailbox";
            if personal {
                if space.space_did().as_str() != self.config.account_did
                    || space.skey().as_str() != "self"
                    || writer != self.config.account_did
                {
                    return Err("native_space_personal_mailbox_binding_mismatch".into());
                }
            } else if space.space_type().as_str() != "blue.catbird.partridge.conversation" {
                return Err("native_space_unsupported_space_type".into());
            }
            let owner_cfg = self.auth_cache.get_owner_space(space.as_str());
            let authority = if let Some(ref cfg) = owner_cfg {
                if space.space_did().as_str() != cfg.writer_did {
                    return Err("native_space_owner_authority_mismatch".into());
                }
                std::sync::Arc::new(owner_cfg_did_document(cfg)?)
            } else {
                self.space_document(space.space_did().as_str())?
            };
            let authority_kem = doc_kem_key(&authority);
            let kem_key = if owner_cfg.is_some() || writer == authority.id.as_str() {
                authority_kem.clone()
            } else {
                doc_kem_key(&*self.space_document(&writer)?)
            };
            // A personal mailbox read that requires HPKE Export MAC verification cannot succeed
            // without the account's `#atproto_kem` key. Fail immediately before wasting
            // `getDelegationToken` and `authorizeSpaceSync` roundtrips.
            let personal_needs_mac = personal
                && matches!(
                    request.nsid.as_str(),
                    GET_RECORD
                        | LIST_RECORDS
                        | "com.atproto.space.getBlob"
                        | LIST_WRITERS
                        | LIST_OPS
                        | GET_REPO
                        | "com.atproto.space.getLatestCommit"
                );
            if personal_needs_mac && kem_key.is_none() {
                return Err("native_space_writer_missing_atproto_kem".into());
            }
            // Only the Space authority can deny membership: the account PDS for its personal
            // mailbox, over the account's own session; for an owner-authority conversation Space,
            // direct capability-proof exchange at `#atproto_spaces`; for a legacy sequencer Space,
            // its signed denial relayed by the home DS.
            let (cred_res, from_cache) = self.space_credential(
                &space,
                personal,
                std::sync::Arc::clone(&authority),
                owner_cfg.as_ref(),
                false,
            )?;
            let credential = match cred_res {
                Ok(cred) => cred,
                Err(denied) => return Ok(into_response(denied)),
            };
            let first_attempt = self.execute_authenticated_space_read(
                &request.nsid,
                &request.path,
                &request.headers,
                &params,
                &space,
                &writer,
                personal,
                kem_key.clone(),
                authority_kem.clone(),
                credential,
                owner_cfg.clone(),
            );
            if from_cache {
                let stale_cached_auth = match &first_attempt {
                    Ok(resp) => resp.status == 401,
                    Err(err) => {
                        err.starts_with(super::NATIVE_UNAUTHENTICATED_DENIAL)
                            || err.contains("HTTP 401")
                    }
                };
                if stale_cached_auth {
                    self.evict_cached_space_credential(&space, personal);
                    let (fresh_res, _) = self.space_credential(
                        &space,
                        personal,
                        authority,
                        owner_cfg.as_ref(),
                        true,
                    )?;
                    let fresh_cred = match fresh_res {
                        Ok(cred) => cred,
                        Err(denied) => return Ok(into_response(denied)),
                    };
                    let retry = self.execute_authenticated_space_read(
                        &request.nsid,
                        &request.path,
                        &request.headers,
                        &params,
                        &space,
                        &writer,
                        personal,
                        kem_key,
                        authority_kem,
                        fresh_cred,
                        owner_cfg,
                    )?;
                    return bounded(retry).map(into_response);
                }
            }
            bounded(first_attempt?).map(into_response)
        }

        #[allow(clippy::too_many_arguments)]
        fn execute_authenticated_space_read(
            &self,
            nsid: &str,
            path: &str,
            headers: &[(String, String)],
            params: &BTreeMap<String, String>,
            space: &SpaceRef,
            writer: &str,
            personal: bool,
            kem_key: Option<String>,
            authority_kem: Option<String>,
            credential: std::sync::Arc<Credential>,
            owner_cfg: Option<super::OwnerSpaceAuthConfig>,
        ) -> Result<PlatformHttpResponse, String> {
            let is_owner_shard = owner_cfg.is_some();
            let mut context = ReadContext {
                space: space.clone(),
                writer: writer.to_owned(),
                personal,
                kem_key,
                credential,
                owner_cfg,
            };
            if !is_owner_shard
                && context.space.space_type().as_str() == "blue.catbird.partridge.conversation"
                && matches!(nsid, GET_RECORD | LIST_RECORDS)
            {
                // Conversation records are listed only from a verified writer inventory. A listing
                // with none verified yet (unsend, leave, purge of the own repo) verifies it first.
                if nsid == LIST_RECORDS && !self.inventory_verified(&context.space)? {
                    self.verify_space_inventory(&mut context, authority_kem)?;
                }
                if self.inventory_verified(&context.space)? {
                    let mut cached = PlatformHttpResponse {
                        status: 200,
                        headers: vec![],
                        body: vec![],
                    };
                    if nsid == GET_RECORD {
                        self.release_verified_inventory_record(&context, params, &mut cached)?;
                    } else {
                        self.release_verified_inventory_records(&context, params, &mut cached)?;
                    }
                    self.space_credential_live(&context)?;
                    return Ok(cached);
                }
            }
            if (context.personal || is_owner_shard) && nsid == LIST_RECORDS {
                if let Some(cached) = self.release_star_snapshot_records(&context, params)? {
                    self.space_credential_live(&context)?;
                    return Ok(cached);
                }
            }
            let mac_profile = match nsid {
                GET_RECORD | LIST_RECORDS | "com.atproto.space.getBlob" => Some(MacProfile::Record),
                LIST_WRITERS | LIST_OPS | GET_REPO | "com.atproto.space.getLatestCommit" => {
                    Some(MacProfile::Commit)
                }
                _ => None,
            };
            // Uncached `listRecords` always verifies every record via `getRecord`; asking the
            // host to omit inline values avoids transferring and decoding payloads twice while
            // `verify_listed_records` still honors the caller's original `excludeValues` flag.
            let outbound_path = if nsid == LIST_RECORDS {
                let mut wire_params = params.clone();
                wire_params.insert("excludeValues".into(), "true".into());
                std::borrow::Cow::Owned(query_path(LIST_RECORDS, &wire_params))
            } else {
                std::borrow::Cow::Borrowed(path)
            };
            let (mut response, negotiated) = self.space_read(
                &context,
                nsid,
                &outbound_path,
                headers.to_vec(),
                mac_profile,
            )?;
            if !(200..300).contains(&response.status) {
                return Ok(response);
            }
            match nsid {
                GET_RECORD => {
                    let (full, value) = verify_record(
                        &context,
                        params,
                        &response,
                        negotiated
                            .as_ref()
                            .ok_or("native_space_missing_request_secret")?,
                    )?;
                    response.body = serde_json::to_vec(&serde_json::json!({
                        "uri": full.uri,
                        "cid": full.cid,
                        "value": value
                    }))
                    .map_err(|e| format!("native_space_encode_record: {e}"))?;
                }
                LIST_RECORDS => self.verify_listed_records(&context, params, &mut response)?,
                LIST_WRITERS => self
                    .verify_inventory(
                        &mut context,
                        params,
                        &mut response,
                        negotiated
                            .as_ref()
                            .ok_or("native_space_missing_request_secret")?,
                    )
                    .map_err(|error| {
                        if error.starts_with("WriterRollback:") {
                            error
                        } else {
                            format!("ArchiveInventoryIncomplete: {error}")
                        }
                    })?,
                GET_REPO => {
                    let parsed = verify_star(
                        &context,
                        &response,
                        negotiated
                            .as_ref()
                            .ok_or("native_space_missing_request_secret")?,
                    )?;
                    self.observe_writer_rev(
                        context.space.as_str(),
                        &context.writer,
                        parsed.metadata.rev.as_str(),
                    )?;
                }
                LIST_OPS => {
                    let head = self.verify_repo_ops(
                        &context,
                        &mut response,
                        negotiated
                            .as_ref()
                            .ok_or("native_space_missing_request_secret")?,
                        params,
                        None,
                    )?;
                    self.observe_writer_rev(context.space.as_str(), &context.writer, &head.rev)?;
                }
                "com.atproto.space.getLatestCommit" => {
                    let envelope: CommitEnvelope = decode(&response.body, "commit envelope")?;
                    let commit = envelope.commit.ok_or("native_space_missing_commit")?;
                    verify_commit(
                        &context,
                        &response,
                        negotiated
                            .as_ref()
                            .ok_or("native_space_missing_request_secret")?,
                        &commit,
                    )?;
                    self.observe_writer_rev(context.space.as_str(), &context.writer, &commit.rev)?;
                    response.body = serde_json::to_vec(&serde_json::json!({"commit": commit}))
                        .map_err(|e| format!("native_space_encode_commit: {e}"))?;
                }
                "com.atproto.space.getBlob" => {
                    verify_blob(required(params, "cid")?, &response.body)?
                }
                _ => {}
            }
            self.space_credential_live(&context)?;
            Ok(response)
        }

        fn writer_rev_floors_state_key(&self) -> String {
            format!(
                "native.writer_rev_floors:{}",
                crate::labyrinth::space::thread_placement_key(&self.config.account_did)
            )
        }

        fn writer_rev_floors_placements_key(&self) -> String {
            format!(
                "native.placements:{}",
                crate::labyrinth::SessionDeps::writer_rev_floors_key(&self.config.account_did)
            )
        }

        pub(super) fn load_persisted_writer_rev_floors(
            &self,
        ) -> Result<BTreeMap<(String, String), String>, String> {
            let key = self.writer_rev_floors_state_key();
            let placements_key = self.writer_rev_floors_placements_key();
            let (raw_a, raw_b) = self
                .db
                .read_tx(|tx| {
                    Ok((
                        tx.get_labyrinth_state(&key)?,
                        tx.get_labyrinth_state(&placements_key)?,
                    ))
                })
                .map_err(|e: crate::MLSError| e.to_string())?;
            let mut out = BTreeMap::new();
            for raw in [raw_a, raw_b].into_iter().flatten() {
                let list: Vec<(String, String, String)> = serde_json::from_slice(&raw)
                    .map_err(|e| format!("native_space_invalid_writer_rev_floors: {e}"))?;
                for (space, author, rev) in list {
                    if labyrinth::store::validate_writer_rev_floor(&space, &author, &rev).is_ok() {
                        let k = (space, author);
                        match out.get(&k) {
                            Some(cur) if cur >= &rev => {}
                            Some(_) => {
                                out.insert(k, rev);
                            }
                            None if out.len() < labyrinth::store::MAX_WRITER_FLOOR_ENTRIES => {
                                out.insert(k, rev);
                            }
                            None => {}
                        }
                    }
                }
            }
            Ok(out)
        }

        pub(super) fn persist_writer_rev_floors(
            &self,
            floors: &BTreeMap<(String, String), String>,
        ) -> Result<(), String> {
            let key = self.writer_rev_floors_state_key();
            let placements_key = self.writer_rev_floors_placements_key();
            let now_ms = self.hooks.now_ms();
            self.db
                .write_tx(|tx| {
                    let mut merged: BTreeMap<(String, String), String> = BTreeMap::new();
                    for state_key in [&key, &placements_key] {
                        if let Some(raw) = tx.get_labyrinth_state(state_key)? {
                            for (s, a, r) in
                                serde_json::from_slice::<Vec<(String, String, String)>>(&raw)
                                    .unwrap_or_default()
                            {
                                if labyrinth::store::validate_writer_rev_floor(&s, &a, &r).is_ok() {
                                    let k = (s, a);
                                    if merged.get(&k).is_none_or(|cur| cur < &r) {
                                        merged.insert(k, r);
                                    }
                                }
                            }
                        }
                    }
                    for ((space, author), rev) in floors {
                        if labyrinth::store::validate_writer_rev_floor(space, author, rev).is_err()
                        {
                            continue;
                        }
                        let k = (space.clone(), author.clone());
                        match merged.get(&k) {
                            Some(cur) if cur.as_str() >= rev.as_str() => {}
                            Some(_) => {
                                merged.insert(k, rev.clone());
                            }
                            None if merged.len() < labyrinth::store::MAX_WRITER_FLOOR_ENTRIES => {
                                merged.insert(k, rev.clone());
                            }
                            None => {}
                        }
                    }
                    let encoded_list: Vec<(&str, &str, &str)> = merged
                        .iter()
                        .map(|((s, a), r)| (s.as_str(), a.as_str(), r.as_str()))
                        .collect();
                    let raw = serde_json::to_vec(&encoded_list)
                        .map_err(|e| crate::MLSError::Internal(e.to_string()))?;
                    tx.put_labyrinth_state(&key, &raw, now_ms)?;
                    tx.put_labyrinth_state(&placements_key, &raw, now_ms)
                })
                .map_err(|e| e.to_string())
        }

        fn check_writer_rev_against_floors(
            floors: &BTreeMap<(String, String), String>,
            space: &str,
            writer: &str,
            rev: &str,
        ) -> Result<(), String> {
            labyrinth::store::validate_writer_rev_floor(space, writer, rev)
                .map_err(|e| format!("native_space_invalid_writer_rev: {e}"))?;
            let key = (space.to_owned(), writer.to_owned());
            if let Some(floor) = floors.get(&key) {
                if rev < floor.as_str() {
                    return Err(format!(
                        "WriterRollback: space={space} writer={writer} offered={rev} floor={floor}"
                    ));
                }
            }
            Ok(())
        }

        fn observe_writer_rev(&self, space: &str, writer: &str, rev: &str) -> Result<(), String> {
            let current = self.load_persisted_writer_rev_floors()?;
            Self::check_writer_rev_against_floors(&current, space, writer, rev)?;
            let key = (space.to_owned(), writer.to_owned());
            if let Some(floor) = current.get(&key) {
                if rev == floor.as_str() {
                    return Ok(());
                }
            }
            let mut updated = current;
            if updated.len() < labyrinth::store::MAX_WRITER_FLOOR_ENTRIES
                || updated.contains_key(&key)
            {
                updated.insert(key, rev.to_owned());
                self.persist_writer_rev_floors(&updated)?;
            }
            Ok(())
        }

        pub(super) fn space_document(
            &self,
            did: &str,
        ) -> Result<std::sync::Arc<SpaceDidDocument>, String> {
            self.space_document_cached(did, false)
        }

        pub(super) fn account_has_atproto_kem(&self) -> Result<bool, String> {
            Ok(doc_kem_key(&*self.space_document(&self.config.account_did)?).is_some())
        }

        fn space_document_fresh(
            &self,
            did: &str,
        ) -> Result<std::sync::Arc<SpaceDidDocument>, String> {
            self.space_document_cached(did, true)
        }

        fn space_document_cached(
            &self,
            did: &str,
            bypass_cache: bool,
        ) -> Result<std::sync::Arc<SpaceDidDocument>, String> {
            use crate::client::{did_resolution, did_url};
            let bare = did_url::bare_did(did);
            let url = did_url::did_document_url(bare)?;
            let uri = url.parse::<http::Uri>().map_err(|e| e.to_string())?;
            // D1 permits a directory lookup at the PLC directory and at an endpoint we
            // already contact. A foreign did:web must have been resolved independently,
            // before this Space read. Neither the PDS nor the relay may supply its keys.
            let own_endpoint = [&self.config.pds_endpoint, &self.config.home_ds_endpoint]
                .iter()
                .filter_map(|endpoint| endpoint.parse::<http::Uri>().ok())
                .any(|endpoint| {
                    endpoint.scheme_str() == Some("https")
                        && endpoint.host().is_some_and(|host| {
                            uri.host()
                                .is_some_and(|target| target.eq_ignore_ascii_case(host))
                        })
                        && endpoint.port_u16().unwrap_or(443) == uri.port_u16().unwrap_or(443)
                });
            let fetchable = bare.starts_with("did:plc:") || own_endpoint;
            let now_secs = self.hooks.now_secs();
            if fetchable && !bypass_cache {
                if let Ok(cache) = self.auth_cache.space_documents.lock() {
                    if let Some((fetched_at, doc)) = cache.get(bare) {
                        if now_secs >= *fetched_at
                            && now_secs.saturating_sub(*fetched_at) < SPACE_DID_DOC_CACHE_TTL_SECS
                        {
                            return Ok(std::sync::Arc::clone(doc));
                        }
                    }
                }
            }
            if !self.db.is_open() {
                return Err("native_archive_context_closed".into());
            }
            let now = self.hooks.now_ms();
            let bytes = if fetchable {
                did_resolution::resolve_did_document_strict(
                    &self.db,
                    self.transport.as_ref(),
                    now,
                    bare,
                )
            } else {
                did_resolution::fresh_cached_did_document(&self.db, bare, now)
            }
            .map_err(|e| format!("native_space_did_document: {e}"))?
            .ok_or_else(|| {
                format!(
                    "native_space_did_document: missing independently verified document for {bare}"
                )
            })?;
            if !self.db.is_open() {
                return Err("native_archive_context_closed".into());
            }
            let parsed = std::sync::Arc::new(
                parse_did_document(bare, &bytes)
                    .map_err(|e| format!("native_space_did_document: {e}"))?,
            );
            // Only documents this resolver fetched itself are memoized. A foreign did:web is
            // re-read from the strict resolver cache each time so its freshness bound holds.
            if fetchable {
                if let Ok(mut cache) = self.auth_cache.space_documents.lock() {
                    if cache.len() >= MAX_CACHED_SPACE_DOCUMENTS && !cache.contains_key(bare) {
                        cache.retain(|_, (ts, _)| {
                            now_secs >= *ts
                                && now_secs.saturating_sub(*ts) < SPACE_DID_DOC_CACHE_TTL_SECS
                        });
                        if cache.len() >= MAX_CACHED_SPACE_DOCUMENTS {
                            cache.pop_first();
                        }
                    }
                    cache.insert(bare.to_owned(), (now_secs, std::sync::Arc::clone(&parsed)));
                }
            }
            Ok(parsed)
        }

        fn space_key(&self) -> Result<SigningKeyPair, String> {
            // Rejection sampling, not reduction modulo n: production hooks are the
            // system CSPRNG; injected simulation hooks own every random draw.
            for _ in 0..128 {
                let bytes = Zeroizing::new(self.hooks.random_array::<32>());
                if let Ok(key) = SigningKeyPair::from_p256_bytes(bytes.as_ref()) {
                    return Ok(key);
                }
            }
            Err("native_space_invalid_entropy".into())
        }

        fn space_ephemeral_secret(&self) -> Result<Zeroizing<[u8; 32]>, String> {
            for _ in 0..128 {
                let bytes = Zeroizing::new(self.hooks.random_array::<32>());
                if SigningKeyPair::from_p256_bytes(bytes.as_ref()).is_ok() {
                    return Ok(bytes);
                }
            }
            Err("native_space_invalid_entropy".into())
        }

        fn granted_credential_cache_key(&self, space: &SpaceRef, personal: bool) -> String {
            format!(
                "{}|{}|{}",
                self.config.account_did,
                if personal { "personal" } else { "relay" },
                space.as_str()
            )
        }

        fn evict_cached_space_credential(&self, space: &SpaceRef, personal: bool) {
            let key = self.granted_credential_cache_key(space, personal);
            if let Ok(mut cache) = self.auth_cache.granted_credentials.lock() {
                cache.remove(&key);
            }
        }

        /// Reuse a verified PoP Space credential until `expiresAt - 30s`, or exchange a fresh one
        /// while replaying a recent server refusal instead of asking again. Only HTTP refusals are
        /// remembered in `credential_failures`; membership denials are never cached.
        fn space_credential(
            &self,
            space: &SpaceRef,
            personal: bool,
            authority: std::sync::Arc<SpaceDidDocument>,
            owner_cfg: Option<&super::OwnerSpaceAuthConfig>,
            bypass_cache: bool,
        ) -> Result<
            (
                Result<std::sync::Arc<Credential>, PlatformHttpResponse>,
                bool,
            ),
            String,
        > {
            let cache_key = format!(
                "{}|{}",
                if personal { "personal" } else { "relay" },
                space.as_str()
            );
            let granted_key = self.granted_credential_cache_key(space, personal);
            let now = self.hooks.now_secs();
            if !bypass_cache {
                if let Ok(mut granted) = self.auth_cache.granted_credentials.lock() {
                    if let Some(existing) = granted.get(&granted_key) {
                        if existing
                            .expires_at
                            .saturating_sub(SPACE_CREDENTIAL_EXPIRY_MARGIN_SECS)
                            > now
                        {
                            return Ok((Ok(std::sync::Arc::clone(existing)), true));
                        }
                    }
                    granted.remove(&granted_key);
                }
            } else if let Ok(mut granted) = self.auth_cache.granted_credentials.lock() {
                granted.remove(&granted_key);
            }
            {
                let mut failures = self
                    .credential_failures
                    .lock()
                    .map_err(|_| "native_space_credential_failure_cache_poisoned")?;
                match failures.get(&cache_key) {
                    Some((retry_at, error)) if *retry_at > now => return Err(error.clone()),
                    Some(_) => {
                        failures.remove(&cache_key);
                    }
                    None => {}
                }
            }
            let result = self.space_credential_uncached(space, personal, authority, owner_cfg);
            let mut failures = self
                .credential_failures
                .lock()
                .map_err(|_| "native_space_credential_failure_cache_poisoned")?;
            match &result {
                Err(error) if is_credential_refusal(error) => {
                    failures.retain(|_, (retry_at, _)| *retry_at > now);
                    let entry_bytes = cache_key.len().saturating_add(error.len());
                    let mut cached_bytes: usize = failures
                        .iter()
                        .filter(|(k, _)| *k != &cache_key)
                        .map(|(k, (_, v))| k.len().saturating_add(v.len()))
                        .sum();
                    while (failures.len() >= MAX_CREDENTIAL_FAILURES
                        && !failures.contains_key(&cache_key))
                        || cached_bytes.saturating_add(entry_bytes)
                            > MAX_CREDENTIAL_FAILURE_CACHE_BYTES
                    {
                        let Some((evicted_k, (_, evicted_v))) = failures.pop_first() else {
                            break;
                        };
                        cached_bytes = cached_bytes
                            .saturating_sub(evicted_k.len().saturating_add(evicted_v.len()));
                    }
                    if entry_bytes <= MAX_CREDENTIAL_FAILURE_CACHE_BYTES {
                        failures.insert(
                            cache_key,
                            (
                                now.saturating_add(CREDENTIAL_FAILURE_BACKOFF_SECS),
                                error.clone(),
                            ),
                        );
                    }
                }
                Ok(Ok(cred)) => {
                    failures.remove(&cache_key);
                    let arc = std::sync::Arc::new(Credential {
                        jwt: cred.jwt.clone(),
                        key: cred.key.clone(),
                        expires_at: cred.expires_at,
                    });
                    if arc
                        .expires_at
                        .saturating_sub(SPACE_CREDENTIAL_EXPIRY_MARGIN_SECS)
                        > now
                    {
                        if let Ok(mut granted) = self.auth_cache.granted_credentials.lock() {
                            if granted.len() >= MAX_CACHED_SPACE_CREDENTIALS
                                && !granted.contains_key(&granted_key)
                            {
                                granted.retain(|_, c| {
                                    c.expires_at
                                        .saturating_sub(SPACE_CREDENTIAL_EXPIRY_MARGIN_SECS)
                                        > now
                                });
                                if granted.len() >= MAX_CACHED_SPACE_CREDENTIALS {
                                    granted.pop_first();
                                }
                            }
                            granted.insert(granted_key, std::sync::Arc::clone(&arc));
                        }
                    }
                    drop(failures);
                    return Ok((Ok(arc), false));
                }
                Ok(Err(denied)) => {
                    failures.remove(&cache_key);
                    let denied = PlatformHttpResponse {
                        status: denied.status,
                        headers: denied.headers.clone(),
                        body: denied.body.clone(),
                    };
                    drop(failures);
                    return Ok((Err(denied), false));
                }
                Err(_) => {}
            }
            drop(failures);
            Err(result.err().expect("handled Ok variants above"))
        }

        fn space_credential_uncached(
            &self,
            space: &SpaceRef,
            personal: bool,
            authority: std::sync::Arc<SpaceDidDocument>,
            owner_cfg: Option<&super::OwnerSpaceAuthConfig>,
        ) -> Result<Result<Credential, PlatformHttpResponse>, String> {
            let key = self.space_key()?;
            let kid = key
                .did_key()
                .map_err(|e| format!("native_space_encode_key: {e}"))?;
            let now = self.hooks.now_secs();
            let response = if let Some(cfg) = owner_cfg {
                let (sk_seed, _) = if let Some(era_id) = cfg.era_id {
                    let secret_32: [u8; 32] = cfg
                        .gen_secret
                        .as_slice()
                        .try_into()
                        .map_err(|_| "native_space_era_read_secret_len".to_owned())?;
                    let read_secret =
                        labyrinth::channel_archive::EraReadSecret::from_bytes(secret_32);
                    labyrinth::channel_archive::derive_channel_era_read_capability(
                        &read_secret,
                        &cfg.conversation_id,
                        cfg.generation,
                        era_id,
                    )
                } else {
                    derive_space_read_capability_keypair(
                        &cfg.gen_secret,
                        &cfg.conversation_id,
                        cfg.generation,
                    )
                };
                let sk_seed = Zeroizing::new(sk_seed);
                let cap_claims = SpaceReadCapClaims {
                    iss: self.config.account_did.clone(),
                    aud: cfg.host_did.clone(),
                    sub: space.as_str().to_owned(),
                    jti: self.hooks.uuid_v4().to_string(),
                    iat: now as i64,
                    exp: (now + SPACE_READ_CAP_MAX_LIFETIME_SECS as u64) as i64,
                };
                let cap_jwt = mint_space_read_cap_jwt(&sk_seed, &cap_claims)
                    .map_err(|e| format!("native_space_capability_jwt: {e}"))?;
                let body = serde_json::to_vec(&serde_json::json!({
                    "space": space.as_str(),
                    "credentialKey": kid,
                    "capabilityProof": cap_jwt,
                }))
                .map_err(|e| format!("native_space_encode_credential_exchange: {e}"))?;
                bounded_credential(self.execute(
                    &cfg.host_endpoint,
                    "POST".into(),
                    "/xrpc/com.atproto.space.authorizeSpaceSync".into(),
                    vec![],
                    Some(body),
                )?)?
            } else {
                let delegation_path = format!(
                    "/xrpc/com.atproto.space.getDelegationToken?space={}",
                    encode(space.as_str())
                );
                let delegation_response = bounded_credential(self.execute(
                    &self.config.pds_endpoint,
                    "GET".into(),
                    delegation_path,
                    vec![],
                    None,
                )?)?;
                require_success(&delegation_response, "getDelegationToken")?;
                let delegation: TokenOutput =
                    decode(&delegation_response.body, "delegation token")?;
                if delegation.token.is_empty() || delegation.token.len() > MAX_COMPACT_JWT_BYTES {
                    return Err("native_space_invalid_delegation_token".into());
                }
                let (base, nsid, body) = if personal {
                    (
                        &self.config.pds_endpoint,
                        "com.atproto.space.authorizeSpaceSync",
                        serde_json::json!({
                            "space": space.as_str(),
                            "credentialKey": kid,
                            "delegationToken": delegation.token,
                        }),
                    )
                } else {
                    (
                        &self.config.home_ds_endpoint,
                        "blue.catbird.chat.relaySpaceCredential",
                        serde_json::json!({
                            "actorDeviceId": self.config.device_id,
                            "authorityDid": space.space_did().as_str(),
                            "space": space.as_str(),
                            "delegationToken": delegation.token,
                            "cnfKey": kid,
                        }),
                    )
                };
                let body = serde_json::to_vec(&body)
                    .map_err(|e| format!("native_space_encode_credential_exchange: {e}"))?;
                // No Authorization header here: the existing transport callback supplies
                // PDS OAuth or endpoint-specific home-DS service auth, never a foreign DS.
                bounded_credential(self.execute(
                    base,
                    "POST".into(),
                    format!("/xrpc/{nsid}"),
                    vec![],
                    Some(body),
                )?)?
            };
            if response.status == 403 {
                if !personal && owner_cfg.is_none() {
                    self.verify_space_denial(space, &kid, &authority, &response.body)
                        .map_err(|error| {
                            format!("{}: {error}", super::NATIVE_UNAUTHENTICATED_DENIAL)
                        })?;
                    return Ok(Err(response));
                }
                let denied = serde_json::from_slice::<Value>(&response.body)
                    .ok()
                    .and_then(|body| body["error"].as_str().map(str::to_owned))
                    .is_some_and(|code| {
                        matches!(
                            code.as_str(),
                            "Forbidden" | "NotAuthorized" | "AccountNotAuthorized"
                        )
                    });
                if denied {
                    return Ok(Err(response));
                }
            }
            // A revoked/invalid delegation (401), an undeclared 403, and every other transport or
            // directory failure are authentication failures, never proof of Space removal.
            require_success(&response, "authorizeSpaceSync")?;
            let output: CredentialOutput = decode(&response.body, "Space credential")?;
            let jwt = Zeroizing::new(output.credential);
            let expected_issuer = owner_cfg
                .map(|c| c.host_did.as_str())
                .unwrap_or(space.space_did().as_str());
            let verify_with_doc = |doc: &SpaceDidDocument| {
                if doc.id.as_str() != expected_issuer {
                    return Err("unexpected credential authority".to_owned());
                }
                let key = extract_atproto_public_key(doc)
                    .ok_or_else(|| "authority has no #atproto key".to_owned())?;
                verify_delegated_space_credential_with_key(&jwt, expected_issuer, &key, now)
            };
            let claims = match verify_with_doc(&authority) {
                Ok(c) => c,
                Err(_) if owner_cfg.is_none() => {
                    let fresh = self
                        .space_document_fresh(expected_issuer)
                        .map_err(|e| format!("native_space_invalid_credential: {e}"))?;
                    verify_with_doc(&fresh)
                        .map_err(|e| format!("native_space_invalid_credential: {e}"))?
                }
                Err(e) => return Err(format!("native_space_invalid_credential: {e}")),
            };
            let claims_space = SpaceRef::parse(&claims.sub)
                .ok()
                .map(|s| s.as_str().to_owned());
            if claims.iss != expected_issuer
                || claims_space.as_deref() != Some(space.as_str())
                || claims.cnf.kid != kid
            {
                return Err("native_space_credential_binding_mismatch".into());
            }
            // Token verification permits clock skew. A newly obtained credential
            // must still be strictly live before it can authorize a read.
            if claims.exp <= now as i64 {
                return Err("native_space_credential_expired".into());
            }
            Ok(Ok(Credential {
                jwt,
                key,
                expires_at: claims.exp as u64,
            }))
        }

        fn space_credential_live(&self, context: &ReadContext) -> Result<(), String> {
            if !self.db.is_open() {
                return Err("native_archive_context_closed".into());
            }
            if context.credential.expires_at <= self.hooks.now_secs() {
                return Err("native_space_credential_expired".into());
            }
            Ok(())
        }

        /// The Space authority's signed refusal of this credential request. Its `#atproto` key
        /// (`kid` names it) signed `catbird-space-denial+jwt` claims for exactly this Space and its
        /// `{conversationId}-{generation}`, the MLS group pinned for it, this account, the
        /// non-member reason, and a live window of at most 60 s. `cnf.kid` must be this request's
        /// fresh PoP key, so no refusal answers any other request.
        fn verify_space_denial(
            &self,
            space: &SpaceRef,
            kid: &str,
            authority: &SpaceDidDocument,
            body: &[u8],
        ) -> Result<(), String> {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            #[derive(Deserialize)]
            struct Refusal {
                denial: String,
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Header {
                alg: String,
                typ: String,
                kid: String,
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Cnf {
                kid: String,
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields, rename_all = "camelCase")]
            struct Claims {
                iss: String,
                sub: String,
                aud: String,
                iat: u64,
                exp: u64,
                jti: String,
                cnf: Cnf,
                conversation_id: String,
                generation: u64,
                group_id: String,
                reason: String,
            }
            let denial = serde_json::from_slice::<Refusal>(body)
                .map_err(|_| "refusal carries no signed denial")?
                .denial;
            if denial.len() > MAX_COMPACT_JWT_BYTES {
                return Err("oversized denial".into());
            }
            let (input, signature) = denial.rsplit_once('.').ok_or("malformed denial")?;
            let (header, claims) = input.split_once('.').ok_or("malformed denial")?;
            let part = |part: &str| {
                URL_SAFE_NO_PAD
                    .decode(part)
                    .map_err(|_| "malformed denial".to_owned())
            };
            let header: Header =
                serde_json::from_slice(&part(header)?).map_err(|_| "malformed denial header")?;
            let claims: Claims =
                serde_json::from_slice(&part(claims)?).map_err(|_| "malformed denial claims")?;
            let signature = part(signature)?;
            if header.typ != SPACE_DENIAL_TYP || header.kid != ATPROTO_KEY_ID {
                return Err("not a Space denial".into());
            }
            let claims_space = SpaceRef::parse(&claims.sub)
                .ok()
                .map(|s| s.as_str().to_owned());
            if claims.iss != space.space_did().as_str()
                || claims_space.as_deref() != Some(space.as_str())
                || claims.aud != self.config.account_did
                || claims.cnf.kid != kid
                || claims.reason != SPACE_DENIAL_REASON
                || format!("{}-{}", claims.conversation_id, claims.generation)
                    != space.skey().as_str()
                || self.pinned_space_group(space)?.as_deref() != Some(claims.group_id.as_str())
                || claims.jti.is_empty()
                || claims.jti.len() > MAX_JTI_BYTES
            {
                return Err("denial binding mismatch".into());
            }
            let now = self.hooks.now_secs();
            if claims.exp <= now
                || claims.exp <= claims.iat
                || claims.exp - claims.iat > SPACE_DENIAL_MAX_LIFETIME_SECS
                || claims.iat > now + MAX_IAT_LEAD_SECS
            {
                return Err("stale denial".into());
            }
            // A rotated `#atproto` key: one fresh DID document, as for credentials.
            let verifies = |document: &SpaceDidDocument| {
                extract_atproto_public_key(document).is_some_and(|key| {
                    petrel_crypto::ATProtoJWTVerificationKey::from_public_key(&key)
                        .verify(&signature, input.as_bytes(), &header.alg)
                        .is_ok_and(|valid| valid)
                })
            };
            if verifies(authority)
                || verifies(&*self.space_document_fresh(space.space_did().as_str())?)
            {
                return Ok(());
            }
            Err("denial signature".into())
        }

        /// The MLS group pinned with `space` (`pin_native_conversation*`): from the verified local
        /// roster or the newest signed owner receipt.
        fn pinned_space_group(&self, space: &SpaceRef) -> Result<Option<String>, String> {
            let key = format!(
                "native.placements:{}",
                crate::labyrinth::space::thread_placement_key(&self.config.account_did)
            );
            let Some(raw) = self
                .db
                .read_tx(|tx| tx.get_labyrinth_state(&key))
                .map_err(|e| e.to_string())?
            else {
                return Ok(None);
            };
            let pins: BTreeMap<String, crate::labyrinth::space::ThreadPlacement> =
                serde_json::from_slice(&raw)
                    .map_err(|e| format!("native_space_invalid_pins: {e}"))?;
            Ok(pins
                .into_values()
                .find(|pin| {
                    pin.space
                        .as_deref()
                        .and_then(|s| SpaceRef::parse(s).ok())
                        .is_some_and(|parsed| parsed.as_str() == space.as_str())
                })
                .and_then(|pin| pin.group_id))
        }

        /// Verifies whether `conversation_id`'s Space authority cryptographically
        /// attests removal via `catbird-space-denial+jwt` (`Ok(true)`), still
        /// grants Space access (`Ok(false)`), or returned an unverified/transient
        /// error (`Err`).
        pub(super) fn verify_conversation_space_removal(
            &self,
            conversation_id: &str,
        ) -> Result<bool, String> {
            let key = format!(
                "native.placements:{}",
                crate::labyrinth::space::thread_placement_key(&self.config.account_did)
            );
            let Some(raw) = self
                .db
                .read_tx(|tx| tx.get_labyrinth_state(&key))
                .map_err(|e| e.to_string())?
            else {
                return Err(format!(
                    "{}: conversation Space placement not pinned",
                    super::NATIVE_UNAUTHENTICATED_DENIAL
                ));
            };
            let pins: BTreeMap<String, crate::labyrinth::space::ThreadPlacement> =
                serde_json::from_slice(&raw)
                    .map_err(|e| format!("native_space_invalid_pins: {e}"))?;
            let Some(space_str) = pins
                .get(conversation_id)
                .and_then(|pin| pin.space.as_deref())
            else {
                return Err(format!(
                    "{}: conversation Space URI not pinned",
                    super::NATIVE_UNAUTHENTICATED_DENIAL
                ));
            };
            let space =
                SpaceRef::parse(space_str).map_err(|e| format!("native_space_uri: {e}"))?;
            let owner_cfg = self.auth_cache.get_owner_space(space.as_str());
            let authority = if let Some(ref cfg) = owner_cfg {
                std::sync::Arc::new(owner_cfg_did_document(cfg)?)
            } else {
                self.space_document(space.space_did().as_str())?
            };
            match self.space_credential(&space, false, authority, owner_cfg.as_ref(), true)? {
                (Err(_), _) => Ok(true),
                (Ok(_), _) => Ok(false),
            }
        }

        fn space_read(
            &self,
            context: &ReadContext,
            nsid: &str,
            path: &str,
            mut headers: Vec<(String, String)>,
            mac_profile: Option<MacProfile>,
        ) -> Result<(PlatformHttpResponse, Option<NegotiatedMacSecret>), String> {
            self.space_credential_live(context)?;
            let audience = context
                .owner_cfg
                .as_ref()
                .map(|c| c.host_did.as_str())
                .unwrap_or(context.writer.as_str());
            let signed = sign_credential_request_minimal(
                &context.credential.jwt,
                &context.credential.key,
                audience,
            )
            .map_err(|e| format!("native_space_request_pop: {e}"))?;
            let negotiated = if let Some(profile) = mac_profile {
                let kem = context
                    .kem_key
                    .as_deref()
                    .ok_or("native_space_writer_missing_atproto_kem")?;
                let ephemeral = self.space_ephemeral_secret()?;
                let encap = encapsulate_p256_with_ephemeral(kem, &ephemeral)
                    .map_err(|e| format!("native_space_request_kem: {e}"))?;
                let accept = format_accept_signature(profile, &encap.key_share)
                    .map_err(|e| format!("native_space_accept_signature: {e}"))?;
                Some((accept, encap.key_share, encap.shared_secret))
            } else {
                None
            };
            let response = if context.personal || context.owner_cfg.is_some() {
                let endpoint = context
                    .owner_cfg
                    .as_ref()
                    .map(|c| c.host_endpoint.as_str())
                    .unwrap_or(self.config.pds_endpoint.as_str());
                headers.extend([
                    ("authorization".into(), signed.authorization.clone()),
                    (
                        "atproto-space-audience".into(),
                        signed.atproto_space_audience.clone(),
                    ),
                    ("signature-input".into(), signed.signature_input.clone()),
                    ("signature".into(), signed.signature.clone()),
                ]);
                if let Some((accept, _, _)) = &negotiated {
                    headers.push((ACCEPT_SIGNATURE_HEADER.into(), accept.clone()));
                }
                self.execute(endpoint, "GET".into(), path.into(), headers, None)?
            } else {
                let query = path.split_once('?').map(|(_, query)| query);
                let body = serde_json::to_vec(&serde_json::json!({
                    "actorDeviceId": self.config.device_id,
                    "targetDid": context.writer,
                    "nsid": nsid,
                    "query": query,
                    "credential": context.credential.jwt.as_str(),
                    "spaceAudience": signed.atproto_space_audience,
                    "signatureInput": signed.signature_input,
                    "signature": signed.signature,
                    "acceptSignature": negotiated.as_ref().map(|(accept, _, _)| accept.as_str()),
                }))
                .map_err(|e| format!("native_space_encode_read_relay: {e}"))?;
                self.execute(
                    &self.config.home_ds_endpoint,
                    "POST".into(),
                    "/xrpc/blue.catbird.chat.relaySpaceRead".into(),
                    vec![],
                    Some(body),
                )?
            };
            if !context.personal
                && !(200..300).contains(&response.status)
                && reads_as_space_denial(&response)
            {
                return Err(format!(
                    "{}: unsigned HTTP {}",
                    super::NATIVE_UNAUTHENTICATED_DENIAL,
                    response.status
                ));
            }
            self.space_credential_live(context)?;
            Ok((
                bounded(response)?,
                negotiated.map(|(_, ks, secret)| (ks, secret)),
            ))
        }

        fn inventory_verified(&self, space: &SpaceRef) -> Result<bool, String> {
            Ok(self
                .verified_inventories
                .lock()
                .map_err(|_| "native_space_inventory_cache_poisoned")?
                .contains_key(space.as_str()))
        }

        /// Verify and cache the Space's writer inventory as an authority read under the same
        /// credential; `context` then addresses its own writer again.
        fn verify_space_inventory(
            &self,
            context: &mut ReadContext,
            authority_kem: Option<String>,
        ) -> Result<(), String> {
            let writer = std::mem::replace(
                &mut context.writer,
                context.space.space_did().as_str().to_owned(),
            );
            let kem_key = std::mem::replace(&mut context.kem_key, authority_kem);
            let params = BTreeMap::from([("space".to_owned(), context.space.as_str().to_owned())]);
            let (mut response, negotiated) = self.space_read(
                context,
                LIST_WRITERS,
                &query_path(LIST_WRITERS, &params),
                vec![],
                Some(MacProfile::Commit),
            )?;
            require_success(&response, "listWriters inventory")?;
            self.verify_inventory(
                context,
                &params,
                &mut response,
                negotiated
                    .as_ref()
                    .ok_or("native_space_missing_request_secret")?,
            )
            .map_err(|error| {
                if error.starts_with("WriterRollback:") {
                    error
                } else {
                    format!("ArchiveInventoryIncomplete: {error}")
                }
            })?;
            context.writer = writer;
            context.kem_key = kem_key;
            Ok(())
        }

        fn verify_inventory(
            &self,
            context: &mut ReadContext,
            params: &BTreeMap<String, String>,
            response: &mut PlatformHttpResponse,
            negotiated: &NegotiatedMacSecret,
        ) -> Result<(), String> {
            if params
                .keys()
                .any(|key| !matches!(key.as_str(), "space" | "cursor" | "limit"))
                || params.contains_key("cursor")
            {
                return Err("native_space_inventory_must_start_at_snapshot_head".into());
            }
            let limit = params
                .get("limit")
                .map(|value| value.parse::<usize>())
                .transpose()
                .map_err(|_| "native_space_invalid_inventory_limit")?
                .unwrap_or(100);
            if limit == 0 || limit > 1_000 {
                return Err("native_space_invalid_inventory_limit".into());
            }
            if context.writer != context.space.space_did().as_str() {
                return Err("native_space_inventory_authority_mismatch".into());
            }

            let authority = context.space.space_did().as_str().to_owned();
            let authority_kem = context.kem_key.clone();
            self.verified_inventories
                .lock()
                .map_err(|_| "native_space_inventory_cache_poisoned")?
                .remove(context.space.as_str());
            let mut current = PlatformHttpResponse {
                status: response.status,
                headers: std::mem::take(&mut response.headers),
                body: std::mem::take(&mut response.body),
            };
            let mut current_negotiated = negotiated.clone();
            let mut expected_commit: Option<Commit> = None;
            let mut wire_items = Vec::new();
            let mut active_repos = Vec::new();
            let mut cursors = BTreeSet::new();
            let mut previous_did: Option<String> = None;
            let mut total_bytes = 0usize;
            let mut terminal = false;

            for _ in 0..MAX_INVENTORY_PAGES {
                total_bytes = total_bytes
                    .checked_add(current.body.len())
                    .ok_or("native_space_inventory_bytes_overflow")?;
                if total_bytes > MAX_INVENTORY_BYTES {
                    return Err("native_space_inventory_bytes_exceeded".into());
                }
                let page: InventoryPage = decode(&current.body, "writer inventory")?;
                if page.repos.len() > limit {
                    return Err("native_space_inventory_limit_exceeded".into());
                }
                if page.commit.rev.is_empty() {
                    return Err("native_space_inventory_commit_revision_missing".into());
                }
                verify_commit(context, &current, &current_negotiated, &page.commit)?;
                let _: [u8; 32] = page
                    .commit
                    .data
                    .as_slice()
                    .try_into()
                    .map_err(|_| "native_space_invalid_inventory_commitment")?;
                if expected_commit.is_none() {
                    expected_commit = Some(page.commit.clone());
                } else if expected_commit.as_ref() != Some(&page.commit) {
                    return Err("native_space_inventory_commit_changed".into());
                }

                if page.complete != page.cursor.is_none() {
                    return Err("native_space_inventory_terminal_cursor_mismatch".into());
                }
                if !page.complete && page.repos.is_empty() {
                    return Err("native_space_inventory_empty_nonterminal_page".into());
                }
                for item in page.repos {
                    let item_did = item.repo_did().to_owned();
                    if Did::parse(&item_did).is_err() {
                        return Err("native_space_invalid_inventory_row".into());
                    }
                    if previous_did
                        .as_deref()
                        .is_some_and(|previous| previous >= item_did.as_str())
                    {
                        return Err("native_space_inventory_not_strictly_ordered".into());
                    }
                    match &item {
                        InventoryWriterItem::RepoWrite {
                            repo,
                            repo_rev,
                            space_rev,
                            data,
                            ..
                        } => {
                            if repo_rev.is_empty() || space_rev.is_empty() {
                                return Err("native_space_invalid_inventory_row".into());
                            }
                            let data_32: [u8; 32] = data
                                .as_slice()
                                .try_into()
                                .map_err(|_| "native_space_invalid_inventory_repo_commitment")?;
                            active_repos.push(ActiveInventoryRepo {
                                did: repo.clone(),
                                repo_rev: repo_rev.clone(),
                                space_rev: space_rev.clone(),
                                data: data_32,
                            });
                        }
                        InventoryWriterItem::RepoRemoved { space_rev, .. } => {
                            if space_rev.is_empty() {
                                return Err("native_space_invalid_inventory_row".into());
                            }
                        }
                    }
                    previous_did = Some(item_did);
                    wire_items.push(item);
                    if wire_items.len() > MAX_INVENTORY_WRITERS {
                        return Err("native_space_inventory_writer_limit_exceeded".into());
                    }
                }

                let Some(cursor) = page.cursor else {
                    terminal = true;
                    break;
                };
                check_cursor(Some(&cursor))?;
                if !cursors.insert(cursor.clone()) {
                    return Err("native_space_inventory_cursor_cycle".into());
                }
                let mut next_params = params.clone();
                next_params.insert("cursor".into(), cursor);
                let (next, next_negotiated) = self.space_read(
                    context,
                    LIST_WRITERS,
                    &query_path(LIST_WRITERS, &next_params),
                    vec![],
                    Some(MacProfile::Commit),
                )?;
                require_success(&next, "listWriters inventory")?;
                current = next;
                current_negotiated =
                    next_negotiated.ok_or("native_space_missing_request_secret")?;
            }
            if !terminal {
                return Err("native_space_inventory_page_limit_exceeded".into());
            }

            let commit = expected_commit.ok_or("native_space_inventory_commit_missing")?;
            let expected_data: [u8; 32] = commit
                .data
                .as_slice()
                .try_into()
                .map_err(|_| "native_space_invalid_inventory_commitment")?;
            let mut inventory_hash = LtHash::new();
            for row in &active_repos {
                lthash_add_inventory_entry(
                    &mut inventory_hash,
                    &row.did,
                    &row.repo_rev,
                    &row.space_rev,
                    &row.data,
                )?;
            }
            {
                use subtle::ConstantTimeEq as _;
                if !bool::from(inventory_hash.digest().ct_eq(&expected_data)) {
                    return Err("native_space_inventory_commitment_mismatch".into());
                }
            }

            let max_inventory_bytes = effective_max_inventory_bytes();
            let mut updated_floors = self.load_persisted_writer_rev_floors()?;
            let mut floors_dirty = false;
            let mut verified = VerifiedArchiveInventory::default();
            let mut verified_bytes = 0usize;

            for batch in active_repos.chunks(READ_AHEAD_CONCURRENCY) {
                let batch_results = bounded_parallel_map(
                    batch,
                    READ_AHEAD_CONCURRENCY,
                    |row| -> Result<(Vec<VerifiedArchiveRecord>, usize), String> {
                        let kem_key = if row.did == authority {
                            authority_kem.clone()
                        } else {
                            doc_kem_key(&*self.space_document(&row.did)?)
                        };
                        let writer_context = ReadContext {
                            space: context.space.clone(),
                            writer: row.did.clone(),
                            personal: context.personal,
                            kem_key,
                            credential: std::sync::Arc::clone(&context.credential),
                            owner_cfg: context.owner_cfg.clone(),
                        };
                        self.verify_inventory_writer(&writer_context, row)
                    },
                );

                for (row, result) in batch.iter().zip(batch_results) {
                    Self::check_writer_rev_against_floors(
                        &updated_floors,
                        context.space.as_str(),
                        &row.did,
                        &row.repo_rev,
                    )?;
                    let (records, writer_bytes) = result?;
                    verified_bytes = verified_bytes
                        .checked_add(writer_bytes)
                        .ok_or("native_space_inventory_cache_bytes_overflow")?;
                    if verified_bytes > max_inventory_bytes {
                        return Err("native_space_inventory_cache_bytes_exceeded".into());
                    }
                    if verified.writers.insert(row.did.clone(), records).is_some() {
                        return Err("native_space_inventory_duplicate_writer".into());
                    }
                    let floor_key = (context.space.as_str().to_owned(), row.did.clone());
                    match updated_floors.get(&floor_key) {
                        Some(floor) if row.repo_rev.as_str() <= floor.as_str() => {}
                        Some(_) => {
                            updated_floors.insert(floor_key, row.repo_rev.clone());
                            floors_dirty = true;
                        }
                        None if updated_floors.len()
                            < labyrinth::store::MAX_WRITER_FLOOR_ENTRIES =>
                        {
                            updated_floors.insert(floor_key, row.repo_rev.clone());
                            floors_dirty = true;
                        }
                        None => {}
                    }
                }
            }
            if floors_dirty {
                self.persist_writer_rev_floors(&updated_floors)?;
            }
            self.verified_inventories
                .lock()
                .map_err(|_| "native_space_inventory_cache_poisoned")?
                .insert(context.space.as_str().to_owned(), verified);
            context.writer = authority;
            context.kem_key = authority_kem;

            response.status = current.status;
            response.headers = std::mem::take(&mut current.headers);
            response.body = serde_json::to_vec(&InventoryPage {
                repos: wire_items,
                complete: true,
                cursor: None,
                commit,
            })
            .map_err(|error| format!("native_space_encode_inventory: {error}"))?;
            Ok(())
        }

        fn verify_inventory_writer(
            &self,
            context: &ReadContext,
            row: &ActiveInventoryRepo,
        ) -> Result<(Vec<VerifiedArchiveRecord>, usize), String> {
            let expected_data = row.data;
            let params = BTreeMap::from([
                ("space".into(), context.space.as_str().to_owned()),
                ("repo".into(), row.did.clone()),
            ]);

            let (star_response, star_negotiated) = self.space_read(
                context,
                GET_REPO,
                &query_path(GET_REPO, &params),
                vec![],
                Some(MacProfile::Commit),
            )?;
            require_success(&star_response, "inventory getRepo")?;
            let repo = verify_star(
                context,
                &star_response,
                star_negotiated
                    .as_ref()
                    .ok_or("native_space_missing_request_secret")?,
            )?;
            {
                use subtle::ConstantTimeEq as _;
                if repo.metadata.rev.as_str() != row.repo_rev
                    || !bool::from(repo.metadata.data.ct_eq(&expected_data))
                {
                    return Err("native_space_inventory_star_head_mismatch".into());
                }
            }

            let mut ops_params = params;
            ops_params.insert("excludeValues".into(), "true".into());
            ops_params.insert("limit".into(), "1000".into());
            let (mut ops_response, ops_negotiated) = self.space_read(
                context,
                LIST_OPS,
                &query_path(LIST_OPS, &ops_params),
                vec![],
                Some(MacProfile::Commit),
            )?;
            require_success(&ops_response, "inventory listRepoOps")?;
            let head = self.verify_repo_ops(
                context,
                &mut ops_response,
                ops_negotiated
                    .as_ref()
                    .ok_or("native_space_missing_request_secret")?,
                &ops_params,
                Some(&repo),
            )?;
            {
                use subtle::ConstantTimeEq as _;
                if head.rev != row.repo_rev
                    || head.data.len() != expected_data.len()
                    || !bool::from(head.data.as_slice().ct_eq(expected_data.as_slice()))
                {
                    return Err("native_space_inventory_oplog_head_mismatch".into());
                }
            }
            let mut records = Vec::with_capacity(repo.records.len());
            let mut coordinates = BTreeSet::new();
            let mut cached_bytes = 0usize;
            for record in repo.records {
                let collection = record.collection.as_str().to_owned();
                let rkey = record.rkey.as_str().to_owned();
                if !coordinates.insert((collection.clone(), rkey.clone())) {
                    return Err("native_space_inventory_duplicate_record".into());
                }
                let cid = record.cid.to_string();
                // The STAR snapshot is authenticated end to end: its commit MAC binds `(rev, data)`,
                // `data` is the LtHash over every `(path, cid)`, and each `cid` is computed here from
                // the canonical DAG-CBOR bytes it carries. Those bytes are therefore exactly the
                // record `getRecord` would serve, and decode to the same ATProto JSON.
                let value = match star_record_json(&record.cbor) {
                    Some(value) => value,
                    None => self.fetch_inventory_record(
                        context,
                        &row.did,
                        &collection,
                        &rkey,
                        &cid,
                    )?,
                };
                let value_len = serde_json::to_vec(&value)
                    .map_err(|error| format!("native_space_encode_inventory_value: {error}"))?
                    .len();
                cached_bytes = cached_bytes
                    .checked_add(value_len)
                    .and_then(|size| size.checked_add(collection.len()))
                    .and_then(|size| size.checked_add(rkey.len()))
                    .and_then(|size| size.checked_add(cid.len()))
                    .ok_or("native_space_inventory_cache_bytes_overflow")?;
                records.push(VerifiedArchiveRecord {
                    collection,
                    rkey,
                    cid,
                    value,
                });
            }
            records.sort_by(|left, right| {
                (&left.collection, &left.rkey).cmp(&(&right.collection, &right.rkey))
            });
            Ok((records, cached_bytes))
        }

        /// Fallback for a STAR record with no ATProto JSON form: one authenticated `getRecord`.
        fn fetch_inventory_record(
            &self,
            context: &ReadContext,
            did: &str,
            collection: &str,
            rkey: &str,
            cid: &str,
        ) -> Result<serde_json::Value, String> {
            let get_params = BTreeMap::from([
                ("space".into(), context.space.as_str().to_owned()),
                ("repo".into(), did.to_owned()),
                ("collection".into(), collection.to_owned()),
                ("rkey".into(), rkey.to_owned()),
            ]);
            let (record_response, record_negotiated) = self.space_read(
                context,
                GET_RECORD,
                &query_path(GET_RECORD, &get_params),
                vec![],
                Some(MacProfile::Record),
            )?;
            require_success(&record_response, "inventory getRecord")?;
            let (full, value) = verify_record(
                context,
                &get_params,
                &record_response,
                record_negotiated
                    .as_ref()
                    .ok_or("native_space_missing_request_secret")?,
            )?;
            if full.cid.as_str() != cid {
                return Err("native_space_inventory_record_cid_mismatch".into());
            }
            Ok(value)
        }

        fn release_verified_inventory_record(
            &self,
            context: &ReadContext,
            params: &BTreeMap<String, String>,
            response: &mut PlatformHttpResponse,
        ) -> Result<(), String> {
            if params
                .keys()
                .any(|key| !matches!(key.as_str(), "space" | "repo" | "collection" | "rkey"))
            {
                return Err("native_space_inventory_record_parameter_mismatch".into());
            }
            let inventories = self
                .verified_inventories
                .lock()
                .map_err(|_| "native_space_inventory_cache_poisoned")?;
            let collection = required(params, "collection")?;
            let rkey = required(params, "rkey")?;
            let inventory = inventories
                .get(context.space.as_str())
                .ok_or("native_space_inventory_snapshot_missing")?;
            let record = inventory.writers.get(&context.writer).and_then(|records| {
                records
                    .iter()
                    .find(|record| record.collection == collection && record.rkey == rkey)
            });
            let Some(record) = record else {
                response.status = 404;
                response.body = serde_json::to_vec(&serde_json::json!({
                    "error": "RecordNotFound",
                }))
                .map_err(|error| format!("native_space_encode_record_absence: {error}"))?;
                return Ok(());
            };
            let uri = space_record_uri(&context.space, &context.writer, collection, rkey)
                .map_err(|error| format!("native_space_record_coordinates: {error}"))?;
            response.body = serde_json::to_vec(&serde_json::json!({
                "uri": uri,
                "cid": record.cid,
                "value": record.value,
            }))
            .map_err(|error| format!("native_space_encode_inventory_record: {error}"))?;
            Ok(())
        }

        fn release_verified_inventory_records(
            &self,
            context: &ReadContext,
            params: &BTreeMap<String, String>,
            response: &mut PlatformHttpResponse,
        ) -> Result<(), String> {
            if params.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "space"
                        | "repo"
                        | "collection"
                        | "cursor"
                        | "limit"
                        | "reverse"
                        | "excludeValues"
                )
            }) {
                return Err("native_space_inventory_list_parameter_mismatch".into());
            }
            let inventories = self
                .verified_inventories
                .lock()
                .map_err(|_| "native_space_inventory_cache_poisoned")?;
            let inventory = inventories
                .get(context.space.as_str())
                .ok_or("native_space_inventory_snapshot_missing")?;
            // The verified inventory lists every writer: one it omits has no records here.
            let records = inventory
                .writers
                .get(&context.writer)
                .map(Vec::as_slice)
                .unwrap_or_default();
            release_records_page(records, params, response)
        }

        /// Answers a personal-mailbox or owner-authority conversation shard `listRecords` from one
        /// authenticated `getRepo` STAR snapshot instead of one `getRecord` per listed record.
        /// Returns `Ok(None)` when the snapshot cannot serve it (extra query params, host refused
        /// `getRepo`, or the snapshot exceeds `MAX_SPACE_XRPC_RESPONSE_BYTES`); the caller then
        /// takes the per-record path. Individual records without a canonical ATProto JSON form are
        /// fetched and verified via `getRecord` without discarding the snapshot.
        fn release_star_snapshot_records(
            &self,
            context: &ReadContext,
            params: &BTreeMap<String, String>,
        ) -> Result<Option<PlatformHttpResponse>, String> {
            if params.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "space"
                        | "repo"
                        | "collection"
                        | "cursor"
                        | "limit"
                        | "reverse"
                        | "excludeValues"
                )
            }) {
                return Ok(None);
            }
            let key = format!("{}\n{}", context.space.as_str(), context.writer);
            let cached = self
                .star_snapshots
                .lock()
                .map_err(|_| "native_space_star_snapshot_cache_poisoned")?
                .get(&key)
                .map(|(_, records)| std::sync::Arc::clone(records));
            let records = match cached {
                Some(records) => records,
                None => {
                    let star_params = BTreeMap::from([
                        ("space".into(), context.space.as_str().to_owned()),
                        ("repo".into(), context.writer.clone()),
                    ]);
                    let fetched = self.space_read(
                        context,
                        GET_REPO,
                        &query_path(GET_REPO, &star_params),
                        vec![],
                        Some(MacProfile::Commit),
                    );
                    let (star_response, star_negotiated) = match fetched {
                        Ok(fetched) => fetched,
                        Err(error) if error == "native_space_response_too_large" => {
                            return Ok(None)
                        }
                        Err(error) => return Err(error),
                    };
                    if !(200..300).contains(&star_response.status) {
                        return Ok(None);
                    }
                    let repo = verify_star(
                        context,
                        &star_response,
                        star_negotiated
                            .as_ref()
                            .ok_or("native_space_missing_request_secret")?,
                    )?;
                    self.observe_writer_rev(
                        context.space.as_str(),
                        &context.writer,
                        repo.metadata.rev.as_str(),
                    )?;
                    let mut records = Vec::with_capacity(repo.records.len());
                    for record in repo.records {
                        let collection = record.collection.as_str().to_owned();
                        let rkey = record.rkey.as_str().to_owned();
                        space_record_uri(&context.space, &context.writer, &collection, &rkey)
                            .map_err(|e| format!("native_space_star_coordinates: {e}"))?;
                        let cid = record.cid.to_string();
                        let value = match star_record_json(&record.cbor) {
                            Some(value) => value,
                            None => self.fetch_inventory_record(
                                context,
                                &context.writer,
                                &collection,
                                &rkey,
                                &cid,
                            )?,
                        };
                        records.push(VerifiedArchiveRecord {
                            collection,
                            rkey,
                            cid,
                            value,
                        });
                    }
                    records.sort_by(|left, right| {
                        (&left.collection, &left.rkey).cmp(&(&right.collection, &right.rkey))
                    });
                    let records = std::sync::Arc::new(records);
                    self.star_snapshots
                        .lock()
                        .map_err(|_| "native_space_star_snapshot_cache_poisoned")?
                        .insert(
                            key,
                            (
                                repo.metadata.rev.as_str().to_owned(),
                                std::sync::Arc::clone(&records),
                            ),
                        );
                    records
                }
            };
            let mut response = PlatformHttpResponse {
                status: 200,
                headers: vec![],
                body: vec![],
            };
            release_records_page(&records, params, &mut response)?;
            Ok(Some(response))
        }
    }

    /// One `listRecords` page over a writer's verified records, sorted by `(collection, rkey)`.
    fn release_records_page(
        records: &[VerifiedArchiveRecord],
        params: &BTreeMap<String, String>,
        response: &mut PlatformHttpResponse,
    ) -> Result<(), String> {
        {
            let limit = params
                .get("limit")
                .map(|value| value.parse::<usize>())
                .transpose()
                .map_err(|_| "native_space_invalid_list_limit")?
                .unwrap_or(50);
            if limit == 0 || limit > 1_000 {
                return Err("native_space_invalid_list_limit".into());
            }
            let reverse = match params.get("reverse").map(String::as_str) {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => return Err("native_space_invalid_list_reverse".into()),
            };
            let exclude = match params.get("excludeValues").map(String::as_str) {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => return Err("native_space_invalid_exclude_values".into()),
            };
            let cursor = params.get("cursor");
            check_cursor(cursor.map(String::as_str))?;
            let collection = params.get("collection");
            let mut selected: Vec<_> = records
                .iter()
                .filter(|record| {
                    collection.is_none_or(|wanted| wanted == &record.collection)
                        && cursor.is_none_or(|cursor| {
                            let path = format!("{}/{}", record.collection, record.rkey);
                            if reverse {
                                path.as_str() < cursor.as_str()
                            } else {
                                path.as_str() > cursor.as_str()
                            }
                        })
                })
                .collect();
            if reverse {
                selected.reverse();
            }
            let more = selected.len() > limit;
            selected.truncate(limit);
            let next = more.then(|| {
                let record = selected
                    .last()
                    .expect("more records implies a nonempty selected page");
                format!("{}/{}", record.collection, record.rkey)
            });
            let records: Vec<_> = selected
                .into_iter()
                .map(|record| {
                    let mut value = serde_json::json!({
                        "collection": record.collection,
                        "rkey": record.rkey,
                        "cid": record.cid,
                    });
                    if !exclude {
                        value["value"] = record.value.clone();
                    }
                    value
                })
                .collect();
            let mut body = serde_json::json!({"records": records});
            if let Some(next) = next {
                body["cursor"] = next.into();
            }
            response.headers.clear();
            response.body = serde_json::to_vec(&body)
                .map_err(|error| format!("native_space_encode_inventory_records: {error}"))?;
            Ok(())
        }
    }

    impl NativeArchiveGateway {
        fn verify_listed_records(
            &self,
            context: &ReadContext,
            params: &BTreeMap<String, String>,
            response: &mut PlatformHttpResponse,
        ) -> Result<(), String> {
            if context.owner_cfg.is_none()
                && context.space.space_type().as_str() == "blue.catbird.partridge.conversation"
            {
                return self.release_verified_inventory_records(context, params, response);
            }
            // Parse only coordinates first. Values are skipped by serde until every
            // corresponding getRecord has passed MAC and content-CID verification.
            let page: ListedPage = decode(&response.body, "listRecords envelope")?;
            let limit = params
                .get("limit")
                .map(|s| s.parse::<usize>())
                .transpose()
                .map_err(|_| "native_space_invalid_list_limit")?
                .unwrap_or(50);
            if limit == 0 || limit > 1000 || page.records.len() > limit {
                return Err("native_space_list_limit_exceeded".into());
            }
            check_cursor(page.cursor.as_deref())?;
            let exclude = match params.get("excludeValues").map(String::as_str) {
                None | Some("false") => false,
                Some("true") => true,
                _ => return Err("native_space_invalid_exclude_values".into()),
            };
            let mut seen = BTreeSet::new();
            for stub in &page.records {
                let expected_uri = space_record_uri(
                    &context.space,
                    &context.writer,
                    &stub.collection,
                    &stub.rkey,
                )
                .map_err(|e| format!("native_space_list_coordinates: {e}"))?;
                let stub_uri_norm = stub.uri.as_deref().map(|u| {
                    if let Some((prefix, rest)) = u.split_once(&format!("/{}/", context.writer)) {
                        if let Ok(parsed) = SpaceRef::parse(prefix) {
                            return format!("{}/{}/{rest}", parsed.as_str(), context.writer);
                        }
                    }
                    u.to_owned()
                });
                let stub_space_norm = stub
                    .space
                    .as_deref()
                    .and_then(|s| SpaceRef::parse(s).ok().map(|p| p.as_str().to_owned()));
                if params
                    .get("collection")
                    .is_some_and(|c| c != &stub.collection)
                    || stub_uri_norm
                        .as_deref()
                        .is_some_and(|uri| uri != expected_uri)
                    || stub
                        .repo
                        .as_deref()
                        .is_some_and(|repo| repo != context.writer)
                    || stub.space.as_ref().is_some_and(|_| {
                        stub_space_norm.as_deref() != Some(context.space.as_str())
                    })
                    || !seen.insert((&stub.collection, &stub.rkey))
                {
                    return Err("native_space_list_coordinate_mismatch".into());
                }
            }
            let authenticated: Vec<(GetRecordOutput, serde_json::Value)> = bounded_parallel_map(
                &page.records,
                READ_AHEAD_CONCURRENCY,
                |stub| -> Result<(GetRecordOutput, serde_json::Value), String> {
                    let get_params = BTreeMap::from([
                        ("space".into(), context.space.as_str().to_owned()),
                        ("repo".into(), context.writer.clone()),
                        ("collection".into(), stub.collection.clone()),
                        ("rkey".into(), stub.rkey.clone()),
                    ]);
                    let path = query_path(GET_RECORD, &get_params);
                    let (record_response, negotiated) = self.space_read(
                        context,
                        GET_RECORD,
                        &path,
                        vec![],
                        Some(MacProfile::Record),
                    )?;
                    require_success(&record_response, "listed getRecord")?;
                    let (full, value) = verify_record(
                        context,
                        &get_params,
                        &record_response,
                        negotiated
                            .as_ref()
                            .ok_or("native_space_missing_request_secret")?,
                    )?;
                    if full.cid.as_str() != stub.cid {
                        return Err("native_space_list_cid_mismatch".into());
                    }
                    Ok((full, value))
                },
            )
            .into_iter()
            .collect::<Result<Vec<_>, String>>()?;
            // Only authenticated records can now be compared to any inline list data that the
            // host may have included despite `excludeValues=true`.
            let full_page: ListRecordsOutput = decode(&response.body, "listRecords values")?;
            let mut records = Vec::with_capacity(authenticated.len());
            for ((listed, (verified, value)), stub) in full_page
                .records
                .into_iter()
                .zip(authenticated)
                .zip(page.records)
            {
                if listed
                    .value
                    .as_ref()
                    .is_some_and(|inline| inline != &verified.value)
                {
                    return Err("native_space_list_value_mismatch".into());
                }
                let mut record = serde_json::json!({"collection": stub.collection, "rkey": stub.rkey, "cid": verified.cid});
                if !exclude {
                    record["value"] = value;
                }
                records.push(record);
            }
            let mut body = serde_json::json!({"records": records});
            if let Some(cursor) = page.cursor {
                body["cursor"] = cursor.into();
            }
            response.body =
                serde_json::to_vec(&body).map_err(|e| format!("native_space_encode_list: {e}"))?;
            Ok(())
        }

        fn verify_repo_ops(
            &self,
            context: &ReadContext,
            response: &mut PlatformHttpResponse,
            negotiated: &NegotiatedMacSecret,
            requested_params: &BTreeMap<String, String>,
            verified_star_hint: Option<&StarRepo>,
        ) -> Result<Commit, String> {
            let requested_head: CommitEnvelope =
                decode(&response.body, "listRepoOps commit envelope")?;
            check_cursor(requested_head.cursor.as_deref())?;
            if requested_head.commit.is_some() && requested_head.cursor.is_some() {
                return Err("native_space_commit_before_oplog_head".into());
            }
            if let Some(commit) = &requested_head.commit {
                verify_commit(context, response, negotiated, commit)?;
            }
            if requested_head.commit.is_none() && requested_head.cursor.is_none() {
                return Err("native_space_missing_head_commit".into());
            }
            let requested: OpsPage = decode(&response.body, "listRepoOps coordinates")?;
            if requested.ops.len() > 1000 {
                return Err("native_space_ops_limit_exceeded".into());
            }
            let wanted: BTreeMap<_, _> = requested
                .ops
                .iter()
                .map(|op| ((op.rev.clone(), op.collection.clone(), op.rkey.clone()), op))
                .collect();
            if wanted.len() != requested.ops.len() {
                return Err("native_space_duplicate_ops".into());
            }
            let mut found = BTreeSet::new();
            let mut state = WriterSyncState::empty();
            let mut touched_paths = BTreeSet::new();
            let mut genesis_replay_complete = true;
            let mut cursor: Option<String> = None;
            let mut cursors = BTreeSet::new();
            let mut total_bytes = 0usize;
            let first_page_params: BTreeMap<String, String> = BTreeMap::from([
                ("space".into(), context.space.as_str().to_owned()),
                ("repo".into(), context.writer.clone()),
                ("excludeValues".into(), "true".into()),
                ("limit".into(), "1000".into()),
            ]);
            // The requested page is the replay's first page when it was asked for with exactly the
            // replay parameters; it was fetched under its own fresh MAC secret, so reuse it rather
            // than asking the host for the same page twice.
            let mut reuse_requested_page = requested_params == &first_page_params;
            for _ in 0..50 {
                let mut params = first_page_params.clone();
                if let Some(cursor) = &cursor {
                    params.insert("cursor".into(), cursor.clone());
                }
                let fetched;
                let (page_response, page_secret): (&PlatformHttpResponse, &NegotiatedMacSecret) =
                    if std::mem::take(&mut reuse_requested_page) {
                        (&*response, negotiated)
                    } else {
                        let (page_response, page_negotiated) = self.space_read(
                            context,
                            LIST_OPS,
                            &query_path(LIST_OPS, &params),
                            vec![],
                            Some(MacProfile::Commit),
                        )?;
                        require_success(&page_response, "listRepoOps replay")?;
                        fetched = (
                            page_response,
                            page_negotiated.ok_or("native_space_missing_request_secret")?,
                        );
                        (&fetched.0, &fetched.1)
                    };
                total_bytes += page_response.body.len();
                if total_bytes > 64 * 1024 * 1024 {
                    return Err("native_space_ops_replay_bytes_exceeded".into());
                }
                let envelope: CommitEnvelope =
                    decode(&page_response.body, "listRepoOps replay envelope")?;
                if let Some(commit) = &envelope.commit {
                    if envelope.cursor.is_some() {
                        return Err("native_space_commit_before_oplog_head".into());
                    }
                    verify_commit(context, page_response, page_secret, commit)?;
                }
                let page: OpsPage = decode(&page_response.body, "listRepoOps replay coordinates")?;
                if page.ops.len() > 1000 {
                    return Err("native_space_ops_limit_exceeded".into());
                }
                for op in page.ops {
                    space_record_uri(&context.space, &context.writer, &op.collection, &op.rkey)
                        .map_err(|e| format!("native_space_op_coordinates: {e}"))?;
                    if op.rev.is_empty()
                        || state.latest_rev.as_ref().is_some_and(|rev| rev > &op.rev)
                    {
                        return Err("native_space_nonmonotonic_ops".into());
                    }
                    state.latest_rev = Some(op.rev.clone());
                    let identity = (op.rev.clone(), op.collection.clone(), op.rkey.clone());
                    if let Some(expected) = wanted.get(&identity) {
                        if **expected != op || !found.insert(identity) {
                            return Err("native_space_requested_op_mismatch".into());
                        }
                    }
                    let path = format!("{}/{}", op.collection, op.rkey);
                    let seen_in_replay = !touched_paths.insert(path.clone());
                    let old = state.cid_by_path.remove(&path);
                    let prev = op
                        .prev
                        .as_deref()
                        .map(str::parse)
                        .transpose()
                        .map_err(|_| "native_space_invalid_prev_cid")?;
                    if seen_in_replay {
                        if old != prev {
                            return Err("native_space_op_previous_cid_mismatch".into());
                        }
                        if let Some(cid) = old {
                            state.lt_hash.remove_entry(&path, &cid.to_string());
                        }
                    } else if prev.is_some() {
                        // Retained oplog starts after genesis (compacted or post-importRepo):
                        // require verified `getRepo` STAR snapshot commitment reconciliation.
                        genesis_replay_complete = false;
                    }
                    if let Some(cid) = op.cid {
                        let cid: cid::Cid = cid.parse().map_err(|_| "native_space_invalid_op_cid")?;
                        state.lt_hash.add_entry(&path, &cid.to_string());
                        state.cid_by_path.insert(path, cid);
                    } else if prev.is_none() {
                        return Err("native_space_delete_without_record".into());
                    }
                }
                if let Some(next) = envelope.cursor {
                    check_cursor(Some(&next))?;
                    if !cursors.insert(next.clone()) {
                        return Err("native_space_oplog_cursor_cycle".into());
                    }
                    cursor = Some(next);
                    continue;
                }
                let head = envelope.commit.ok_or("native_space_missing_head_commit")?;
                if state
                    .latest_rev
                    .as_ref()
                    .is_some_and(|rev| rev.as_str() > head.rev.as_str())
                {
                    return Err("native_space_oplog_commitment_mismatch".into());
                }
                if let Some(requested_head) = &requested_head.commit {
                    if requested_head != &head {
                        return Err("native_space_oplog_head_changed".into());
                    }
                }
                if found.len() != wanted.len() {
                    return Err("native_space_requested_ops_not_found".into());
                }
                if !genesis_replay_complete
                    || state.lt_hash.digest().as_slice() != head.data.as_slice()
                {
                    // Post-`importRepo`/`clearRecords` (`ops: []` + non-empty `LtHash`) or
                    // retention-compacted `listRepoOps`: fall back to an authenticated `getRepo`
                    // STAR snapshot bound to the exact same `(rev, data)` head commitment.
                    let owned_star;
                    let star_repo = match verified_star_hint {
                        Some(repo) => repo,
                        None => {
                            let star_params = BTreeMap::from([
                                ("space".into(), context.space.as_str().to_owned()),
                                ("repo".into(), context.writer.clone()),
                            ]);
                            let (star_response, star_negotiated) = self.space_read(
                                context,
                                GET_REPO,
                                &query_path(GET_REPO, &star_params),
                                vec![],
                                Some(MacProfile::Commit),
                            )?;
                            require_success(&star_response, "listRepoOps star fallback getRepo")?;
                            owned_star = verify_star(
                                context,
                                &star_response,
                                star_negotiated
                                    .as_ref()
                                    .ok_or("native_space_missing_request_secret")?,
                            )?;
                            &owned_star
                        }
                    };
                    if star_repo.metadata.rev.as_str() != head.rev
                        || star_repo.metadata.data.as_slice() != head.data.as_slice()
                    {
                        return Err("native_space_oplog_commitment_mismatch".into());
                    }
                    let mut star_cid_by_path = BTreeMap::new();
                    for record in &star_repo.records {
                        let collection = record.collection.as_str();
                        let rkey = record.rkey.as_str();
                        space_record_uri(&context.space, &context.writer, collection, rkey)
                            .map_err(|e| format!("native_space_star_coordinates: {e}"))?;
                        let path = format!("{collection}/{rkey}");
                        let cid: cid::Cid = record
                            .cid
                            .to_string()
                            .parse()
                            .map_err(|_| "native_space_invalid_star_cid")?;
                        if star_cid_by_path.insert(path, cid).is_some() {
                            return Err("native_space_star_duplicate_record".into());
                        }
                    }
                    for path in &touched_paths {
                        if state.cid_by_path.get(path) != star_cid_by_path.get(path) {
                            return Err("native_space_oplog_commitment_mismatch".into());
                        }
                    }
                    state.cid_by_path = star_cid_by_path;
                }
                // A current-state commitment cannot authenticate superseded values.
                // The protocol omits those values; refuse a host that includes them.
                let full: ListRepoOpsOutput =
                    decode(&response.body, "authenticated listRepoOps values")?;
                for op in &full.ops {
                    if let Some(value) = &op.value {
                        let path = format!("{}/{}", op.collection, op.rkey);
                        let current = state
                            .cid_by_path
                            .get(&path)
                            .ok_or("native_space_stale_op_value")?;
                        let claimed = op
                            .cid
                            .as_ref()
                            .ok_or("native_space_stale_op_value")?
                            .parse()
                            .map_err(|_| "native_space_invalid_op_cid")?;
                        if current != &claimed {
                            return Err("native_space_stale_op_value".into());
                        }
                        let bytes = petrel_core::to_dag_cbor(value)
                            .map_err(|e| format!("native_space_encode_op_value: {e}"))?;
                        validate_canonical_dagcbor_record(&bytes)
                            .map_err(|e| format!("native_space_invalid_op_value: {e}"))?;
                        if &compute_dagcbor_cid(&bytes) != current {
                            return Err("native_space_op_value_cid_mismatch".into());
                        }
                    }
                }
                let mut body = serde_json::to_value(&full)
                    .map_err(|e| format!("native_space_encode_ops: {e}"))?;
                let served: ServedOps = decode(&response.body, "authenticated listRepoOps JSON")?;
                for (op, served) in body
                    .get_mut("ops")
                    .and_then(serde_json::Value::as_array_mut)
                    .into_iter()
                    .flatten()
                    .zip(served.ops)
                {
                    if let Some(value) = served.value {
                        op["value"] = value;
                    }
                }
                response.body = serde_json::to_vec(&body)
                    .map_err(|e| format!("native_space_encode_ops: {e}"))?;
                return Ok(head);
            }
            Err("native_space_oplog_page_limit_exceeded".into())
        }
    }

    /// The canonical ATProto JSON (`$bytes`/`$link`) of a record whose DAG-CBOR bytes a verified
    /// STAR snapshot carried, or `None` when it has no JSON form that encodes back to the same
    /// bytes (the caller then asks the host for the record).
    fn star_record_json(record_dagcbor: &[u8]) -> Option<serde_json::Value> {
        let value = petrel_core::Value::from_dag_cbor_record(record_dagcbor).ok()?;
        let json = serde_json::to_value(&value).ok()?;
        let raw = serde_json::to_vec(&json).ok()?;
        let back: petrel_core::Value = petrel_core::from_json(&raw).ok()?;
        (petrel_core::to_dag_cbor(&back).ok()?.as_slice() == record_dagcbor).then_some(json)
    }

    fn verify_record(
        context: &ReadContext,
        params: &BTreeMap<String, String>,
        response: &PlatformHttpResponse,
        negotiated: &NegotiatedMacSecret,
    ) -> Result<(GetRecordOutput, serde_json::Value), String> {
        let (key_share, secret) = negotiated;
        let envelope: RecordEnvelope = decode(&response.body, "getRecord envelope")?;
        let expected = space_record_uri(
            &context.space,
            &context.writer,
            required(params, "collection")?,
            required(params, "rkey")?,
        )
        .map_err(|e| format!("native_space_record_coordinates: {e}"))?;
        let envelope_uri = if let Some((prefix, rest)) =
            envelope.uri.split_once(&format!("/{}/", context.writer))
        {
            if let Ok(parsed) = SpaceRef::parse(prefix) {
                format!("{}/{}/{rest}", parsed.as_str(), context.writer)
            } else {
                envelope.uri.clone()
            }
        } else {
            envelope.uri.clone()
        };
        if envelope_uri != expected {
            return Err("native_space_record_uri_mismatch".into());
        }
        let (_, cid) = multibase::decode(&envelope.cid)
            .map_err(|e| format!("native_space_invalid_record_cid: {e}"))?;
        let headers = mac_headers(response, RECORD_MAC_HEADER)?;
        let covered = headers
            .get(RECORD_MAC_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let sig_input = headers
            .get(SIGNATURE_INPUT_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let sig = headers
            .get(SIGNATURE_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let verified = verify_record_mac(secret, covered, sig_input, sig)
            .map_err(|e| format!("native_space_record_mac: {e}"))?;
        if verified.keyid != *key_share
            || verified.uri.as_str() != envelope.uri
            || verified.cid.to_string() != envelope.cid
        {
            return Err("native_space_record_mac: binding mismatch".into());
        }
        let full: GetRecordOutput = decode(&response.body, "authenticated getRecord value")?;
        let bytes = petrel_core::to_dag_cbor(&full.value)
            .map_err(|e| format!("native_space_encode_record_value: {e}"))?;
        validate_canonical_dagcbor_record(&bytes)
            .map_err(|e| format!("native_space_invalid_record_value: {e}"))?;
        if compute_dagcbor_cid(&bytes).to_bytes() != cid {
            return Err("native_space_record_value_cid_mismatch".into());
        }
        let served: ServedValue = decode(&response.body, "authenticated getRecord JSON")?;
        Ok((
            full,
            served.value.ok_or("native_space_missing_record_value")?,
        ))
    }

    fn verify_commit(
        context: &ReadContext,
        response: &PlatformHttpResponse,
        negotiated: &NegotiatedMacSecret,
        commit: &Commit,
    ) -> Result<(), String> {
        use subtle::ConstantTimeEq as _;
        let (key_share, secret) = negotiated;
        let commit_space = SpaceRef::parse(&commit.space)
            .ok()
            .map(|s| s.as_str().to_owned());
        let expected_repo = if let Some(ref cfg) = context.owner_cfg {
            if commit.repo == cfg.host_did || commit.repo == context.writer {
                commit.repo.as_str()
            } else {
                context.writer.as_str()
            }
        } else {
            context.writer.as_str()
        };
        if commit_space.as_deref() != Some(context.space.as_str())
            || commit.repo != expected_repo
            || commit.ver != 1
        {
            return Err("native_space_commit_binding_mismatch".into());
        }
        let data: [u8; 32] = commit
            .data
            .as_slice()
            .try_into()
            .map_err(|_| "native_space_invalid_commit_data")?;
        let headers = mac_headers(response, COMMIT_MAC_HEADER)?;
        let covered = headers
            .get(COMMIT_MAC_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let sig_input = headers
            .get(SIGNATURE_INPUT_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let sig = headers
            .get(SIGNATURE_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let verified = verify_commit_mac(secret, covered, sig_input, sig)
            .map_err(|e| format!("native_space_commit_mac: {e}"))?;
        if verified.keyid != *key_share
            || verified.space.as_str() != commit.space
            || verified.repo.as_str() != expected_repo
            || verified.rev.as_str() != commit.rev
            || !bool::from(verified.data.ct_eq(&data))
        {
            return Err("native_space_commit_mac: binding mismatch".into());
        }
        Ok(())
    }

    fn verify_star(
        context: &ReadContext,
        response: &PlatformHttpResponse,
        negotiated: &NegotiatedMacSecret,
    ) -> Result<StarRepo, String> {
        use subtle::ConstantTimeEq as _;
        let (key_share, secret) = negotiated;
        let headers = mac_headers(response, COMMIT_MAC_HEADER)?;
        let covered = headers
            .get(COMMIT_MAC_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let sig_input = headers
            .get(SIGNATURE_INPUT_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let sig = headers
            .get(SIGNATURE_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or("native_space_missing_response_mac")?;
        let meta = petrel_spaces::star::read_star_metadata(&response.body)
            .map_err(|e| format!("native_space_star_records: {e}"))?;
        let expected_repo_str = if let Some(ref cfg) = context.owner_cfg {
            if cfg.host_did != context.writer
                && meta.space.as_str() == context.space.as_str()
                && meta.repo.as_str() == cfg.host_did
            {
                cfg.host_did.as_str()
            } else {
                context.writer.as_str()
            }
        } else {
            context.writer.as_str()
        };
        if meta.repo.as_str() != expected_repo_str {
            return Err(format!(
                "native_space_star_records: repo mismatch: expected {expected_repo_str}, got {}",
                meta.repo.as_str()
            ));
        }
        let verified = verify_commit_mac(secret, covered, sig_input, sig)
            .map_err(|e| format!("native_space_star_mac: {e}"))?;
        if verified.keyid != *key_share
            || verified.space.as_str() != context.space.as_str()
            || verified.repo.as_str() != expected_repo_str
            || verified.rev.as_str() != meta.rev.as_str()
            || !bool::from(verified.data.ct_eq(&meta.data))
        {
            return Err("native_space_star_mac: binding mismatch".into());
        }
        let expected_repo = Did::parse(expected_repo_str)
            .map_err(|e| format!("native_space_star_records: {e}"))?;
        read_star_repo_authenticated(
            &response.body,
            &context.space,
            Some(&expected_repo),
            Some(&meta.rev),
            Some(&meta.data),
            MAX_BODY,
        )
        .map_err(|e| match e {
            SpaceError::DataHashMismatch { .. } => "native_space_star_commitment_mismatch".into(),
            other => format!("native_space_star_records: {other}"),
        })
    }

    fn verify_blob(cid: &str, body: &[u8]) -> Result<(), String> {
        use sha2::{Digest, Sha256};
        use subtle::ConstantTimeEq;
        let (_, bytes) =
            multibase::decode(cid).map_err(|e| format!("native_space_invalid_blob_cid: {e}"))?;
        // ATProto blob references are CIDv1/raw/sha2-256. The requested CID is
        // carried by the already authenticated attachment-manifest record.
        if bytes.len() != 36 || bytes[..4] != [1, 0x55, 0x12, 0x20] {
            return Err("native_space_unsupported_blob_cid".into());
        }
        if !bool::from(Sha256::digest(body)[..].ct_eq(&bytes[4..])) {
            return Err("native_space_blob_cid_mismatch".into());
        }
        Ok(())
    }

    fn mac_headers(
        response: &PlatformHttpResponse,
        expected_covered: &'static str,
    ) -> Result<HeaderMap, String> {
        let mut map = HeaderMap::new();
        for required_name in [expected_covered, SIGNATURE_INPUT_HEADER, SIGNATURE_HEADER] {
            let mut matching = response
                .headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case(required_name));
            let first = matching.next().ok_or("native_space_missing_response_mac")?;
            if matching.next().is_some() {
                return Err("native_space_duplicate_response_mac".into());
            }
            let hdr_name = HeaderName::from_static(required_name);
            let hdr_val = HeaderValue::from_str(&first.value)
                .map_err(|_| "native_space_invalid_response_mac_header")?;
            map.insert(hdr_name, hdr_val);
        }
        Ok(map)
    }

    const MAX_CREDENTIAL_RESPONSE_BYTES: usize = 64 * 1024;
    const MAX_ERROR_BODY_PARSE_BYTES: usize = 8 * 1024;
    const MAX_CACHED_ERROR_CODE_BYTES: usize = 128;
    const MAX_CREDENTIAL_FAILURE_CACHE_BYTES: usize = 64 * 1024;

    fn bounded(response: PlatformHttpResponse) -> Result<PlatformHttpResponse, String> {
        if response.body.len() > MAX_BODY {
            return Err("native_space_response_too_large".into());
        }
        Ok(response)
    }

    fn bounded_credential(response: PlatformHttpResponse) -> Result<PlatformHttpResponse, String> {
        if response.body.len() > MAX_CREDENTIAL_RESPONSE_BYTES {
            return Err("native_space_response_too_large".into());
        }
        Ok(response)
    }

    /// How long a server refusal of a credential exchange is replayed before asking again.
    const CREDENTIAL_FAILURE_BACKOFF_SECS: u64 = 30;
    /// Upper bound on remembered refusals, so a long session cannot grow the cache unbounded.
    const MAX_CREDENTIAL_FAILURES: usize = 256;

    /// A credential exchange the server answered with an error status (see `require_success`).
    fn is_credential_refusal(error: &str) -> bool {
        (error.starts_with("native_space_getDelegationToken: HTTP ")
            || error.starts_with("native_space_authorizeSpaceSync: HTTP "))
            && !error.contains(": HTTP 401 ")
    }

    fn sanitize_error_code(raw: &str) -> String {
        let mut out = String::new();
        for ch in raw.chars() {
            if ch.is_control() {
                continue;
            }
            if out.len().saturating_add(ch.len_utf8()) > MAX_CACHED_ERROR_CODE_BYTES {
                break;
            }
            out.push(ch);
        }
        let trimmed = out.trim();
        if trimmed.is_empty() {
            "UnknownError".into()
        } else {
            trimmed.to_owned()
        }
    }

    fn require_success(response: &PlatformHttpResponse, operation: &str) -> Result<(), String> {
        if !(200..300).contains(&response.status) {
            #[derive(Deserialize)]
            struct XrpcError {
                error: String,
            }
            let code = if response.body.len() <= MAX_ERROR_BODY_PARSE_BYTES {
                serde_json::from_slice::<XrpcError>(&response.body)
                    .ok()
                    .map(|e| sanitize_error_code(&e.error))
                    .unwrap_or_else(|| "UnknownError".into())
            } else {
                "UnknownError".into()
            };
            return Err(format!(
                "native_space_{operation}: HTTP {} {code}",
                response.status
            ));
        }
        Ok(())
    }

    pub(super) fn into_response(response: PlatformHttpResponse) -> LabyrinthSpaceResponse {
        let content_type = response.header("content-type").map(str::to_owned);
        let omit_mac = crate::planted::is_planted_bug_active(
            crate::planted::PlantedBug::P17OmitSpaceMacHeaderForwarding,
        );
        LabyrinthSpaceResponse {
            status: response.status,
            content_type,
            headers: response
                .headers
                .into_iter()
                .filter(|header| {
                    !omit_mac
                        || !(header.name.eq_ignore_ascii_case("atproto-space-mac")
                            || header.name.eq_ignore_ascii_case(RECORD_MAC_HEADER)
                            || header.name.eq_ignore_ascii_case(COMMIT_MAC_HEADER)
                            || header.name.eq_ignore_ascii_case(SIGNATURE_INPUT_HEADER)
                            || header.name.eq_ignore_ascii_case(SIGNATURE_HEADER))
                })
                .map(|header| (header.name, header.value))
                .collect(),
            body: response.body,
        }
    }

    /// Whether an unsigned post-credential refusal could be mistaken for membership denial.
    fn reads_as_space_denial(response: &PlatformHttpResponse) -> bool {
        let error = serde_json::from_slice::<Value>(&response.body)
            .ok()
            .and_then(|body| body["error"].as_str().map(str::to_owned));
        if matches!(response.status, 400 | 404) && error.as_deref() == Some("SpaceNotFound") {
            // P16 lets the unsigned refusal through to Labyrinth's planted mapping.
            return !crate::planted::is_planted_bug_active(
                crate::planted::PlantedBug::P16MemberRepoSpaceNotFoundAsNotFound,
            );
        }
        let refusal = labyrinth::store::space::SpaceError {
            status: response.status,
            error,
            message: None,
        };
        matches!(
            labyrinth::store::space::map_space_error(refusal),
            labyrinth::Error::Forbidden
        )
    }

    fn decode<T: serde::de::DeserializeOwned>(body: &[u8], what: &str) -> Result<T, String> {
        serde_json::from_slice(body).map_err(|e| format!("native_space_invalid_{what}: {e}"))
    }

    fn required<'a>(params: &'a BTreeMap<String, String>, field: &str) -> Result<&'a str, String> {
        params
            .get(field)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("native_space_missing_{field}"))
    }

    fn check_cursor(cursor: Option<&str>) -> Result<(), String> {
        if cursor.is_some_and(|s| {
            s.is_empty() || s.len() > 1024 || s.bytes().any(|b| b < 0x20 || b == 0x7f)
        }) {
            return Err("native_space_invalid_cursor".into());
        }
        Ok(())
    }

    fn encode(value: &str) -> String {
        crate::orchestrator::canonical_transport::encode_query(value)
    }

    fn query_path(nsid: &str, params: &BTreeMap<String, String>) -> String {
        let query = params
            .iter()
            .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        format!("/xrpc/{nsid}?{query}")
    }

    fn parse_query(request: &LabyrinthSpaceRequest) -> Result<BTreeMap<String, String>, String> {
        if Nsid::parse(&request.nsid).is_err()
            || !(request.nsid.starts_with("com.atproto.space.")
                || (request.nsid == "com.atproto.repo.uploadBlob" && request.method == "POST"))
            || request.path.len() > 16 * 1024
            || request
                .path
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'#')
        {
            return Err("native_space_invalid_request_target".into());
        }
        let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
        if path != format!("/xrpc/{}", request.nsid) {
            return Err("native_space_nsid_path_mismatch".into());
        }
        let mut params = BTreeMap::new();
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            let (key, value) = pair
                .split_once('=')
                .ok_or("native_space_invalid_query_pair")?;
            let key = decode_component(key)?;
            let value = decode_component(value)?;
            if params.insert(key, value).is_some() {
                return Err("native_space_duplicate_query_parameter".into());
            }
        }
        Ok(params)
    }

    fn decode_component(input: &str) -> Result<String, String> {
        let mut output = Vec::with_capacity(input.len());
        let mut bytes = input.bytes();
        while let Some(byte) = bytes.next() {
            match byte {
                b'%' => {
                    let high = bytes
                        .next()
                        .and_then(|b| (b as char).to_digit(16))
                        .ok_or("native_space_invalid_percent_encoding")?;
                    let low = bytes
                        .next()
                        .and_then(|b| (b as char).to_digit(16))
                        .ok_or("native_space_invalid_percent_encoding")?;
                    output.push(((high << 4) | low) as u8);
                }
                b'+' => output.push(b' '),
                _ => output.push(byte),
            }
        }
        let value = String::from_utf8(output).map_err(|_| "native_space_invalid_query_utf8")?;
        if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("native_space_invalid_query_control_character".into());
        }
        Ok(value)
    }

    #[cfg(test)]
    mod tests {
        use super::super::{block_on_sync, NativeArchiveSigner};
        use super::*;
        use crate::client::{
            CatbirdMlsClientConfig, PlatformHttpHeader, PlatformHttpRequest, PlatformTransport,
        };
        use crate::sim_hooks::{ChaChaSimEntropy, FixedStepClock, SimClientHooks};
        use crate::storage::{MlsAccountDb, OpenMode};
        use petrel_spaces::{
            kem::decapsulate_p256,
            mac_header::{
                parse_accept_signature_for_profile, sign_commit_mac, sign_record_mac,
                SpaceMacHeaders,
            },
            star::{write_star_repo, DEFAULT_MAX_ARCHIVE_BYTES},
            tokens::mint_credential_token,
            AtUri, Tid,
        };
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use serde_json::{json, Value};
        use std::sync::{Arc, Mutex};

        const ACCOUNT: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
        const WRITER: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        const AUTHORITY: &str = "did:web:foreign.example";
        const COLLECTION: &str = "blue.catbird.partridge.messageBatch";
        const REV: &str = "3jzfcijpj2z2a";
        const NOW: u64 = 1_700_000_000;
        const BLOB: &[u8] = b"sealed attachment ciphertext";
        /// The MLS group the conversation Space `conversation-0` is pinned with.
        const GROUP: [u8; 32] = [6; 32];

        struct Host {
            signing: [u8; 32],
            kem: [u8; 32],
            fault: Mutex<&'static str>,
            requests: Mutex<Vec<PlatformHttpRequest>>,
            replayed_mac: Mutex<Option<(&'static str, SpaceMacHeaders)>>,
        }

        impl Host {
            /// The authority's refusal of the credential request for `space` under PoP key `kid`,
            /// as mls-ds signs it, with one `mutation` applied.
            fn signed_refusal(&self, space: &SpaceRef, kid: &str, mutation: &str) -> Vec<u8> {
                use base64::engine::general_purpose::URL_SAFE_NO_PAD;
                if mutation == "unsigned" {
                    return br#"{"error":"NotAuthorized","message":"not a member"}"#.to_vec();
                }
                let (conversation, generation) = space.skey().as_str().rsplit_once('-').unwrap();
                let mut header =
                    json!({"alg": "ES256", "typ": "catbird-space-denial+jwt", "kid": "#atproto"});
                let mut claims = json!({
                    "iss": space.space_did().as_str(), "sub": space.as_str(), "aud": ACCOUNT, "iat": NOW, "exp": NOW + 60,
                    "jti": "denial-from-test-host", "cnf": {"kid": kid},
                    "conversationId": conversation, "generation": generation.parse::<u64>().unwrap(),
                    "groupId": hex::encode(GROUP), "reason": "notActiveMember",
                });
                match mutation {
                    "valid" | "tampered_signature" | "tampered_claims" | "foreign_key" => {}
                    "replayed" => {
                        claims["cnf"]["kid"] = SigningKeyPair::from_p256_bytes(&self.kem)
                            .unwrap()
                            .did_key()
                            .unwrap()
                            .into()
                    }
                    "wrong_authority" => claims["iss"] = "did:web:other-authority.example".into(),
                    "wrong_requester" => claims["aud"] = WRITER.into(),
                    "wrong_space" => {
                        claims["sub"] = format!(
                            "at:space/{}/{}/other-0",
                            space.space_did().as_str(),
                            space.space_type().as_str()
                        )
                        .into()
                    }
                    "wrong_conversation" => claims["conversationId"] = "other".into(),
                    "wrong_generation" => claims["generation"] = 1.into(),
                    "wrong_group" => claims["groupId"] = hex::encode([8; 32]).into(),
                    "expired" => (claims["iat"], claims["exp"]) = ((NOW - 60).into(), NOW.into()),
                    "long_lived" => claims["exp"] = (NOW + 61).into(),
                    "future" => {
                        (claims["iat"], claims["exp"]) = ((NOW + 30).into(), (NOW + 90).into())
                    }
                    "wrong_reason" => claims["reason"] = "spaceDeleted".into(),
                    "wrong_typ" => header["typ"] = "atproto-space-credential+jwt".into(),
                    "wrong_kid" => header["kid"] = "#mls-receipt-1".into(),
                    "extra_claim" => claims["lxm"] = "com.atproto.space.authorizeSpaceSync".into(),
                    other => panic!("unknown refusal mutation {other}"),
                }
                let encode =
                    |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
                let input = format!("{}.{}", encode(&header), encode(&claims));
                let signing_bytes = if mutation == "foreign_key" {
                    [9; 32]
                } else {
                    self.signing
                };
                let mut signature = SigningKeyPair::from_p256_bytes(&signing_bytes)
                    .unwrap()
                    .sign(input.as_bytes())
                    .unwrap();
                if mutation == "tampered_signature" {
                    signature[7] ^= 1;
                }
                let input = if mutation == "tampered_claims" {
                    claims["jti"] = "tampered".into();
                    format!("{}.{}", encode(&header), encode(&claims))
                } else {
                    input
                };
                let denial = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));
                serde_json::to_vec(&json!({
                    "error": "NotAuthorized",
                    "message": "not a member",
                    "denial": denial
                }))
                .unwrap()
            }
        }

        fn response(body: Value) -> PlatformHttpResponse {
            PlatformHttpResponse {
                status: 200,
                headers: vec![],
                body: serde_json::to_vec(&body).unwrap(),
            }
        }

        fn push_mac_headers(
            resp: &mut PlatformHttpResponse,
            covered_header_name: &'static str,
            mac: SpaceMacHeaders,
        ) {
            resp.headers.push(PlatformHttpHeader {
                name: covered_header_name.into(),
                value: mac.covered_signature,
            });
            resp.headers.push(PlatformHttpHeader {
                name: SIGNATURE_INPUT_HEADER.into(),
                value: mac.signature_input,
            });
            resp.headers.push(PlatformHttpHeader {
                name: SIGNATURE_HEADER.into(),
                value: mac.signature,
            });
        }

        /// Fixed value computed outside this crate from the Space host formula. The mock host in
        /// these tests shares the client's helper, so only a constant can catch a change to it.
        #[test]
        fn writer_inventory_commitment_matches_the_space_host_vector() {
            let mut hash = LtHash::new();
            for (did, repo_rev, space_rev, data) in [
                ("did:plc:alice", "3m2aaaaaaaaa2", "3m2aaaaaaaab2", [1; 32]),
                ("did:plc:bob", "3m2aaaaaaaac2", "3m2aaaaaaaad2", [2; 32]),
            ] {
                lthash_add_inventory_entry(&mut hash, did, repo_rev, space_rev, &data).unwrap();
            }
            assert_eq!(
                hex::encode(hash.digest()),
                "1197cfddcb0d71ce01296f8e10ad6e2b0a9211bdc0de381eed6d245291995c6c"
            );
        }

        #[cfg(feature = "sim")]
        #[test]
        fn p17_omits_only_the_space_mac_headers() {
            let platform = PlatformHttpResponse {
                status: 200,
                headers: vec![
                    PlatformHttpHeader {
                        name: RECORD_MAC_HEADER.into(),
                        value: "uri=\"at:space/...\"".into(),
                    },
                    PlatformHttpHeader {
                        name: SIGNATURE_INPUT_HEADER.into(),
                        value: "mac=(\"atproto-space-record\";sf)".into(),
                    },
                    PlatformHttpHeader {
                        name: SIGNATURE_HEADER.into(),
                        value: "mac=:AAAA:".into(),
                    },
                    PlatformHttpHeader {
                        name: "Content-Type".into(),
                        value: "application/json".into(),
                    },
                ],
                body: b"{}".to_vec(),
            };
            assert_eq!(into_response(platform.clone()).headers.len(), 4);
            let planted = crate::planted::with_planted_bug(
                Some(crate::planted::PlantedBug::P17OmitSpaceMacHeaderForwarding),
                || into_response(platform),
            );
            assert_eq!(
                planted.headers,
                vec![("Content-Type".into(), "application/json".into())]
            );
        }

        fn header<'a>(request: &'a PlatformHttpRequest, name: &str) -> &'a str {
            let mut values = request
                .headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case(name));
            let value = values.next().unwrap();
            assert!(values.next().is_none(), "duplicate request auth header");
            &value.value
        }

        /// A real labyrinth record whose 32/64-byte keys need base64 padding if re-rendered.
        fn served_record() -> labyrinth::records::Device {
            labyrinth::records::Device {
                type_: labyrinth::records::nsid::DEVICE.into(),
                device_key_pubkey: labyrinth::records::Bytes(vec![1; 32]),
                epoch_storage_key_pubkey: labyrinth::records::Bytes(vec![2; 32]),
                epoch_storage_key_sig: labyrinth::records::Bytes(vec![3; 64]),
                epoch_storage_auth_key_pubkey: None,
                epoch_storage_auth_key_sig: None,
                r#virtual: false,
                chat_binding: None,
                revoked_at: None,
                revocation: None,
                created_at: "2026-11-03T00:00:00.000Z".into(),
            }
        }

        fn value_bytes(value: &Value) -> Vec<u8> {
            let raw = serde_json::to_vec(value).unwrap();
            let data: petrel_core::Value = petrel_core::from_json(&raw).unwrap();
            petrel_core::to_dag_cbor(&data).unwrap()
        }

        struct LargeStarFixtureRecord {
            rkey: String,
            path: String,
            cid: cid::Cid,
            json: Value,
            cbor_value: petrel_core::Value,
        }

        /// Six valid ~900 KiB records (~5.27 MiB total STAR archive: just over
        /// `DEFAULT_MAX_ARCHIVE_BYTES` and well under `MAX_BODY` and `MAX_RECORD_BYTES`).
        fn large_star_records() -> &'static [LargeStarFixtureRecord] {
            static RECORDS: std::sync::OnceLock<Vec<LargeStarFixtureRecord>> =
                std::sync::OnceLock::new();
            RECORDS.get_or_init(|| {
                let padding = "x".repeat(900 * 1024);
                (0..6)
                    .map(|index| {
                        let rkey = format!("batch-{index}");
                        let path = format!("{COLLECTION}/{rkey}");
                        let mut json = serde_json::to_value(served_record()).unwrap();
                        json["padding"] = Value::String(padding.clone());
                        let cbor_bytes = value_bytes(&json);
                        let cid = compute_dagcbor_cid(&cbor_bytes);
                        let cbor_value = petrel_core::from_dag_cbor(&cbor_bytes).unwrap();
                        LargeStarFixtureRecord {
                            rkey,
                            path,
                            cid,
                            json,
                            cbor_value,
                        }
                    })
                    .collect()
            })
        }

        impl PlatformTransport for Host {
            fn execute_http(
                &self,
                request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, crate::MLSError> {
                self.requests.lock().unwrap().push(request.clone());
                let fault = *self.fault.lock().unwrap();
                if let Some(did) =
                    request
                        .url
                        .strip_prefix("https://plc.directory/")
                        .or_else(|| {
                            (request.url == "https://foreign.example/.well-known/did.json")
                                .then_some(AUTHORITY)
                        })
                {
                    assert!(request
                        .headers
                        .iter()
                        .all(|h| !h.name.eq_ignore_ascii_case("authorization")));
                    let signing = SigningKeyPair::from_p256_bytes(&self.signing)
                        .unwrap()
                        .did_key()
                        .unwrap();
                    let kem = SigningKeyPair::from_p256_bytes(&self.kem)
                        .unwrap()
                        .did_key()
                        .unwrap();
                    let mut methods = vec![json!({
                        "id": format!("{did}#atproto"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": signing.strip_prefix("did:key:").unwrap(),
                    })];
                    if fault != "missing_atproto_kem" {
                        methods.push(json!({
                            "id": format!("{did}#atproto_kem"),
                            "type": "Multikey",
                            "controller": did,
                            "publicKeyMultibase": kem.strip_prefix("did:key:").unwrap(),
                        }));
                    }
                    return Ok(response(json!({
                        "id": did,
                        "verificationMethod": methods,
                        "service": [{"id": format!("{did}#atproto_pds"), "type": "AtprotoPersonalDataServer",
                                     "serviceEndpoint": "https://writer-pds.example"}],
                    })));
                }
                let target = request.url.split_once("/xrpc/").unwrap().1;
                let (nsid, query) = target.split_once('?').unwrap_or((target, ""));
                if nsid == "com.atproto.space.getDelegationToken" {
                    assert!(request.url.starts_with("https://account-pds.example/"));
                    assert!(request
                        .headers
                        .iter()
                        .all(|h| !h.name.eq_ignore_ascii_case("authorization")));
                    if fault == "delegation_invalid_request" {
                        return Ok(PlatformHttpResponse {
                            status: 400,
                            headers: vec![],
                            body: br#"{"error":"InvalidRequest"}"#.to_vec(),
                        });
                    }
                    return Ok(response(json!({"token": "pds-oauth-delegation"})));
                }
                if matches!(
                    nsid,
                    "com.atproto.space.authorizeSpaceSync"
                        | "blue.catbird.chat.relaySpaceCredential"
                ) {
                    assert_eq!(request.method, "POST");
                    if fault == "credential_auth_failed" {
                        return Ok(PlatformHttpResponse {
                            status: 401,
                            headers: vec![],
                            body: br#"{"error":"InvalidDelegationToken"}"#.to_vec(),
                        });
                    }
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    let space = SpaceRef::parse(body["space"].as_str().unwrap()).unwrap();
                    let kid = if nsid.starts_with("blue.") {
                        assert!(request.url.starts_with("https://home.example/"));
                        assert_eq!(body["authorityDid"], AUTHORITY);
                        body["cnfKey"].as_str().unwrap()
                    } else {
                        assert!(request.url.starts_with("https://account-pds.example/"));
                        body["credentialKey"].as_str().unwrap()
                    };
                    assert!(request
                        .headers
                        .iter()
                        .all(|h| !h.name.eq_ignore_ascii_case("authorization")));
                    if fault == "credential_denied" {
                        return Ok(PlatformHttpResponse {
                            status: 403,
                            headers: vec![],
                            body: self.signed_refusal(&space, kid, "unsigned"),
                        });
                    }
                    if let Some(mutation) = fault.strip_prefix("denied:") {
                        return Ok(PlatformHttpResponse {
                            status: 403,
                            headers: vec![],
                            body: self.signed_refusal(&space, kid, mutation),
                        });
                    }
                    let signing_bytes = if fault == "bad_signature" {
                        [9; 32]
                    } else {
                        self.signing
                    };
                    let signing_kp = SigningKeyPair::from_p256_bytes(&signing_bytes).unwrap();
                    let other_kid = SigningKeyPair::from_p256_bytes(&self.kem)
                        .unwrap()
                        .did_key()
                        .unwrap();
                    let subject = if fault == "wrong_space" {
                        SpaceRef::parse(format!(
                            "at:space/{}/{}/other",
                            space.space_did().as_str(),
                            space.space_type().as_str()
                        ))
                        .unwrap()
                    } else {
                        space.clone()
                    };
                    let expired = fault == "expired";
                    let cnf_kid = if fault == "wrong_key" {
                        other_kid.as_str()
                    } else {
                        kid
                    };
                    let token = mint_credential_token(
                        &signing_kp,
                        space.space_did(),
                        &subject,
                        cnf_kid,
                        if expired { (NOW - 100) as i64 } else { NOW as i64 },
                        if expired { (NOW - 1) as i64 } else { (NOW + 600) as i64 },
                        Some("credential-from-test-host"),
                        Some("#atproto"),
                    )
                    .unwrap();
                    return Ok(response(json!({"credential": token})));
                }
                if nsid == "com.atproto.space.applyWrites" {
                    assert!(request.url.starts_with("https://account-pds.example/"));
                    assert_eq!(header(&request, "x-oauth-transport-test"), "preserved");
                    return Ok(response(json!({"results": []})));
                }
                let (read_nsid, read_query, accept_sig, relay_target) = if nsid
                    == "blue.catbird.chat.relaySpaceRead"
                {
                    assert!(request.url.starts_with("https://home.example/"));
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    assert_eq!(body["spaceAudience"], body["targetDid"]);
                    assert!(body["signatureInput"]
                        .as_str()
                        .unwrap()
                        .contains("atproto-space-credential"));
                    assert!(body["signature"]
                        .as_str()
                        .unwrap()
                        .starts_with("atproto-space-credential=:"));
                    (
                        body["nsid"].as_str().unwrap().to_owned(),
                        body["query"].as_str().unwrap().to_owned(),
                        body["acceptSignature"].as_str().unwrap().to_owned(),
                        Some(body["targetDid"].as_str().unwrap().to_owned()),
                    )
                } else {
                    assert!(request.url.starts_with("https://account-pds.example/"));
                    assert!(
                        header(&request, "authorization").starts_with("Atproto-Space-Credential ")
                    );
                    assert_eq!(header(&request, "atproto-space-audience"), ACCOUNT);
                    assert!(header(&request, "signature").starts_with("atproto-space-credential=:"));
                    (
                        nsid.into(),
                        query.into(),
                        header(&request, ACCEPT_SIGNATURE_HEADER).into(),
                        None,
                    )
                };
                let params = parse_query(&LabyrinthSpaceRequest::get(
                    &read_nsid,
                    format!("/xrpc/{read_nsid}?{read_query}"),
                ))
                .unwrap();
                let space = SpaceRef::parse(required(&params, "space").unwrap()).unwrap();
                let writer = params
                    .get("repo")
                    .map(String::as_str)
                    .unwrap_or(space.space_did().as_str());
                if let Some(target) = relay_target {
                    assert_eq!(target, writer);
                }
                if fault == "read_denied" {
                    return Ok(PlatformHttpResponse {
                        status: 403,
                        headers: vec![],
                        body: br#"{"error":"NotAuthorized","message":"not a member"}"#.to_vec(),
                    });
                }
                if read_nsid == "com.atproto.space.getBlob" {
                    return Ok(PlatformHttpResponse {
                        status: 200,
                        headers: vec![],
                        body: BLOB.to_vec(),
                    });
                }
                let mut batch0_value = serde_json::to_value(served_record()).unwrap();
                batch0_value["createdAt"] = "2026-11-02T00:00:00.000Z".into();
                let batch0_bytes = value_bytes(&batch0_value);
                let batch0_cid = compute_dagcbor_cid(&batch0_bytes);
                let mut value = serde_json::to_value(served_record()).unwrap();
                if fault == "record_changed_after_inventory" {
                    value["createdAt"] = "2026-11-04T00:00:00.000Z".into();
                }
                let bytes = value_bytes(&value);
                let cid = compute_dagcbor_cid(&bytes);
                if read_nsid == LIST_WRITERS {
                    if fault == "inventory_snapshot_changed" && params.contains_key("cursor") {
                        return Ok(PlatformHttpResponse {
                            status: 409,
                            headers: vec![],
                            body: br#"{"error":"SnapshotChanged"}"#.to_vec(),
                        });
                    }
                    let mac_req =
                        parse_accept_signature_for_profile(&accept_sig, MacProfile::Commit)
                            .unwrap();
                    let client_share = mac_req.keyid().to_owned();
                    let (swapped_share, secret) = if fault == "keyshare_swap_inventory" {
                        let kem_did_key = SigningKeyPair::from_p256_bytes(&self.kem)
                            .unwrap()
                            .did_key()
                            .unwrap();
                        let enc =
                            encapsulate_p256_with_ephemeral(&kem_did_key, &[99; 32]).unwrap();
                        assert_ne!(enc.key_share, client_share);
                        (Some(enc.key_share), enc.shared_secret)
                    } else {
                        let secret = decapsulate_p256(&self.kem, &client_share).unwrap();
                        (None, secret)
                    };
                    let mut repo_hash = LtHash::new();
                    if fault == "large_star_over_5mib" {
                        for record in large_star_records() {
                            repo_hash.add_entry(&record.path, &record.cid.to_string());
                        }
                    } else {
                        if fault.starts_with("ops_compacted") {
                            repo_hash.add_entry(
                                &format!("{COLLECTION}/batch-0"),
                                &batch0_cid.to_string(),
                            );
                        }
                        repo_hash.add_entry(&format!("{COLLECTION}/batch-1"), &cid.to_string());
                    }
                    let repo_data = repo_hash.digest();
                    let many = matches!(
                        fault,
                        "inventory_101" | "inventory_changed_commit" | "inventory_snapshot_changed"
                    );
                    let cycle = fault == "inventory_cursor_cycle";
                    let logical_dids: Vec<String> = if many || cycle {
                        let count = if cycle { 102 } else { 101 };
                        (0..count)
                            .map(|index| {
                                // These independent writers can be resolved through the PLC directory.
                                let high = char::from(b'a' + index / 26);
                                let low = char::from(b'a' + index % 26);
                                format!("did:plc:wwwwwwwwwwwwwwwwwwwwww{high}{low}")
                            })
                            .collect()
                    } else if matches!(
                        fault,
                        "inventory_truncated"
                            | "inventory_omitted"
                            | "inventory_reordered"
                            | "inventory_duplicate"
                    ) {
                        vec![
                            WRITER.to_owned(),
                            "did:plc:cccccccccccccccccccccccc".to_owned(),
                        ]
                    } else {
                        vec![WRITER.to_owned()]
                    };
                    let logical_rows: Vec<(String, String, String, [u8; 32])> = logical_dids
                        .into_iter()
                        .enumerate()
                        .map(|(index, did)| {
                            let data = if fault == "inventory_star_head" {
                                [9; 32]
                            } else {
                                repo_data
                            };
                            (did, REV.to_owned(), format!("3jzfcijpj{index:04}a"), data)
                        })
                        .collect();
                    let mut inventory_hash = LtHash::new();
                    for (did, repo_rev, space_rev, data) in &logical_rows {
                        lthash_add_inventory_entry(
                            &mut inventory_hash,
                            did,
                            repo_rev,
                            space_rev,
                            data,
                        ).unwrap();
                    }
                    let inventory_data = inventory_hash.digest();
                    let second_page = params.contains_key("cursor");
                    let mut served_rows: Vec<_> = if many || cycle {
                        if second_page {
                            if cycle {
                                logical_rows[100..101].to_vec()
                            } else {
                                logical_rows[100..].to_vec()
                            }
                        } else {
                            logical_rows[..100].to_vec()
                        }
                    } else {
                        logical_rows.clone()
                    };
                    if matches!(fault, "inventory_truncated" | "inventory_omitted") {
                        served_rows.truncate(1);
                    } else if fault == "inventory_reordered" {
                        served_rows.reverse();
                    } else if fault == "inventory_duplicate" {
                        served_rows[1] = served_rows[0].clone();
                    }
                    let nonterminal = (many || cycle) && (!second_page || cycle);
                    let cursor = nonterminal.then_some("inventory-page-100");
                    let mut commit_data = inventory_data;
                    if fault == "inventory_changed_commit" && second_page {
                        commit_data[0] ^= 1;
                    }
                    let commit_repo = if fault == "inventory_wrong_authority" {
                        "did:web:wrong-authority.example"
                    } else {
                        AUTHORITY
                    };
                    let commit = json!({
                        "space": space.as_str(),
                        "repo": commit_repo,
                        "rev": REV,
                        "ver": 1,
                        "data": {"$bytes": STANDARD.encode(commit_data)}
                    });
                    let repos: Vec<Value> = served_rows
                        .into_iter()
                        .map(|(did, repo_rev, space_rev, data)| {
                            json!({
                                "$type": "com.atproto.space.defs#repoWrite",
                                "repo": did,
                                "repoRev": repo_rev,
                                "spaceRev": space_rev,
                                "data": {"$bytes": STANDARD.encode(data)}
                            })
                        })
                        .collect();
                    let mut body = json!({
                        "repos": repos,
                        "complete": !nonterminal,
                        "commit": commit
                    });
                    if let Some(cursor) = cursor {
                        body["cursor"] = cursor.into();
                    }
                    if fault == "inventory_truncated" {
                        body["complete"] = false.into();
                        body.as_object_mut().unwrap().remove("cursor");
                    }
                    let commit_repo_did = Did::parse(commit_repo).unwrap();
                    let rev_tid = Tid::parse(REV).unwrap();
                    let mut mac_headers = if let Some(share) = swapped_share {
                        sign_commit_mac(
                            &secret,
                            &space,
                            &commit_repo_did,
                            &rev_tid,
                            &commit_data,
                            &share,
                        )
                        .unwrap()
                    } else {
                        mac_req
                            .sign_commit(&secret, &space, &commit_repo_did, &rev_tid, &commit_data)
                            .unwrap()
                    };
                    if fault == "inventory_bad_mac" {
                        let label = mac_headers
                            .signature
                            .split_once('=')
                            .map(|(l, _)| l)
                            .unwrap_or("mac");
                        mac_headers.signature = format!("{label}=:{}:", STANDARD.encode([0u8; 32]));
                    }
                    let mut output = response(body);
                    if fault != "inventory_missing_mac" {
                        push_mac_headers(&mut output, COMMIT_MAC_HEADER, mac_headers);
                    }
                    return Ok(output);
                }
                if read_nsid == LIST_RECORDS {
                    if fault == "listed_omitted_after_inventory" {
                        return Ok(response(json!({"records": []})));
                    }
                    let listed_value = if fault == "listed_value" {
                        json!({"ciphertext": "forged"})
                    } else {
                        value
                    };
                    return Ok(response(json!({"records": [{
                        "collection": if fault == "listed_collection" { "blue.catbird.partridge.other" } else { COLLECTION },
                        "rkey": "batch-1",
                        "cid": if fault == "listed_cid" { compute_dagcbor_cid(b"other").to_string() } else { cid.to_string() },
                        "value": listed_value,
                    }]})));
                }
                let profile = if read_nsid == GET_RECORD {
                    MacProfile::Record
                } else {
                    MacProfile::Commit
                };
                let mac_req =
                    parse_accept_signature_for_profile(&accept_sig, profile).unwrap();
                let client_share = mac_req.keyid().to_owned();
                let (swapped_share, secret) = if fault == "keyshare_swap" {
                    let kem_did_key = SigningKeyPair::from_p256_bytes(&self.kem)
                        .unwrap()
                        .did_key()
                        .unwrap();
                    let enc = encapsulate_p256_with_ephemeral(&kem_did_key, &[99; 32]).unwrap();
                    assert_ne!(enc.key_share, client_share);
                    (Some(enc.key_share), enc.shared_secret)
                } else {
                    let secret = decapsulate_p256(&self.kem, &client_share).unwrap();
                    (None, secret)
                };
                let mut output = if read_nsid == GET_RECORD {
                    let rkey = params.get("rkey").map(String::as_str).unwrap_or("batch-1");
                    let (rec_val, rec_cid) = if rkey == "batch-0" {
                        (batch0_value, batch0_cid)
                    } else {
                        (value, cid)
                    };
                    let uri = space_record_uri(&space, writer, COLLECTION, rkey).unwrap();
                    let cid_str = rec_cid.to_string();
                    let at_uri = AtUri::parse(&uri).unwrap();
                    let petrel_cid = petrel_core::Cid::parse(&cid_str).unwrap();
                    let mut mac_headers = if let Some(share) = swapped_share {
                        sign_record_mac(&secret, &at_uri, &petrel_cid, &share).unwrap()
                    } else {
                        mac_req.sign_record(&secret, &at_uri, &petrel_cid).unwrap()
                    };
                    if fault == "bad_mac" {
                        let label = mac_headers
                            .signature
                            .split_once('=')
                            .map(|(l, _)| l)
                            .unwrap_or("mac");
                        mac_headers.signature = format!("{label}=:{}:", STANDARD.encode([0u8; 32]));
                    } else if fault == "capture_mac" {
                        *self.replayed_mac.lock().unwrap() =
                            Some((RECORD_MAC_HEADER, mac_headers.clone()));
                    } else if fault == "replay_mac" {
                        mac_headers = self.replayed_mac.lock().unwrap().clone().unwrap().1;
                    }
                    let mut output = response(json!({
                        "uri": if fault == "wrong_uri" { format!("{uri}x") } else { uri },
                        "cid": cid_str,
                        "value": if fault == "record_value" { json!({"ciphertext": "forged"}) } else { rec_val },
                    }));
                    push_mac_headers(&mut output, RECORD_MAC_HEADER, mac_headers);
                    output
                } else {
                    let mut hash = LtHash::new();
                    if fault == "large_star_over_5mib" {
                        for record in large_star_records() {
                            hash.add_entry(&record.path, &record.cid.to_string());
                        }
                    } else {
                        if fault.starts_with("ops_compacted") {
                            hash.add_entry(
                                &format!("{COLLECTION}/batch-0"),
                                &batch0_cid.to_string(),
                            );
                        }
                        if !(read_nsid == "com.atproto.space.getRepo"
                            && fault == "ops_empty_star_head_mismatch")
                        {
                            hash.add_entry(&format!("{COLLECTION}/batch-1"), &cid.to_string());
                        } else {
                            hash.add_entry(
                                &format!("{COLLECTION}/batch-0"),
                                &batch0_cid.to_string(),
                            );
                        }
                    }
                    let data = hash.digest();
                    let writer_did = Did::parse(writer).unwrap();
                    let rev_tid = Tid::parse(REV).unwrap();
                    let mut mac_headers = if let Some(share) = swapped_share {
                        sign_commit_mac(&secret, &space, &writer_did, &rev_tid, &data, &share)
                            .unwrap()
                    } else {
                        mac_req
                            .sign_commit(&secret, &space, &writer_did, &rev_tid, &data)
                            .unwrap()
                    };
                    if fault == "bad_mac" {
                        let label = mac_headers
                            .signature
                            .split_once('=')
                            .map(|(l, _)| l)
                            .unwrap_or("mac");
                        mac_headers.signature = format!("{label}=:{}:", STANDARD.encode([0u8; 32]));
                    } else if fault == "capture_mac" {
                        *self.replayed_mac.lock().unwrap() =
                            Some((COMMIT_MAC_HEADER, mac_headers.clone()));
                    } else if fault == "replay_mac" {
                        mac_headers = self.replayed_mac.lock().unwrap().clone().unwrap().1;
                    }
                    let commit = json!({"space": space.as_str(), "repo": writer, "rev": REV, "ver": 1, "data": {"$bytes": STANDARD.encode(data)}});
                    let mut output = if read_nsid == LIST_OPS {
                        let ops = if fault == "large_star_over_5mib" {
                            let exclude =
                                params.get("excludeValues").map(String::as_str) == Some("true");
                            Value::Array(
                                large_star_records()
                                    .iter()
                                    .map(|record| {
                                        let mut op = json!({
                                            "collection": COLLECTION,
                                            "rkey": record.rkey,
                                            "cid": record.cid.to_string(),
                                            "rev": REV
                                        });
                                        if !exclude {
                                            op["value"] = record.json.clone();
                                        }
                                        op
                                    })
                                    .collect(),
                            )
                        } else if fault.starts_with("ops_empty") {
                            json!([])
                        } else {
                            let claimed_cid = if fault == "ops_compacted_final_cid_mismatch" {
                                batch0_cid
                            } else {
                                cid
                            };
                            let mut op = json!({
                                "collection": COLLECTION,
                                "rkey": "batch-1",
                                "cid": claimed_cid.to_string(),
                                "rev": REV
                            });
                            if fault.starts_with("ops_compacted") {
                                let prior_cid =
                                    compute_dagcbor_cid(&value_bytes(&json!({"superseded": true})));
                                op["prev"] = prior_cid.to_string().into();
                            }
                            if params.get("excludeValues").map(String::as_str) != Some("true") {
                                op["value"] = if fault == "op_value" {
                                    json!({"ciphertext": "forged"})
                                } else if fault == "ops_compacted_final_cid_mismatch" {
                                    batch0_value
                                } else {
                                    value
                                };
                            }
                            json!([op])
                        };
                        response(json!({"commit": commit, "ops": ops}))
                    } else {
                        assert_eq!(read_nsid, "com.atproto.space.getRepo");
                        let p0 = format!("{COLLECTION}/batch-0");
                        let p1 = format!("{COLLECTION}/batch-1");
                        let v_batch0: petrel_core::Value =
                            petrel_core::from_dag_cbor(&batch0_bytes).unwrap();
                        let v_batch1: petrel_core::Value =
                            petrel_core::from_dag_cbor(&bytes).unwrap();
                        let v_forged: petrel_core::Value = petrel_core::from_dag_cbor(&value_bytes(
                            &json!({"ciphertext": "forged"}),
                        ))
                        .unwrap();
                        let mut body = if fault == "large_star_over_5mib" {
                            let entries: Vec<(&str, &petrel_core::Value)> = large_star_records()
                                .iter()
                                .map(|record| (record.path.as_str(), &record.cbor_value))
                                .collect();
                            let archive =
                                write_star_repo(&space, &writer_did, &rev_tid, &entries).unwrap();
                            assert!(
                                archive.len() > DEFAULT_MAX_ARCHIVE_BYTES
                                    && archive.len() <= MAX_BODY,
                                "fixture archive must sit between 5 MiB and MAX_BODY (got {} bytes)",
                                archive.len()
                            );
                            archive
                        } else if fault == "ops_empty_star_head_mismatch" {
                            write_star_repo(&space, &writer_did, &rev_tid, &[(&p0, &v_batch0)])
                                .unwrap()
                        } else if fault.starts_with("ops_compacted") {
                            write_star_repo(
                                &space,
                                &writer_did,
                                &rev_tid,
                                &[(&p0, &v_batch0), (&p1, &v_batch1)],
                            )
                            .unwrap()
                        } else if matches!(fault, "star_value" | "ops_empty_star_tampered") {
                            let forged_bytes =
                                write_star_repo(&space, &writer_did, &rev_tid, &[(&p1, &v_forged)])
                                    .unwrap();
                            let forged_meta =
                                petrel_spaces::star::read_star_metadata(&forged_bytes).unwrap();
                            let pos = forged_bytes
                                .windows(32)
                                .position(|w| w == forged_meta.data)
                                .expect("32-byte data hash in STAR header");
                            let mut patched = forged_bytes;
                            patched[pos..pos + 32].copy_from_slice(&data);
                            patched
                        } else {
                            write_star_repo(&space, &writer_did, &rev_tid, &[(&p1, &v_batch1)])
                                .unwrap()
                        };
                        let _ = &mut body;
                        PlatformHttpResponse {
                            status: 200,
                            headers: vec![],
                            body,
                        }
                    };
                    push_mac_headers(&mut output, COMMIT_MAC_HEADER, mac_headers);
                    output
                };
                if fault == "missing_mac" {
                    output.headers.clear();
                }
                Ok(output)
            }
            fn connect_realtime_stream(
                &self,
                _: String,
                _: Option<i64>,
            ) -> Result<(), crate::MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), crate::MLSError> {
                Ok(())
            }
        }

        fn gateway() -> (tempfile::TempDir, NativeArchiveGateway, Arc<Host>) {
            let directory = tempfile::tempdir().unwrap();
            let db = Arc::new(
                MlsAccountDb::open_native(
                    directory.path().join("space.db"),
                    &[7; 32],
                    OpenMode::App,
                )
                .unwrap(),
            );
            let hooks = SimClientHooks::new(
                Arc::new(FixedStepClock::new((NOW * 1000) as i64, 0)),
                Arc::new(ChaChaSimEntropy::from_seed(41, b"native-space-auth")),
            );
            let signer = hooks
                .signature_keypair(openmls_traits::types::SignatureScheme::ED25519)
                .unwrap();
            let host = Arc::new(Host {
                signing: [1; 32],
                kem: [2; 32],
                fault: Mutex::new(""),
                requests: Mutex::new(vec![]),
                replayed_mac: Mutex::new(None),
            });
            let auth_cache = Arc::new(super::super::NativeSpaceAuthCache::default());
            // A prior identity fetch authenticated the foreign sequencer independently of
            // this archive request. The request log below covers only the Space operation.
            crate::client::did_resolution::resolve_did_document_strict(
                &db,
                host.as_ref(),
                hooks.now_ms(),
                AUTHORITY,
            )
            .unwrap();
            host.requests.lock().unwrap().clear();
            let gateway = NativeArchiveGateway {
                config: CatbirdMlsClientConfig {
                    storage_root: directory.path().display().to_string(),
                    account_did: ACCOUNT.into(),
                    device_id: "11111111-1111-4111-8111-111111111111".into(),
                    home_ds_did: "did:web:home.example".into(),
                    home_ds_endpoint: "https://home.example".into(),
                    pds_endpoint: "https://account-pds.example".into(),
                },
                db,
                transport: host.clone(),
                signer: Arc::new(NativeArchiveSigner(signer)),
                hooks,
                verified_inventories: Mutex::new(BTreeMap::new()),
                star_snapshots: Mutex::new(BTreeMap::new()),
                credential_failures: Arc::clone(&auth_cache.credential_failures),
                auth_cache,
            };
            (directory, gateway, host)
        }

        fn space(personal: bool) -> SpaceRef {
            if personal {
                SpaceRef::parse(format!(
                    "at:space/{ACCOUNT}/blue.catbird.partridge.mailbox/self"
                ))
                .unwrap()
            } else {
                SpaceRef::parse(format!(
                    "at:space/{AUTHORITY}/blue.catbird.partridge.conversation/conversation-0"
                ))
                .unwrap()
            }
        }

        fn request(nsid: &str, personal: bool) -> LabyrinthSpaceRequest {
            let space = space(personal);
            let mut params = BTreeMap::from([("space".into(), space.as_str().to_owned())]);
            if nsid != LIST_WRITERS {
                params.insert(
                    "repo".into(),
                    if personal {
                        ACCOUNT.into()
                    } else {
                        WRITER.into()
                    },
                );
            }
            if matches!(nsid, GET_RECORD | LIST_RECORDS) {
                params.insert("collection".into(), COLLECTION.into());
            }
            if nsid == GET_RECORD {
                params.insert("rkey".into(), "batch-1".into());
            }
            LabyrinthSpaceRequest::get(nsid, query_path(nsid, &params))
        }

        #[test]
        fn foreign_space_requires_fresh_independently_resolved_keys() {
            use crate::client::did_resolution::{
                did_doc_meta_key, DidDocCacheMeta, DID_DOC_CACHE_TTL_MS,
            };
            let (_directory, gateway, host) = gateway();
            assert!(gateway.space_document(AUTHORITY).is_ok());
            let key = did_doc_meta_key(AUTHORITY);
            let meta = gateway
                .db
                .read_tx(|tx| tx.get_account_meta(&key))
                .unwrap()
                .unwrap();
            gateway
                .db
                .write_tx(|tx| tx.delete_account_meta(&key))
                .unwrap();
            assert!(gateway.space_document(AUTHORITY).is_err());
            let mut meta: DidDocCacheMeta = serde_json::from_str(&meta).unwrap();
            meta.fetched_at_ms -= DID_DOC_CACHE_TTL_MS + 1;
            gateway
                .db
                .write_tx(|tx| {
                    tx.put_account_meta(
                        &key,
                        &serde_json::to_string(&meta)?,
                        gateway.hooks.now_ms(),
                    )
                })
                .unwrap();
            assert!(gateway.space_document(AUTHORITY).is_err());
            assert!(host.requests.lock().unwrap().is_empty());
        }

        #[test]
        fn native_space_get_blob_sends_the_lexicon_repo_parameter() {
            use labyrinth::store::space::SpaceRpc as _;
            use sha2::{Digest as _, Sha256};
            let cid = multibase::encode(
                multibase::Base::Base32Lower,
                [&[1, 0x55, 0x12, 0x20][..], &Sha256::digest(BLOB)[..]].concat(),
            );
            for personal in [true, false] {
                let (_directory, gateway, host) = gateway();
                let (space, writer) = (space(personal), if personal { ACCOUNT } else { WRITER });
                let transport = crate::labyrinth::SpaceXrpcTransport::new(Arc::new(gateway));
                assert_eq!(
                    block_on_sync(transport.get_blob(space.as_str(), writer, &cid)).unwrap(),
                    BLOB
                );
                let query = host
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .find_map(
                        |r| match r.url.split_once("/xrpc/com.atproto.space.getBlob?") {
                            Some((_, query)) => Some(query.to_owned()),
                            None if r.url.ends_with("/xrpc/blue.catbird.chat.relaySpaceRead") => {
                                let body: Value =
                                    serde_json::from_slice(r.body.as_deref().unwrap()).unwrap();
                                (body["nsid"] == "com.atproto.space.getBlob")
                                    .then(|| body["query"].as_str().unwrap().to_owned())
                            }
                            None => None,
                        },
                    )
                    .expect("getBlob reached the writer's PDS");
                let sent = parse_query(&LabyrinthSpaceRequest::get(
                    "com.atproto.space.getBlob",
                    format!("/xrpc/com.atproto.space.getBlob?{query}"),
                ))
                .unwrap();
                assert_eq!(
                    sent,
                    BTreeMap::from([
                        ("space".into(), space.as_str().to_owned()),
                        ("repo".into(), writer.into()),
                        ("cid".into(), cid.clone()),
                    ]),
                    "personal {personal}: the lexicon's exact params"
                );
            }
        }

        #[test]
        fn native_space_auth_preserves_oauth_writes_and_scopes_deterministic_read_secrets() {
            let (_a, first, first_host) = gateway();
            let (_b, second, second_host) = gateway();
            for gateway in [&first, &second] {
                for personal in [true, false] {
                    let response = block_on_sync(
                        gateway.execute_authenticated_space(request(GET_RECORD, personal)),
                    )
                    .unwrap();
                    assert_eq!(response.status, 200);
                    if !personal {
                        block_on_sync(
                            gateway.execute_authenticated_space(request(LIST_WRITERS, false)),
                        )
                        .unwrap();
                    }
                    let response = block_on_sync(
                        gateway.execute_authenticated_space(request(LIST_RECORDS, personal)),
                    )
                    .unwrap();
                    let listed: Value = serde_json::from_slice(&response.body).unwrap();
                    assert_eq!(listed["records"][0]["rkey"], "batch-1");
                }
                let mut write = LabyrinthSpaceRequest::post_json(
                    "com.atproto.space.applyWrites",
                    br#"{"writes":[]}"#.to_vec(),
                );
                write
                    .headers
                    .push(("x-oauth-transport-test".into(), "preserved".into()));
                block_on_sync(gateway.execute_authenticated_space(write)).unwrap();
            }
            let first_requests = first_host.requests.lock().unwrap();
            assert_eq!(
                *first_requests,
                *second_host.requests.lock().unwrap(),
                "same hook seed must reproduce the complete HTTP transcript"
            );
            assert!(
                first_requests.iter().all(|r| {
                    r.url.starts_with("https://account-pds.example/")
                        || r.url.starts_with("https://home.example/")
                        || r.url.starts_with("https://plc.directory/")
                }),
                "D1 forbids direct foreign DS requests"
            );
            let shares: Vec<_> = first_requests
                .iter()
                .filter_map(|r| {
                    if r.url.ends_with("/xrpc/blue.catbird.chat.relaySpaceRead") {
                        let body: Value =
                            serde_json::from_slice(r.body.as_deref().unwrap()).unwrap();
                        Some(body["acceptSignature"].as_str().unwrap().to_owned())
                    } else {
                        r.headers
                            .iter()
                            .find(|h| h.name == ACCEPT_SIGNATURE_HEADER)
                            .map(|h| h.value.clone())
                    }
                })
                .collect();
            assert_eq!(
                shares.len(),
                shares.iter().collect::<BTreeSet<_>>().len(),
                "every writer read gets a fresh KEM share"
            );
        }

        #[test]
        fn writer_inventory_pages_past_one_hundred_only_release_after_head_reconciliation() {
            let (_directory, gateway, host) = gateway();
            *host.fault.lock().unwrap() = "inventory_101";
            let response =
                block_on_sync(gateway.execute_authenticated_space(request(LIST_WRITERS, false)))
                    .unwrap();
            let inventory: InventoryPage = serde_json::from_slice(&response.body).unwrap();
            assert!(inventory.complete);
            assert!(inventory.cursor.is_none());
            assert_eq!(inventory.repos.len(), 101);
            assert!(inventory
                .repos
                .windows(2)
                .all(|pair| pair[0].repo_did() < pair[1].repo_did()));

            let requests = host.requests.lock().unwrap();
            let relay_bodies: Vec<Value> = requests
                .iter()
                .filter(|request| {
                    request
                        .url
                        .ends_with("/xrpc/blue.catbird.chat.relaySpaceRead")
                })
                .map(|request| serde_json::from_slice(request.body.as_deref().unwrap()).unwrap())
                .collect();
            assert!(relay_bodies.iter().any(|body| {
                body["nsid"] == LIST_WRITERS
                    && body["query"]
                        .as_str()
                        .is_some_and(|query| query.contains("cursor=inventory-page-100"))
            }));
            let last = inventory.repos[100].repo_did();
            assert!(relay_bodies.iter().any(|body| {
                body["nsid"] == GET_REPO && body["targetDid"].as_str() == Some(last)
            }));
            assert!(relay_bodies.iter().any(|body| {
                body["nsid"] == LIST_OPS && body["targetDid"].as_str() == Some(last)
            }));
        }

        #[test]
        fn conversation_records_are_released_from_the_authenticated_star_snapshot() {
            let (_directory, gateway, host) = gateway();
            block_on_sync(gateway.execute_authenticated_space(request(LIST_WRITERS, false)))
                .unwrap();

            for fault in [
                "listed_omitted_after_inventory",
                "listed_value",
                "listed_cid",
                "listed_collection",
            ] {
                *host.fault.lock().unwrap() = fault;
                let listed = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_RECORDS, false)),
                )
                .unwrap();
                let listed: Value = serde_json::from_slice(&listed.body).unwrap();
                assert_eq!(listed["records"].as_array().unwrap().len(), 1);
                assert_eq!(listed["records"][0]["rkey"], "batch-1");
            }

            *host.fault.lock().unwrap() = "record_changed_after_inventory";
            let record =
                block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap();
            let record: Value = serde_json::from_slice(&record.body).unwrap();
            assert_eq!(record["value"]["createdAt"], "2026-11-03T00:00:00.000Z");

            let mut absent = request(GET_RECORD, false);
            absent.path = absent.path.replace("rkey=batch-1", "rkey=missing");
            let absent = block_on_sync(gateway.execute_authenticated_space(absent)).unwrap();
            assert_eq!(absent.status, 404);
            let absent: Value = serde_json::from_slice(&absent.body).unwrap();
            assert_eq!(absent["error"], "RecordNotFound");
        }

        #[test]
        fn conversation_listing_verifies_the_inventory_first_and_an_omitted_writer_lists_nothing() {
            let (_directory, gateway, host) = gateway();
            let listed =
                block_on_sync(gateway.execute_authenticated_space(request(LIST_RECORDS, false)))
                    .unwrap();
            let listed: Value = serde_json::from_slice(&listed.body).unwrap();
            assert_eq!(listed["records"][0]["rkey"], "batch-1");
            assert!(host.requests.lock().unwrap().iter().any(|r| {
                r.url.ends_with("/xrpc/blue.catbird.chat.relaySpaceRead")
                    && serde_json::from_slice::<Value>(r.body.as_deref().unwrap()).unwrap()["nsid"]
                        == LIST_WRITERS
            }));
            let own = LabyrinthSpaceRequest::get(
                LIST_RECORDS,
                query_path(
                    LIST_RECORDS,
                    &BTreeMap::from([
                        ("space".into(), space(false).as_str().to_owned()),
                        ("repo".into(), ACCOUNT.into()),
                        ("collection".into(), COLLECTION.into()),
                    ]),
                ),
            );
            let own = block_on_sync(gateway.execute_authenticated_space(own)).unwrap();
            let own: Value = serde_json::from_slice(&own.body).unwrap();
            assert_eq!(own["records"], json!([]));
        }

        #[test]
        fn writer_inventory_rejects_every_incomplete_or_inconsistent_snapshot_shape() {
            for (fault, expected) in [
                ("inventory_truncated", "inventory_terminal_cursor_mismatch"),
                ("inventory_omitted", "inventory_commitment_mismatch"),
                ("inventory_reordered", "inventory_not_strictly_ordered"),
                ("inventory_duplicate", "inventory_not_strictly_ordered"),
                ("inventory_changed_commit", "inventory_commit_changed"),
                ("inventory_bad_mac", "native_space_commit_mac"),
                ("inventory_missing_mac", "native_space_missing_response_mac"),
                (
                    "inventory_wrong_authority",
                    "native_space_commit_binding_mismatch",
                ),
                ("inventory_cursor_cycle", "inventory_cursor_cycle"),
                (
                    "inventory_snapshot_changed",
                    "listWriters inventory: HTTP 409 SnapshotChanged",
                ),
                ("inventory_star_head", "inventory_star_head_mismatch"),
            ] {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = fault;
                let error = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_WRITERS, false)),
                )
                .unwrap_err();
                assert!(
                    error.starts_with("ArchiveInventoryIncomplete:") && error.contains(expected),
                    "{fault}: {error}"
                );
            }
        }

        #[test]
        fn native_space_auth_rejects_unbound_credentials_and_unsigned_or_mismatched_records() {
            for (fault, expected, nsid) in [
                (
                    "wrong_key",
                    "native_space_credential_binding_mismatch",
                    GET_RECORD,
                ),
                (
                    "wrong_space",
                    "native_space_credential_binding_mismatch",
                    GET_RECORD,
                ),
                ("expired", "native_space_credential_expired", GET_RECORD),
                (
                    "bad_signature",
                    "native_space_invalid_credential",
                    GET_RECORD,
                ),
                (
                    "missing_mac",
                    "native_space_missing_response_mac",
                    GET_RECORD,
                ),
                ("bad_mac", "native_space_record_mac", GET_RECORD),
                ("wrong_uri", "native_space_record_uri_mismatch", GET_RECORD),
                (
                    "record_value",
                    "native_space_record_value_cid_mismatch",
                    GET_RECORD,
                ),
            ] {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = fault;
                let error =
                    block_on_sync(gateway.execute_authenticated_space(request(nsid, false)))
                        .unwrap_err();
                assert!(error.starts_with(expected), "{fault}: {error}");
            }
        }

        #[test]
        fn native_space_auth_does_not_treat_an_auth_failure_as_membership_denial() {
            let (_directory, gateway, host) = gateway();
            *host.fault.lock().unwrap() = "credential_auth_failed";
            let error =
                block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap_err();
            assert!(
                error.starts_with("native_space_authorizeSpaceSync: HTTP 401"),
                "{error}"
            );
        }

        fn count_requests(host: &Host, nsid: &str) -> usize {
            host.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.url.contains(&format!("/xrpc/{nsid}")))
                .count()
        }

        #[test]
        fn native_space_auth_replays_a_recent_credential_refusal_instead_of_asking_again() {
            let (_directory, gateway, host) = gateway();
            *host.fault.lock().unwrap() = "delegation_invalid_request";
            let first =
                block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap_err();
            assert_eq!(
                first, "native_space_getDelegationToken: HTTP 400 InvalidRequest",
                "{first}"
            );
            for _ in 0..5 {
                let again =
                    block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, false)))
                        .unwrap_err();
                assert_eq!(again, first);
            }
            assert_eq!(
                count_requests(&host, "com.atproto.space.getDelegationToken"),
                1,
                "a refused exchange must not be retried inside the backoff window"
            );

            // Once the window passes, the next read asks the server again.
            for (retry_at, _) in gateway.credential_failures.lock().unwrap().values_mut() {
                *retry_at = NOW;
            }
            *host.fault.lock().unwrap() = "";
            block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, false))).unwrap();
            assert_eq!(
                count_requests(&host, "com.atproto.space.getDelegationToken"),
                2
            );
            assert!(gateway.credential_failures.lock().unwrap().is_empty());
        }

        #[test]
        fn native_space_auth_backoff_is_per_space_and_exchange_kind() {
            let (_directory, gateway, host) = gateway();
            *host.fault.lock().unwrap() = "delegation_invalid_request";
            block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, false)))
                .unwrap_err();
            // The personal mailbox exchange is a different key and still asks the server.
            block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, true)))
                .unwrap_err();
            assert_eq!(
                count_requests(&host, "com.atproto.space.getDelegationToken"),
                2
            );
        }

        #[test]
        fn native_space_auth_does_not_remember_an_auth_failure() {
            // A 401 can clear once the platform refreshes its session, so it is retried at once.
            let (_directory, gateway, host) = gateway();
            *host.fault.lock().unwrap() = "credential_auth_failed";
            for _ in 0..2 {
                block_on_sync(gateway.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap_err();
            }
            assert_eq!(
                count_requests(&host, "blue.catbird.chat.relaySpaceCredential"),
                2
            );
            assert!(gateway.credential_failures.lock().unwrap().is_empty());
        }

        fn pin_group(gateway: &NativeArchiveGateway, group: [u8; 32]) {
            let pins = json!({"conversation": {"space": space(false).as_str(), "generation": 0, "groupId": hex::encode(group)}});
            let key = format!(
                "native.placements:{}",
                crate::labyrinth::space::thread_placement_key(ACCOUNT)
            );
            gateway
                .db
                .write_tx(|tx| tx.put_labyrinth_state(&key, &serde_json::to_vec(&pins).unwrap(), 0))
                .unwrap();
        }

        fn restore_outcome(gateway: NativeArchiveGateway) -> Result<(), crate::MLSError> {
            let transport = crate::labyrinth::SpaceXrpcTransport::new(Arc::new(gateway));
            match block_on_sync(transport.get_record(
                space(false).as_str(),
                WRITER,
                COLLECTION,
                "batch-1",
            ))
            .unwrap_err()
            {
                labyrinth::store::space::SpaceError {
                    status: 403, error, ..
                } => {
                    let refusal = labyrinth::store::space::SpaceError {
                        status: 403,
                        error,
                        message: None,
                    };
                    assert_eq!(
                        labyrinth::store::space::map_space_error(refusal),
                        labyrinth::Error::Forbidden
                    );
                    Ok(())
                }
                refused => Err(super::super::native_archive_error(
                    crate::labyrinth::map_error(labyrinth::store::space::map_space_error(refused)),
                )),
            }
        }

        #[test]
        fn native_space_auth_accepts_only_the_authoritys_signed_refusal_as_space_denial() {
            let (_directory, personal, host) = gateway();
            *host.fault.lock().unwrap() = "credential_denied";
            let response =
                block_on_sync(personal.execute_authenticated_space(request(GET_RECORD, true)))
                    .unwrap();
            assert_eq!(response.status, 403);

            for home_ds_did in ["did:web:home.example", AUTHORITY] {
                let (_directory, mut accepted, host) = gateway();
                accepted.config.home_ds_did = home_ds_did.into();
                pin_group(&accepted, GROUP);
                *host.fault.lock().unwrap() = "denied:valid";
                let response =
                    block_on_sync(accepted.execute_authenticated_space(request(GET_RECORD, false)))
                        .unwrap();
                assert_eq!(response.status, 403, "{home_ds_did}");
                assert!(
                    host.requests
                        .lock()
                        .unwrap()
                        .iter()
                        .all(|r| !r.url.ends_with("/xrpc/blue.catbird.chat.relaySpaceRead")),
                    "{home_ds_did}: no read follows a refused credential"
                );
                restore_outcome(accepted).expect("the authority's signed denial is Space denial");

                for fault in [
                    "credential_denied",
                    "denied:tampered_signature",
                    "denied:tampered_claims",
                    "denied:foreign_key",
                    "denied:replayed",
                    "denied:wrong_authority",
                    "denied:wrong_requester",
                    "denied:wrong_space",
                    "denied:wrong_conversation",
                    "denied:wrong_generation",
                    "denied:wrong_group",
                    "denied:expired",
                    "denied:long_lived",
                    "denied:future",
                    "denied:wrong_reason",
                    "denied:wrong_typ",
                    "denied:wrong_kid",
                    "denied:extra_claim",
                ] {
                    let (_directory, mut refused, host) = gateway();
                    refused.config.home_ds_did = home_ds_did.into();
                    pin_group(&refused, GROUP);
                    *host.fault.lock().unwrap() = fault;
                    let error = restore_outcome(refused).expect_err(fault);
                    assert!(
                        matches!(&error, crate::MLSError::ArchiveRestorePending),
                        "{home_ds_did} {fault}: {error}"
                    );
                }
            }
            let (_directory, unpinned, host) = gateway();
            *host.fault.lock().unwrap() = "denied:valid";
            let error =
                block_on_sync(unpinned.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap_err();
            assert!(
                error.starts_with(super::super::NATIVE_UNAUTHENTICATED_DENIAL),
                "{error}"
            );
        }

        #[test]
        fn native_space_read_refused_after_a_granted_credential_is_never_conversation_denial() {
            let (_directory, personal, host) = gateway();
            *host.fault.lock().unwrap() = "read_denied";
            let response =
                block_on_sync(personal.execute_authenticated_space(request(GET_RECORD, true)))
                    .unwrap();
            assert_eq!(response.status, 403);
            assert!(
                host.requests
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|r| r.url.contains("/xrpc/com.atproto.space.getRecord?")),
                "the read followed a granted credential"
            );
            for home_ds_did in ["did:web:home.example", AUTHORITY] {
                let (_directory, mut refused, host) = gateway();
                refused.config.home_ds_did = home_ds_did.into();
                *host.fault.lock().unwrap() = "read_denied";
                let error = restore_outcome(refused).expect_err(home_ds_did);
                assert!(
                    host.requests
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|r| r.url.ends_with("/xrpc/blue.catbird.chat.relaySpaceRead")),
                    "{home_ds_did}: the read followed a granted credential"
                );
                assert!(
                    matches!(&error, crate::MLSError::ArchiveRestorePending),
                    "{home_ds_did}: {error}"
                );
            }
        }

        #[test]
        fn native_space_auth_verifies_nested_commit_and_binary_star_before_releasing_values() {
            for nsid in [LIST_OPS, "com.atproto.space.getRepo"] {
                let (_directory, gateway, host) = gateway();
                block_on_sync(gateway.execute_authenticated_space(request(nsid, false))).unwrap();
                *host.fault.lock().unwrap() = if nsid == LIST_OPS {
                    "op_value"
                } else {
                    "star_value"
                };
                let error =
                    block_on_sync(gateway.execute_authenticated_space(request(nsid, false)))
                        .unwrap_err();
                assert_eq!(
                    error,
                    if nsid == LIST_OPS {
                        "native_space_op_value_cid_mismatch"
                    } else {
                        "native_space_star_commitment_mismatch"
                    }
                );
            }
        }

        /// The read nsids this gateway sent, relayed or direct, in order.
        fn read_nsids(host: &Host) -> Vec<String> {
            host.requests
                .lock()
                .unwrap()
                .iter()
                .filter_map(|r| {
                    if r.url.ends_with("/xrpc/blue.catbird.chat.relaySpaceRead") {
                        let body: Value = serde_json::from_slice(r.body.as_deref()?).ok()?;
                        return body["nsid"].as_str().map(str::to_owned);
                    }
                    let nsid = r.url.split("/xrpc/").nth(1)?.split('?').next()?;
                    nsid.starts_with("com.atproto.space.")
                        .then(|| nsid.to_owned())
                        .filter(|nsid| {
                            !matches!(
                                nsid.as_str(),
                                "com.atproto.space.getDelegationToken"
                                    | "com.atproto.space.authorizeSpaceSync"
                            )
                        })
                })
                .collect()
        }

        #[test]
        fn star_record_json_is_byte_identical_to_the_get_record_json() {
            let link = compute_dagcbor_cid(b"linked").to_string();
            for served in [
                serde_json::to_value(served_record()).unwrap(),
                json!({
                    "$type": "blue.catbird.partridge.test",
                    "prev": {"$link": link},
                    "nested": [{"key": {"$bytes": STANDARD.encode([0xffu8; 33]).trim_end_matches('=')}}, 7, null, true],
                    "text": "caf\u{e9} \u{1f426}",
                }),
            ] {
                let decoded = star_record_json(&value_bytes(&served)).expect("JSON form");
                assert_eq!(
                    serde_json::to_vec(&decoded).unwrap(),
                    serde_json::to_vec(&served).unwrap()
                );
            }
            // A STAR value that is not a record keeps the per-record `getRecord` fallback.
            assert!(star_record_json(&value_bytes(&json!({"no": "type"}))).is_none());
        }

        #[test]
        fn writer_inventory_reads_values_from_the_star_and_reuses_the_first_oplog_page() {
            let (_directory, gateway, host) = gateway();
            block_on_sync(gateway.execute_authenticated_space(request(LIST_WRITERS, false)))
                .unwrap();
            // listWriters, then per writer one getRepo and one listRepoOps: no getRecord per
            // record and no second fetch of the oplog page already in hand. Before: 1 + W(3 + R),
            // so 2 writers x 10 batches went from 27 calls to 5.
            assert_eq!(
                read_nsids(&host),
                vec![
                    LIST_WRITERS.to_owned(),
                    GET_REPO.to_owned(),
                    LIST_OPS.to_owned()
                ]
            );
            let listed =
                block_on_sync(gateway.execute_authenticated_space(request(LIST_RECORDS, false)))
                    .unwrap();
            let listed: Value = serde_json::from_slice(&listed.body).unwrap();
            assert_eq!(
                listed["records"][0]["value"],
                serde_json::to_value(served_record()).unwrap()
            );
            assert_eq!(read_nsids(&host).len(), 3);
        }

        #[test]
        fn mailbox_listings_come_from_one_star_snapshot_until_a_write() {
            let (_directory, gateway, host) = gateway();
            let list = || {
                let listed = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_RECORDS, true)),
                )
                .unwrap();
                serde_json::from_slice::<Value>(&listed.body).unwrap()
            };
            let first = list();
            assert_eq!(first["records"][0]["rkey"], "batch-1");
            assert_eq!(
                first["records"][0]["value"],
                serde_json::to_value(served_record()).unwrap()
            );
            assert_eq!(read_nsids(&host), vec![GET_REPO.to_owned()]);
            assert_eq!(list(), first);
            assert_eq!(read_nsids(&host).len(), 1, "second listing is served from memory");

            gateway.star_snapshots.lock().unwrap().clear();
            *host.fault.lock().unwrap() = "star_value";
            assert_eq!(
                block_on_sync(gateway.execute_authenticated_space(request(LIST_RECORDS, true)))
                    .unwrap_err(),
                "native_space_star_commitment_mismatch",
                "a tampered snapshot is refused, never served"
            );
        }

        #[test]
        fn native_space_auth_releases_served_record_json_that_labyrinth_opens() {
            let served = serde_json::to_value(served_record()).unwrap();
            let (_directory, gateway, _host) = gateway();
            let released = |nsid: &str, personal: bool, pointer: &str| {
                if nsid == LIST_RECORDS && !personal {
                    block_on_sync(
                        gateway.execute_authenticated_space(request(LIST_WRITERS, false)),
                    )
                    .unwrap();
                }
                let response =
                    block_on_sync(gateway.execute_authenticated_space(request(nsid, personal)))
                        .unwrap();
                let body: Value = serde_json::from_slice(&response.body).unwrap();
                body.pointer(pointer).unwrap().clone()
            };
            for (nsid, personal, pointer) in [
                (GET_RECORD, true, "/value"),
                (GET_RECORD, false, "/value"),
                (LIST_RECORDS, true, "/records/0/value"),
                (LIST_RECORDS, false, "/records/0/value"),
                (LIST_OPS, false, "/ops/0/value"),
            ] {
                let value = released(nsid, personal, pointer);
                assert_eq!(
                    value, served,
                    "{nsid}: every string, including `$bytes`, is released unchanged"
                );
                assert_eq!(
                    serde_json::from_value::<labyrinth::records::Device>(value).unwrap(),
                    served_record(),
                    "{nsid}"
                );
            }
        }

        #[test]
        fn native_space_auth_rejects_accept_signature_keyshare_swap_and_pop_header_replay() {
            for (nsid, fault, expected) in [
                (GET_RECORD, "keyshare_swap", "native_space_record_mac"),
                (LIST_OPS, "keyshare_swap", "native_space_commit_mac"),
                (GET_REPO, "keyshare_swap", "native_space_star_mac"),
                (
                    LIST_WRITERS,
                    "keyshare_swap_inventory",
                    "native_space_commit_mac",
                ),
            ] {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = fault;
                let error =
                    block_on_sync(gateway.execute_authenticated_space(request(nsid, false)))
                        .unwrap_err();
                assert!(error.contains(expected), "{nsid} ({fault}): {error}");
            }

            for (nsid, expected) in [
                (GET_RECORD, "native_space_record_mac"),
                (LIST_OPS, "native_space_commit_mac"),
                (GET_REPO, "native_space_star_mac"),
            ] {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = "capture_mac";
                let ok_resp =
                    block_on_sync(gateway.execute_authenticated_space(request(nsid, true)))
                        .unwrap();
                assert_eq!(ok_resp.status, 200, "{nsid} initial capture");
                assert!(
                    host.replayed_mac.lock().unwrap().is_some(),
                    "{nsid} captured valid PoP MAC headers"
                );

                *host.fault.lock().unwrap() = "replay_mac";
                let error = block_on_sync(gateway.execute_authenticated_space(request(nsid, true)))
                    .unwrap_err();
                assert!(error.starts_with(expected), "{nsid} replay: {error}");
            }
        }

        #[test]
        fn native_space_auth_verifies_empty_and_compacted_oplogs_via_authenticated_star_fallback() {
            let served = serde_json::to_value(served_record()).unwrap();

            // Post-`importRepo`/`clearRecords`: `ops: []` + non-empty `LtHash` succeeds via verified STAR.
            {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = "ops_empty_after_import";
                let inv_resp = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_WRITERS, false)),
                )
                .unwrap();
                assert_eq!(inv_resp.status, 200);

                let ops_resp =
                    block_on_sync(gateway.execute_authenticated_space(request(LIST_OPS, false)))
                        .unwrap();
                assert_eq!(ops_resp.status, 200);
                let body: Value = serde_json::from_slice(&ops_resp.body).unwrap();
                assert_eq!(body["ops"], json!([]));
                assert_eq!(body["commit"]["rev"], REV);
            }

            // Retention-compacted oplog: retained op has `prev: Some(...)` and untouched pre-window
            // `batch-0` in `LtHash`; verified STAR reconciles commitment and releases inline value.
            {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = "ops_compacted";
                let inv_resp = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_WRITERS, false)),
                )
                .unwrap();
                assert_eq!(inv_resp.status, 200);

                let ops_resp =
                    block_on_sync(gateway.execute_authenticated_space(request(LIST_OPS, false)))
                        .unwrap();
                assert_eq!(ops_resp.status, 200);
                let body: Value = serde_json::from_slice(&ops_resp.body).unwrap();
                assert_eq!(body["ops"].as_array().unwrap().len(), 1);
                assert_eq!(body["ops"][0]["value"], served);
            }

            // Negative controls: tampered STAR CAR, mismatched STAR head commitment, or compacted
            // final CID disagreeing with STAR must all fail closed.
            for (fault, expected) in [
                (
                    "ops_empty_star_tampered",
                    "native_space_star_commitment_mismatch",
                ),
                (
                    "ops_empty_star_head_mismatch",
                    "native_space_oplog_commitment_mismatch",
                ),
                (
                    "ops_compacted_final_cid_mismatch",
                    "native_space_oplog_commitment_mismatch",
                ),
            ] {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = fault;
                let error =
                    block_on_sync(gateway.execute_authenticated_space(request(LIST_OPS, false)))
                        .unwrap_err();
                assert_eq!(error, expected, "{fault}");
            }
        }

        #[test]
        fn native_space_auth_reuses_credential_until_expiry_margin_and_evicts_on_mid_ttl_kick() {
            use crate::sim_hooks::{ChaChaSimEntropy, SimClientHooks, SimClock};

            struct AdjustableClock(std::sync::atomic::AtomicI64);
            impl SimClock for AdjustableClock {
                fn now_ms(&self) -> i64 {
                    self.0.load(std::sync::atomic::Ordering::Relaxed)
                }
            }

            let (_directory, mut gw, host) = gateway();
            let clock = Arc::new(AdjustableClock(std::sync::atomic::AtomicI64::new(
                (NOW * 1000) as i64,
            )));
            gw.hooks = SimClientHooks::new(
                clock.clone(),
                Arc::new(ChaChaSimEntropy::from_seed(41, b"native-space-auth-cache")),
            );

            // 5 personal + 5 conversation reads inside TTL perform exactly 1 exchange per Space.
            for _ in 0..5 {
                let p = block_on_sync(gw.execute_authenticated_space(request(GET_RECORD, true)))
                    .unwrap();
                assert_eq!(p.status, 200);
                let c = block_on_sync(gw.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap();
                assert_eq!(c.status, 200);
            }
            assert_eq!(
                count_requests(&host, "com.atproto.space.authorizeSpaceSync"),
                1
            );
            assert_eq!(
                count_requests(&host, "blue.catbird.chat.relaySpaceCredential"),
                1
            );

            // Advance into the 30s expiry safety margin (`exp = NOW + 600`, `now = NOW + 571`):
            // next read refreshes the credential instead of risking an expired PoP header.
            clock.0.store(
                ((NOW + 571) * 1000) as i64,
                std::sync::atomic::Ordering::Relaxed,
            );
            let c =
                block_on_sync(gw.execute_authenticated_space(request(GET_RECORD, false))).unwrap();
            assert_eq!(c.status, 200);
            assert_eq!(
                count_requests(&host, "blue.catbird.chat.relaySpaceCredential"),
                2
            );

            // Mid-TTL kick: warm cache holds a valid credential (`clock = NOW`), then a Space read
            // is refused (`read_denied` / 401); cache evicts and fresh credential exchange runs.
            let (_dir2, gateway2, host2) = gateway();
            pin_group(&gateway2, [7; 32]);
            let ok =
                block_on_sync(gateway2.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap();
            assert_eq!(ok.status, 200);
            assert_eq!(
                count_requests(&host2, "blue.catbird.chat.relaySpaceCredential"),
                1
            );

            *host2.fault.lock().unwrap() = "read_denied";
            let err =
                block_on_sync(gateway2.execute_authenticated_space(request(GET_RECORD, false)))
                    .unwrap_err();
            assert!(err.starts_with(super::super::NATIVE_UNAUTHENTICATED_DENIAL));
            assert_eq!(
                count_requests(&host2, "blue.catbird.chat.relaySpaceCredential"),
                2,
                "mid-TTL 403 read refusal must evict cached credential and re-query authority once"
            );
        }

        #[test]
        fn personal_space_read_without_atproto_kem_fails_before_credential_exchange() {
            let (_dir, gw, host) = gateway();
            *host.fault.lock().unwrap() = "missing_atproto_kem";

            assert!(!gw.account_has_atproto_kem().expect("resolved DID doc"));
            let err = block_on_sync(gw.execute_authenticated_space(request(LIST_RECORDS, true)))
                .expect_err("personal mailbox read without #atproto_kem must fail");
            assert_eq!(err, "native_space_writer_missing_atproto_kem");
            assert_eq!(
                count_requests(&host, "com.atproto.space.getDelegationToken"),
                0,
                "must not request delegation token when account lacks #atproto_kem"
            );
            assert_eq!(
                count_requests(&host, "com.atproto.space.authorizeSpaceSync"),
                0,
                "must not authorize Space sync when account lacks #atproto_kem"
            );

            let create_req = LabyrinthSpaceRequest {
                method: "POST".into(),
                nsid: "com.atproto.space.createSpace".into(),
                path: "/xrpc/com.atproto.space.createSpace".into(),
                headers: Vec::new(),
                body: Some(
                    serde_json::to_vec(&serde_json::json!({
                        "spaceType": "blue.catbird.partridge.mailbox",
                        "skey": "self",
                        "policy": { "$type": "com.atproto.personalspace.policy" },
                    }))
                    .unwrap(),
                ),
                content_type: Some("application/json".into()),
            };
            let create_err = block_on_sync(gw.execute_authenticated_space(create_req))
                .expect_err("personal mailbox createSpace without #atproto_kem must fail fast");
            assert_eq!(create_err, "native_space_writer_missing_atproto_kem");
            assert_eq!(
                count_requests(&host, "com.atproto.space.createSpace"),
                0,
                "must not POST createSpace for personal mailbox when account lacks #atproto_kem"
            );
        }

        #[test]
        fn verify_star_accepts_valid_snapshots_over_5mib_for_mailbox_and_inventory() {
            let expected_rkeys: Vec<&str> = large_star_records()
                .iter()
                .map(|record| record.rkey.as_str())
                .collect();

            // Mailbox listing path (`release_star_snapshot_records` -> `verify_star`).
            {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = "large_star_over_5mib";
                let listed = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_RECORDS, true)),
                )
                .unwrap();
                assert_eq!(listed.status, 200);
                let body: Value = serde_json::from_slice(&listed.body).unwrap();
                let rkeys: Vec<&str> = body["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|record| record["rkey"].as_str().unwrap())
                    .collect();
                assert_eq!(rkeys, expected_rkeys);
                assert_eq!(
                    read_nsids(&host),
                    vec![GET_REPO.to_owned()],
                    "mailbox listing must succeed directly from the >5 MiB STAR snapshot"
                );
            }

            // Inventory path (`listWriters` -> `verify_inventory_writer` -> `verify_star`, then
            // `listRecords` served from the verified inventory).
            {
                let (_directory, gateway, host) = gateway();
                *host.fault.lock().unwrap() = "large_star_over_5mib";
                let inv = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_WRITERS, false)),
                )
                .unwrap();
                assert_eq!(inv.status, 200);
                let inventory: InventoryPage = serde_json::from_slice(&inv.body).unwrap();
                assert!(inventory.complete);
                assert_eq!(inventory.repos.len(), 1);
                assert_eq!(
                    read_nsids(&host),
                    vec![
                        LIST_WRITERS.to_owned(),
                        GET_REPO.to_owned(),
                        LIST_OPS.to_owned(),
                    ]
                );

                let listed = block_on_sync(
                    gateway.execute_authenticated_space(request(LIST_RECORDS, false)),
                )
                .unwrap();
                assert_eq!(listed.status, 200);
                let body: Value = serde_json::from_slice(&listed.body).unwrap();
                let rkeys: Vec<&str> = body["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|record| record["rkey"].as_str().unwrap())
                    .collect();
                assert_eq!(rkeys, expected_rkeys);
                assert_eq!(
                    read_nsids(&host).len(),
                    3,
                    "conversation listRecords must be served from the verified >5 MiB inventory"
                );
            }
        }

        struct FlexibleTestHost {
            signing: [u8; 32],
            kem: [u8; 32],
            host_did: String,
            /// Record set: `(rkey, value)`.
            records: Mutex<Vec<(String, Value)>>,
            /// Repo DID to stamp into STAR metadata and commit MAC (`None` => `writer`).
            star_repo_override: Mutex<Option<String>>,
            /// Fault mode for `getRepo`: `"none"`, `"oversized"`, `"refused_501"`.
            get_repo_mode: Mutex<&'static str>,
            /// Fault mode for `getRecord`: `"none"`, `"cid_mismatch"`, `"parallel_ordered_errors"`.
            get_record_mode: Mutex<&'static str>,
            /// Multi-writer inventory DIDs & optional rollback `(did, older_rev)`.
            inventory_writers: Mutex<Vec<(String, String)>>,
            /// Per-writer fault overrides during inventory `getRepo`:
            /// `"delayed_bad_mac"` (35ms delay + invalid MAC) or `"immediate_500"` (0ms delay + HTTP 500).
            inventory_writer_faults: Mutex<BTreeMap<String, &'static str>>,
            /// Delay in milliseconds for concurrency measurement on `getRecord` / inventory worker requests.
            delay_ms: u64,
            in_flight: std::sync::atomic::AtomicUsize,
            max_in_flight: std::sync::atomic::AtomicUsize,
            requests: Mutex<Vec<PlatformHttpRequest>>,
        }

        impl FlexibleTestHost {
            fn new(host_did: &str, records: Vec<(String, Value)>, delay_ms: u64) -> Arc<Self> {
                Arc::new(Self {
                    signing: [1; 32],
                    kem: [2; 32],
                    host_did: host_did.to_owned(),
                    records: Mutex::new(records),
                    star_repo_override: Mutex::new(None),
                    get_repo_mode: Mutex::new("none"),
                    get_record_mode: Mutex::new("none"),
                    inventory_writers: Mutex::new(vec![]),
                    inventory_writer_faults: Mutex::new(BTreeMap::new()),
                    delay_ms,
                    in_flight: std::sync::atomic::AtomicUsize::new(0),
                    max_in_flight: std::sync::atomic::AtomicUsize::new(0),
                    requests: Mutex::new(vec![]),
                })
            }

            fn track_concurrency(&self, delay_ms: u64) {
                use std::sync::atomic::Ordering;
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                let mut prev = self.max_in_flight.load(Ordering::SeqCst);
                while cur > prev {
                    match self.max_in_flight.compare_exchange_weak(
                        prev,
                        cur,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => break,
                        Err(actual) => prev = actual,
                    }
                }
                if delay_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
            }

            fn gateway_with_host(
                self: &Arc<Self>,
            ) -> (tempfile::TempDir, NativeArchiveGateway) {
                let directory = tempfile::tempdir().unwrap();
                let db = Arc::new(
                    MlsAccountDb::open_native(
                        directory.path().join("space.db"),
                        &[7; 32],
                        OpenMode::App,
                    )
                    .unwrap(),
                );
                let hooks = SimClientHooks::new(
                    Arc::new(FixedStepClock::new((NOW * 1000) as i64, 0)),
                    Arc::new(ChaChaSimEntropy::from_seed(42, b"flexible-test-host")),
                );
                let signer = hooks
                    .signature_keypair(openmls_traits::types::SignatureScheme::ED25519)
                    .unwrap();
                let auth_cache = Arc::new(super::super::NativeSpaceAuthCache::default());
                crate::client::did_resolution::resolve_did_document_strict(
                    &db,
                    self.as_ref(),
                    hooks.now_ms(),
                    AUTHORITY,
                )
                .unwrap();
                self.requests.lock().unwrap().clear();
                let gw = NativeArchiveGateway {
                    config: CatbirdMlsClientConfig {
                        storage_root: directory.path().display().to_string(),
                        account_did: ACCOUNT.into(),
                        device_id: "11111111-1111-4111-8111-111111111111".into(),
                        home_ds_did: "did:web:home.example".into(),
                        home_ds_endpoint: "https://home.example".into(),
                        pds_endpoint: "https://account-pds.example".into(),
                    },
                    db,
                    transport: self.clone(),
                    signer: Arc::new(NativeArchiveSigner(signer)),
                    hooks,
                    verified_inventories: Mutex::new(BTreeMap::new()),
                    star_snapshots: Mutex::new(BTreeMap::new()),
                    credential_failures: Arc::clone(&auth_cache.credential_failures),
                    auth_cache,
                };
                (directory, gw)
            }

            fn register_owner_shard(&self, gw: &NativeArchiveGateway) -> SpaceRef {
                let owner_space = SpaceRef::parse(format!(
                    "at:space/{WRITER}/blue.catbird.partridge.conversation/conv-owner-0"
                ))
                .unwrap();
                let verifying = SigningKeyPair::from_p256_bytes(&self.signing)
                    .unwrap()
                    .public_key();
                let kem_did_key = SigningKeyPair::from_p256_bytes(&self.kem)
                    .unwrap()
                    .did_key()
                    .unwrap();
                gw.auth_cache.register_owner_space(
                    super::super::OwnerSpaceAuthConfig {
                        writer_did: WRITER.into(),
                        conversation_id: "conv-owner".into(),
                        generation: 0,
                        gen_secret: Zeroizing::new(vec![0x55; 32]),
                        space_uri: owner_space.as_str().to_owned(),
                        host_did: self.host_did.clone(),
                        host_endpoint: "https://spaces-sidecar.example".into(),
                        host_atproto_key: Some(verifying),
                        host_kem_did_key: Some(kem_did_key),
                        era_id: None,
                    },
                );
                owner_space
            }

            fn recorded_nsids(&self) -> Vec<String> {
                self.requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter_map(|req| {
                        let target = req.url.split_once("/xrpc/")?.1;
                        let nsid = target.split_once('?').map_or(target, |(n, _)| n);
                        if nsid == "blue.catbird.chat.relaySpaceRead" {
                            let body: Value =
                                serde_json::from_slice(req.body.as_deref()?).ok()?;
                            return body["nsid"].as_str().map(str::to_owned);
                        }
                        Some(nsid.to_owned())
                    })
                    .collect()
            }

            fn requested_inventory_writers(&self) -> BTreeSet<String> {
                let mut writers = BTreeSet::new();
                for req in self.requests.lock().unwrap().iter() {
                    if let Some(did) = req.url.strip_prefix("https://plc.directory/") {
                        writers.insert(did.to_owned());
                    } else if req.url.contains("/xrpc/blue.catbird.chat.relaySpaceRead") {
                        if let Some(body) = req
                            .body
                            .as_deref()
                            .and_then(|b| serde_json::from_slice::<Value>(b).ok())
                        {
                            let nsid = body["nsid"].as_str().unwrap_or("");
                            if matches!(nsid, GET_REPO | LIST_OPS | GET_RECORD) {
                                if let Some(target) = body["targetDid"].as_str() {
                                    writers.insert(target.to_owned());
                                }
                            }
                        }
                    }
                }
                writers
            }
        }

        impl PlatformTransport for FlexibleTestHost {
            fn execute_http(
                &self,
                request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, crate::MLSError> {
                self.requests.lock().unwrap().push(request.clone());
                if let Some(did) = request
                    .url
                    .strip_prefix("https://plc.directory/")
                    .or_else(|| {
                        (request.url == "https://foreign.example/.well-known/did.json")
                            .then_some(AUTHORITY)
                    })
                {
                    if did != AUTHORITY && did != ACCOUNT {
                        self.track_concurrency(self.delay_ms);
                    }
                    let signing = SigningKeyPair::from_p256_bytes(&self.signing)
                        .unwrap()
                        .did_key()
                        .unwrap();
                    let kem = SigningKeyPair::from_p256_bytes(&self.kem)
                        .unwrap()
                        .did_key()
                        .unwrap();
                    return Ok(response(json!({
                        "id": did,
                        "verificationMethod": [
                            {
                                "id": format!("{did}#atproto"),
                                "type": "Multikey",
                                "controller": did,
                                "publicKeyMultibase": signing.strip_prefix("did:key:").unwrap(),
                            },
                            {
                                "id": format!("{did}#atproto_kem"),
                                "type": "Multikey",
                                "controller": did,
                                "publicKeyMultibase": kem.strip_prefix("did:key:").unwrap(),
                            }
                        ],
                        "service": [{"id": format!("{did}#atproto_pds"), "type": "AtprotoPersonalDataServer",
                                     "serviceEndpoint": "https://writer-pds.example"}],
                    })));
                }
                let target = request.url.split_once("/xrpc/").unwrap().1;
                let (nsid, query) = target.split_once('?').unwrap_or((target, ""));
                if nsid == "com.atproto.space.getDelegationToken" {
                    return Ok(response(json!({"token": "pds-oauth-delegation"})));
                }
                if matches!(
                    nsid,
                    "com.atproto.space.authorizeSpaceSync"
                        | "blue.catbird.chat.relaySpaceCredential"
                ) {
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    let space = SpaceRef::parse(body["space"].as_str().unwrap()).unwrap();
                    let (kid, iss) = if nsid.starts_with("blue.") {
                        (
                            body["cnfKey"].as_str().unwrap().to_owned(),
                            space.space_did().as_str().to_owned(),
                        )
                    } else if request.url.starts_with("https://spaces-sidecar.example/") {
                        (
                            body["credentialKey"].as_str().unwrap().to_owned(),
                            self.host_did.clone(),
                        )
                    } else {
                        (
                            body["credentialKey"].as_str().unwrap().to_owned(),
                            space.space_did().as_str().to_owned(),
                        )
                    };
                    let signing_kp = SigningKeyPair::from_p256_bytes(&self.signing).unwrap();
                    let iss_did = Did::parse(&iss).unwrap();
                    let token = mint_credential_token(
                        &signing_kp,
                        &iss_did,
                        &space,
                        &kid,
                        NOW as i64,
                        (NOW + 600) as i64,
                        Some("flexible-test-credential"),
                        Some("#atproto"),
                    )
                    .unwrap();
                    return Ok(response(json!({"credential": token})));
                }
                if nsid == "com.atproto.space.applyWrites" {
                    return Ok(response(json!({"results": []})));
                }

                let (read_nsid, read_query, accept_sig) =
                    if nsid == "blue.catbird.chat.relaySpaceRead" {
                        let body: Value =
                            serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                        (
                            body["nsid"].as_str().unwrap().to_owned(),
                            body["query"].as_str().unwrap().to_owned(),
                            body["acceptSignature"].as_str().unwrap().to_owned(),
                        )
                    } else {
                        (
                            nsid.into(),
                            query.into(),
                            header(&request, ACCEPT_SIGNATURE_HEADER).into(),
                        )
                    };
                let params = parse_query(&LabyrinthSpaceRequest::get(
                    &read_nsid,
                    format!("/xrpc/{read_nsid}?{read_query}"),
                ))
                .unwrap();
                let space = SpaceRef::parse(required(&params, "space").unwrap()).unwrap();
                let writer = params
                    .get("repo")
                    .map(String::as_str)
                    .unwrap_or(space.space_did().as_str());

                let records_snapshot = self.records.lock().unwrap().clone();
                if read_nsid == LIST_RECORDS {
                    let exclude = params.get("excludeValues").map(String::as_str) == Some("true");
                    let items: Vec<Value> = records_snapshot
                        .iter()
                        .map(|(rkey, val)| {
                            let cid = compute_dagcbor_cid(&value_bytes(val)).to_string();
                            let mut obj = json!({
                                "collection": COLLECTION,
                                "rkey": rkey,
                                "cid": cid,
                            });
                            if !exclude {
                                obj["value"] = val.clone();
                            }
                            obj
                        })
                        .collect();
                    return Ok(response(json!({"records": items})));
                }

                if read_nsid == LIST_WRITERS {
                    let mac_req =
                        parse_accept_signature_for_profile(&accept_sig, MacProfile::Commit)
                            .unwrap();
                    let secret = decapsulate_p256(&self.kem, mac_req.keyid()).unwrap();
                    let mut repo_hash = LtHash::new();
                    for (rkey, val) in &records_snapshot {
                        let cid = compute_dagcbor_cid(&value_bytes(val));
                        repo_hash.add_entry(&format!("{COLLECTION}/{rkey}"), &cid.to_string());
                    }
                    let repo_data = repo_hash.digest();
                    let writers = self.inventory_writers.lock().unwrap().clone();
                    let mut inv_hash = LtHash::new();
                    let mut repos = Vec::with_capacity(writers.len());
                    for (idx, (did, repo_rev)) in writers.iter().enumerate() {
                        let space_rev = format!("3jzfcijpj{idx:04}a");
                        lthash_add_inventory_entry(
                            &mut inv_hash,
                            did,
                            repo_rev,
                            &space_rev,
                            &repo_data,
                        ).unwrap();
                        repos.push(json!({
                            "$type": "com.atproto.space.defs#repoWrite",
                            "repo": did,
                            "repoRev": repo_rev,
                            "spaceRev": space_rev,
                            "data": {"$bytes": STANDARD.encode(repo_data)},
                        }));
                    }
                    let inv_data = inv_hash.digest();
                    let authority_did = Did::parse(AUTHORITY).unwrap();
                    let rev_tid = Tid::parse(REV).unwrap();
                    let mac_headers = mac_req
                        .sign_commit(&secret, &space, &authority_did, &rev_tid, &inv_data)
                        .unwrap();
                    let mut out = response(json!({
                        "repos": repos,
                        "complete": true,
                        "commit": {
                            "space": space.as_str(),
                            "repo": AUTHORITY,
                            "rev": REV,
                            "ver": 1,
                            "data": {"$bytes": STANDARD.encode(inv_data)},
                        }
                    }));
                    push_mac_headers(&mut out, COMMIT_MAC_HEADER, mac_headers);
                    return Ok(out);
                }

                if read_nsid == GET_RECORD {
                    let mode = *self.get_record_mode.lock().unwrap();
                    let rkey = params.get("rkey").map(String::as_str).unwrap();
                    let rec_delay = if mode == "parallel_ordered_errors" && rkey == "rec-01" {
                        35
                    } else if mode == "parallel_ordered_errors" && rkey == "rec-05" {
                        0
                    } else {
                        self.delay_ms
                    };
                    self.track_concurrency(rec_delay);
                    let mac_req =
                        parse_accept_signature_for_profile(&accept_sig, MacProfile::Record)
                            .unwrap();
                    let secret = decapsulate_p256(&self.kem, mac_req.keyid()).unwrap();
                    let (_, val) = records_snapshot
                        .iter()
                        .find(|(k, _)| k == rkey)
                        .expect("requested rkey exists");
                    let val_to_serve = if mode == "cid_mismatch" {
                        json!({"$type": "blue.catbird.partridge.test", "tampered": true})
                    } else {
                        val.clone()
                    };
                    let cid_str = compute_dagcbor_cid(&value_bytes(&val_to_serve)).to_string();
                    let uri = space_record_uri(&space, writer, COLLECTION, rkey).unwrap();
                    let at_uri = AtUri::parse(&uri).unwrap();
                    let petrel_cid = petrel_core::Cid::parse(&cid_str).unwrap();
                    let mut mac_headers = mac_req
                        .sign_record(&secret, &at_uri, &petrel_cid)
                        .unwrap();
                    let served_uri = if mode == "parallel_ordered_errors" && rkey == "rec-05" {
                        format!("{uri}x")
                    } else {
                        uri
                    };
                    if mode == "parallel_ordered_errors" && rkey == "rec-01" {
                        let label = mac_headers
                            .signature
                            .split_once('=')
                            .map(|(l, _)| l)
                            .unwrap_or("mac");
                        mac_headers.signature =
                            format!("{label}=:{}:", STANDARD.encode([0u8; 32]));
                    }
                    let mut out = response(json!({
                        "uri": served_uri,
                        "cid": cid_str,
                        "value": val_to_serve,
                    }));
                    push_mac_headers(&mut out, RECORD_MAC_HEADER, mac_headers);
                    return Ok(out);
                }

                if read_nsid == GET_REPO {
                    let mode = *self.get_repo_mode.lock().unwrap();
                    if mode == "oversized" {
                        return Ok(PlatformHttpResponse {
                            status: 200,
                            headers: vec![],
                            body: vec![0u8; MAX_BODY + 1],
                        });
                    }
                    if mode == "refused_501" {
                        return Ok(PlatformHttpResponse {
                            status: 501,
                            headers: vec![],
                            body: br#"{"error":"NotImplemented"}"#.to_vec(),
                        });
                    }
                    if !self.inventory_writers.lock().unwrap().is_empty() {
                        let writer_fault = self
                            .inventory_writer_faults
                            .lock()
                            .unwrap()
                            .get(writer)
                            .copied();
                        if writer_fault == Some("immediate_500") {
                            return Ok(PlatformHttpResponse {
                                status: 500,
                                headers: vec![],
                                body: br#"{"error":"InternalServerError"}"#.to_vec(),
                            });
                        }
                        let repo_delay = if writer_fault == Some("delayed_bad_mac") {
                            35
                        } else {
                            self.delay_ms
                        };
                        self.track_concurrency(repo_delay);
                    }
                    let mac_req =
                        parse_accept_signature_for_profile(&accept_sig, MacProfile::Commit)
                            .unwrap();
                    let secret = decapsulate_p256(&self.kem, mac_req.keyid()).unwrap();
                    let writer_rev = self
                        .inventory_writers
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|(d, _)| d == writer)
                        .map(|(_, r)| r.clone())
                        .unwrap_or_else(|| REV.to_owned());
                    let mut hash = LtHash::new();
                    let mut owned_entries: Vec<(String, petrel_core::Value)> =
                        Vec::with_capacity(records_snapshot.len());
                    for (rkey, val) in &records_snapshot {
                        let cbor = value_bytes(val);
                        let cid = compute_dagcbor_cid(&cbor);
                        let path = format!("{COLLECTION}/{rkey}");
                        hash.add_entry(&path, &cid.to_string());
                        let cbor_val: petrel_core::Value =
                            petrel_core::from_dag_cbor(&cbor).unwrap();
                        owned_entries.push((path, cbor_val));
                    }
                    owned_entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                    let data = hash.digest();
                    let star_repo = self
                        .star_repo_override
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| writer.to_owned());
                    let star_repo_did = Did::parse(&star_repo).unwrap();
                    let rev_tid = Tid::parse(&writer_rev).unwrap();
                    let mut mac_headers = mac_req
                        .sign_commit(&secret, &space, &star_repo_did, &rev_tid, &data)
                        .unwrap();
                    if self
                        .inventory_writer_faults
                        .lock()
                        .unwrap()
                        .get(writer)
                        .copied()
                        == Some("delayed_bad_mac")
                    {
                        let label = mac_headers
                            .signature
                            .split_once('=')
                            .map(|(l, _)| l)
                            .unwrap_or("mac");
                        mac_headers.signature =
                            format!("{label}=:{}:", STANDARD.encode([0u8; 32]));
                    }
                    let entry_refs: Vec<(&str, &petrel_core::Value)> = owned_entries
                        .iter()
                        .map(|(path, value)| (path.as_str(), value))
                        .collect();
                    let mut out = PlatformHttpResponse {
                        status: 200,
                        headers: vec![],
                        body: write_star_repo(&space, &star_repo_did, &rev_tid, &entry_refs)
                            .unwrap(),
                    };
                    push_mac_headers(&mut out, COMMIT_MAC_HEADER, mac_headers);
                    return Ok(out);
                }

                if read_nsid == LIST_OPS {
                    if !self.inventory_writers.lock().unwrap().is_empty() {
                        self.track_concurrency(self.delay_ms);
                    }
                    let mac_req =
                        parse_accept_signature_for_profile(&accept_sig, MacProfile::Commit)
                            .unwrap();
                    let secret = decapsulate_p256(&self.kem, mac_req.keyid()).unwrap();
                    let writer_rev = self
                        .inventory_writers
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|(d, _)| d == writer)
                        .map(|(_, r)| r.clone())
                        .unwrap_or_else(|| REV.to_owned());
                    let mut hash = LtHash::new();
                    let mut ops = Vec::with_capacity(records_snapshot.len());
                    for (rkey, val) in &records_snapshot {
                        let cid = compute_dagcbor_cid(&value_bytes(val));
                        hash.add_entry(&format!("{COLLECTION}/{rkey}"), &cid.to_string());
                        ops.push(json!({
                            "collection": COLLECTION,
                            "rkey": rkey,
                            "cid": cid.to_string(),
                            "rev": writer_rev,
                        }));
                    }
                    let data = hash.digest();
                    let writer_did = Did::parse(writer).unwrap();
                    let rev_tid = Tid::parse(&writer_rev).unwrap();
                    let mac_headers = mac_req
                        .sign_commit(&secret, &space, &writer_did, &rev_tid, &data)
                        .unwrap();
                    let mut out = response(json!({
                        "commit": {
                            "space": space.as_str(),
                            "repo": writer,
                            "rev": writer_rev,
                            "ver": 1,
                            "data": {"$bytes": STANDARD.encode(data)},
                        },
                        "ops": ops,
                    }));
                    push_mac_headers(&mut out, COMMIT_MAC_HEADER, mac_headers);
                    return Ok(out);
                }

                panic!("unexpected XRPC {read_nsid}");
            }

            fn connect_realtime_stream(
                &self,
                _: String,
                _: Option<i64>,
            ) -> Result<(), crate::MLSError> {
                Ok(())
            }

            fn disconnect_realtime_stream(&self) -> Result<(), crate::MLSError> {
                Ok(())
            }
        }

        #[test]
        fn owner_shard_list_records_uses_cached_star_snapshot_with_host_did_or_writer_did() {
            let served = serde_json::to_value(served_record()).unwrap();
            let host = FlexibleTestHost::new(
                "did:web:spaces-sidecar.example",
                vec![("batch-1".into(), served.clone())],
                0,
            );
            let (_dir, gw) = host.gateway_with_host();
            let owner_space = host.register_owner_shard(&gw);
            let list_req = || {
                let params = BTreeMap::from([
                    ("space".into(), owner_space.as_str().to_owned()),
                    ("repo".into(), WRITER.into()),
                    ("collection".into(), COLLECTION.into()),
                ]);
                LabyrinthSpaceRequest::get(LIST_RECORDS, query_path(LIST_RECORDS, &params))
            };

            // Case 1: sidecar stamps host_did into STAR metadata & commit MAC.
            *host.star_repo_override.lock().unwrap() =
                Some("did:web:spaces-sidecar.example".into());
            let first = block_on_sync(gw.execute_authenticated_space(list_req())).unwrap();
            assert_eq!(first.status, 200);
            let body: Value = serde_json::from_slice(&first.body).unwrap();
            assert_eq!(body["records"][0]["rkey"], "batch-1");
            assert_eq!(body["records"][0]["value"], served);
            let nsids_after_first = host.recorded_nsids();
            assert_eq!(
                nsids_after_first.iter().filter(|n| n.as_str() == GET_REPO).count(),
                1
            );
            assert_eq!(
                nsids_after_first.iter().filter(|n| n.as_str() == GET_RECORD).count(),
                0
            );
            assert_eq!(
                nsids_after_first.iter().filter(|n| n.as_str() == LIST_RECORDS).count(),
                0
            );

            // Second listRecords is served from the operation-scoped cache with 0 new requests.
            let second = block_on_sync(gw.execute_authenticated_space(list_req())).unwrap();
            assert_eq!(second.body, first.body);
            assert_eq!(
                host.recorded_nsids().iter().filter(|n| n.as_str() == GET_REPO).count(),
                1
            );

            // Case 2: POST write clears star_snapshots; next listRecords re-fetches getRepo,
            // and writer_did in STAR metadata & commit MAC is also accepted.
            *host.star_repo_override.lock().unwrap() = None;
            let write_req = LabyrinthSpaceRequest {
                method: "POST".into(),
                nsid: "com.atproto.space.applyWrites".into(),
                path: "/xrpc/com.atproto.space.applyWrites".into(),
                headers: vec![],
                body: Some(
                    serde_json::to_vec(&json!({"space": owner_space.as_str(), "writes": []}))
                        .unwrap(),
                ),
                content_type: Some("application/json".into()),
            };
            block_on_sync(gw.execute_authenticated_space(write_req)).unwrap();
            let third = block_on_sync(gw.execute_authenticated_space(list_req())).unwrap();
            assert_eq!(third.body, first.body);
            assert_eq!(
                host.recorded_nsids().iter().filter(|n| n.as_str() == GET_REPO).count(),
                2
            );

            // Case 3: reset_operation_caches clears star_snapshots; forged repo DID is rejected.
            gw.reset_operation_caches();
            *host.star_repo_override.lock().unwrap() = Some("did:web:attacker.example".into());
            let err = block_on_sync(gw.execute_authenticated_space(list_req())).unwrap_err();
            assert!(
                err.starts_with("native_space_star_records:"),
                "unexpected error for forged STAR repo DID: {err}"
            );
        }

        #[test]
        fn star_snapshot_falls_back_on_oversized_or_refused_get_repo_with_exclude_values_and_parallel_get_record() {
            let records: Vec<(String, Value)> = (0..12)
                .map(|idx| {
                    let mut val = serde_json::to_value(served_record()).unwrap();
                    val["createdAt"] = format!("2026-11-{:02}T00:00:00.000Z", idx + 1).into();
                    (format!("rec-{idx:02}"), val)
                })
                .collect();

            for (is_owner, mode) in [
                (false, "oversized"),
                (false, "refused_501"),
                (true, "oversized"),
                (true, "refused_501"),
            ] {
                let host = FlexibleTestHost::new(
                    "did:web:spaces-sidecar.example",
                    records.clone(),
                    12,
                );
                *host.get_repo_mode.lock().unwrap() = mode;
                let (_dir, gw) = host.gateway_with_host();
                let (target_space, target_writer) = if is_owner {
                    (host.register_owner_shard(&gw), WRITER)
                } else {
                    (space(true), ACCOUNT)
                };

                // Caller omits excludeValues (wants values in output).
                let params = BTreeMap::from([
                    ("space".into(), target_space.as_str().to_owned()),
                    ("repo".into(), target_writer.into()),
                    ("collection".into(), COLLECTION.into()),
                ]);
                let resp = block_on_sync(gw.execute_authenticated_space(
                    LabyrinthSpaceRequest::get(LIST_RECORDS, query_path(LIST_RECORDS, &params)),
                ))
                .unwrap();
                assert_eq!(resp.status, 200);
                let body: Value = serde_json::from_slice(&resp.body).unwrap();
                let listed = body["records"].as_array().unwrap();
                assert_eq!(listed.len(), records.len());
                for (item, (expected_rkey, expected_val)) in listed.iter().zip(&records) {
                    assert_eq!(item["rkey"], *expected_rkey);
                    assert_eq!(item["value"], *expected_val);
                }

                // Outbound listRecords MUST have set excludeValues=true on the wire.
                let list_reqs: Vec<String> = host
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.url.contains("/xrpc/com.atproto.space.listRecords?"))
                    .map(|r| r.url.clone())
                    .collect();
                assert_eq!(list_reqs.len(), 1);
                assert!(
                    list_reqs[0].contains("excludeValues=true"),
                    "outbound listRecords must request excludeValues=true: {}",
                    list_reqs[0]
                );

                // getRecord ran concurrently up to READ_AHEAD_CONCURRENCY (6).
                let peak = host.max_in_flight.load(std::sync::atomic::Ordering::SeqCst);
                assert!(
                    peak > 1 && peak <= READ_AHEAD_CONCURRENCY,
                    "is_owner={is_owner} mode={mode}: expected 1 < peak <= {READ_AHEAD_CONCURRENCY}, got {peak}"
                );

                // Caller explicitly passing excludeValues=true gets records without inline values.
                let mut exclude_params = params;
                exclude_params.insert("excludeValues".into(), "true".into());
                let excluded_resp = block_on_sync(gw.execute_authenticated_space(
                    LabyrinthSpaceRequest::get(
                        LIST_RECORDS,
                        query_path(LIST_RECORDS, &exclude_params),
                    ),
                ))
                .unwrap();
                let excluded_body: Value = serde_json::from_slice(&excluded_resp.body).unwrap();
                for item in excluded_body["records"].as_array().unwrap() {
                    assert!(item.get("value").is_none());
                }
            }
        }

        #[test]
        fn star_snapshot_fetches_only_non_json_record_via_get_record() {
            let mut rec1 = serde_json::to_value(served_record()).unwrap();
            rec1["createdAt"] = "2026-11-01T00:00:00.000Z".into();
            // No `$type` => `star_record_json` returns `None`, triggering single-record fallback.
            let non_json = json!({"no": "type"});
            assert!(star_record_json(&value_bytes(&non_json)).is_none());
            let mut rec3 = serde_json::to_value(served_record()).unwrap();
            rec3["createdAt"] = "2026-11-03T00:00:00.000Z".into();

            let records = vec![
                ("batch-1".into(), rec1.clone()),
                ("batch-2".into(), non_json.clone()),
                ("batch-3".into(), rec3.clone()),
            ];
            let host = FlexibleTestHost::new("did:web:spaces-sidecar.example", records, 0);
            let (_dir, gw) = host.gateway_with_host();
            let owner_space = host.register_owner_shard(&gw);
            let params = BTreeMap::from([
                ("space".into(), owner_space.as_str().to_owned()),
                ("repo".into(), WRITER.into()),
                ("collection".into(), COLLECTION.into()),
            ]);
            let list_req = || {
                LabyrinthSpaceRequest::get(LIST_RECORDS, query_path(LIST_RECORDS, &params))
            };

            let resp = block_on_sync(gw.execute_authenticated_space(list_req())).unwrap();
            assert_eq!(resp.status, 200);
            let body: Value = serde_json::from_slice(&resp.body).unwrap();
            let listed = body["records"].as_array().unwrap();
            assert_eq!(listed.len(), 3);
            assert_eq!(listed[0]["rkey"], "batch-1");
            assert_eq!(listed[0]["value"], rec1);
            assert_eq!(listed[1]["rkey"], "batch-2");
            assert_eq!(listed[1]["value"], non_json);
            assert_eq!(listed[2]["rkey"], "batch-3");
            assert_eq!(listed[2]["value"], rec3);

            // Exactly 1 getRepo and 1 getRecord (only for batch-2), 0 listRecords.
            let nsids = host.recorded_nsids();
            assert_eq!(nsids.iter().filter(|n| n.as_str() == GET_REPO).count(), 1);
            assert_eq!(nsids.iter().filter(|n| n.as_str() == GET_RECORD).count(), 1);
            assert_eq!(nsids.iter().filter(|n| n.as_str() == LIST_RECORDS).count(), 0);
            let get_record_urls: Vec<String> = host
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.url.contains("/xrpc/com.atproto.space.getRecord?"))
                .map(|r| r.url.clone())
                .collect();
            assert_eq!(get_record_urls.len(), 1);
            assert!(get_record_urls[0].contains("rkey=batch-2"));

            // Negative control: tampered CID on the single fallback getRecord fails closed.
            gw.reset_operation_caches();
            *host.get_record_mode.lock().unwrap() = "cid_mismatch";
            let err = block_on_sync(gw.execute_authenticated_space(list_req())).unwrap_err();
            assert_eq!(err, "native_space_inventory_record_cid_mismatch");
            assert!(
                gw.star_snapshots.lock().unwrap().is_empty(),
                "failed snapshot must not be cached"
            );
        }

        #[test]
        fn concurrent_verify_listed_records_propagates_first_error_in_page_order() {
            let records: Vec<(String, Value)> = (0..8)
                .map(|idx| {
                    let mut val = serde_json::to_value(served_record()).unwrap();
                    val["createdAt"] = format!("2026-11-{:02}T00:00:00.000Z", idx + 1).into();
                    (format!("rec-{idx:02}"), val)
                })
                .collect();
            let host = FlexibleTestHost::new("did:web:spaces-sidecar.example", records, 5);
            *host.get_repo_mode.lock().unwrap() = "refused_501";
            *host.get_record_mode.lock().unwrap() = "parallel_ordered_errors";
            let (_dir, gw) = host.gateway_with_host();
            let err = block_on_sync(gw.execute_authenticated_space(request(LIST_RECORDS, true)))
                .unwrap_err();
            // rec-01 has a delayed bad MAC while rec-05 fails immediately with wrong URI;
            // page-order collection must report rec-01's MAC error deterministically.
            assert!(
                err.starts_with("native_space_record_mac:"),
                "expected first-in-page-order MAC error from rec-01, got: {err}"
            );
        }

        #[test]
        fn concurrent_verify_inventory_runs_parallel_batches_persists_floors_and_detects_rollback() {
            let served = serde_json::to_value(served_record()).unwrap();
            let writers: Vec<(String, String)> = (0..12)
                .map(|idx| {
                    let high = char::from(b'a' + (idx / 26) as u8);
                    let low = char::from(b'a' + (idx % 26) as u8);
                    (
                        format!("did:plc:parallelwriter22222222{high}{low}"),
                        "3jzfcijpj2z2z".to_owned(),
                    )
                })
                .collect();
            let host = FlexibleTestHost::new(
                "did:web:spaces-sidecar.example",
                vec![("batch-1".into(), served.clone())],
                12,
            );
            *host.inventory_writers.lock().unwrap() = writers.clone();
            let (_dir, gw) = host.gateway_with_host();

            let inv_resp =
                block_on_sync(gw.execute_authenticated_space(request(LIST_WRITERS, false)))
                    .unwrap();
            assert_eq!(inv_resp.status, 200);

            let peak = host.max_in_flight.load(std::sync::atomic::Ordering::SeqCst);
            assert!(
                peak > 1 && peak <= READ_AHEAD_CONCURRENCY,
                "expected concurrent inventory workers (1 < peak <= {READ_AHEAD_CONCURRENCY}), got {peak}"
            );

            // All 12 writers' revision floors were persisted in SQLite.
            let conv_space = space(false);
            let floors = gw.load_persisted_writer_rev_floors().unwrap();
            for (did, rev) in &writers {
                assert_eq!(
                    floors.get(&(conv_space.as_str().to_owned(), did.clone())),
                    Some(rev),
                    "missing persisted floor for {did}"
                );
            }

            // Second inventory where writer #7 rolls back to an older rev must fail with WriterRollback.
            let mut rolled_back = writers;
            rolled_back[7].1 = "3jzfcijpj2z2a".to_owned();
            *host.inventory_writers.lock().unwrap() = rolled_back;
            gw.reset_operation_caches();
            let err = block_on_sync(gw.execute_authenticated_space(request(LIST_WRITERS, false)))
                .unwrap_err();
            assert!(
                err.starts_with("WriterRollback:"),
                "expected WriterRollback for rolled-back writer #7, got: {err}"
            );
            assert!(err.contains("parallelwriter22222222ah"));
        }

        struct TestMaxInventoryBytesGuard(Option<usize>);

        impl TestMaxInventoryBytesGuard {
            fn set(limit: usize) -> Self {
                let prev = TEST_MAX_INVENTORY_BYTES.with(|cell| cell.replace(Some(limit)));
                Self(prev)
            }
        }

        impl Drop for TestMaxInventoryBytesGuard {
            fn drop(&mut self) {
                let prev = self.0;
                TEST_MAX_INVENTORY_BYTES.with(|cell| cell.set(prev));
            }
        }

        #[test]
        fn verify_inventory_multi_batch_ordered_early_failure_stops_later_batches_and_keeps_floors_atomic()
        {
            let served = serde_json::to_value(served_record()).unwrap();
            let writers: Vec<(String, String)> = (0..18)
                .map(|idx| {
                    let high = char::from(b'a' + (idx / 26) as u8);
                    let low = char::from(b'a' + (idx % 26) as u8);
                    (
                        format!("did:plc:parallelwriter22222222{high}{low}"),
                        "3jzfcijpj2z2z".to_owned(),
                    )
                })
                .collect();
            let host = FlexibleTestHost::new(
                "did:web:spaces-sidecar.example",
                vec![("batch-1".into(), served)],
                0,
            );
            *host.inventory_writers.lock().unwrap() = writers.clone();
            // Batch 0 (writers 0..6) succeeds. In batch 1 (writers 6..12), writer 7 has a delayed
            // bad MAC while writer 10 fails immediately with HTTP 500. Batch 1 must report writer
            // 7's error deterministically, never request batch 2 (writers 12..18), and persist 0 floors.
            {
                let mut faults = host.inventory_writer_faults.lock().unwrap();
                faults.insert(writers[7].0.clone(), "delayed_bad_mac");
                faults.insert(writers[10].0.clone(), "immediate_500");
            }
            let (_dir, gw) = host.gateway_with_host();

            let err = block_on_sync(gw.execute_authenticated_space(request(LIST_WRITERS, false)))
                .unwrap_err();
            assert!(
                err.starts_with("ArchiveInventoryIncomplete: native_space_star_mac:"),
                "expected deterministic ordered MAC error from writer #7, got: {err}"
            );

            let requested = host.requested_inventory_writers();
            for (did, _) in &writers[..12] {
                assert!(
                    requested.contains(did),
                    "expected batch 0/1 writer {did} to be requested"
                );
            }
            for (did, _) in &writers[12..] {
                assert!(
                    !requested.contains(did),
                    "batch 2 writer {did} must not be requested after batch 1 failure"
                );
            }
            assert!(
                gw.load_persisted_writer_rev_floors().unwrap().is_empty(),
                "floor update must stay atomic: batch 0 floors must not persist when batch 1 fails"
            );
            assert!(
                gw.verified_inventories.lock().unwrap().is_empty(),
                "failed inventory must not be cached"
            );
        }

        #[test]
        fn verify_inventory_multi_batch_aggregate_overflow_stops_later_batches_and_keeps_floors_atomic()
        {
            let mut large_record = serde_json::to_value(served_record()).unwrap();
            large_record["ciphertext"] = "a".repeat(2_000).into();
            let writers: Vec<(String, String)> = (0..18)
                .map(|idx| {
                    let high = char::from(b'a' + (idx / 26) as u8);
                    let low = char::from(b'a' + (idx % 26) as u8);
                    (
                        format!("did:plc:parallelwriter22222222{high}{low}"),
                        "3jzfcijpj2z2z".to_owned(),
                    )
                })
                .collect();
            let host = FlexibleTestHost::new(
                "did:web:spaces-sidecar.example",
                vec![("batch-1".into(), large_record)],
                0,
            );
            *host.inventory_writers.lock().unwrap() = writers.clone();
            let (_dir, gw) = host.gateway_with_host();

            // Each writer's verified record is ~2.1 KiB:
            // - Batch 0 (writers 0..6): ~12.6 KiB <= 16 KiB (succeeds)
            // - Batch 1 (writers 6..12): crosses 16 KiB limit -> fails with cache_bytes_exceeded
            // - Batch 2 (writers 12..18): must never be requested, and 0 floors persisted.
            let _limit_guard = TestMaxInventoryBytesGuard::set(16 * 1024);
            let err = block_on_sync(gw.execute_authenticated_space(request(LIST_WRITERS, false)))
                .unwrap_err();
            assert_eq!(
                err,
                "ArchiveInventoryIncomplete: native_space_inventory_cache_bytes_exceeded"
            );

            let requested = host.requested_inventory_writers();
            for (did, _) in &writers[..12] {
                assert!(
                    requested.contains(did),
                    "expected batch 0/1 writer {did} to be requested"
                );
            }
            for (did, _) in &writers[12..] {
                assert!(
                    !requested.contains(did),
                    "batch 2 writer {did} must not be requested after aggregate overflow in batch 1"
                );
            }
            assert!(
                gw.load_persisted_writer_rev_floors().unwrap().is_empty(),
                "floor update must stay atomic: batch 0 floors must not persist on aggregate overflow"
            );
            assert!(
                gw.verified_inventories.lock().unwrap().is_empty(),
                "overflowed inventory must not be cached"
            );
        }
    }
}

#[cfg(feature = "sim")]
pub fn convert_platform_space_response_for_sim(
    response: PlatformHttpResponse,
) -> crate::labyrinth::LabyrinthSpaceResponse {
    native_archive_space_auth::into_response(response)
}
