use std::future::Future;

// Native adapters for the shared, verified Labyrinth session. Included in native_client.
const PENDING_DEVICE_ACTIVATION_REFRESH_STATE: &str = "pending_device_activation_refresh";
/// When `flush_labyrinth_queue` last completed a full pass (decimal Unix ms). Absent after a
/// failed pass. Read only to decide whether an empty-queue pass may stay local.
#[cfg(feature = "labyrinth")]
const IDLE_ARCHIVE_REFRESH_STATE: &str = "idle_archive_refresh_at_ms";
/// `labyrinth_state` key: `{failures, last_failure_ms}` of consecutive failed idle archive
/// refreshes, so a failing empty-queue flush backs off instead of reopening on every drain.
#[cfg(feature = "labyrinth")]
const IDLE_ARCHIVE_REFRESH_BACKOFF_STATE: &str = "idle_archive_refresh_backoff";
/// First retry delay after a failed archive refresh; doubles per consecutive failure.
#[cfg(feature = "labyrinth")]
const IDLE_ARCHIVE_REFRESH_BACKOFF_BASE_MS: i64 = 30 * 1000;
/// Longest retry delay after consecutive failed archive refreshes.
#[cfg(feature = "labyrinth")]
const IDLE_ARCHIVE_REFRESH_BACKOFF_MAX_MS: i64 = 5 * 60 * 1000;
/// Per-database receipt high-water mark retained when the archive status resets.
#[cfg(feature = "labyrinth")]
const RECOVERY_GENERATION_HIGH_WATER: &str = "recovery_generation_high_water";
/// An empty-queue pass reopens the session against the servers at most this often. The reopen
/// is what adopts another device's epoch rotation, heals a PDS/mls-ds head split or a squatted
/// epoch, and notices this device's revocation while nothing is queued; every pass with queued
/// work, and every other archive operation, still does all of that at once.
#[cfg(feature = "labyrinth")]
const IDLE_ARCHIVE_REFRESH_INTERVAL_MS: i64 = 10 * 60 * 1000;
/// Stable token embedded in `MLSError::OperationNotSupported` and
/// `labyrinth_backup_unavailable_reason` when the account's DID document lacks `#atproto_kem`.
#[cfg(feature = "labyrinth")]
pub(crate) const LABYRINTH_MISSING_ATPROTO_KEM_CODE: &str = "LabyrinthMissingAtprotoKem";
#[cfg(feature = "labyrinth")]
pub(crate) const LABYRINTH_MISSING_ATPROTO_KEM_REASON: &str =
    "LabyrinthMissingAtprotoKem: Encrypted chat backups require an #atproto_kem key in your account DID document, which your PDS does not publish yet.";
/// Background outbox drains wait this long before re-checking PLC/did:web after observing a
/// missing `#atproto_kem` key. Explicit setup calls (`prepare_labyrinth_archive`,
/// `start_fresh_labyrinth_backup`, `labyrinth_backup_unavailable_reason`) re-check using the
/// normal 60-second DID-document cache.
#[cfg(feature = "labyrinth")]
const MISSING_ATPROTO_KEM_RECHECK_INTERVAL_MS: i64 = 10 * 60 * 1000;
/// `account_meta` key: device removals that were published but whose backup key change is not known
/// to be done.
#[cfg(feature = "labyrinth")]
const UNFINISHED_DEVICE_REMOVALS: &str = "native.unfinished_device_removals";
/// `labyrinth_state` key recording when background outbox drain observed that this fresh device
/// requires restoring an existing remote archive before backing up.
#[cfg(feature = "labyrinth")]
const RECOVERY_REQUIRED_BACKOFF_STATE: &str = "native.recovery_required_at_ms";
/// Background outbox drains wait this long before re-probing remote recovery presence on an
/// un-restored device (cleared immediately on restore, Start fresh, or explicit prepare).
#[cfg(feature = "labyrinth")]
const RECOVERY_REQUIRED_RECHECK_INTERVAL_MS: i64 = 60 * 1000;
#[cfg(feature = "labyrinth")]
const LABYRINTH_RESTORE_REQUIRED_MESSAGE: &str =
    "labyrinth: this account already has history; restore it with a passkey, another device, or a recovery code";

#[cfg(feature = "labyrinth")]
fn missing_atproto_kem_error() -> MLSError {
    MLSError::OperationNotSupported {
        reason: LABYRINTH_MISSING_ATPROTO_KEM_REASON.to_string(),
    }
}

#[cfg(feature = "labyrinth")]
struct NativeArchiveClock(crate::sim_hooks::SimClientHooks);

#[cfg(feature = "labyrinth")]
impl labyrinth::client::Clock for NativeArchiveClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms().max(0) as u64
    }
}

#[cfg(feature = "labyrinth")]
struct NativeArchiveSigner(SignatureKeyPair);

#[cfg(feature = "labyrinth")]
impl crate::labyrinth::ChatKeySigner for NativeArchiveSigner {
    fn public_key(&self) -> [u8; 32] {
        self.0
            .public()
            .try_into()
            .expect("enrolled Ed25519 key checked at construction")
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
        self.0
            .sign(message)
            .map_err(|e| format!("archive signer: {e:?}"))?
            .try_into()
            .map_err(|_| "archive signature is not 64 bytes".into())
    }
}

#[cfg(feature = "labyrinth")]
struct NativeArchiveVault {
    db: Arc<MlsAccountDb>,
    namespace: &'static str,
    hooks: crate::sim_hooks::SimClientHooks,
}

#[cfg(feature = "labyrinth")]
impl crate::labyrinth::StateVault for NativeArchiveVault {
    fn load(&self, key: &str) -> Result<Option<Vec<u8>>, MLSError> {
        self.db
            .read_tx(|tx| tx.get_labyrinth_state(&format!("{}:{key}", self.namespace)))
    }
    fn compare_exchange(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, MLSError> {
        self.db.write_tx(|tx| {
            let key = format!("{}:{key}", self.namespace);
            let current = Zeroizing::new(tx.get_labyrinth_state(&key)?);
            if current.as_deref() != expected {
                return Ok(false);
            }
            tx.put_labyrinth_state(&key, next, self.hooks.now_ms())?;
            Ok(true)
        })
    }
    fn delete(&self, key: &str) -> Result<(), MLSError> {
        self.db.write_tx(|tx| {
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    [format!("{}:{key}", self.namespace)],
                )
                .map_err(|e| MLSError::Internal(format!("delete archive state: {e}")))?;
            Ok(())
        })
    }
}

#[cfg(feature = "labyrinth")]
#[derive(Clone)]
struct VerifiedArchiveRecord {
    collection: String,
    rkey: String,
    cid: String,
    value: serde_json::Value,
}

#[cfg(feature = "labyrinth")]
#[derive(Clone, Default)]
struct VerifiedArchiveInventory {
    writers: std::collections::BTreeMap<String, Vec<VerifiedArchiveRecord>>,
}

/// Configuration for an owner-authority conversation Space shard (`CB-45`) hosted on an
/// independent `#atproto_spaces` sidecar (`atproto-spacesd`), decoupled from `mls-ds`.
#[cfg(feature = "labyrinth")]
#[derive(Clone)]
pub struct OwnerSpaceAuthConfig {
    pub writer_did: String,
    pub conversation_id: String,
    pub generation: u64,
    /// Optional Partridge v2 channel archive era ID (`None` for v1 `direct`/`group` shards).
    pub era_id: Option<u64>,
    pub gen_secret: Zeroizing<Vec<u8>>,
    pub space_uri: String,
    pub host_did: String,
    pub host_endpoint: String,
    pub host_atproto_key: Option<petrel_crypto::PublicKey>,
    pub host_kem_did_key: Option<String>,
}

#[cfg(feature = "labyrinth")]
#[derive(Default)]
pub(crate) struct NativeSpaceAuthCache {
    pub(super) credential_failures: Arc<Mutex<std::collections::BTreeMap<String, (u64, String)>>>,
    pub(super) granted_credentials:
        Mutex<std::collections::BTreeMap<String, Arc<native_archive_space_auth::Credential>>>,
    pub(super) space_documents:
        Mutex<std::collections::BTreeMap<String, (u64, Arc<petrel_spaces::SpaceDidDocument>)>>,
    pub(super) owner_space_configs:
        Mutex<std::collections::BTreeMap<String, OwnerSpaceAuthConfig>>,
}

#[cfg(feature = "labyrinth")]
impl NativeSpaceAuthCache {
    pub(crate) fn register_owner_space(&self, config: OwnerSpaceAuthConfig) {
        if let Ok(mut guard) = self.owner_space_configs.lock() {
            guard.insert(config.space_uri.clone(), config);
        }
    }

    pub(crate) fn get_owner_space(&self, space_raw: &str) -> Option<OwnerSpaceAuthConfig> {
        self.owner_space_configs
            .lock()
            .ok()
            .and_then(|guard| guard.get(space_raw).cloned())
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut g) = self.credential_failures.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.granted_credentials.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.space_documents.lock() {
            g.clear();
        }
    }
}

/// Retry delay after `failures` consecutive failed archive refreshes.
#[cfg(feature = "labyrinth")]
fn idle_archive_refresh_backoff_ms(failures: u32) -> i64 {
    let doublings = failures.saturating_sub(1).min(16);
    IDLE_ARCHIVE_REFRESH_BACKOFF_BASE_MS
        .saturating_mul(1_i64 << doublings)
        .min(IDLE_ARCHIVE_REFRESH_BACKOFF_MAX_MS)
}

/// An enabled Labyrinth session parked between archive operations (`B1`).
#[cfg(feature = "labyrinth")]
type CachedNativeSession = super::caches::ParkedNativeSession<
    crate::labyrinth::LabyrinthSession,
    Arc<NativeArchiveGateway>,
>;

/// `account_meta` key prefix: when a foreign sender was last found not deleted on its PDS (`B3`).
#[cfg(feature = "labyrinth")]
const SENDER_NOT_DELETED_PREFIX: &str = "native.sender_not_deleted:";
#[cfg(feature = "labyrinth")]
const SENDER_NOT_DELETED_TTL_MS: u64 = 10 * 60 * 1000;

/// `account_meta` key prefix for the highest read-state watermark this device advanced (`B4`).
#[cfg(feature = "labyrinth")]
pub(crate) const READ_WATERMARK_PREFIX: &str = "native.read_watermark:";

/// `pending_ops.op_kind` for deferred `OwnerMailbox` read-state advances queued by
/// `mark_conversation_read` and drained by `flush_labyrinth_queue_report`.
#[cfg(feature = "labyrinth")]
pub(crate) const NATIVE_READ_STATE_ADVANCE_OP: &str = "native_read_state_advance";

/// Payload of a [`NATIVE_READ_STATE_ADVANCE_OP`] pending op, coalesced per conversation via
/// `MAX(read_through_seq)`.
#[cfg(feature = "labyrinth")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingReadStateAdvance {
    pub conversation_id: String,
    pub read_through_seq: u64,
}

#[cfg(feature = "labyrinth")]
struct NativeArchiveGateway {
    config: CatbirdMlsClientConfig,
    db: Arc<MlsAccountDb>,
    transport: Arc<dyn PlatformTransport>,
    signer: Arc<NativeArchiveSigner>,
    hooks: crate::sim_hooks::SimClientHooks,
    verified_inventories: Mutex<std::collections::BTreeMap<String, VerifiedArchiveInventory>>,
    /// Verified STAR snapshots by `space\nwriter` (for both personal mailboxes and
    /// owner-authority conversation shards): `(repo rev, verified records)`.
    /// Cleared on every write through this gateway and by `reset_operation_caches`, so a
    /// listing never misses this device's own write; a gateway lives for one archive operation.
    star_snapshots:
        Mutex<std::collections::BTreeMap<String, (String, Arc<Vec<VerifiedArchiveRecord>>)>>,
    /// Space credential exchanges the server just refused, keyed by Space and exchange kind,
    /// with the refusal and when it may be retried. A refusal is replayed until then so one
    /// broken Space cannot turn every read into a fresh delegation-token request.
    credential_failures: Arc<Mutex<std::collections::BTreeMap<String, (u64, String)>>>,
    auth_cache: Arc<NativeSpaceAuthCache>,
}

#[cfg(feature = "labyrinth")]
impl NativeArchiveGateway {
    /// Drops what one archive operation verified, so a reused gateway re-verifies the
    /// conversation inventories and mailbox snapshots the next operation reads.
    fn reset_operation_caches(&self) {
        if let Ok(mut inventories) = self.verified_inventories.lock() {
            inventories.clear();
        }
        if let Ok(mut snapshots) = self.star_snapshots.lock() {
            snapshots.clear();
        }
    }

    fn public_get(
        &self,
        base: &str,
        path: &str,
        limit: usize,
    ) -> Result<PlatformHttpResponse, String> {
        if !self.db.is_open() {
            return Err("native_archive_context_closed".into());
        }
        let base =
            super::did_url::public_pds_endpoint(base).ok_or("invalid public PDS endpoint")?;
        let response = self
            .transport
            .get_public(&format!("{base}{path}"), limit)
            .map_err(|error| error.to_string())?;
        if !self.db.is_open() {
            return Err("native_archive_context_closed".into());
        }
        Ok(response)
    }

    fn execute(
        &self,
        base: &str,
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<PlatformHttpResponse, String> {
        if !self.db.is_open() {
            return Err("native_archive_context_closed".into());
        }
        let mut headers: Vec<PlatformHttpHeader> = headers
            .into_iter()
            .map(|(name, value)| PlatformHttpHeader { name, value })
            .collect();
        if body.is_some()
            && !headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("content-type"))
        {
            headers.push(PlatformHttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            });
        }
        let response = self
            .transport
            .execute_http(PlatformHttpRequest {
                method,
                url: format!("{}{path}", base.trim_end_matches('/')),
                headers,
                body,
            })
            .map_err(|e| e.to_string())?;
        if !self.db.is_open() {
            return Err("native_archive_context_closed".into());
        }
        Ok(response)
    }
    fn response(
        response: PlatformHttpResponse,
    ) -> crate::orchestrator::canonical_transport::GatewayResponse {
        crate::orchestrator::canonical_transport::GatewayResponse {
            status: response.status,
            content_type: response.header("content-type").map(str::to_owned),
            body: response.body,
        }
    }
}

#[cfg(feature = "labyrinth")]
#[async_trait::async_trait]
impl crate::labyrinth::LabyrinthGateway for NativeArchiveGateway {
    async fn submit_labyrinth(
        &self,
        request: crate::labyrinth::LabyrinthRequest,
    ) -> Result<crate::orchestrator::canonical_transport::GatewayResponse, String> {
        self.execute(
            &self.config.home_ds_endpoint,
            request.method,
            request.path,
            request.headers,
            request.body,
        )
        .map(Self::response)
    }
    async fn submit_canonical(
        &self,
        request: crate::orchestrator::canonical_transport::PreparedRequest,
        extra_headers: Vec<(String, String)>,
    ) -> Result<crate::orchestrator::canonical_transport::GatewayResponse, String> {
        // These directory requests contain only canonical DID/UUID coordinates.
        // Sort the already-percent-encoded pairs exactly like chat read signing.
        let mut query: Vec<&str> = request
            .path
            .split_once('?')
            .map(|(_, q)| q.split('&').collect())
            .unwrap_or_default();
        query.sort_unstable();
        let query = query.join("&");
        let mut headers = super::chat_wire::build_chat_read_headers(
            request.operation.nsid(),
            &query,
            &self.config.account_did,
            &self.config.device_id,
            &self.signer.0,
            self.hooks.now_ms(),
        )
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|h| (h.name, h.value))
        .collect::<Vec<_>>();
        headers.extend(extra_headers);
        self.execute(
            &self.config.home_ds_endpoint,
            request.method,
            request.path,
            headers,
            request.body,
        )
        .map(Self::response)
    }
    async fn resolve_did_document(&self, did: &str) -> Result<Option<Vec<u8>>, String> {
        // The crate's one strict resolver: PLC directory or the `did:web` host, never an
        // account PDS, sharing the provenance-tagged `did_doc:` cache with the live plane.
        if !self.db.is_open() {
            return Err("native_archive_context_closed".into());
        }
        let resolved = super::did_resolution::resolve_did_document_strict(
            &self.db,
            self.transport.as_ref(),
            self.hooks.now_ms(),
            did,
        )
        .map_err(|e| e.to_string());
        if !self.db.is_open() {
            return Err("native_archive_context_closed".into());
        }
        resolved
    }
}

#[cfg(feature = "labyrinth")]
#[async_trait::async_trait]
impl crate::labyrinth::LabyrinthSpaceGateway for NativeArchiveGateway {
    fn authenticates_responses(&self) -> bool {
        true
    }
    async fn submit_space(
        &self,
        request: crate::labyrinth::LabyrinthSpaceRequest,
    ) -> Result<crate::orchestrator::canonical_transport::GatewayResponse, String> {
        let response = self.submit_space_with_headers(request).await?;
        Ok(crate::orchestrator::canonical_transport::GatewayResponse {
            status: response.status,
            content_type: response.content_type,
            body: response.body,
        })
    }
    async fn submit_space_with_headers(
        &self,
        request: crate::labyrinth::LabyrinthSpaceRequest,
    ) -> Result<crate::labyrinth::LabyrinthSpaceResponse, String> {
        self.execute_authenticated_space(request).await
    }
}

#[cfg(feature = "labyrinth")]
impl NativeArchiveGateway {
    fn pds_json(
        &self,
        base: &str,
        method: &str,
        path: String,
        body: Option<Vec<u8>>,
    ) -> labyrinth::Result<serde_json::Value> {
        let bytes = crate::labyrinth::transport::decode_response_bounded(
            self.execute(base, method.into(), path, vec![], body)
                .map(Self::response),
            crate::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
        )
        .map_err(|error| {
            if error.error.as_deref() == Some("InvalidSwap") {
                labyrinth::Error::Conflict
            } else if matches!(error.status, 400 | 404)
                && error.error.as_deref() == Some("RecordNotFound")
            {
                labyrinth::Error::NotFound("record")
            } else {
                crate::labyrinth::transport::map_xrpc_error(error)
            }
        })?;
        serde_json::from_slice(&bytes)
            .map_err(|_| labyrinth::Error::Malformed("PDS repository response"))
    }

    fn peer_mailbox_keys_json(
        &self,
        did: &str,
        rkey: &str,
    ) -> labyrinth::Result<serde_json::Value> {
        const NSID: &str = "blue.catbird.partridge.getMailboxKeysRecord";
        let query = format!(
            "did={}&rkey={}",
            super::chat_wire::urlencode_form_component(did),
            super::chat_wire::urlencode_form_component(rkey),
        );
        let mut headers = super::chat_wire::build_chat_read_headers(
            NSID,
            &query,
            &self.config.account_did,
            &self.config.device_id,
            &self.signer.0,
            self.hooks.now_ms(),
        )
        .map_err(|e| labyrinth::Error::Backend(e.to_string()))?
        .into_iter()
        .map(|header| (header.name, header.value))
        .collect::<Vec<_>>();
        let claim = crate::labyrinth::write_auth::ReadClaim::new(
            NSID,
            &[("did", did.to_owned()), ("rkey", rkey.to_owned())],
            &self.config.account_did,
            &self.config.device_id,
            self.hooks.now_ms().max(0) as u64,
        );
        let claim_json = claim.to_json();
        let signature = crate::labyrinth::ChatKeySigner::sign(
            self.signer.as_ref(),
            &crate::labyrinth::write_auth::ReadClaim::signing_input(&claim_json),
        )
        .map_err(labyrinth::Error::Backend)?;
        headers.extend(crate::labyrinth::write_auth::read_headers(
            &claim_json,
            &signature,
        ));
        let response = crate::labyrinth::transport::decode_response_bounded(
            self.execute(
                &self.config.home_ds_endpoint,
                "GET".into(),
                format!("/xrpc/{NSID}?{query}"),
                headers,
                None,
            )
            .map(Self::response),
            crate::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
        )
        .map_err(|error| {
            if matches!(error.status, 400 | 404) && error.error.as_deref() == Some("RecordNotFound")
            {
                labyrinth::Error::NotFound("record")
            } else {
                crate::labyrinth::transport::map_xrpc_error(error)
            }
        })?;
        serde_json::from_slice(&response)
            .map_err(|_| labyrinth::Error::Malformed("mailboxKeys relay response"))
    }

    fn verify_peer_mailbox_keys_car_proof(
        &self,
        did: &str,
        rkey: &str,
        response: &serde_json::Value,
        expected_cid: &str,
    ) -> labyrinth::Result<()> {
        let doc = self
            .space_document(did)
            .map_err(labyrinth::Error::Backend)?;
        let Some(atproto_key) = crate::labyrinth::decoupled::extract_atproto_public_key(&doc) else {
            return Err(labyrinth::Error::BadSignature);
        };
        let inline_proof = response.get("proof").and_then(|p| {
            p.as_str()
                .or_else(|| p.get("$bytes").and_then(|b| b.as_str()))
        });
        let car_bytes = if let Some(b64) = inline_proof {
            BASE64_STANDARD
                .decode(b64)
                .map_err(|_| labyrinth::Error::Malformed("mailboxKeys inline CAR proof"))?
        } else {
            let path = format!(
                "/xrpc/com.atproto.sync.getRecord?did={}&collection={}&rkey={}",
                super::chat_wire::urlencode_form_component(did),
                labyrinth::records::nsid::MAILBOX_KEYS,
                super::chat_wire::urlencode_form_component(rkey),
            );
            let pds = crate::labyrinth::decoupled::did_doc_service_endpoint(&doc, "#atproto_pds")
                .ok_or_else(|| {
                    labyrinth::Error::Backend("missing #atproto_pds service endpoint".into())
                })?;
            let car_resp = self
                .public_get(
                    pds,
                    &path,
                    crate::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES,
                )
                .map_err(labyrinth::Error::Backend)?;
            if car_resp.status >= 400 {
                // Only an answer about the record itself is a proof that failed. A server that
                // serves nothing must not exclude its account from a backup.
                return Err(
                    if NativeLocalAuthority::is_repo_status_out_of_service(car_resp.status, &car_resp.body) {
                        labyrinth::Error::Backend(format!(
                            "mailboxKeys proof: the server answered {}",
                            car_resp.status
                        ))
                    } else {
                        labyrinth::Error::BadSignature
                    },
                );
            }
            car_resp.body
        };
        let record_val = response
            .get("value")
            .ok_or(labyrinth::Error::Malformed("getRecord missing value"))?;
        let (_, commit_rev) = crate::labyrinth::repo_proof::verify_car_record_json_match_with_rev(
            &car_bytes,
            did,
            labyrinth::records::nsid::MAILBOX_KEYS,
            rkey,
            Some(expected_cid),
            record_val,
            &atproto_key,
        )
        .map_err(|_| labyrinth::Error::BadSignature)?;
        crate::labyrinth::repo_proof::observe_pds_repo_rev_floor(
            &self.db,
            did,
            &commit_rev,
            self.hooks.now_ms(),
        )
        .map_err(|_| labyrinth::Error::BadSignature)
    }
}

#[cfg(feature = "labyrinth")]
fn parse_mailbox_keys_record(
    response: &serde_json::Value,
    did: &str,
    rkey: &str,
) -> labyrinth::Result<(Vec<u8>, String)> {
    let expected_uri = format!(
        "at://{did}/{}/{rkey}",
        labyrinth::records::nsid::MAILBOX_KEYS
    );
    if response["uri"].as_str() != Some(expected_uri.as_str()) {
        return Err(labyrinth::Error::Malformed("mailboxKeys relay URI binding"));
    }
    let cid = response["cid"]
        .as_str()
        .filter(|cid| !cid.is_empty())
        .ok_or(labyrinth::Error::Malformed("getRecord missing CID"))?
        .to_owned();
    let value = response
        .get("value")
        .ok_or(labyrinth::Error::Malformed("getRecord missing value"))?;
    let bytes = serde_json::to_vec(value).map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
    crate::labyrinth::transport::enforce_pds_record_cap(&bytes)
        .map_err(labyrinth::Error::Backend)?;
    Ok((bytes, cid))
}

#[cfg(feature = "labyrinth")]
#[async_trait::async_trait]
impl labyrinth::store::pds::PublicRepoBackend for NativeArchiveGateway {
    async fn put_mailbox_keys(
        &self,
        did: &str,
        rkey: &str,
        record: &[u8],
        swap_cid: Option<&str>,
    ) -> labyrinth::Result<String> {
        if did != self.config.account_did {
            return Err(labyrinth::Error::Forbidden);
        }
        crate::labyrinth::transport::enforce_pds_record_cap(record)
            .map_err(labyrinth::Error::Backend)?;
        let record: serde_json::Value = serde_json::from_slice(record)
            .map_err(|_| labyrinth::Error::Malformed("mailboxKeys JSON"))?;
        let mut body = serde_json::json!({
            "repo": did, "collection": labyrinth::records::nsid::MAILBOX_KEYS, "rkey": rkey, "record": record,
        });
        // Only the `self` pointer is ever overwritten. A per-epoch snapshot is written once
        // and never changed (peers pin and verify the chain), so it is created, not put:
        // `createRecord` cannot overwrite a snapshot that already exists.
        let method = if rkey == labyrinth::store::pds::SELF_RKEY {
            if let Some(cid) = swap_cid {
                body["swapRecord"] = cid.into();
            }
            "com.atproto.repo.putRecord"
        } else {
            if swap_cid.is_some() {
                return Err(labyrinth::Error::Malformed(
                    "mailboxKeys epoch snapshots are create-only",
                ));
            }
            "com.atproto.repo.createRecord"
        };
        let response = self.pds_json(
            &self.config.pds_endpoint,
            "POST",
            format!("/xrpc/{method}"),
            Some(serde_json::to_vec(&body).map_err(|e| labyrinth::Error::Backend(e.to_string()))?),
        )?;
        response["cid"]
            .as_str()
            .filter(|cid| !cid.is_empty())
            .map(str::to_owned)
            .ok_or(labyrinth::Error::Malformed("mailboxKeys write missing CID"))
    }

    async fn get_mailbox_keys(
        &self,
        did: &str,
        rkey: &str,
    ) -> labyrinth::Result<Option<(Vec<u8>, String)>> {
        let response = if did == self.config.account_did {
            let path = format!(
                "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                super::chat_wire::urlencode_form_component(did),
                labyrinth::records::nsid::MAILBOX_KEYS,
                super::chat_wire::urlencode_form_component(rkey)
            );
            match self.pds_json(&self.config.pds_endpoint, "GET", path, None) {
                Ok(value) => value,
                Err(labyrinth::Error::NotFound("record")) => return Ok(None),
                Err(error) => return Err(error),
            }
        } else {
            let value = match self.peer_mailbox_keys_json(did, rkey) {
                Ok(value) => value,
                Err(labyrinth::Error::NotFound("record")) => return Ok(None),
                Err(error) => return Err(error),
            };
            let parsed = parse_mailbox_keys_record(&value, did, rkey)?;
            self.verify_peer_mailbox_keys_car_proof(did, rkey, &value, &parsed.1)?;
            return Ok(Some(parsed));
        };
        parse_mailbox_keys_record(&response, did, rkey).map(Some)
    }

    async fn delete_all_mailbox_keys(&self, did: &str) -> labyrinth::Result<()> {
        if did != self.config.account_did {
            return Err(labyrinth::Error::Forbidden);
        }
        let mut cursor: Option<String> = None;
        let mut seen = std::collections::BTreeSet::new();
        let prefix = format!("at://{did}/{}/", labyrinth::records::nsid::MAILBOX_KEYS);
        loop {
            let mut path = format!(
                "/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit=100",
                super::chat_wire::urlencode_form_component(did),
                labyrinth::records::nsid::MAILBOX_KEYS
            );
            if let Some(cursor) = &cursor {
                path.push_str(&format!(
                    "&cursor={}",
                    super::chat_wire::urlencode_form_component(cursor)
                ));
            }
            let page = self.pds_json(&self.config.pds_endpoint, "GET", path, None)?;
            let records = page["records"]
                .as_array()
                .ok_or(labyrinth::Error::Malformed("listRecords missing records"))?;
            for record in records {
                let uri = record["uri"]
                    .as_str()
                    .ok_or(labyrinth::Error::Malformed("mailboxKeys URI"))?;
                let rkey = uri
                    .strip_prefix(&prefix)
                    .filter(|key| !key.is_empty() && !key.contains('/'))
                    .ok_or(labyrinth::Error::Malformed("mailboxKeys URI binding"))?;
                let cid = record["cid"]
                    .as_str()
                    .ok_or(labyrinth::Error::Malformed("mailboxKeys CID"))?;
                let body = serde_json::to_vec(&serde_json::json!({
                    "repo": did, "collection": labyrinth::records::nsid::MAILBOX_KEYS, "rkey": rkey, "swapRecord": cid,
                }))
                .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
                match self.pds_json(
                    &self.config.pds_endpoint,
                    "POST",
                    "/xrpc/com.atproto.repo.deleteRecord".into(),
                    Some(body),
                ) {
                    Ok(_) => {}
                    // The PDS refused the delete, for example under a session whose OAuth grant
                    // does not cover deleting this collection. The records hold public keys only,
                    // and an account deletion must not stop here: report the records as not
                    // retractable, which the deletion counts and continues past.
                    Err(labyrinth::Error::Forbidden) => {
                        return Err(labyrinth::Error::NotSupported(
                            "the PDS refused to delete public mailbox key records",
                        ))
                    }
                    Err(error) => return Err(error),
                }
            }
            cursor = page["cursor"].as_str().map(str::to_owned);
            match &cursor {
                None => return Ok(()),
                Some(next) if !seen.insert(next.clone()) => {
                    return Err(labyrinth::Error::Malformed("repeated mailboxKeys cursor"))
                }
                Some(_) => {}
            }
        }
    }
}

/// Marks a conversation Space refusal that is not the authority's verified signed denial.
#[cfg(feature = "labyrinth")]
const NATIVE_UNAUTHENTICATED_DENIAL: &str = "native_space_unauthenticated_denial";

#[cfg(feature = "labyrinth")]
fn native_archive_error(error: crate::orchestrator::error::OrchestratorError) -> MLSError {
    let message = error.to_string();
    if message.contains("native_archive_context_closed") {
        return MLSError::ContextClosed;
    }
    if message.contains("native_space_writer_missing_atproto_kem")
        || message.contains(LABYRINTH_MISSING_ATPROTO_KEM_CODE)
    {
        return missing_atproto_kem_error();
    }
    // An unproven refusal proves no removal: the restore waits for the authority's signed denial.
    if message.contains(NATIVE_UNAUTHENTICATED_DENIAL) {
        return MLSError::ArchiveRestorePending;
    }
    if message.contains("WriterRollback:")
        || message.contains("space writer revision rolled back for ")
    {
        return MLSError::Cryptography(message);
    }
    match error {
        crate::orchestrator::error::OrchestratorError::Mls(MLSError::ContextClosed) => {
            MLSError::ContextClosed
        }
        crate::orchestrator::error::OrchestratorError::InvalidInput(m) => {
            MLSError::invalid_input(m)
        }
        other => MLSError::Internal(other.to_string()),
    }
}

/// Identifies one responder reply to a live OTC session, so a retry can be held to it.
#[cfg(feature = "labyrinth")]
fn otc_reply_digest(
    responder_msg: &labyrinth::otc::ResponderMessage,
    sealed_payload: &[u8],
) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"catbird-mls-otc-reply-v1\0");
    hasher.update(responder_msg.yb);
    for part in [
        responder_msg.kem_ct.as_slice(),
        responder_msg.ad.as_slice(),
        sealed_payload,
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Maps an owner-archive failure: invalid evidence for the messages themselves
/// (frame, nonce, receipt, attestation) is `Cryptography`; a transport, directory
/// or store failure keeps its retryable class.
#[cfg(feature = "labyrinth")]
fn owner_archive_error(error: labyrinth::Error) -> MLSError {
    use labyrinth::Error as E;
    match error {
        E::Decrypt
        | E::BadSignature
        | E::BadPublicKey
        | E::Malformed(_)
        | E::Unsupported(_)
        | E::ReceiptCommitmentMismatch => MLSError::Cryptography(format!("owner archive: {error}")),
        other => native_archive_error(crate::labyrinth::map_error(other)),
    }
}

/// `labyrinth_state` key: the author unsent `message_id`. No flush or kick rescue
/// archives it again, from the queue or from cached evidence.
#[cfg(feature = "labyrinth")]
use super::message_erase::{
    deleted_for_me_key, erase_message_content, is_erased_for, is_frame_erased, is_locally_erased,
    DeletedForMeMarker, EraseKind, PendingDeleteForMe, NATIVE_DELETE_FOR_ME_OP,
};

#[cfg(feature = "labyrinth")]
fn confirmed_epoch_key(did: &str) -> String {
    format!("native.confirmed_member_epoch:{did}")
}

/// This device's MLS groups: the independent authority `mls-ds` member-device
/// answers are cross-checked against.
#[cfg(feature = "labyrinth")]
struct NativeLocalAuthority {
    db: Arc<MlsAccountDb>,
    hooks: crate::sim_hooks::SimClientHooks,
    account_did: String,
    gateway: Arc<NativeArchiveGateway>,
    cached_group_rosters: Arc<Mutex<std::collections::HashMap<(Vec<u8>, i64), CachedGroupRoster>>>,
    tombstoned_pds_dids: Mutex<std::collections::BTreeSet<String>>,
    member_outage: crate::labyrinth::session::member_outage::MemberOutage,
    preverified_deleted_dids: std::collections::BTreeMap<String, u64>,
    verified_device_directories:
        Arc<super::caches::VerifiedDirectoryCache<VerifiedDeviceDirectory>>,
}

/// A verified PDS device directory: the active Ed25519 device keys, and each retired key
/// with its exclusive archive-validity cutoff. `None` means the repository is gone.
pub(crate) type VerifiedPdsDevices = Option<(Vec<[u8; 32]>, Vec<([u8; 32], u64)>)>;

#[cfg(feature = "labyrinth")]
type NativeLocalGroup = (Vec<u8>, u64, i64, Vec<(String, Vec<u8>)>);

#[cfg(feature = "labyrinth")]
impl NativeLocalAuthority {
    fn is_pds_repo_tombstone_response(status: u16, body: &[u8]) -> bool {
        if !matches!(status, 400 | 404) {
            return false;
        }
        serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .is_some_and(|code| matches!(code.as_str(), "RepoNotFound" | "RepoTakendown"))
    }

    /// Whether a `com.atproto.sync.getRepoStatus` answer means that no server serves the account
    /// now. An answer that is no XRPC answer comes from something in front of a server that is
    /// gone.
    fn is_repo_status_out_of_service(status: u16, body: &[u8]) -> bool {
        let body = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
        match (status, body["error"].as_str()) {
            (200, _) => body["active"] != serde_json::Value::Bool(true),
            // The server answers, but does not have this method.
            (501, _) => false,
            (429 | 500.., _) | (_, None) => true,
            (_, Some(error)) => matches!(
                error,
                "RepoNotFound" | "RepoTakendown" | "RepoSuspended" | "RepoDeactivated"
            ),
        }
    }

    /// Chat device keys of `did` that a verified revocation retired, each with its cutoff.
    fn stored_key_cutoffs(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<std::collections::BTreeMap<[u8; 32], u64>> {
        let prefix = format!("native.verified_archive_key_cutoff:{did}:");
        let stored = self
            .db
            .read_tx(|tx| tx.list_account_meta_prefix(&prefix))
            .map_err(crate::orchestrator::error::OrchestratorError::Mls)?;
        let mut cutoffs = std::collections::BTreeMap::new();
        for (name, value) in stored {
            let Some(suffix) = name.strip_prefix(&prefix) else {
                continue;
            };
            if suffix.contains(':') {
                continue; // another did:web with this path prefix
            }
            let mut key = [0; 32];
            hex::decode_to_slice(suffix, &mut key).map_err(|_| {
                crate::orchestrator::error::OrchestratorError::Credential(
                    "invalid stored revoked archive key".into(),
                )
            })?;
            let at_ms: u64 = value.parse().map_err(|_| {
                crate::orchestrator::error::OrchestratorError::Credential(
                    "invalid stored archive revocation time".into(),
                )
            })?;
            cutoffs.insert(key, at_ms);
        }
        Ok(cutoffs)
    }

    fn is_pds_repo_tombstoned_sync(&self, did: &str) -> bool {
        self.tombstoned_pds_dids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(did)
    }

    fn verified_deleted_ms_sync(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Option<u64>> {
        let key = super::deletion_authority::verified_deleted_account_key(did);
        let db_ms = self
            .db
            .read_tx(|tx| tx.get_account_meta(&key))
            .map_err(crate::orchestrator::error::OrchestratorError::Mls)?
            .and_then(|raw| raw.parse::<i64>().ok())
            .map(|ms| u64::try_from(ms.max(0)).unwrap_or(0));
        let pre_ms = self.preverified_deleted_dids.get(did).copied();
        Ok(match (db_ms, pre_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        })
    }

    /// `(group id, MLS epoch, last applied entry seq, leaves as (root DID, signing key))`.
    fn group(
        &self,
        conversation_id: &str,
    ) -> crate::orchestrator::error::Result<Option<NativeLocalGroup>> {
        let group = self.db.read_tx(|tx| {
            let Some(convo) = tx.get_conversation(conversation_id)? else {
                return Ok(None);
            };
            if let Some(roster) = CatbirdMlsClient::load_cached_group_roster_shared(
                &self.cached_group_rosters,
                &self.hooks,
                tx,
                &convo.group_id,
                convo.epoch,
            )? {
                let leaves = roster
                    .leaves
                    .into_iter()
                    .map(|(did, _, sig_key)| (did, sig_key))
                    .collect();
                return Ok(Some((
                    convo.group_id,
                    u64::try_from(convo.epoch.max(0)).unwrap_or(0),
                    convo.last_seq,
                    leaves,
                )));
            }
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let Some(group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            else {
                return Ok(None);
            };
            let leaves = group
                .members()
                .map(|member| {
                    crate::push::root_did_from_credential_bytes(
                        member.credential.serialized_content(),
                    )
                    .map(|(did, _)| (did, member.signature_key))
                })
                .collect::<Result<Vec<_>, MLSError>>()?;
            Ok(Some((
                convo.group_id,
                group.epoch().as_u64(),
                convo.last_seq,
                leaves,
            )))
        });
        group.map_err(crate::orchestrator::error::OrchestratorError::Mls)
    }
    /// Active, non-closed, non-server-missing local MLS group snapshot for shared-leaf checks.
    ///
    /// Closed conversations, conversations authoritatively reported absent by `mls-ds`
    /// (`ConversationNotFound` and absent from completed inventory), and inactive/retired local
    /// MLS groups are excluded so stale pre-wipe groups cannot poison active peer backups.
    fn live_shared_group(
        &self,
        conversation_id: &str,
    ) -> crate::orchestrator::error::Result<Option<NativeLocalGroup>> {
        let group = self.db.read_tx(|tx| {
            if CatbirdMlsClient::is_conversation_closed_tx(tx, conversation_id)?
                || CatbirdMlsClient::is_conversation_server_missing_tx(tx, conversation_id)?
            {
                return Ok(None);
            }
            let Some(convo) = tx.get_conversation(conversation_id)? else {
                return Ok(None);
            };
            if let Some(roster) = CatbirdMlsClient::load_cached_group_roster_shared(
                &self.cached_group_rosters,
                &self.hooks,
                tx,
                &convo.group_id,
                convo.epoch,
            )? {
                if !roster.is_active {
                    return Ok(None);
                }
                let leaves = roster
                    .leaves
                    .into_iter()
                    .map(|(did, _, sig_key)| (did, sig_key))
                    .collect();
                return Ok(Some((
                    convo.group_id,
                    u64::try_from(convo.epoch.max(0)).unwrap_or(0),
                    convo.last_seq,
                    leaves,
                )));
            }
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let Some(group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            else {
                return Ok(None);
            };
            if !group.is_active() {
                return Ok(None);
            }
            let leaves = group
                .members()
                .map(|member| {
                    crate::push::root_did_from_credential_bytes(
                        member.credential.serialized_content(),
                    )
                    .map(|(did, _)| (did, member.signature_key))
                })
                .collect::<Result<Vec<_>, MLSError>>()?;
            Ok(Some((
                convo.group_id,
                group.epoch().as_u64(),
                convo.last_seq,
                leaves,
            )))
        });
        group.map_err(crate::orchestrator::error::OrchestratorError::Mls)
    }

    fn paginate_pds_collection(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        mut first_page: Option<PlatformHttpResponse>,
    ) -> crate::orchestrator::error::Result<Option<Vec<serde_json::Value>>> {
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::BTreeSet::new();
        let mut all_records = Vec::new();
        let mut total_bytes = 0;
        for page_idx in 0..super::chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
            let resp = match first_page.take() {
                Some(response) => response,
                None => {
                    let path =
                        super::live_plane::directory_page_path(did, collection, cursor.as_deref());
                    self.gateway
                        .public_get(
                            pds_endpoint,
                            &path,
                            super::chat_wire::MAX_PDS_LIST_PAGE_BYTES,
                        )
                        .map_err(crate::orchestrator::error::OrchestratorError::Credential)?
                }
            };
            if page_idx == 0 && Self::is_pds_repo_tombstone_response(resp.status, &resp.body) {
                self.tombstoned_pds_dids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(did.to_owned());
                return Ok(None);
            }
            if resp.status >= 400 {
                return Err(crate::orchestrator::error::OrchestratorError::Credential(
                    format!(
                        "PDS listRecords({did}, {collection}) failed with HTTP {}",
                        resp.status
                    ),
                ));
            }
            super::chat_wire::account_pds_page_bytes(&mut total_bytes, resp.body.len())
                .map_err(crate::orchestrator::error::OrchestratorError::Mls)?;
            let (page_records, next_cursor) =
                super::chat_wire::parse_pds_list_records_page(did, collection, &resp.body)
                    .map_err(crate::orchestrator::error::OrchestratorError::Mls)?;
            all_records.extend(page_records);
            if all_records.len() > super::chat_wire::MAX_PDS_LIST_RECORDS_ITEMS {
                return Err(crate::orchestrator::error::OrchestratorError::Credential(
                    format!(
                        "PDS listRecords({did}, {collection}) exceeded {} record ceiling",
                        super::chat_wire::MAX_PDS_LIST_RECORDS_ITEMS
                    ),
                ));
            }
            match next_cursor {
                None => return Ok(Some(all_records)),
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(crate::orchestrator::error::OrchestratorError::Credential(
                            format!(
                                "PDS listRecords({did}, {collection}) repeated pagination cursor"
                            ),
                        ));
                    }
                    if page_idx + 1 == super::chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
                        return Err(crate::orchestrator::error::OrchestratorError::Credential(
                            format!(
                                "PDS listRecords({did}, {collection}) truncated past {} pages",
                                super::chat_wire::MAX_PDS_LIST_RECORDS_PAGES
                            ),
                        ));
                    }
                    cursor = Some(next);
                }
            }
        }
        Ok(Some(all_records))
    }

    /// The verified PDS device directory for `did`, reused for
    /// [`super::caches::VERIFIED_DEVICE_DIRECTORY_TTL_MS`] after it was proven.
    async fn fetch_verified_pds_chat_devices_with_times(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<VerifiedPdsDevices> {
        if let Some(cached) = self.verified_device_directories.get(did, self.hooks.now_ms()) {
            return Self::pds_device_keys_of(&cached);
        }
        let generation = self.verified_device_directories.generation();
        let verified = self.fetch_uncached_verified_pds_chat_devices(did).await?;
        let keys = Self::pds_device_keys_of(&verified)?;
        self.verified_device_directories
            .insert(did, self.hooks.now_ms(), generation, verified);
        Ok(keys)
    }

    /// The Ed25519 keys of a verified directory's authorized devices, with its retired keys.
    fn pds_device_keys_of(
        directory: &VerifiedDeviceDirectory,
    ) -> crate::orchestrator::error::Result<VerifiedPdsDevices> {
        let Some((active, retired)) = directory else {
            return Ok(None);
        };
        let keys = active
            .iter()
            .map(|device| {
                device.signature_public_key.as_slice().try_into().map_err(|_| {
                    crate::orchestrator::error::OrchestratorError::Credential(
                        "verified device does not have a 32-byte Ed25519 key".into(),
                    )
                })
            })
            .collect::<Result<Vec<[u8; 32]>, _>>()?;
        Ok(Some((keys, retired.clone())))
    }

    async fn fetch_uncached_verified_pds_chat_devices(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<VerifiedDeviceDirectory> {
        use crate::labyrinth::LabyrinthGateway as _;
        use crate::orchestrator::error::OrchestratorError;

        let document = self
            .gateway
            .resolve_did_document(did)
            .await
            .map_err(OrchestratorError::Credential)?
            .ok_or_else(|| {
                OrchestratorError::Credential(format!("DID document unavailable for `{did}`"))
            })?;
        let signing_key = chat_wire::extract_atproto_key_from_did_doc(did, &document)
            .ok_or_else(|| {
                OrchestratorError::Credential(format!(
                    "missing #atproto repository signing key for `{did}`"
                ))
            })?;
        let endpoint = super::chat_wire::extract_pds_endpoint_from_did_doc(&document, did)
            .ok_or_else(|| {
                OrchestratorError::Credential(format!("missing repository endpoint for `{did}`"))
            })?;
        use super::live_plane::{read_settled_device_directory, DeviceDirectoryRead};
        let read = read_settled_device_directory(OrchestratorError::Mls, || {
            let (device_page, revocation_page) =
                super::live_plane::directory_first_pages(&self.hooks, did, |path| {
                    self.gateway.public_get(
                        &endpoint,
                        path,
                        super::chat_wire::MAX_PDS_LIST_PAGE_BYTES,
                    )
                });
            let Some(devices) = self.paginate_pds_collection(
                &endpoint,
                did,
                super::deletion_authority::DEVICE_RECORD_COLLECTION,
                Some(device_page.map_err(OrchestratorError::Credential)?),
            )?
            else {
                // Only a terminal repository response reaches here. The caller applies the
                // independent erasure cutoff, or quarantines the keys as historical only.
                return Ok(DeviceDirectoryRead::Verified(None));
            };
            if devices.is_empty() && self.verified_deleted_ms_sync(did)?.is_some() {
                return Ok(DeviceDirectoryRead::Verified(None));
            }
            let revocations = self
                .paginate_pds_collection(
                    &endpoint,
                    did,
                    super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                    revocation_page
                        .transpose()
                        .map_err(OrchestratorError::Credential)?,
                )?
                .ok_or_else(|| {
                    OrchestratorError::Credential(
                        "device directory changed while reading revocations".into(),
                    )
                })?;
            let read = CatbirdMlsClient::verify_device_directory_records(
                &self.db,
                self.gateway.transport.as_ref(),
                self.hooks.now_ms(),
                did,
                &endpoint,
                &signing_key,
                &devices,
                &revocations,
            )
            .map_err(OrchestratorError::Mls)?;
            Ok(read.map(Some))
        })?;
        Ok(read)
    }
}

#[cfg(feature = "labyrinth")]
#[async_trait::async_trait]
impl crate::labyrinth::session::LocalConversationAuthority for NativeLocalAuthority {
    fn forget_cached_chat_device_directory(&self, did: &str) -> bool {
        self.verified_device_directories.invalidate(did)
    }

    async fn current_group_snapshot(
        &self,
        conversation_id: &str,
        _queued_group_id_hex: Option<&str>,
    ) -> crate::orchestrator::error::Result<Option<crate::labyrinth::session::LocalGroupSnapshot>>
    {
        let Some((group_id, epoch, _, leaves)) = self.group(conversation_id)? else {
            return Ok(None);
        };
        let mut member_dids: Vec<String> = leaves.into_iter().map(|(did, _)| did).collect();
        member_dids.sort();
        member_dids.dedup();
        Ok(Some(crate::labyrinth::session::LocalGroupSnapshot {
            group_id_hex: hex::encode(group_id),
            epoch,
            member_dids,
        }))
    }

    async fn leaf_keys(
        &self,
        conversation_id: &str,
        did: &str,
    ) -> crate::orchestrator::error::Result<Option<crate::labyrinth::session::LocalLeafKeys>> {
        let Some((_, _, applied, leaves)) = self.group(conversation_id)? else {
            return Ok(None);
        };
        // A group that applied no entry, or that this account is no longer in, is no live view.
        let applied_chat_seq = u64::try_from(applied).unwrap_or(0);
        if applied_chat_seq == 0 || !leaves.iter().any(|(member, _)| *member == self.account_did) {
            return Ok(None);
        }
        let keys = leaves
            .into_iter()
            .filter(|(member, _)| member == did)
            .map(|(_, key)| {
                <[u8; 32]>::try_from(key.as_slice()).map_err(|_| {
                    crate::orchestrator::error::OrchestratorError::Credential(
                        "MLS leaf signing key is not Ed25519".into(),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(crate::labyrinth::session::LocalLeafKeys {
            applied_chat_seq,
            keys,
        }))
    }

    async fn authorized_chat_device_keys(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Option<Vec<[u8; 32]>>> {
        Ok(self.chat_device_authorization(did).await?.0)
    }

    async fn revoked_chat_device_keys(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Vec<[u8; 32]>> {
        Ok(self
            .chat_device_authorization(did)
            .await?
            .1
            .into_iter()
            .map(|(key, _)| key)
            .collect())
    }

    async fn revoked_chat_device_keys_with_times(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Vec<([u8; 32], u64)>> {
        Ok(self.chat_device_authorization(did).await?.1)
    }

    async fn chat_device_authorization(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<(Option<Vec<[u8; 32]>>, Vec<([u8; 32], u64)>)> {
        let (mut allowed, revoked) =
            match self.fetch_verified_pds_chat_devices_with_times(did).await? {
                Some((active, revoked)) => (Some(active), revoked),
                None => (None, Vec::new()),
            };
        // A terminal repository cannot supply enrollments anymore. Retain the historical
        // cutoff of every previously proven transport key independently of the list response.
        let mut cutoffs = self.stored_key_cutoffs(did)?;
        for (key, at_ms) in revoked {
            cutoffs
                .entry(key)
                .and_modify(|previous| *previous = (*previous).min(at_ms))
                .or_insert(at_ms);
        }
        if let Some(active) = &mut allowed {
            active.retain(|key| !cutoffs.contains_key(key));
        }
        Ok((allowed, cutoffs.into_iter().collect()))
    }

    async fn shared_group_leaf_entries(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Option<Vec<(Option<String>, [u8; 32])>>> {
        if did == self.account_did {
            return Ok(None);
        }
        // Snapshot IDs in one read transaction; display pagination is intentionally capped.
        let conversation_ids = super::all_local_conversation_ids(&self.db)
            .map_err(crate::orchestrator::error::OrchestratorError::Mls)?;
        let mut shared = std::collections::BTreeMap::<[u8; 32], String>::new();
        let mut saw_live_shared_group = false;
        for conversation_id in conversation_ids {
            let Some((_, _, applied, leaves)) = self.live_shared_group(&conversation_id)? else {
                continue;
            };
            if applied <= 0 || !leaves.iter().any(|(m, _)| *m == self.account_did) {
                continue;
            }
            let mut peer_present = false;
            for (member, key) in leaves {
                if member == did {
                    peer_present = true;
                    let k: [u8; 32] = key.as_slice().try_into().map_err(|_| {
                        crate::orchestrator::error::OrchestratorError::Credential(
                            "MLS leaf signing key is not Ed25519".into(),
                        )
                    })?;
                    shared.entry(k).or_insert_with(|| conversation_id.clone());
                }
            }
            if peer_present {
                saw_live_shared_group = true;
            }
        }
        if !saw_live_shared_group {
            return Ok(None);
        }
        Ok(Some(
            shared
                .into_iter()
                .map(|(key, cid)| (Some(cid), key))
                .collect(),
        ))
    }

    async fn shared_group_leaf_keys(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Option<Vec<[u8; 32]>>> {
        Ok(self
            .shared_group_leaf_entries(did)
            .await?
            .map(|entries| entries.into_iter().map(|(_, key)| key).collect()))
    }

    async fn verified_deleted_account_ms(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Option<u64>> {
        self.verified_deleted_ms_sync(did)
    }

    fn member_outage(&self) -> Option<&crate::labyrinth::session::member_outage::MemberOutage> {
        Some(&self.member_outage)
    }

    async fn is_member_server_down(&self, did: &str) -> bool {
        let document = match super::did_resolution::resolve_did_document_observed(
            &self.db,
            self.gateway.transport.as_ref(),
            self.hooks.now_ms(),
            did,
        ) {
            // The member's own host serves a `did:web` document, which was not fetched now. An
            // answer that is wrong is an identity failure and no outage.
            Ok((Some(_), None)) if did.starts_with("did:web:") => return self.db.is_open(),
            Ok((Some(document), _)) => document,
            Err(error) if did.starts_with("did:web:") => {
                return !matches!(error, MLSError::Cryptography(_)) && self.db.is_open();
            }
            _ => return false,
        };
        let Some(endpoint) = super::chat_wire::extract_pds_endpoint_from_did_doc(&document, did)
        else {
            return false;
        };
        let path = format!(
            "/xrpc/com.atproto.sync.getRepoStatus?did={}",
            super::chat_wire::urlencode_form_component(did)
        );
        match self
            .gateway
            .public_get(&endpoint, &path, super::chat_wire::MAX_PDS_LIST_PAGE_BYTES)
        {
            Ok(answer) => Self::is_repo_status_out_of_service(answer.status, &answer.body),
            Err(_) => self.db.is_open(),
        }
    }

    async fn known_revoked_chat_device_keys(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Vec<([u8; 32], u64)>> {
        Ok(self.stored_key_cutoffs(did)?.into_iter().collect())
    }

    async fn confirmed_epoch(
        &self,
        did: &str,
    ) -> crate::orchestrator::error::Result<Option<Vec<u8>>> {
        self.db
            .read_tx(|tx| tx.get_labyrinth_state(&confirmed_epoch_key(did)))
            .map_err(crate::orchestrator::error::OrchestratorError::Mls)
    }

    async fn set_confirmed_epoch(
        &self,
        did: &str,
        confirmed: Vec<u8>,
    ) -> crate::orchestrator::error::Result<()> {
        if self.confirmed_epoch(did).await?.as_ref() == Some(&confirmed) {
            return Ok(());
        }
        // Nothing reads the time of this row, so the seeded clock is left alone.
        self.db
            .write_tx(|tx| tx.put_labyrinth_state(&confirmed_epoch_key(did), &confirmed, 0))
            .map_err(crate::orchestrator::error::OrchestratorError::Mls)
    }

    async fn is_pds_repo_tombstoned(&self, did: &str) -> crate::orchestrator::error::Result<bool> {
        Ok(self.is_pds_repo_tombstoned_sync(did))
    }

    async fn verify_peer_mailbox_key_floor(
        &self,
        did: &str,
        fetched: &labyrinth::mailbox::EpochPublic,
        fetched_genesis_id: Option<[u8; 16]>,
    ) -> std::result::Result<(), labyrinth::Error> {
        let is_self = did == self.account_did;
        let (mls_tree_floor, witness_floor, local_anchor) = self
            .db
            .read_tx(|tx| {
                let witness_floor =
                    super::partridge_leaf_ext::load_partridge_witness_epoch_floor(tx, did)?;
                let local_anchor =
                    super::partridge_leaf_ext::load_partridge_local_anchor(tx, did)?;
                let mls_tree_floor = if is_self {
                    None
                } else {
                    CatbirdMlsClient::extract_peer_mls_tree_epoch_floor_across_groups_shared(
                        &self.cached_group_rosters,
                        &self.hooks,
                        tx,
                        did,
                    )?
                };
                Ok((mls_tree_floor, witness_floor, local_anchor))
            })
            .map_err(|err| match err {
                MLSError::InvalidState(_) => labyrinth::Error::BadPublicKey,
                other => labyrinth::Error::Backend(format!("partridge floor lookup: {other}")),
            })?;
        super::partridge_leaf_ext::enforce_partridge_mailbox_key_floor_with_genesis(
            did,
            fetched,
            fetched_genesis_id.as_ref(),
            mls_tree_floor.as_ref(),
            if is_self { None } else { witness_floor },
            local_anchor.as_ref(),
        )
        .map_err(|err| err.to_labyrinth_error())
    }
}

#[cfg(feature = "labyrinth")]
struct ArchiveThreadWaker(std::thread::Thread);

#[cfg(feature = "labyrinth")]
impl std::task::Wake for ArchiveThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

#[cfg(feature = "labyrinth")]
fn block_on_sync<F: Future>(future: F) -> F::Output {
    let waker = std::task::Waker::from(Arc::new(ArchiveThreadWaker(std::thread::current())));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(out) => return out,
            std::task::Poll::Pending => std::thread::park(),
        }
    }
}

/// `pending_ops.op_kind` for verified non-application control-entry sequence markers (`P2-6`).
#[cfg(feature = "labyrinth")]
pub(crate) const NATIVE_CONTROL_MARKER_OP: &str = "labyrinth_control_marker";

#[cfg(feature = "labyrinth")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingControlSeqMarker {
    pub(crate) conversation_id: String,
    pub(crate) seq: u64,
    pub(crate) entry_kind: String,
    pub(crate) generation: u64,
    pub(crate) epoch: u64,
    pub(crate) expected_member_dids: Vec<String>,
    pub(crate) sequencer_receipt: super::chat_wire::StoredArchivedReceipt,
}

#[cfg(feature = "labyrinth")]
impl PendingControlSeqMarker {
    fn op_key(conversation_id: &str, seq: u64) -> String {
        format!("{conversation_id}:{seq}")
    }

    fn archived_state_key(conversation_id: &str, seq: u64) -> String {
        format!("native.ctrl-archived:{conversation_id}:{seq}")
    }

    fn to_labyrinth_marker(&self) -> Result<labyrinth::message::ControlSeqMarker, MLSError> {
        Ok(labyrinth::message::ControlSeqMarker {
            seq: self.seq,
            entry_kind: self.entry_kind.clone(),
            generation: self.generation,
            epoch: self.epoch,
            sequencer_receipt: self.sequencer_receipt.to_labyrinth_signed_receipt()?,
        })
    }
}

#[cfg(feature = "labyrinth")]
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct NativeArchiveEvidence {
    pub(crate) message_id: String,
    pub(crate) conversation_id: String,
    pub(crate) labyrinth_frame_json: String,
    pub(crate) frame_nonce_b64: Option<String>,
    pub(crate) sequencer_receipt_json: Option<String>,
    pub(crate) original_sender_attestation_json: Option<String>,
    pub(crate) created_at_ms: i64,
}

#[cfg(feature = "labyrinth")]
impl NativeArchiveEvidence {
    fn from_queue(item: &QueuedLabyrinthArchivePayload) -> Self {
        Self {
            message_id: item.message_id.clone(),
            conversation_id: item.conversation_id.clone(),
            labyrinth_frame_json: item.labyrinth_frame_json.clone(),
            frame_nonce_b64: item.frame_nonce_b64.clone(),
            sequencer_receipt_json: item.sequencer_receipt_json.clone(),
            original_sender_attestation_json: item.original_sender_attestation_json.clone(),
            created_at_ms: item.created_at_ms,
        }
    }
}

#[cfg(feature = "labyrinth")]
type RestoreCopy = (
    MessageRow,
    NativeArchiveEvidence,
    super::chat_wire::StoredArchivedReceipt,
);

#[cfg(feature = "labyrinth")]
/// Drops every restore copy that an erase marker covers: its own id is erased for its sender,
/// or it edits a message erased for that sender. A marker bound to one sender never drops
/// another sender's copy under the same id. Groups left empty are removed.
fn retain_unerased_copies(
    tx: &crate::storage::SqlReadTx<'_>,
    conversation_id: &str,
    copies: &std::collections::BTreeMap<String, Vec<RestoreCopy>>,
) -> Result<std::collections::BTreeMap<String, Vec<RestoreCopy>>, MLSError> {
    let channel_policy_ctx = {
        let is_channel = tx
            .get_account_meta(&format!("conversation_kind:{conversation_id}"))?
            .is_some_and(|k| k == "channel");
        let stored_binding = tx
            .get_group_metadata(conversation_id)?
            .as_ref()
            .map(super::chat_wire::group_metadata_v1_from_row)
            .and_then(|meta| meta.workspace_binding);
        let timeline_raw =
            tx.get_account_meta(&crate::workspaces::channel_role_timeline_key(conversation_id))?;
        if is_channel || stored_binding.is_some() || timeline_raw.is_some() {
            let timeline = timeline_raw
                .and_then(|raw| {
                    serde_json::from_str::<crate::workspaces::ChannelRoleTimeline>(&raw).ok()
                })
                .unwrap_or_default();
            let fallback_policy = stored_binding
                .map(|b| b.post_policy)
                .unwrap_or(crate::metadata::ChannelPostPolicy::AllMembers);
            let stored_roster = super::live_sync::stored_roster(tx, conversation_id)?;
            Some((timeline, fallback_policy, stored_roster))
        } else {
            None
        }
    };

    let mut kept = std::collections::BTreeMap::new();
    for (key, group) in copies {
        let mut group_kept = Vec::with_capacity(group.len());
        for copy in group {
            let (row, _, receipt) = copy;
            // Live sync can commit a sender erasure after archive verification. Check it
            // against the signed issue time in the transaction that will persist this copy.
            if super::deletion_authority::suppress_local_frame(
                tx,
                conversation_id,
                &row.sender_did,
                &row.sender_device_id,
                row.seq,
                Some(receipt.issued_at_ms),
            )? {
                continue;
            }
            if let Some((ref timeline, fallback_policy, ref stored_roster)) = channel_policy_ctx {
                let fallback_role =
                    super::chat_wire::active_roster_role(stored_roster.as_ref(), &row.sender_did);
                if matches!(
                    timeline.evaluate_archived_post_at_seq(
                        &row.sender_did,
                        row.seq,
                        fallback_policy,
                        fallback_role,
                    ),
                    crate::workspaces::PostPolicyCheckOutcome::Rejected { .. }
                ) {
                    continue;
                }
            }
            if !is_frame_erased(
                tx,
                conversation_id,
                &row.message_id,
                &row.sender_did,
                &row.plaintext_json,
            )? {
                group_kept.push(copy.clone());
            }
        }
        if !group_kept.is_empty() {
            kept.insert(key.clone(), group_kept);
        }
    }
    Ok(kept)
}

/// Verified archive copies as restorable rows, grouped by message id with equal rows merged.
/// Labyrinth never returns a witness copy that contradicts an accepted one (ruling 3); what can
/// still differ under one id are two members' own copies.
#[cfg(feature = "labyrinth")]
fn native_restore_copies(
    conversation_id: &str,
    self_did: &str,
    messages: Vec<labyrinth::client::LoadedMessage>,
) -> Result<std::collections::BTreeMap<String, Vec<RestoreCopy>>, MLSError> {
    let mut by_id: std::collections::BTreeMap<String, Vec<RestoreCopy>> =
        std::collections::BTreeMap::new();
    for message in messages {
        let archived = message.archived_receipt.as_ref().ok_or_else(|| {
            MLSError::Cryptography("archive frame missing sequencer receipt".into())
        })?;
        let nonce = message.frame_nonce.ok_or_else(|| {
            MLSError::Cryptography("archive frame missing blinded commitment nonce".into())
        })?;
        let receipt = &archived.signed.payload;
        let (sender_did, sender_device_id) = receipt
            .split_sender_device()
            .map_err(|_| MLSError::Cryptography("archive sender device malformed".into()))?;
        if message.thread_id != conversation_id
            || receipt.conversation_id != conversation_id
            || message.sender.as_deref() != Some(sender_did)
        {
            return Err(MLSError::Cryptography(
                "archive coordinates/attribution conflict".into(),
            ));
        }
        if message.mls_binding.is_some() {
            super::partridge_leaf_ext::verify_loaded_message_mls_binding(
                &message,
                Some(receipt.group_id.as_slice()),
                None,
                Some(&[archived.original_sender_attestation.sender_transport_public_key]),
            )?;
        }
        crate::orchestrator::MLSMessagePayload::decode(&message.frame)
            .map_err(|e| MLSError::Cryptography(format!("invalid canonical archive frame: {e}")))?;
        let plaintext_json =
            String::from_utf8(message.frame).map_err(|e| MLSError::Cryptography(e.to_string()))?;
        let row = MessageRow {
            message_id: message.message_id.clone(),
            conversation_id: conversation_id.into(),
            group_id: receipt.group_id.clone(),
            epoch: i64::try_from(receipt.epoch)
                .map_err(|_| MLSError::Cryptography("archive epoch overflow".into()))?,
            seq: i64::try_from(receipt.seq)
                .map_err(|_| MLSError::Cryptography("archive seq overflow".into()))?,
            sender_did: sender_did.into(),
            sender_device_id: sender_device_id.into(),
            plaintext_json,
            created_at_ms: i64::try_from(message.timestamp)
                .map_err(|_| MLSError::Cryptography("archive timestamp overflow".into()))?,
            is_own: sender_did == self_did,
        };
        let stored = super::chat_wire::StoredArchivedReceipt {
            sequencer_did: receipt.sequencer_did.clone(),
            conversation_id: receipt.conversation_id.clone(),
            group_id: receipt.group_id.clone(),
            epoch: receipt.epoch,
            sender_device_did_url: receipt.sender_device_did_url.clone(),
            entry_id: receipt.entry_id.clone(),
            archive_commitment: receipt.archive_commitment.to_vec(),
            seq: receipt.seq,
            issued_at_ms: receipt.issued_at_ms,
            key_id: archived.signed.key_id.clone(),
            signature: archived.signed.signature.to_vec(),
            generation: archived.generation,
            original_sender_attestation: Some(
                crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope::from_labyrinth(
                    &archived.original_sender_attestation,
                ),
            ),
        };
        let evidence = NativeArchiveEvidence {
            message_id: row.message_id.clone(),
            conversation_id: conversation_id.into(),
            labyrinth_frame_json: row.plaintext_json.clone(),
            frame_nonce_b64: Some(BASE64_STANDARD.encode(nonce)),
            sequencer_receipt_json: Some(
                serde_json::to_string(&stored).map_err(|e| MLSError::Internal(e.to_string()))?,
            ),
            original_sender_attestation_json: Some(
                serde_json::to_string(stored.original_sender_attestation.as_ref().ok_or_else(
                    || {
                        MLSError::Cryptography(
                            "archive copy missing original sender attestation".into(),
                        )
                    },
                )?)
                .map_err(|e| MLSError::Internal(e.to_string()))?,
            ),
            created_at_ms: row.created_at_ms,
        };
        let copies = by_id.entry(row.message_id.clone()).or_default();
        if copies.iter().all(|(kept, _, _)| *kept != row) {
            copies.push((row, evidence, stored));
        }
    }
    Ok(by_id)
}

/// The copy restore may import for one message id: the one equal to the local message, else the
/// only copy. Members' disagreeing copies, or a copy disagreeing with local history, cannot be
/// resolved from the archive, so restore skips that id instead of failing. A local undecryptable
/// gap row (`local_gap`, its `native.undecryptable` evidence present) holds no plaintext: the one
/// copy at its exact sequenced coordinates replaces it.
#[cfg(feature = "labyrinth")]
fn select_restore_copy<'a>(
    copies: &'a [RestoreCopy],
    local: Option<&MessageRow>,
    local_gap: bool,
) -> Option<&'a RestoreCopy> {
    let Some(local) = local else {
        return match copies {
            [only] => Some(only),
            _ => None,
        };
    };
    let mut matching = copies.iter().filter(|(row, _, _)| {
        local.conversation_id == row.conversation_id
            && local.group_id == row.group_id
            && local.seq == row.seq
            && local.epoch == row.epoch
            && local.sender_did == row.sender_did
            && local.sender_device_id == row.sender_device_id
            && (local_gap
                || super::chat_wire::archive_frame_matches_local_plaintext(
                    &local.plaintext_json,
                    &row.plaintext_json,
                ))
    });
    let first = matching.next()?;
    (!local_gap || matching.next().is_none()).then_some(first)
}

#[cfg(feature = "labyrinth")]
fn bound_unavailable_placeholder(
    tx: &crate::storage::SqlTx<'_>,
    conversation_id: &str,
    copies: &[RestoreCopy],
) -> Result<Option<(MessageRow, String)>, MLSError> {
    let [copy] = copies else {
        return Ok(None);
    };
    let evidence_key = super::chat_wire::unavailable_message_key(conversation_id, &copy.2.entry_id);
    let Some(raw) = tx.get_labyrinth_state(&evidence_key)? else {
        return Ok(None);
    };
    let unavailable: super::chat_wire::UnavailableEntryEvidence = serde_json::from_slice(&raw)
        .map_err(|_| MLSError::Cryptography("invalid unavailable-entry evidence".into()))?;
    let Some(placeholder) =
        tx.get_conversation_message(conversation_id, &unavailable.message_id)?
    else {
        return Ok(None);
    };
    if super::chat_wire::unavailable_placeholder_matches_restore_copy(
        conversation_id,
        &placeholder,
        &unavailable,
        &copy.0,
        &copy.2,
    )? {
        Ok(Some((placeholder, evidence_key)))
    } else {
        Ok(None)
    }
}

#[cfg(feature = "labyrinth")]
fn is_stored_unavailable_placeholder(
    tx: &crate::storage::SqlTx<'_>,
    conversation_id: &str,
    row: &MessageRow,
) -> Result<bool, MLSError> {
    let key = super::chat_wire::unavailable_message_key(conversation_id, &row.message_id);
    let Some(raw) = tx.get_labyrinth_state(&key)? else {
        return Ok(false);
    };
    let evidence: super::chat_wire::UnavailableEntryEvidence = serde_json::from_slice(&raw)
        .map_err(|_| MLSError::Cryptography("invalid unavailable-entry evidence".into()))?;
    let group_id =
        super::chat_wire::json_bytes(evidence.receipt.get("groupId").ok_or_else(|| {
            MLSError::Cryptography("unavailable receipt missing groupId".into())
        })?)?;
    Ok(evidence.message_id == row.message_id
        && evidence.placeholder_row(&group_id, row.is_own)? == *row)
}

#[cfg(feature = "labyrinth")]
struct NativeRotationResult {
    new_epoch: u64,
    exclusions: Vec<LabyrinthRotationExclusion>,
    rekeyed_recovery_code: Option<String>,
    rekeyed_passkeys: Vec<Vec<u8>>,
}

#[cfg(feature = "labyrinth")]
/// `account_meta` key of the conversations whose history restore a join deferred, as a JSON
/// object from conversation ID to failed attempts.
const JOIN_RESTORE_PENDING_KEY: &str = "native.join_restore_pending";
/// Failed attempts after which a deferred join restore is dropped. The history stays in the
/// Space; an explicit restore can still fetch it.
const JOIN_RESTORE_MAX_ATTEMPTS: u64 = 3;

/// What restoring a conversation from the archive did.
struct RestoredHistory {
    /// Messages written to this device.
    count: u32,
    /// Sequence numbers the archive accounts for.
    accounted_seqs: std::collections::BTreeSet<i64>,
}

fn read_join_restores(raw: Option<String>) -> std::collections::BTreeMap<String, u64> {
    raw.and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Derive a `did:web` identifier from a validated witness endpoint URL.
fn witness_did_from_endpoint(validated_endpoint: &str) -> Result<String, MLSError> {
    let url = reqwest::Url::parse(validated_endpoint)
        .map_err(|_| MLSError::invalid_input("invalid witness endpoint URL"))?;
    let host = url
        .host_str()
        .ok_or_else(|| MLSError::invalid_input("witness endpoint missing host"))?;
    let mut did = match url.port() {
        Some(port) => format!("did:web:{host}%3A{port}"),
        None => format!("did:web:{host}"),
    };
    if let Some(segments) = url.path_segments() {
        for seg in segments.filter(|s| !s.is_empty()) {
            did.push(':');
            did.push_str(seg);
        }
    }
    Ok(did)
}

enum RetiringDeviceDsState {
    Active(serde_json::Value),
    ConfirmedInactive(Option<serde_json::Value>),
    Unavailable,
}

impl CatbirdMlsClient {
    /// Register an owner-authority conversation Space shard configuration (`CB-45`)
    /// so reads/writes target the writer's `#atproto_spaces` host directly with
    /// capability grants and never route through `mls-ds`.
    pub fn register_owner_authority_space_config(&self, config: OwnerSpaceAuthConfig) {
        self.space_auth_cache.register_owner_space(config);
    }

    /// Pin a verified device-signed [`labyrinth::protocol::bindings::RecoveryCustodianBinding`]
    /// (optionally co-signed by `#labyrinth_witness`) in the local placements vault.
    pub fn pin_recovery_custodian_binding(
        &self,
        binding: &labyrinth::protocol::bindings::RecoveryCustodianBinding,
        signer_verifying_key: &ed25519_dalek::VerifyingKey,
        witnessed: Option<&crate::labyrinth::recovery_shares::WitnessedCustodianBinding>,
    ) -> Result<labyrinth::protocol::bindings::RecoveryCustodianBinding, MLSError> {
        let placements = NativeArchiveVault {
            db: self.db.clone(),
            namespace: "native.placements",
            hooks: self.hooks.clone(),
        };
        crate::labyrinth::recovery_shares::verify_and_pin_custodian_binding(
            &placements,
            binding,
            signer_verifying_key,
            witnessed,
        )
        .map_err(|error| native_archive_error(crate::labyrinth::map_error(error)))
    }

    /// Persist offline `ThreadBindings` (`SequencerReceiptKeyBinding` + `MemberDeviceKeyBinding`)
    /// for `conversation_id` so cold restore verifies `I13` receipts even when `mls-ds` is dead.
    pub fn persist_offline_thread_bindings(
        &self,
        bindings: &labyrinth::client::ThreadBindings,
    ) -> Result<(), MLSError> {
        let key = format!("native.thread_bindings:{}", bindings.thread_id);
        let bytes = serde_json::to_vec(bindings)
            .map_err(|e| MLSError::Internal(format!("encode thread bindings: {e}")))?;
        self.db
            .write_tx(|tx| tx.put_labyrinth_state(&key, &bytes, self.hooks.now_ms()))
    }

    pub fn load_offline_thread_bindings(
        &self,
        conversation_id: &str,
    ) -> Result<Option<labyrinth::client::ThreadBindings>, MLSError> {
        let key = format!("native.thread_bindings:{conversation_id}");
        let raw = self.db.read_tx(|tx| tx.get_labyrinth_state(&key))?;
        raw.map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|e| MLSError::Cryptography(format!("invalid offline thread bindings: {e}")))
        })
        .transpose()
    }

    fn ensure_recovery_share_home_service_pin(&self) -> Result<(), MLSError> {
        self.ensure_recovery_share_home_service_pin_with_http(None)
    }

    fn ensure_recovery_share_home_service_pin_with_http(
        &self,
        http_override: Option<Arc<dyn crate::labyrinth::decoupled::HttpTransport>>,
    ) -> Result<(), MLSError> {
        let placements = NativeArchiveVault {
            db: self.db.clone(),
            namespace: "native.placements",
            hooks: self.hooks.clone(),
        };
        // Once a verified RecoveryCustodianBinding is pinned, changing `#mls_ds` has ZERO
        // effect on existing v3 recovery shares or restore (`CB-48`).
        if let Some(_pinned) = crate::labyrinth::recovery_shares::load_pinned_custodian_binding(
            &placements,
            &self.normalized_did,
        )
        .map_err(|error| native_archive_error(crate::labyrinth::map_error(error)))?
        {
            return Ok(());
        }

        // First check whether the account's verified DID document declares `#labyrinth_recovery`
        // (and optional `#labyrinth_witness`). If so, verify/pin the witnessed custodian binding
        // directly from `#labyrinth_witness` without touching `#mls_ds`.
        let now_ms = self.hooks.now_ms();
        let doc_bytes = crate::client::did_resolution::fresh_cached_did_document(
            &self.db,
            &self.normalized_did,
            now_ms,
        )?;
        let mut recovery_custodian_did: Option<String> = None;
        let mut witness_endpoint: Option<String> = None;
        if let Some(ref raw_doc) = doc_bytes {
            if let Ok(doc_val) = serde_json::from_slice::<serde_json::Value>(raw_doc) {
                if let Some(services) = doc_val["service"].as_array() {
                    for svc in services {
                        let id = svc["id"].as_str().unwrap_or_default();
                        let stype = svc["type"].as_str().unwrap_or_default();
                        if id.ends_with("#labyrinth_recovery") || stype == "LabyrinthRecoveryCustodian"
                        {
                            if let Some(ep) = svc["serviceEndpoint"].as_str() {
                                if let Ok(url) = reqwest::Url::parse(ep) {
                                    if let Some(host) = url.host_str() {
                                        recovery_custodian_did = Some(match url.port() {
                                            Some(p) => format!("did:web:{host}%3A{p}"),
                                            None => format!("did:web:{host}"),
                                        });
                                    }
                                }
                            }
                        }
                        if id.ends_with("#labyrinth_witness") || stype == "LabyrinthWitness" {
                            if let Some(ep) = svc["serviceEndpoint"].as_str() {
                                witness_endpoint = Some(ep.trim_end_matches('/').to_owned());
                            }
                        }
                    }
                }
            }
        }

        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let pub_bytes: [u8; 32] = signer
            .public()
            .try_into()
            .map_err(|_| MLSError::Cryptography("archive chat key is not Ed25519".into()))?;
        let signer_vk = ed25519_dalek::VerifyingKey::from_bytes(&pub_bytes)
            .map_err(|_| MLSError::Cryptography("invalid Ed25519 verifying key".into()))?;
        let archive_signer = NativeArchiveSigner(signer);
        let device_id = self
            .canonical_uuid_v4_device_id()
            .unwrap_or_else(|| self.config.device_id.clone());

        if let Some(ep) = witness_endpoint {
            let validated_ep = crate::client::witness::validate_witness_endpoint(&ep)?;
            let witness_did = witness_did_from_endpoint(&validated_ep)?;
            if let Ok(Some(witness_doc_bytes)) =
                crate::client::did_resolution::resolve_did_document_strict(
                    &self.db,
                    self.transport.as_ref(),
                    now_ms,
                    &witness_did,
                )
            {
                let witness_vk = crate::labyrinth::decoupled::parse_did_doc_ed25519_key(
                    &witness_doc_bytes,
                    Some(&witness_did),
                    Some("#labyrinth-witness-1"),
                )
                .or_else(|_| {
                    crate::labyrinth::decoupled::parse_did_doc_ed25519_key(
                        &witness_doc_bytes,
                        Some(&witness_did),
                        None,
                    )
                });
                if let Ok(witness_vk) = witness_vk {
                    let auth = Arc::new(crate::labyrinth::service_auth::PdsServiceAuth::new(
                        self.transport.clone(),
                        self.config.pds_endpoint.clone(),
                    ));
                    let witness_client = match http_override {
                        Some(http) => {
                            crate::labyrinth::decoupled::WitnessDirectoryClient::with_transport(
                                self.normalized_did.clone(),
                                witness_did,
                                validated_ep,
                                witness_vk,
                                http,
                                auth,
                            )
                        }
                        None => crate::labyrinth::decoupled::WitnessDirectoryClient::new(
                            self.normalized_did.clone(),
                            witness_did,
                            validated_ep,
                            witness_vk,
                            auth,
                        ),
                    }
                    .with_witness_did_document(witness_doc_bytes);
                    match self.native_archive_run(
                        witness_client.get_custodian_binding(&self.normalized_did),
                    ) {
                        Ok(Some(witnessed)) => {
                            crate::labyrinth::recovery_shares::verify_and_pin_custodian_binding(
                                &placements,
                                &witnessed.binding,
                                &signer_vk,
                                Some(&witnessed),
                            )
                            .map_err(|error| {
                                native_archive_error(crate::labyrinth::map_error(error))
                            })?;
                            return Ok(());
                        }
                        Ok(None) => {}
                        Err(labyrinth::Error::BadSignature | labyrinth::Error::BadPublicKey) => {
                            return Err(MLSError::Cryptography(
                                "witness custodian binding signature verification failed".into(),
                            ));
                        }
                        Err(_) => {}
                    }
                }
            }
        }

        // Fall back to explicit `#labyrinth_recovery` endpoint DID or legacy peer home-DS DID.
        let custodian_did = match recovery_custodian_did {
            Some(did) => did,
            None => {
                let proven = self.resolve_peer_home_ds_did(&self.normalized_did)?;
                let proven = proven.ok_or_else(|| {
                    MLSError::InvalidState(
                        "account recovery custodian or home delivery-service declaration is unproven"
                            .into(),
                    )
                })?;
                if proven != self.config.home_ds_did {
                    return Err(MLSError::InvalidState(
                        "account home delivery service differs from the configured service".into(),
                    ));
                }
                proven
            }
        };

        let mut binding = labyrinth::protocol::bindings::RecoveryCustodianBinding {
            account_did: self.normalized_did.clone(),
            custodian_did,
            share_generation: 1,
            prev_custodian_did: None,
            epoch_number: self.labyrinth_status().map(|s| s.epoch_seq).unwrap_or(1),
            signer_device_id: device_id,
            signature: Vec::new(),
        };
        let sig_bytes = crate::labyrinth::ChatKeySigner::sign(
            &archive_signer,
            &binding.canonical_signable_bytes(),
        )
        .map_err(MLSError::Cryptography)?;
        binding.signature = sig_bytes.to_vec();
        crate::labyrinth::recovery_shares::verify_and_pin_custodian_binding(
            &placements,
            &binding,
            &signer_vk,
            None,
        )
        .map_err(|error| native_archive_error(crate::labyrinth::map_error(error)))?;
        Ok(())
    }

    pub(crate) fn native_archive_run<F: Future + Send>(&self, future: F) -> F::Output
    where
        F::Output: Send,
    {
        let hooks = self.hooks.clone();
        hooks.with_labyrinth_rng(|| block_on_sync(future))
    }

    fn native_archive_deps_with_gateway(
        &self,
    ) -> Result<(crate::labyrinth::SessionDeps, Arc<NativeArchiveGateway>), MLSError> {
        self.native_archive_deps_with_gateway_preverified(std::collections::BTreeMap::new())
    }

    pub(crate) fn native_archive_session_deps(
        &self,
    ) -> Result<crate::labyrinth::SessionDeps, MLSError> {
        Ok(self.native_archive_deps_with_gateway()?.0)
    }

    fn native_archive_deps_with_gateway_preverified(
        &self,
        preverified_deleted_dids: std::collections::BTreeMap<String, u64>,
    ) -> Result<(crate::labyrinth::SessionDeps, Arc<NativeArchiveGateway>), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let _: [u8; 32] = signer
            .public()
            .try_into()
            .map_err(|_| MLSError::Cryptography("archive chat key is not Ed25519".into()))?;
        let signer = Arc::new(NativeArchiveSigner(signer));
        let mut config = self.config.clone();
        config.account_did = self.normalized_did.clone();
        config.device_id = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("archive requires UUIDv4 device_id"))?;
        let gateway = Arc::new(NativeArchiveGateway {
            config: config.clone(),
            db: self.db.clone(),
            transport: self.transport.clone(),
            signer: signer.clone(),
            hooks: self.hooks.clone(),
            verified_inventories: Mutex::new(std::collections::BTreeMap::new()),
            star_snapshots: Mutex::new(std::collections::BTreeMap::new()),
            credential_failures: Arc::clone(&self.space_auth_cache.credential_failures),
            auth_cache: Arc::clone(&self.space_auth_cache),
        });
        let transport = Arc::new(
            crate::labyrinth::GatewayXrpcTransport::new(
                gateway.clone(),
                signer.clone(),
                self.normalized_did.clone(),
                config.device_id,
            )
            .with_clock(Arc::new(NativeArchiveClock(self.hooks.clone())))
            .with_home_ds_did(config.home_ds_did.clone()),
        );
        let deps = crate::labyrinth::SessionDeps {
            did: self.normalized_did.clone(),
            transport,
            signer,
            vault: Arc::new(NativeArchiveVault {
                db: self.db.clone(),
                namespace: "native.session",
                hooks: self.hooks.clone(),
            }),
            placements: Arc::new(NativeArchiveVault {
                db: self.db.clone(),
                namespace: "native.placements",
                hooks: self.hooks.clone(),
            }),
            pds: Some(gateway.clone()),
            space: Some(Arc::new(crate::labyrinth::SpaceXrpcTransport::new(
                gateway.clone(),
            ))),
            local_authority: Some(Arc::new(NativeLocalAuthority {
                db: self.db.clone(),
                hooks: self.hooks.clone(),
                account_did: self.normalized_did.clone(),
                gateway: gateway.clone(),
                cached_group_rosters: Arc::clone(&self.cached_group_rosters),
                tombstoned_pds_dids: Mutex::new(std::collections::BTreeSet::new()),
                member_outage: Default::default(),
                preverified_deleted_dids,
                verified_device_directories: Arc::clone(&self.verified_device_directories),
            })),
            sequencer_receipt_key: None,
            default_conversation_authority_did: None,
            // Only the read-state checkout (`checkout_native_session`) may skip the epoch
            // catch-up inside the TTL. Archive writes, flushes, rescues and restores always
            // reconcile the directory and catch up with the mailbox first, so a revoked or
            // rotated epoch is never written under or trusted for up to a minute.
            epoch_sync_mark: None,
        };
        Ok((deps, gateway))
    }

    /// Clear cached PoP Space credentials and Space DID documents on this handle.
    pub fn clear_space_auth_cache(&self) {
        self.space_auth_cache.clear();
        self.clear_spaces_probe_cache();
    }

    pub(crate) fn native_archive_deps(&self) -> Result<crate::labyrinth::SessionDeps, MLSError> {
        self.native_archive_deps_with_gateway()
            .map(|(deps, _)| deps)
    }

    fn native_archive_deps_preverified(
        &self,
        preverified_deleted_dids: std::collections::BTreeMap<String, u64>,
    ) -> Result<crate::labyrinth::SessionDeps, MLSError> {
        self.native_archive_deps_with_gateway_preverified(preverified_deleted_dids)
            .map(|(deps, _)| deps)
    }

    /// Runs an E2EE Circles operation (`crate::ffi::circles_ffi`) on the native
    /// archive runtime, serialized with other session users by the outbox lock.
    pub(crate) fn circles_run<F: Future + Send>(&self, future: F) -> Result<F::Output, MLSError>
    where
        F::Output: Send,
    {
        if self.canonical_uuid_v4_device_id().is_none() {
            return Err(MLSError::InvalidState(
                "circles require a live mls-ds device".into(),
            ));
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        Ok(self.native_archive_run(future))
    }

    /// Borrow the existing device session for a Circle read under the lifecycle lock.
    /// Checkout validates the account, signer and vault, and clears request caches.
    /// The read must still sync epochs and verify the remote roster on every call.
    pub(crate) async fn with_existing_circle_session<T, E>(
        &self,
        read: impl AsyncFnOnce(&mut crate::labyrinth::LabyrinthSession) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<MLSError>,
    {
        let (mut session, gateway, generation) = self
            .checkout_existing_native_session()
            .await?
            .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
        let result = read(&mut session).await;
        self.park_native_session(session, gateway, generation, result.is_ok());
        result
    }

    /// Open this account's existing archive while the caller holds the archive lifecycle lock.
    pub(crate) async fn open_archive_session(
        &self,
    ) -> Result<crate::labyrinth::LabyrinthSession, MLSError> {
        self.native_archive_deps()?
            .open()
            .await
            .map_err(native_archive_error)?
            .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))
    }

    /// Whether an empty-queue flush may return without opening the session: local state
    /// records no held or failed directory publication and no pending device activation
    /// refresh, and a full pass succeeded less than `IDLE_ARCHIVE_REFRESH_INTERVAL_MS` ago.
    /// Anything unreadable, and a refresh time ahead of the clock, counts as not fresh.
    fn idle_archive_refresh_is_fresh(&self) -> Result<bool, MLSError> {
        let refreshed_at_ms = self.db.read_tx(|tx| {
            let status = tx
                .get_labyrinth_state("status_json")?
                .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok());
            let Some(status) = status else {
                return Ok(None);
            };
            if status.pending_directory_epoch.is_some()
                || status.directory_publication_error.is_some()
                || tx
                    .get_labyrinth_state(PENDING_DEVICE_ACTIVATION_REFRESH_STATE)?
                    .is_some()
            {
                return Ok(None);
            }
            Ok(tx
                .get_labyrinth_state(IDLE_ARCHIVE_REFRESH_STATE)?
                .and_then(|raw| String::from_utf8(raw).ok())
                .and_then(|raw| raw.parse::<i64>().ok()))
        })?;
        let Some(refreshed_at_ms) = refreshed_at_ms else {
            return Ok(false);
        };
        Ok(self
            .hooks
            .now_ms()
            .checked_sub(refreshed_at_ms)
            .is_some_and(|age_ms| (0..IDLE_ARCHIVE_REFRESH_INTERVAL_MS).contains(&age_ms)))
    }

    /// Whether an empty-queue flush is inside the retry delay of a failed archive refresh:
    /// 30 s after the first consecutive failure, doubling to at most 5 min. Held directory
    /// publications or device-activation refreshes bypass the backoff so flushes remain their
    /// retry path. Anything unreadable, and a failure time ahead of the clock, counts as not
    /// backing off.
    fn idle_archive_refresh_backoff_active(&self) -> Result<bool, MLSError> {
        let backoff = self.db.read_tx(|tx| {
            let held_publication = tx
                .get_labyrinth_state("status_json")?
                .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
                .is_some_and(|status| {
                    status.pending_directory_epoch.is_some()
                        || status.directory_publication_error.is_some()
                });
            if held_publication
                || tx
                    .get_labyrinth_state(PENDING_DEVICE_ACTIVATION_REFRESH_STATE)?
                    .is_some()
            {
                return Ok(None);
            }
            Ok(tx
                .get_labyrinth_state(IDLE_ARCHIVE_REFRESH_BACKOFF_STATE)?
                .and_then(|raw| serde_json::from_slice::<(u32, i64)>(&raw).ok()))
        })?;
        let Some((failures, last_failure_ms)) = backoff else {
            return Ok(false);
        };
        Ok(self
            .hooks
            .now_ms()
            .checked_sub(last_failure_ms)
            .is_some_and(|age_ms| (0..idle_archive_refresh_backoff_ms(failures)).contains(&age_ms)))
    }

    /// Record the outcome of a full flush pass for `idle_archive_refresh_is_fresh`. A failed
    /// pass forgets the last success and extends the failure backoff, so later empty-queue
    /// passes retry on a 30 s .. 5 min schedule rather than on every drain or status read.
    fn record_idle_archive_refresh(&self, succeeded: bool) {
        let recorded = self.db.write_tx(|tx| {
            let now_ms = self.hooks.now_ms();
            if succeeded {
                tx.conn()
                    .execute(
                        "DELETE FROM labyrinth_state WHERE state_key = ?1",
                        [IDLE_ARCHIVE_REFRESH_BACKOFF_STATE],
                    )
                    .map_err(|e| MLSError::Internal(format!("clear archive backoff: {e}")))?;
                return tx.put_labyrinth_state(
                    IDLE_ARCHIVE_REFRESH_STATE,
                    now_ms.to_string().as_bytes(),
                    now_ms,
                );
            }
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    [IDLE_ARCHIVE_REFRESH_STATE],
                )
                .map_err(|e| MLSError::Internal(format!("clear idle archive refresh: {e}")))?;
            let failures = tx
                .get_labyrinth_state(IDLE_ARCHIVE_REFRESH_BACKOFF_STATE)?
                .and_then(|raw| serde_json::from_slice::<(u32, i64)>(&raw).ok())
                .map_or(0, |(failures, _)| failures);
            tx.put_labyrinth_state(
                IDLE_ARCHIVE_REFRESH_BACKOFF_STATE,
                &serde_json::to_vec(&(failures.saturating_add(1), now_ms))
                    .map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms,
            )
        });
        if let Err(error) = recorded {
            tracing::warn!(%error, "could not record the archive flush outcome");
        }
    }

    fn save_native_archive_status(
        &self,
        session: &crate::labyrinth::LabyrinthSession,
        recovery_code: bool,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        let (status, activation_refresh_due) = self.db.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("archive status missing".into()))?;
            let mut status: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            let had_pending_publication = status.pending_directory_epoch.is_some();
            // A session exists only after it opened or created the archive on the server.
            status.archive_established = true;
            status.epoch_seq = session.latest_epoch();
            status.recovery_method_stale |= session.recovery_method_stale();
            status.has_recovery_code |= recovery_code;
            if session.passkeys_replaced() {
                status.has_passkey_prf = false;
            }
            status.pending_directory_epoch = session.pending_directory_epoch();
            if session.directory_publish_attempted() {
                status.directory_publication_retry_count =
                    status.directory_publication_retry_count.saturating_add(1);
            }
            status.directory_publication_error =
                session.directory_publish_error().map(str::to_owned);
            status.directory_publication_stalled = status.pending_directory_epoch.is_some()
                && status.directory_publication_error.is_some();
            if recovery_code {
                status
                    .rotation_exclusions
                    .retain(|exclusion| exclusion.recovery_method.as_deref() != Some("code"));
            }
            let completed_held_publication =
                had_pending_publication && status.pending_directory_epoch.is_none();
            if completed_held_publication {
                tx.put_labyrinth_state(
                    PENDING_DEVICE_ACTIVATION_REFRESH_STATE,
                    b"1",
                    self.hooks.now_ms(),
                )?;
            }
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                self.hooks.now_ms(),
            )?;
            if let Ok(own_pub) = session.latest_public() {
                let now_ms = self.hooks.now_ms();
                let anchor_key = chat_wire::partridge_epoch_anchor_key(&self.normalized_did);
                let existing = tx
                    .get_account_meta(&anchor_key)?
                    .and_then(|raw| chat_wire::decode_partridge_epoch_anchor(&raw));
                if existing.is_none_or(|(seq, _)| own_pub.seq > seq) {
                    tx.put_account_meta(
                        &anchor_key,
                        &chat_wire::encode_partridge_epoch_anchor(own_pub.seq, &own_pub.head),
                        now_ms,
                    )?;
                }
                let genesis_id = if own_pub.is_genesis() {
                    Some(super::partridge_leaf_ext::derive_partridge_genesis_id(
                        &own_pub.head,
                    ))
                } else {
                    super::partridge_leaf_ext::load_partridge_genesis_id(
                        tx,
                        &self.normalized_did,
                    )?
                };
                if let Some(genesis_id) = genesis_id {
                    let ext = super::partridge_leaf_ext::PartridgeEpochFloorExt {
                        genesis_id,
                        epoch_floor: own_pub.seq,
                        epoch_pk_hash:
                            super::partridge_leaf_ext::derive_partridge_epoch_pk_hash(
                                &own_pub.keys.enc.to_bytes(),
                            ),
                    };
                    if super::partridge_leaf_ext::persist_own_partridge_epoch_floor_ext_tx(
                        tx,
                        &self.normalized_did,
                        &ext,
                        now_ms,
                    )
                    .unwrap_or(false)
                    {
                        let _ =
                            super::partridge_leaf_ext::mark_active_conversations_for_leaf_refresh_tx(
                                tx,
                                ext.epoch_floor,
                                now_ms,
                            );
                    }
                }
            }
            for key in [MISSING_ATPROTO_KEM_STATE, RECOVERY_REQUIRED_BACKOFF_STATE] {
                let _ = tx
                    .conn()
                    .execute("DELETE FROM labyrinth_state WHERE state_key = ?1", [key]);
            }
            let activation_refresh_due = status.pending_directory_epoch.is_none()
                && tx
                    .get_labyrinth_state(PENDING_DEVICE_ACTIVATION_REFRESH_STATE)?
                    .is_some();
            Ok((status, activation_refresh_due))
        })?;
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
            epoch_seq: status.epoch_seq,
        });
        self.finish_pending_approval_after_archive_promotion(activation_refresh_due);
        Ok(status)
    }

    fn record_missing_atproto_kem(&self) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        let transitioned = self.db.write_tx(|tx| {
            let had_marker = tx.get_labyrinth_state(MISSING_ATPROTO_KEM_STATE)?.is_some();
            tx.put_labyrinth_state(
                MISSING_ATPROTO_KEM_STATE,
                now_ms.to_string().as_bytes(),
                now_ms,
            )?;
            let established = tx
                .get_labyrinth_state("status_json")?
                .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
                .is_some_and(|st| st.archive_established);
            if !established {
                tx.conn()
                    .execute("DELETE FROM labyrinth_queue", [])
                    .map_err(|e| MLSError::Internal(format!("clear labyrinth_queue: {e}")))?;
            }
            Ok(!had_marker)
        })?;
        if transitioned {
            self.notify(PlatformChangeEvent::LabyrinthStatusChanged { epoch_seq: 0 });
        }
        Ok(())
    }

    fn clear_missing_atproto_kem(&self) -> Result<(), MLSError> {
        let cleared = self.db.write_tx(|tx| {
            let deleted = tx
                .conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    [MISSING_ATPROTO_KEM_STATE],
                )
                .map_err(|e| MLSError::Internal(format!("clear missing atproto_kem: {e}")))?;
            Ok(deleted > 0)
        })?;
        if cleared {
            self.notify(PlatformChangeEvent::LabyrinthStatusChanged { epoch_seq: 0 });
        }
        Ok(())
    }

    fn missing_atproto_kem_cooldown_active(&self) -> Result<bool, MLSError> {
        let recorded_at_ms = self.db.read_tx(|tx| {
            Ok(tx
                .get_labyrinth_state(MISSING_ATPROTO_KEM_STATE)?
                .and_then(|raw| String::from_utf8(raw).ok())
                .and_then(|raw| raw.parse::<i64>().ok()))
        })?;
        let Some(recorded_at_ms) = recorded_at_ms else {
            return Ok(false);
        };
        Ok(self
            .hooks
            .now_ms()
            .checked_sub(recorded_at_ms)
            .is_some_and(|age| (0..MISSING_ATPROTO_KEM_RECHECK_INTERVAL_MS).contains(&age)))
    }

    fn recovery_required_backoff_active(&self) -> Result<bool, MLSError> {
        let recorded_at_ms = self.db.read_tx(|tx| {
            if tx
                .get_labyrinth_state(&format!("native.session:{}", self.normalized_did))?
                .is_some()
            {
                return Ok(None);
            }
            Ok(tx
                .get_labyrinth_state(RECOVERY_REQUIRED_BACKOFF_STATE)?
                .and_then(|raw| String::from_utf8(raw).ok())
                .and_then(|raw| raw.parse::<i64>().ok()))
        })?;
        let Some(recorded_at_ms) = recorded_at_ms else {
            return Ok(false);
        };
        Ok(self
            .hooks
            .now_ms()
            .checked_sub(recorded_at_ms)
            .is_some_and(|age| (0..RECOVERY_REQUIRED_RECHECK_INTERVAL_MS).contains(&age)))
    }

    fn record_recovery_required_backoff(&self) {
        let now_ms = self.hooks.now_ms();
        let _ = self.db.write_tx(|tx| {
            tx.put_labyrinth_state(
                RECOVERY_REQUIRED_BACKOFF_STATE,
                now_ms.to_string().as_bytes(),
                now_ms,
            )
        });
    }

    fn clear_recovery_required_backoff(&self) {
        let _ = self.db.write_tx(|tx| {
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    [RECOVERY_REQUIRED_BACKOFF_STATE],
                )
                .map_err(|e| MLSError::Internal(format!("clear recovery backoff: {e}")))?;
            Ok(())
        });
    }

    /// Preflight check for `#atproto_kem` in the account's own DID document before any
    /// `com.atproto.space.createSpace` or credential exchange runs.
    ///
    /// Only an independently resolved DID document proven to lack `#atproto_kem` triggers the
    /// non-retryable `OperationNotSupported(LabyrinthMissingAtprotoKem)` precondition error;
    /// transient DID-resolution failures fall through to normal Space auth error handling.
    fn ensure_account_atproto_kem(
        &self,
        gateway: &NativeArchiveGateway,
        use_background_cooldown: bool,
    ) -> Result<(), MLSError> {
        if use_background_cooldown && self.missing_atproto_kem_cooldown_active()? {
            return Err(missing_atproto_kem_error());
        }
        match gateway.account_has_atproto_kem() {
            Ok(true) => {
                self.clear_missing_atproto_kem()?;
                Ok(())
            }
            Ok(false) => {
                self.record_missing_atproto_kem()?;
                Err(missing_atproto_kem_error())
            }
            Err(err) if err.contains("native_archive_context_closed") => {
                Err(MLSError::ContextClosed)
            }
            Err(_) => Ok(()),
        }
    }

    /// Cold-start capability check for Labyrinth encrypted backups.
    ///
    /// Returns `Ok(Some("LabyrinthMissingAtprotoKem: ..."))` when the account's verified DID
    /// document does not publish `#atproto_kem` (so personal mailbox Space reads cannot negotiate
    /// HPKE Export MACs), or `Ok(None)` when backups are supported or cannot be proven unsupported.
    pub fn labyrinth_backup_unavailable_reason(&self) -> Result<Option<String>, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return Ok(None);
        }
        let bare = super::did_url::bare_did(&self.normalized_did);
        let now_secs = self.hooks.now_secs();
        if let Ok(cache) = self.space_auth_cache.space_documents.lock() {
            if let Some((fetched_at, doc)) = cache.get(bare) {
                if now_secs >= *fetched_at && now_secs.saturating_sub(*fetched_at) < 60 {
                    return if petrel_spaces::extract_kem_key(doc).is_ok() {
                        self.clear_missing_atproto_kem()?;
                        Ok(None)
                    } else {
                        self.record_missing_atproto_kem()?;
                        Ok(Some(LABYRINTH_MISSING_ATPROTO_KEM_REASON.to_string()))
                    };
                }
            }
        }
        let now_ms = self.hooks.now_ms();
        let resolved = super::did_resolution::resolve_did_document_strict(
            &self.db,
            self.transport.as_ref(),
            now_ms,
            bare,
        );
        if let Ok(Some(bytes)) = resolved {
            if let Ok(parsed) = crate::labyrinth::decoupled::parse_did_document(bare, &bytes) {
                let arc = Arc::new(parsed);
                if let Ok(mut cache) = self.space_auth_cache.space_documents.lock() {
                    cache.insert(bare.to_owned(), (now_secs, Arc::clone(&arc)));
                }
                return if petrel_spaces::extract_kem_key(&arc).is_ok() {
                    self.clear_missing_atproto_kem()?;
                    Ok(None)
                } else {
                    self.record_missing_atproto_kem()?;
                    Ok(Some(LABYRINTH_MISSING_ATPROTO_KEM_REASON.to_string()))
                };
            }
        }
        let has_marker = self
            .db
            .read_tx(|tx| Ok(tx.get_labyrinth_state(MISSING_ATPROTO_KEM_STATE)?.is_some()))?;
        if has_marker {
            Ok(Some(LABYRINTH_MISSING_ATPROTO_KEM_REASON.to_string()))
        } else {
            Ok(None)
        }
    }

    /// Prepare this device's verified archive, returning `None` when it must be unlocked.
    pub fn prepare_labyrinth_archive(&self) -> Result<Option<LabyrinthBackupStatus>, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return self.labyrinth_status().map(Some);
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.clear_recovery_required_backoff();
        self.native_archive_run(async {
            let (deps, gateway) = self.native_archive_deps_with_gateway()?;
            self.ensure_account_atproto_kem(&gateway, false)?;
            deps.try_enable()
                .await
                .map_err(native_archive_error)?
                .as_ref()
                .map(|session| self.save_native_archive_status(session, false))
                .transpose()
        })
        .inspect(|prepared| {
            // The open just reconciled the directory and caught up with the mailbox: the
            // empty-queue flush that follows preparation need not repeat it.
            if prepared.is_some() {
                self.record_idle_archive_refresh(true);
            }
        })
    }

    /// Destructively clears the account's old Labyrinth backup mailbox and head chain ("Start fresh"),
    /// wipes local backup state, and initializes a new unchained genesis backup at the server's
    /// monotonic `restartEpochNumber`.
    pub fn start_fresh_labyrinth_backup(&self) -> Result<LabyrinthBackupStatus, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let _receipt_guard = self.lock_recovery_receipts()?;
        // An older installation may have issued receipts before this counter existed. Preserve
        // its current generation before any remote mutation or local status invalidation.
        self.db.write_tx(|tx| {
            if let Some(raw) = tx.get_labyrinth_state("status_json")? {
                let status: LabyrinthBackupStatus = serde_json::from_slice(&raw)?;
                let stored = tx
                    .get_labyrinth_state(RECOVERY_GENERATION_HIGH_WATER)?
                    .map(|value| serde_json::from_slice::<u64>(&value))
                    .transpose()?
                    .unwrap_or_default();
                if status.recovery_generation > stored {
                    tx.put_labyrinth_state(
                        RECOVERY_GENERATION_HIGH_WATER,
                        &serde_json::to_vec(&status.recovery_generation)?,
                        self.hooks.now_ms(),
                    )?;
                }
            }
            Ok(())
        })?;
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            self.evict_native_session();
            self.clear_read_watermarks();
            return self.db.write_tx(|tx| {
                let status = LabyrinthBackupStatus {
                    backup_enabled: true,
                    archive_established: true,
                    mailbox_space_uri: super::personal_mailbox_space_uri(&self.normalized_did),
                    has_recovery_code: false,
                    has_passkey_prf: false,
                    recovery_needs_attention: false,
                    recovery_generation: 0,
                    epoch_seq: 0,
                    active_device_ids: vec![self.config.device_id.clone()],
                    recovery_method_stale: false,
                    rotation_exclusions: Vec::new(),
                    pending_directory_epoch: None,
                    directory_publication_stalled: false,
                    directory_publication_retry_count: 0,
                    directory_publication_error: None,
                };
                tx.put_labyrinth_state(
                    "status_json",
                    &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                    self.hooks.now_ms(),
                )?;
                Ok(status)
            });
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        // Under the lock every read-state call also holds, so none can park a session or store
        // a watermark from the old mailbox after these are dropped.
        self.evict_native_session();
        self.clear_read_watermarks();
        let invalidate_local_backup_metadata = || -> crate::orchestrator::Result<()> {
            self.clear_space_auth_cache();
            if let Ok(mut pending) = self.pending_otc_initiator.lock() {
                *pending = None;
            }
            self.delete_pending_otc_initiator_from_db();
            if let Ok(mut digits) = self.pending_otc_offer_digits.lock() {
                *digits = None;
            }
            self.db
                .write_tx(|tx| {
                    let now_ms = self.hooks.now_ms();
                    let mut backup_enabled = true;
                    if let Some(raw) = tx.get_labyrinth_state("status_json")? {
                        if let Ok(prev) = serde_json::from_slice::<LabyrinthBackupStatus>(&raw) {
                            backup_enabled = prev.backup_enabled;
                        }
                    }
                    let invalidated = LabyrinthBackupStatus {
                        backup_enabled,
                        archive_established: false,
                        mailbox_space_uri: super::personal_mailbox_space_uri(&self.normalized_did),
                        epoch_seq: 0,
                        active_device_ids: Vec::new(),
                        has_recovery_code: false,
                        has_passkey_prf: false,
                        recovery_needs_attention: false,
                        recovery_method_stale: false,
                        recovery_generation: 0,
                        pending_directory_epoch: None,
                        directory_publication_retry_count: 0,
                        directory_publication_error: None,
                        directory_publication_stalled: false,
                        rotation_exclusions: Vec::new(),
                    };
                    for key in [
                        "pending_otc_offer",
                        "pending_otc_digits",
                        IDLE_ARCHIVE_REFRESH_STATE,
                        IDLE_ARCHIVE_REFRESH_BACKOFF_STATE,
                        RECOVERY_REQUIRED_BACKOFF_STATE,
                    ] {
                        tx.conn()
                            .execute("DELETE FROM labyrinth_state WHERE state_key = ?1", [key])
                            .map_err(|e| {
                                MLSError::Internal(format!("clear {key} on start fresh: {e}"))
                            })?;
                    }
                    tx.put_labyrinth_state(
                        "status_json",
                        &serde_json::to_vec(&invalidated)
                            .map_err(|e| MLSError::Internal(e.to_string()))?,
                        now_ms,
                    )?;
                    super::partridge_leaf_ext::clear_own_partridge_leaf_ext_for_start_fresh_tx(
                        tx,
                        &self.normalized_did,
                    )?;
                    Ok(())
                })
                .map_err(crate::orchestrator::OrchestratorError::Mls)?;
            self.notify(PlatformChangeEvent::LabyrinthStatusChanged { epoch_seq: 0 });
            Ok(())
        };
        let session = self.native_archive_run(async {
            let (deps, gateway) = self.native_archive_deps_with_gateway()?;
            self.ensure_account_atproto_kem(&gateway, false)?;
            deps.start_fresh_with_hook(invalidate_local_backup_metadata)
                .await
                .map_err(native_archive_error)
        })?;
        let (status, activation_refresh_due) = self.db.write_tx(|tx| {
            let now_ms = self.hooks.now_ms();
            let mut status = LabyrinthBackupStatus {
                backup_enabled: true,
                archive_established: true,
                mailbox_space_uri: super::personal_mailbox_space_uri(&self.normalized_did),
                epoch_seq: session.latest_epoch(),
                active_device_ids: vec![self.config.device_id.clone()],
                has_recovery_code: false,
                has_passkey_prf: false,
                recovery_needs_attention: false,
                recovery_method_stale: false,
                recovery_generation: 0,
                pending_directory_epoch: session.pending_directory_epoch(),
                directory_publication_retry_count: u64::from(session.directory_publish_attempted()),
                directory_publication_error: session.directory_publish_error().map(str::to_owned),
                directory_publication_stalled: session.pending_directory_epoch().is_some()
                    && session.directory_publish_error().is_some(),
                rotation_exclusions: Vec::new(),
            };
            // Preserve the account's backup_enabled flag if explicitly set off.
            if let Some(raw) = tx.get_labyrinth_state("status_json")? {
                if let Ok(prev) = serde_json::from_slice::<LabyrinthBackupStatus>(&raw) {
                    status.backup_enabled = prev.backup_enabled;
                }
            }
            // A pending_approval device whose restarted genesis published cleanly was just
            // promoted to `active` by mls-ds; trigger an immediate device-status refresh.
            let activation_refresh_due = status.pending_directory_epoch.is_none();
            if activation_refresh_due {
                tx.put_labyrinth_state(PENDING_DEVICE_ACTIVATION_REFRESH_STATE, b"1", now_ms)?;
            }
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms,
            )?;
            if let Ok(own_pub) = session.latest_public() {
                let anchor_key = chat_wire::partridge_epoch_anchor_key(&self.normalized_did);
                tx.put_account_meta(
                    &anchor_key,
                    &chat_wire::encode_partridge_epoch_anchor(own_pub.seq, &own_pub.head),
                    now_ms,
                )?;
                let ext = super::partridge_leaf_ext::PartridgeEpochFloorExt {
                    genesis_id: super::partridge_leaf_ext::derive_partridge_genesis_id(
                        &own_pub.head,
                    ),
                    epoch_floor: own_pub.seq,
                    epoch_pk_hash: super::partridge_leaf_ext::derive_partridge_epoch_pk_hash(
                        &own_pub.keys.enc.to_bytes(),
                    ),
                };
                let _ = super::partridge_leaf_ext::persist_own_partridge_epoch_floor_ext_tx(
                    tx,
                    &self.normalized_did,
                    &ext,
                    now_ms,
                );
                let _ = super::partridge_leaf_ext::mark_active_conversations_for_leaf_refresh_tx(
                    tx,
                    ext.epoch_floor,
                    now_ms,
                );
            }
            for key in [MISSING_ATPROTO_KEM_STATE, RECOVERY_REQUIRED_BACKOFF_STATE] {
                let _ = tx
                    .conn()
                    .execute("DELETE FROM labyrinth_state WHERE state_key = ?1", [key]);
            }
            Ok((status, activation_refresh_due))
        })?;
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
            epoch_seq: status.epoch_seq,
        });
        self.finish_pending_approval_after_archive_promotion(activation_refresh_due);
        Ok(status)
    }

    /// Discover conversations from the archive, including left conversations. A partial
    /// directory listing carries the unavailable sequencers in `incomplete_sequencer_dids`.
    pub fn list_archived_threads(&self) -> Result<ArchivedThreadList, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return Ok(ArchivedThreadList {
                threads: Vec::new(),
                incomplete_sequencer_dids: Vec::new(),
            });
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let list = self.native_archive_run(async {
            let (mut session, gateway, checkout_gen) = self
                .checkout_existing_native_session()
                .await?
                .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
            let list = session.list_threads().await;
            self.park_native_session(session, gateway, checkout_gen, list.is_ok());
            list.map_err(native_archive_error)
        })?;
        Ok(ArchivedThreadList {
            threads: list
                .threads
                .into_iter()
                .map(|entry| ArchivedThreadSummary {
                    conversation_id: entry.thread_id,
                    sender_history: entry.sender_history,
                    owner_archive: entry.owner_archive,
                })
                .collect(),
            incomplete_sequencer_dids: list.incomplete,
        })
    }

    pub fn labyrinth_recovery_presence(&self) -> Result<LabyrinthRecoveryPresence, MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let deps = self.native_archive_deps()?;
        let presence = if !self.hooks.permits_parallel_reads() {
            // Keep replay and host-language test callbacks on their original thread.
            self.native_archive_run(deps.recovery_presence())
                .map_err(native_archive_error)?
        } else {
            // Native HTTP callbacks block their polling thread. Use at most two
            // scoped workers and keep the mailbox read on the caller. Join both
            // before releasing the archive lock, including on errors.
            let local_state = deps.recovery_local_state().map_err(native_archive_error)?;
            std::thread::scope(|scope| {
                let pds = std::thread::Builder::new()
                    .spawn_scoped(scope, || self.native_archive_run(deps.recovery_pds_head()));
                let ds = std::thread::Builder::new()
                    .spawn_scoped(scope, || self.native_archive_run(deps.recovery_ds_head()));
                let mailbox = self.native_archive_run(deps.recovery_mailbox_epoch());
                // Run on this thread if the OS couldn't allocate a worker. A
                // failed read is never retried or interpreted as absence.
                let pds = match pds {
                    Ok(worker) => worker.join(),
                    Err(_) => Ok(self.native_archive_run(deps.recovery_pds_head())),
                };
                let ds = match ds {
                    Ok(worker) => worker.join(),
                    Err(_) => Ok(self.native_archive_run(deps.recovery_ds_head())),
                };
                let worker_error = |_| MLSError::Internal("archive presence worker failed".into());
                Ok::<_, MLSError>(crate::labyrinth::session::RecoveryPresence {
                    local_state,
                    mailbox_epoch: mailbox.map_err(native_archive_error)?,
                    pds_head: pds.map_err(worker_error)?.map_err(native_archive_error)?,
                    ds_head: ds.map_err(worker_error)?.map_err(native_archive_error)?,
                })
            })?
        };
        Ok(LabyrinthRecoveryPresence {
            local_state: presence.local_state,
            mailbox_epoch: presence.mailbox_epoch,
            pds_head: presence.pds_head,
            ds_head: presence.ds_head,
            requires_recovery: presence.requires_recovery(),
        })
    }

    pub fn list_recovery_methods(&self) -> Result<Vec<LabyrinthRecoveryMethodInfo>, MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let (session, gateway, checkout_gen) = self
                .checkout_existing_native_session()
                .await?
                .ok_or_else(|| {
                MLSError::InvalidState(
                    "Labyrinth must be restored before listing recovery methods".into(),
                )
            })?;
            let now_ms = self.hooks.now_ms().max(0) as u64;
            let methods = session.list_recovery_methods().await;
            self.park_native_session(session, gateway, checkout_gen, methods.is_ok());
            methods.map_err(native_archive_error).map(|methods| {
                methods
                    .into_iter()
                    .map(|method| LabyrinthRecoveryMethodInfo {
                        vdevice_id: method.vdevice_id.to_vec(),
                        mechanism: method.mechanism.as_str().to_owned(),
                        device_key: method.device_key.0.to_vec(),
                        created_at_ms: method.created_at_ms,
                        last_used_at_ms: method.last_used_at_ms,
                        stale_at_ms: method.stale_at_ms,
                        stale_now: method.stale_at(now_ms),
                        revoked: method.revoked,
                    })
                    .collect()
            })
        })
    }

    /// Remove a verified recovery method by its 16-byte `vdevice_id`: deletes any erasable
    /// share on the proven home service, signs virtual-device revocation + rotates mailbox
    /// epoch `E -> E+1` excluding it, and deletes its stored `virtualDevice` bundle.
    pub fn remove_recovery_method(
        &self,
        vdevice_id: Vec<u8>,
    ) -> Result<LabyrinthRevocationOutcome, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let vdevice_id_arr: [u8; 16] = vdevice_id
            .as_slice()
            .try_into()
            .map_err(|_| MLSError::invalid_input("vdevice_id must be 16 bytes"))?;
        let vdevice_id_hex = hex::encode(vdevice_id_arr);
        self.ensure_recovery_share_home_service_pin()?;
        let _receipt_guard = self.lock_recovery_receipts()?;
        let mut fallback_status = self.labyrinth_status()?;
        // A remote rekey may return a one-shot replacement code even if the later local
        // status write fails. Reserve a distinct receipt number before issuing the mutation.
        let rotation_generation = self.db.write_tx(|tx| {
            self.reserve_recovery_generation(tx, fallback_status.recovery_generation)
        })?;
        let now_ms = self.hooks.now_ms();
        let (
            rotated_remote,
            remaining_has_code,
            remaining_has_passkey,
            (
                latest_epoch,
                recovery_method_stale,
                pending_directory_epoch,
                directory_publish_attempted,
                directory_publish_error,
            ),
        ) = {
            let _guard = self
                .outbox_flush_lock
                .lock()
                .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
            self.native_archive_run(async {
                let mut session = self
                    .native_archive_deps()?
                    .open()
                    .await
                    .map_err(native_archive_error)?
                    .ok_or_else(|| {
                        MLSError::InvalidState(
                            "Labyrinth must be restored before removing a recovery method".into(),
                        )
                    })?;
                let report = session
                    .remove_recovery_method(vdevice_id_arr)
                    .await
                    .map_err(native_archive_error)?;
                let remaining = session.list_recovery_methods().await.ok();
                let remaining_has_code = remaining.as_ref().map(|methods| {
                    methods.iter().any(|m| {
                        !m.revoked && m.mechanism == labyrinth::virtual_device::Mechanism::Code
                    })
                });
                let remaining_has_passkey = remaining.as_ref().map(|methods| {
                    methods.iter().any(|m| {
                        !m.revoked && m.mechanism == labyrinth::virtual_device::Mechanism::Passkey
                    })
                });
                let exclusions = report
                    .exclusions
                    .into_iter()
                    .map(|excluded| LabyrinthRotationExclusion {
                        device_key_hex: excluded.device_key.map(hex::encode),
                        reason: excluded.reason,
                        recovery_method: excluded
                            .recovery_method
                            .map(|method| method.as_str().to_owned()),
                    })
                    .collect::<Vec<_>>();
                let rekeyed_passkeys = report
                    .rekeyed_passkeys
                    .into_iter()
                    .map(|id| id.to_vec())
                    .collect::<Vec<_>>();
                let summary = (
                    session.latest_epoch(),
                    session.recovery_method_stale(),
                    session.pending_directory_epoch(),
                    session.directory_publish_attempted(),
                    session.directory_publish_error().map(str::to_owned),
                );
                Ok::<_, MLSError>((
                    NativeRotationResult {
                        new_epoch: report.new_epoch,
                        exclusions,
                        rekeyed_recovery_code: report.rekeyed_recovery_code,
                        rekeyed_passkeys,
                    },
                    remaining_has_code,
                    remaining_has_passkey,
                    summary,
                ))
            })?
        };

        let rekeyed_any = rotated_remote.rekeyed_recovery_code.is_some()
            || !rotated_remote.rekeyed_passkeys.is_empty();
        let persisted = self.db.write_tx(|tx| {
            let raw = tx.get_labyrinth_state("status_json")?.ok_or_else(|| {
                MLSError::InvalidState("Labyrinth status not initialized".to_string())
            })?;
            let mut st: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            let had_pending_publication = st.pending_directory_epoch.is_some();
            st.archive_established = true;
            st.epoch_seq = latest_epoch.max(rotated_remote.new_epoch);
            st.rotation_exclusions = rotated_remote.exclusions.clone();
            st.recovery_method_stale = recovery_method_stale;
            st.pending_directory_epoch = pending_directory_epoch;
            if directory_publish_attempted {
                st.directory_publication_retry_count =
                    st.directory_publication_retry_count.saturating_add(1);
            }
            st.directory_publication_error = directory_publish_error.clone();
            st.directory_publication_stalled =
                st.pending_directory_epoch.is_some() && st.directory_publication_error.is_some();
            if let Some(has_code) = remaining_has_code {
                st.has_recovery_code = has_code || rotated_remote.rekeyed_recovery_code.is_some();
            } else if rotated_remote.rekeyed_recovery_code.is_some() {
                st.has_recovery_code = true;
            }
            if let Some(has_passkey) = remaining_has_passkey {
                st.has_passkey_prf = has_passkey;
            } else if !rotated_remote.rekeyed_passkeys.is_empty() {
                st.has_passkey_prf = false;
            }
            if rekeyed_any {
                st.recovery_generation = rotation_generation;
                st.recovery_needs_attention = true;
            }
            let completed_held_publication =
                had_pending_publication && st.pending_directory_epoch.is_none();
            if completed_held_publication {
                tx.put_labyrinth_state(PENDING_DEVICE_ACTIVATION_REFRESH_STATE, b"1", now_ms)?;
            }
            tx.upsert_mutation_journal(&MutationJournalRow {
                journal_id: format!("remove-recovery-method-{vdevice_id_hex}-{}", st.epoch_seq),
                op_type: "recovery_method_removal".to_string(),
                epoch_seq: st.epoch_seq,
                state_json: serde_json::json!({ "removedVdeviceIdHex": vdevice_id_hex })
                    .to_string(),
                status: "completed".to_string(),
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            })?;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms,
            )?;
            let activation_refresh_due = st.pending_directory_epoch.is_none()
                && tx
                    .get_labyrinth_state(PENDING_DEVICE_ACTIVATION_REFRESH_STATE)?
                    .is_some();
            Ok((st, activation_refresh_due))
        });

        let (status, activation_refresh_due) = match persisted {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(%error, "recovery method removal committed but status refresh failed");
                fallback_status.epoch_seq = latest_epoch.max(rotated_remote.new_epoch);
                fallback_status.rotation_exclusions = rotated_remote.exclusions.clone();
                if let Some(has_code) = remaining_has_code {
                    fallback_status.has_recovery_code =
                        has_code || rotated_remote.rekeyed_recovery_code.is_some();
                } else {
                    fallback_status.has_recovery_code |=
                        rotated_remote.rekeyed_recovery_code.is_some();
                }
                if let Some(has_passkey) = remaining_has_passkey {
                    fallback_status.has_passkey_prf = has_passkey;
                } else if !rotated_remote.rekeyed_passkeys.is_empty() {
                    fallback_status.has_passkey_prf = false;
                }
                if rekeyed_any {
                    fallback_status.recovery_generation = rotation_generation;
                    fallback_status.recovery_needs_attention = true;
                }
                (fallback_status, false)
            }
        };
        drop(_receipt_guard);
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
            epoch_seq: status.epoch_seq,
        });
        self.finish_pending_approval_after_archive_promotion(activation_refresh_due);
        Ok(LabyrinthRevocationOutcome {
            status,
            rekeyed_recovery_code: rotated_remote.rekeyed_recovery_code,
            rekeyed_passkey_ids: rotated_remote.rekeyed_passkeys,
        })
    }

    /// Serialize recovery credential changes across handles and processes for this account.
    /// An OS-held advisory lock is released on crash, even if a remote rotation is in flight.
    fn lock_recovery_receipts(&self) -> Result<std::fs::File, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.db_path.with_extension("recovery.lock"))
            .map_err(|e| MLSError::Internal(format!("open recovery receipt lock: {e}")))?;
        // Mobile std file locking may report Unsupported. The kernel holds this advisory
        // lock for the open file description and releases it on close or process exit.
        #[cfg(unix)]
        let acquired =
            rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(
                |error| {
                    if error == rustix::io::Errno::WOULDBLOCK {
                        std::fs::TryLockError::WouldBlock
                    } else {
                        std::fs::TryLockError::Error(std::io::Error::from(error))
                    }
                },
            );
        #[cfg(not(unix))]
        let acquired = file.try_lock();
        match acquired {
            Ok(()) => Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                Err(MLSError::InvalidState("RecoveryOperationInProgress".into()))
            }
            Err(std::fs::TryLockError::Error(e)) => {
                Err(MLSError::Internal(format!("lock recovery receipts: {e}")))
            }
        }
    }

    fn reserve_recovery_generation(
        &self,
        tx: &crate::storage::driver_native::SqlTx<'_>,
        current: u64,
    ) -> Result<u64, MLSError> {
        let high_water = tx
            .get_labyrinth_state(RECOVERY_GENERATION_HIGH_WATER)?
            .map(|value| serde_json::from_slice::<u64>(&value))
            .transpose()?
            .unwrap_or_default();
        let generation = match high_water.max(current) {
            0 => ((self.hooks.uuid_v4().as_u128() as u64) >> 1).max(1),
            old => old
                .checked_add(1)
                .ok_or_else(|| MLSError::InvalidState("RecoveryGenerationExhausted".into()))?,
        };
        tx.put_labyrinth_state(
            RECOVERY_GENERATION_HIGH_WATER,
            &serde_json::to_vec(&generation)?,
            self.hooks.now_ms(),
        )?;
        Ok(generation)
    }

    /// Commit the receipt transition before the first irreversible mutation. Seed each fresh
    /// database independently so a receipt surviving a local reset cannot match a new code.
    fn begin_recovery_generation(&self) -> Result<(bool, u64), MLSError> {
        self.db.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus = serde_json::from_slice(&raw)?;
            let previous_attention = status.recovery_needs_attention;
            status.recovery_generation =
                self.reserve_recovery_generation(tx, status.recovery_generation)?;
            status.recovery_needs_attention = true;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status)?,
                self.hooks.now_ms(),
            )?;
            Ok((previous_attention, status.recovery_generation))
        })
    }

    /// Removals that were published but whose backup key change is not known to be done, as
    /// device ID to chat public key.
    pub(crate) fn unfinished_device_removals(&self) -> Result<std::collections::BTreeMap<String, String>, MLSError> {
        self.db
            .read_tx(|tx| tx.get_account_meta(UNFINISHED_DEVICE_REMOVALS))?
            .map(|raw| serde_json::from_str(&raw).map_err(MLSError::from))
            .transpose()
            .map(Option::unwrap_or_default)
    }

    fn update_unfinished_device_removals(
        &self,
        edit: impl FnOnce(&mut std::collections::BTreeMap<String, String>),
    ) -> Result<(), MLSError> {
        self.db.write_tx(|tx| {
            let mut removals: std::collections::BTreeMap<String, String> = tx
                .get_account_meta(UNFINISHED_DEVICE_REMOVALS)?
                .map(|raw| serde_json::from_str(&raw))
                .transpose()?
                .unwrap_or_default();
            edit(&mut removals);
            if removals.is_empty() {
                tx.delete_account_meta(UNFINISHED_DEVICE_REMOVALS)
            } else {
                tx.put_account_meta(
                    UNFINISHED_DEVICE_REMOVALS,
                    &serde_json::to_string(&removals)?,
                    self.hooks.now_ms(),
                )
            }
        })
    }

    /// Finish a device removal whose backup key change was interrupted, or never started after
    /// the removal was published. The caller holds the recovery receipt lock. The replacement code is not shown here, so the reminder to create
    /// one stays set; it is written before the key change so that no crash can lose it.
    async fn finish_pending_removals(
        &self,
        session: &mut crate::labyrinth::LabyrinthSession,
    ) -> Result<(), MLSError> {
        let unfinished = self.unfinished_device_removals()?;
        if unfinished.is_empty() && !session.has_pending_removals() {
            return Ok(());
        }
        let (prior_needs_attention, _) = self.begin_recovery_generation()?;
        let mut reports: Vec<_> = session
            .finish_pending_removals()
            .await
            .map_err(native_archive_error)?
            .into_iter()
            .collect();
        for key in unfinished.values() {
            let key = hex::decode(key)
                .ok()
                .and_then(|key| <[u8; 32]>::try_from(key).ok())
                .ok_or_else(|| MLSError::Internal("unfinished device removal key".into()))?;
            // Returns nothing for a device that is already out.
            reports.extend(
                session
                    .revoke_chat_device(key)
                    .await
                    .map_err(native_archive_error)?,
            );
        }
        let code_replaced = reports
            .iter()
            .any(|report| report.rekeyed_recovery_code.is_some());
        self.save_native_archive_status(session, code_replaced)?;
        self.update_unfinished_device_removals(|removals| {
            removals.retain(|device, _| !unfinished.contains_key(device));
        })?;
        let exclusions: Vec<_> = reports
            .into_iter()
            .flat_map(|report| report.exclusions)
            .map(|excluded| LabyrinthRotationExclusion {
                device_key_hex: excluded.device_key.map(hex::encode),
                reason: excluded.reason,
                recovery_method: excluded.recovery_method.map(|m| m.as_str().to_owned()),
            })
            .collect();
        let epoch_seq = self.db.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus = serde_json::from_slice(&raw)?;
            status.recovery_needs_attention = prior_needs_attention || code_replaced;
            if !exclusions.is_empty() {
                status.rotation_exclusions = exclusions;
            }
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status)?,
                self.hooks.now_ms(),
            )?;
            Ok(status.epoch_seq)
        })?;
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged { epoch_seq });
        Ok(())
    }

    /// Retained for callers using pre-generation receipts. A versioned receipt must be
    /// acknowledged using its expected generation.
    pub fn acknowledge_recovery_attention(&self) -> Result<LabyrinthBackupStatus, MLSError> {
        self.acknowledge_recovery_receipt(0)
    }

    pub fn acknowledge_recovery_generation(
        &self,
        expected_generation: u64,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        if expected_generation == 0 {
            return Err(MLSError::invalid_input(
                "recovery receipt generation must be nonzero",
            ));
        }
        self.acknowledge_recovery_receipt(expected_generation)
    }

    fn acknowledge_recovery_receipt(
        &self,
        expected: u64,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        let _guard = self.lock_recovery_receipts()?;
        let status = self.db.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus = serde_json::from_slice(&raw)?;
            if status.recovery_generation != expected {
                return Err(MLSError::InvalidState("StaleRecoveryReceipt".into()));
            }
            status.recovery_needs_attention = false;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status)?,
                self.hooks.now_ms(),
            )?;
            Ok(status)
        })?;
        drop(_guard);
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
            epoch_seq: status.epoch_seq,
        });
        Ok(status)
    }

    pub(super) fn persist_native_passkey_recovery(
        &self,
        credential_id: &[u8],
        prf_output: &[u8],
        rp_id: Option<&str>,
    ) -> Result<(), MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return self.offline_register_passkey_recovery(credential_id, prf_output);
        }
        let _receipt_guard = self.lock_recovery_receipts()?;
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.ensure_recovery_share_home_service_pin()?;
        self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            self.finish_pending_removals(&mut session).await?;
            session
                .create_passkey_recovery_with_rp_id(prf_output, credential_id, rp_id)
                .await
                .map_err(native_archive_error)?;
            self.db.write_tx(|tx| {
                let raw = tx
                    .get_labyrinth_state("status_json")?
                    .ok_or_else(|| MLSError::InvalidState("archive status missing".into()))?;
                let mut status: LabyrinthBackupStatus =
                    serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
                status.archive_established = true;
                status.epoch_seq = session.latest_epoch();
                status.pending_directory_epoch = session.pending_directory_epoch();
                if session.directory_publish_attempted() {
                    status.directory_publication_retry_count =
                        status.directory_publication_retry_count.saturating_add(1);
                }
                status.directory_publication_error =
                    session.directory_publish_error().map(str::to_owned);
                status.directory_publication_stalled = status.pending_directory_epoch.is_some()
                    && status.directory_publication_error.is_some();
                tx.put_labyrinth_state(
                    "status_json",
                    &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                    self.hooks.now_ms(),
                )?;
                Ok(())
            })
        })
    }

    pub(super) fn list_native_passkey_bundles_for_rp_id(
        &self,
        rp_id: &str,
    ) -> Result<Vec<PasskeyBundleView>, MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return Ok(Vec::new());
        }
        self.native_archive_run(async {
            let bundles = self
                .native_archive_deps()?
                .list_passkey_bundles_for_rp_id(rp_id)
                .await
                .map_err(native_archive_error)?;
            Ok(bundles
                .into_iter()
                .map(|b| PasskeyBundleView {
                    vdevice_id: b.vdevice_id.to_vec(),
                    credential_id: b.credential_id,
                    rp_id: b.rp_id,
                    created_at: b.created_at,
                    last_used_at: b.last_used_at,
                })
                .collect())
        })
    }

    pub fn setup_recovery_code(&self) -> Result<String, MLSError> {
        Ok(self.setup_recovery_code_with_receipt()?.code)
    }

    pub fn setup_recovery_code_with_receipt(&self) -> Result<GeneratedRecoveryCode, MLSError> {
        let _receipt_guard = self.lock_recovery_receipts()?;
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            let (_, recovery_generation) = self.begin_recovery_generation()?;
            let code = self.offline_setup_recovery_code()?;
            return Ok(GeneratedRecoveryCode {
                code,
                recovery_generation,
            });
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.ensure_recovery_share_home_service_pin()?;
        self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            // Set the durable reminder before a code can be minted. A later
            // status-write failure must not make the only displayable code
            // disappear into an error return.
            let (_, recovery_generation) = self.begin_recovery_generation()?;
            let code = session
                .create_recovery_code()
                .await
                .map_err(native_archive_error)?;
            if let Err(error) = self.save_native_archive_status(&session, true) {
                tracing::warn!(%error, "recovery code created but archive status refresh failed");
            }
            Ok(GeneratedRecoveryCode {
                code,
                recovery_generation,
            })
        })
    }

    fn finish_pending_approval_after_archive_promotion(&self, refresh_due: bool) {
        if !refresh_due {
            return;
        }
        let pending = match self.is_device_pending_approval() {
            Ok(pending) => pending,
            Err(error) => {
                tracing::warn!(%error, "could not read pending device activation state");
                return;
            }
        };
        if pending {
            let scopes = super::REQUIRED_LABYRINTH_OAUTH_SCOPES
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect::<Vec<_>>();
            if let Err(error) = self.enroll_device(&scopes) {
                tracing::warn!(
                    %error,
                    "directory publication completed but device activation refresh failed"
                );
                return;
            }
        }
        if let Err(error) = self.db.write_tx(|tx| {
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    [PENDING_DEVICE_ACTIVATION_REFRESH_STATE],
                )
                .map_err(|e| {
                    MLSError::Internal(format!("clear pending device activation refresh: {e}"))
                })?;
            Ok(())
        }) {
            tracing::warn!(%error, "could not clear completed device activation refresh");
        }
    }

    /// Sign and persist a canonical `blue.catbird.chat.defs#recoveryChainProof` (`P0 S2b`)
    /// from an active/restored chained Partridge session (`epoch >= 1`) so outgoing
    /// `requestLeafRecovery` (`recoveryKind = "add"`) mutations automatically attach it.
    async fn persist_recovery_chain_proof_from_session(
        &self,
        session: &crate::labyrinth::LabyrinthSession,
    ) {
        if session.latest_epoch() == 0 {
            return;
        }
        match session.sign_latest_recovery_chain_proof().await {
            Ok((epoch_number, epoch_head, promotion_sig)) if epoch_number >= 1 => {
                let proof = chat_wire::build_recovery_chain_proof(
                    epoch_number,
                    &epoch_head,
                    &promotion_sig,
                    None,
                );
                if let Ok(json) = serde_json::to_string(&proof) {
                    let now_ms = self.hooks.now_ms();
                    let _ = self.db.write_tx(|tx| {
                        tx.put_account_meta(chat_wire::OWN_ADMISSION_PROOF_META_KEY, &json, now_ms)
                    });
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::debug!(error = %err, "S2b: skipped recoveryChainProof minting");
            }
        }
    }

    pub fn restore_with_recovery_code(
        &self,
        code: &str,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return self.offline_restore_with_recovery_code(code);
        }
        // A recovery code enrolls storage keys, not an unverified chat device.
        // Register this new device normally before the library attests its binding.
        if self
            .db
            .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))?
            .is_none()
        {
            self.enroll_device(
                &super::REQUIRED_LABYRINTH_OAUTH_SCOPES
                    .iter()
                    .map(|scope| (*scope).to_owned())
                    .collect::<Vec<_>>(),
            )?;
        }
        let requires_share = self.native_archive_run(async {
            self.native_archive_deps()?
                .recovery_code_requires_share(code)
                .await
                .map_err(native_archive_error)
        })?;
        if requires_share {
            self.ensure_recovery_share_home_service_pin()?;
        }
        let status = {
            let _guard = self
                .outbox_flush_lock
                .lock()
                .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
            self.native_archive_run(async {
                let session = self
                    .native_archive_deps()?
                    .restore_with_recovery_code(code)
                    .await
                    .map_err(native_archive_error)?;
                self.persist_recovery_chain_proof_from_session(&session)
                    .await;
                if session.pending_directory_epoch().is_none()
                    && self.is_device_pending_approval()?
                {
                    self.db.write_tx(|tx| {
                        tx.put_labyrinth_state(
                            PENDING_DEVICE_ACTIVATION_REFRESH_STATE,
                            b"1",
                            self.hooks.now_ms(),
                        )
                    })?;
                }
                self.save_native_archive_status(&session, true)
            })?
        };
        Ok(status)
    }

    fn pin_native_conversation_coordinates(
        &self,
        conversation_id: &str,
        sequencer_did: &str,
        generation: u64,
        explicit_space: Option<&str>,
        group_id: &[u8],
    ) -> Result<(), MLSError> {
        if !sequencer_did.starts_with("did:") || sequencer_did.contains('#') {
            return Err(MLSError::Cryptography(
                "archive receipt has an invalid sequencer DID".into(),
            ));
        }
        let space_ref = match explicit_space {
            Some(space) => labyrinth::store::space::SpaceRef::parse(space)
                .map_err(|e| MLSError::Cryptography(e.to_string()))?,
            None => labyrinth::store::space::SpaceRef::conversation(
                sequencer_did,
                &format!("{conversation_id}-{generation}"),
            ),
        };
        let is_owner_authority = self
            .space_auth_cache
            .get_owner_space(&space_ref.to_string())
            .is_some()
            || explicit_space.is_some();
        if !is_owner_authority && space_ref.space_did != sequencer_did {
            return Err(MLSError::Cryptography(
                "conversation Space authority differs from pinned sequencer".into(),
            ));
        }
        let space = space_ref.to_string();
        let group_id = hex::encode(group_id);
        let key = format!(
            "native.placements:{}",
            crate::labyrinth::space::thread_placement_key(&self.normalized_did)
        );
        // Fast read-only short-circuit when the exact Space + group_id pin is already stored,
        // avoiding an empty `BEGIN IMMEDIATE` write transaction on every `flush_labyrinth_queue`.
        let already_pinned = self.db.read_tx(|tx| {
            let Some(raw) = tx.get_labyrinth_state(&key)? else {
                return Ok(false);
            };
            let Ok(placements) = serde_json::from_slice::<
                std::collections::BTreeMap<String, crate::labyrinth::space::ThreadPlacement>,
            >(&raw) else {
                return Ok(false);
            };
            let Some(existing) = placements.get(conversation_id) else {
                return Ok(false);
            };
            if existing.validate().is_err() {
                return Ok(false);
            }
            let Some(existing_space) = existing.space.as_deref() else {
                return Ok(false);
            };
            let Ok(existing_ref) = labyrinth::store::space::SpaceRef::parse(existing_space) else {
                return Ok(false);
            };
            let existing_seq = existing
                .sequencer_did
                .as_deref()
                .unwrap_or(existing_ref.space_did.as_str());
            if existing_seq != sequencer_did && !is_owner_authority {
                return Ok(false);
            }
            if existing.generation > generation {
                return Ok(true);
            }
            Ok(existing.generation == generation
                && (existing_space == space || existing.sequencer_did.as_deref() == Some(sequencer_did))
                && existing.group_id.as_deref() == Some(group_id.as_str()))
        })?;
        if already_pinned {
            return Ok(());
        }
        self.db.write_tx(|tx| {
            let mut placements: std::collections::BTreeMap<
                String,
                crate::labyrinth::space::ThreadPlacement,
            > = tx
                .get_labyrinth_state(&key)?
                .map(|raw| serde_json::from_slice(&raw))
                .transpose()
                .map_err(|e| MLSError::Cryptography(format!("invalid archive Space pins: {e}")))?
                .unwrap_or_default();
            if let Some(existing) = placements.get(conversation_id) {
                existing
                    .validate()
                    .map_err(|e| MLSError::Cryptography(e.to_string()))?;
                let existing_space = existing
                    .space
                    .as_deref()
                    .ok_or_else(|| MLSError::Cryptography("archive Space pin is empty".into()))?;
                let existing_ref = labyrinth::store::space::SpaceRef::parse(existing_space)
                    .map_err(|e| MLSError::Cryptography(e.to_string()))?;
                let existing_is_owner = self
                    .space_auth_cache
                    .get_owner_space(existing_space)
                    .is_some()
                    || existing.sequencer_did.as_deref().is_some_and(|s| s != existing_ref.space_did);
                let existing_seq = existing
                    .sequencer_did
                    .as_deref()
                    .unwrap_or(existing_ref.space_did.as_str());
                if existing_seq != sequencer_did && !existing_is_owner {
                    return Err(MLSError::Cryptography(
                        "archive receipt cannot replace the pinned sequencer".into(),
                    ));
                }
                if existing.generation > generation {
                    return Ok(());
                }
                if existing.generation == generation {
                    if existing_space != space && !(existing_is_owner && explicit_space.is_none()) {
                        return Err(MLSError::Cryptography(
                            "archive receipt conflicts with the pinned Space".into(),
                        ));
                    }
                    // A pin made before groups were pinned gains its group here.
                    match existing.group_id.as_deref() {
                        Some(pinned) if pinned == group_id => {
                            if existing.sequencer_did.is_some() {
                                return Ok(());
                            }
                        }
                        Some(_) => {
                            return Err(MLSError::Cryptography(
                                "archive receipt conflicts with the pinned MLS group".into(),
                            ))
                        }
                        None => {}
                    }
                }
            }
            let effective_space = placements
                .get(conversation_id)
                .and_then(|e| {
                    let existing_space = e.space.as_deref()?;
                    let is_existing_owner = self
                        .space_auth_cache
                        .get_owner_space(existing_space)
                        .is_some()
                        || e.sequencer_did.is_some();
                    (explicit_space.is_none() && is_existing_owner)
                        .then(|| existing_space.to_owned())
                })
                .unwrap_or(space);
            placements.insert(
                conversation_id.to_owned(),
                crate::labyrinth::space::ThreadPlacement {
                    space: Some(effective_space),
                    generation,
                    group_id: Some(group_id),
                    sequencer_did: Some(sequencer_did.to_owned()),
                },
            );
            tx.put_labyrinth_state(
                &key,
                &serde_json::to_vec(&placements).map_err(|e| MLSError::Internal(e.to_string()))?,
                self.hooks.now_ms(),
            )
        })
    }

    fn pin_native_conversation(&self, conversation_id: &str) -> Result<(), MLSError> {
        let conversation = self.db.read_tx(|tx| tx.get_conversation(conversation_id))?;
        let Some(conversation) = conversation else {
            return Ok(());
        };
        self.pin_native_conversation_coordinates(
            conversation_id,
            &conversation.sequencer_did,
            u64::try_from(conversation.generation).map_err(|_| {
                MLSError::Cryptography("archive conversation generation is negative".into())
            })?,
            conversation.space_uri.as_deref(),
            &conversation.group_id,
        )
    }

    fn pin_native_conversation_from_owner_history(
        &self,
        conversation_id: &str,
        history: &[labyrinth::client::LoadedMessage],
    ) -> Result<(), MLSError> {
        let newest = crate::labyrinth::owner_history_pin(conversation_id, history)?;
        self.pin_native_conversation_coordinates(
            conversation_id,
            &newest.signed.payload.sequencer_did,
            newest.generation,
            None,
            &newest.signed.payload.group_id,
        )
    }

    async fn native_backup_owner_items(
        &self,
        session: &mut crate::labyrinth::LabyrinthSession,
        conversation_id: &str,
        items: &[NativeArchiveEvidence],
    ) -> Result<u32, MLSError> {
        // P11 drops the kicked member's OwnerBatch fallback on every path (flush denial and kick rescue).
        if crate::planted::is_planted_bug_active(
            crate::planted::PlantedBug::P11RevokeSpaceAccessBeforeKickedMemberFlushes,
        ) {
            return Ok(0);
        }
        let pending = self.db.read_tx(|tx| {
            let mut pending = Vec::new();
            for item in items {
                if item.conversation_id != conversation_id {
                    return Err(MLSError::Cryptography(
                        "owner archive conversation mismatch".into(),
                    ));
                }
                let Some(message) =
                    tx.get_conversation_message(conversation_id, &item.message_id)?
                else {
                    continue;
                };
                if is_frame_erased(
                    tx,
                    conversation_id,
                    &item.message_id,
                    &message.sender_did,
                    &message.plaintext_json,
                )? {
                    continue;
                }
                if message.conversation_id != conversation_id
                    || !super::archive_policy::should_archive_frame(
                        tx,
                        conversation_id,
                        message.seq,
                        &item.labyrinth_frame_json,
                    )?
                {
                    continue;
                }
                crate::orchestrator::MLSMessagePayload::decode(
                    item.labyrinth_frame_json.as_bytes(),
                )
                .map_err(|e| {
                    MLSError::Cryptography(format!("invalid canonical owner frame: {e}"))
                })?;
                let bytes =
                    serde_json::to_vec(item).map_err(|e| MLSError::Internal(e.to_string()))?;
                let digest = Sha256::digest(&bytes).to_vec();
                let key = format!("native.owner:{conversation_id}:{}", item.message_id);
                if tx.get_labyrinth_state(&key)?.as_deref() != Some(digest.as_slice()) {
                    pending.push((key, digest, item));
                }
            }
            Ok(pending)
        })?;
        if pending.is_empty() {
            return Ok(0);
        }
        let items: Vec<_> = pending.iter().map(|(_, _, item)| *item).collect();
        session
            .archive_native_owner(conversation_id, &items)
            .await
            .map_err(native_archive_error)?
            .map_err(owner_archive_error)?;
        self.db.write_tx(|tx| {
            for (key, digest, _) in &pending {
                tx.put_labyrinth_state(key, digest, self.hooks.now_ms())?;
            }
            Ok(())
        })?;
        Ok(pending.len() as u32)
    }

    pub fn flush_labyrinth_queue(&self) -> Result<u32, MLSError> {
        self.flush_labyrinth_queue_report()
            .map(|report| report.flushed_count)
    }

    pub fn flush_labyrinth_queue_report(&self) -> Result<LabyrinthFlushReport, MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            self.run_deferred_join_restores(|cid| {
                self.offline_restore_conversation_from_owner_mailbox(cid)
            });
            return self.offline_flush_labyrinth_queue_report();
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        if !self.labyrinth_status()?.backup_enabled {
            return Ok(LabyrinthFlushReport {
                state: LabyrinthFlushState::Disabled,
                flushed_count: 0,
            });
        }
        let has_missing_kem_marker = self
            .db
            .read_tx(|tx| Ok(tx.get_labyrinth_state(MISSING_ATPROTO_KEM_STATE)?.is_some()))?;
        if has_missing_kem_marker && self.missing_atproto_kem_cooldown_active()? {
            return Err(missing_atproto_kem_error());
        }
        self.run_deferred_join_restores(|cid| {
            self.restore_conversation_under_archive_lock(cid)
                .map(|restored| restored.count)
        });
        if let Err(error) = self.load_missed_entries(|cid| {
            self.restore_conversation_under_archive_lock(cid)
                .map(|restored| restored.accounted_seqs)
        }) {
            tracing::warn!(%error, "missed entries not looked for");
        }
        let conversations = self
            .db
            .read_tx(|tx| tx.list_labyrinth_queue_conversations())?;
        // Delete-for-me tombstones whose publish failed earlier ride the next flush.
        let pending_deletes = self.pending_deletes_for_me()?;
        // Local read-state advances queued by `mark_conversation_read` ride the next flush.
        let pending_read_states = self.pending_read_state_advances()?;
        // Verified non-application control-entry markers (Commit, Reset, Policy, etc.)
        // ride the archive flush so Space / owner restore sees gap-free I13 seq continuity.
        let mut pending_control_markers = self.pending_control_markers()?;
        if !has_missing_kem_marker
            && conversations.is_empty()
            && pending_deletes.is_empty()
            && pending_read_states.is_empty()
            && self
                .db
                .read_tx(|tx| {
                    tx.get_labyrinth_state(&format!("native.session:{}", self.normalized_did))
                })?
                .is_none()
        {
            return Ok(LabyrinthFlushReport {
                state: LabyrinthFlushState::NotEstablished,
                flushed_count: 0,
            });
        }
        // Nothing queued and nothing held: opening the session would only re-read the mailbox,
        // epoch heads and device keys (15-20 round trips) under the archive lifecycle lock.
        if !has_missing_kem_marker
            && conversations.is_empty()
            && pending_deletes.is_empty()
            && pending_read_states.is_empty()
            && pending_control_markers.is_empty()
            && (self.idle_archive_refresh_is_fresh()?
                || self.idle_archive_refresh_backoff_active()?)
        {
            return Ok(LabyrinthFlushReport {
                state: LabyrinthFlushState::IdleFresh,
                flushed_count: 0,
            });
        }
        if !has_missing_kem_marker && self.recovery_required_backoff_active()? {
            return Err(MLSError::invalid_input(LABYRINTH_RESTORE_REQUIRED_MESSAGE));
        }
        if crate::buggify!("between_labyrinth_enqueue_and_flush") {
            return Err(MLSError::Internal(
                "sim buggify: between_labyrinth_enqueue_and_flush".into(),
            ));
        }
        let unread_changed = std::sync::atomic::AtomicBool::new(false);
        enum FlushOutcome {
            NotEstablished,
            FullFlushed(u32),
            ReadStateFastFlushed(u32),
        }
        let read_state_only = !has_missing_kem_marker
            && conversations.is_empty()
            && pending_deletes.is_empty()
            && pending_control_markers.is_empty()
            && !pending_read_states.is_empty()
            && self.unfinished_device_removals()?.is_empty();
        let flushed = self.native_archive_run(async {
            if read_state_only {
                let checked_out = match self.checkout_native_session().await {
                    Ok(checked) => {
                        self.clear_recovery_required_backoff();
                        checked
                    }
                    Err(MLSError::InvalidInput { message })
                        if message == LABYRINTH_RESTORE_REQUIRED_MESSAGE =>
                    {
                        self.record_recovery_required_backoff();
                        return Err(MLSError::invalid_input(message));
                    }
                    Err(error) => return Err(error),
                };
                let (mut session, gateway, checkout_gen) = checked_out;
                if !session.has_pending_removals() {
                    let published = self
                        .publish_pending_read_state_advances(
                            &mut session,
                            pending_read_states,
                            &unread_changed,
                        )
                        .await;
                    let succeeded = published.is_ok();
                    self.park_native_session(session, gateway, checkout_gen, succeeded);
                    return published.map(FlushOutcome::ReadStateFastFlushed);
                }
                // A pending device removal requires full epoch reconciliation and removal
                // completion; drop the checked-out session and fall through to the full path.
            }
            let (_, checkout_gen, epoch_sync_mark) = self
                .cached_native_session
                .take_for_checkout()
                .map_err(|_| MLSError::lock_poisoned("native session cache"))?;
            let (deps, gateway) = self.native_archive_deps_with_gateway()?;
            self.ensure_account_atproto_kem(&gateway, true)?;
            if has_missing_kem_marker
                && conversations.is_empty()
                && pending_deletes.is_empty()
                && pending_read_states.is_empty()
                && self
                    .db
                    .read_tx(|tx| {
                        tx.get_labyrinth_state(&format!("native.session:{}", self.normalized_did))
                    })?
                    .is_none()
            {
                return Ok(FlushOutcome::NotEstablished);
            }
            let mut session = match deps.clone().enable().await {
                Ok(session) => {
                    self.clear_recovery_required_backoff();
                    session
                }
                Err(crate::orchestrator::error::OrchestratorError::InvalidInput(msg))
                    if msg == LABYRINTH_RESTORE_REQUIRED_MESSAGE =>
                {
                    self.record_recovery_required_backoff();
                    return Err(MLSError::invalid_input(msg));
                }
                Err(error) => return Err(native_archive_error(error)),
            };
            let mut count = 0;
            let mut first_error = None;
            // Finish a removal that stopped partway before writing more, but never hold the backup up for it: a failure is
            // retried on the archive refresh backoff.
            let removal_unfinished =
                session.has_pending_removals() || !self.unfinished_device_removals()?.is_empty();
            if removal_unfinished && !self.idle_archive_refresh_backoff_active()? {
                // A recovery action in progress elsewhere finishes the removal itself.
                if let Ok(_receipt_guard) = self.lock_recovery_receipts() {
                    let finished = match self.ensure_recovery_share_home_service_pin() {
                        Ok(_) => self.finish_pending_removals(&mut session).await,
                        Err(error) => Err(error),
                    };
                    if let Err(error) = finished {
                        tracing::warn!(%error, "could not finish an interrupted device removal");
                        first_error = Some(error);
                    }
                }
            }
            if conversations.is_empty()
                && pending_deletes.is_empty()
                && pending_read_states.is_empty()
                && pending_control_markers.is_empty()
            {
                // Only on idle passes: it costs a mailbox listing, and another
                // process may be staging a recovery share before its epoch write
                // commits. Leave cleanup for the next idle pass while enrollment
                // owns the account's recovery lock.
                if let Ok(_receipt_guard) = self.lock_recovery_receipts() {
                    if let Err(error) = session.finish_revoked_recovery_deletions().await {
                        tracing::warn!(%error, "could not finish recovery share cleanup");
                    }
                }
            }
            for cid in conversations {
                // Route Partridge v2 `channel` conversations strictly through per-era owner shards
                // + Archive Indexer (zero `blue.catbird.partridge.mek` records!), leaving
                // Partridge v1 (`direct` / `group`) 100% untouched (`Spec §7.1–§7.2`).
                let is_channel_convo = self
                    .db
                    .read_tx(|tx| tx.get_account_meta(&format!("conversation_kind:{cid}")))?
                    .as_deref()
                    == Some("channel");
                if is_channel_convo {
                    match self.flush_channel_archive_v2(&cid) {
                        Ok(report) => count += report.items_archived,
                        Err(error) => {
                            tracing::warn!(cid = %cid, %error, "Partridge v2 channel archive flush deferred");
                            if first_error.is_none() {
                                first_error = Some(error);
                            }
                        }
                    }
                    continue;
                }
                let result: Result<u32, MLSError> = async {
                    self.pin_native_conversation(&cid)?;
                    let local_members = match self.list_members(&cid) {
                        Ok(members) => members,
                        Err(MLSError::GroupNotFound { .. }) => Vec::new(),
                        Err(error) => return Err(error),
                    };
                    let local_has_self =
                        local_members.iter().any(|did| did == &self.normalized_did);
                    let owner_only = match deps
                        .transport
                        .query(
                            "blue.catbird.chat.getConversationState",
                            &[("conversationId", cid.clone())],
                        )
                        .await
                    {
                        Ok(_) => !local_has_self,
                        Err(error) => match crate::labyrinth::transport::map_xrpc_error(error) {
                            labyrinth::Error::Forbidden if !local_has_self => true,
                            labyrinth::Error::Forbidden => {
                                match gateway.verify_conversation_space_removal(&cid) {
                                    Ok(true) => true,
                                    _ => {
                                        return Err(MLSError::InvalidState(
                                            "ArchiveFlushDenialUnverified".into(),
                                        ));
                                    }
                                }
                            }
                            labyrinth::Error::NotFound("conversation") if !local_has_self => true,
                            error => {
                                return Err(MLSError::Cryptography(format!(
                                    "archive conversation state: {error}"
                                )))
                            }
                        },
                    };
                    let mut committed = 0;
                    // Messages that wait for a member's server stay queued, and do not hold up
                    // the ones behind them.
                    let mut waiting = None;
                    let mut waiting_roster = None;
                    let mut last_waiting = None;
                    loop {
                        let queued = self.db.read_tx(|tx| {
                            tx.list_labyrinth_queue_after(&cid, last_waiting.as_ref(), 100)
                        })?;
                        if queued.is_empty() {
                            break;
                        }
                        let mut kept = std::collections::BTreeSet::new();
                        let payloads = queued
                            .iter()
                            .map(|row| self.decode_queue_row(row))
                            .collect::<Result<Vec<_>, _>>()?;
                        // Unsent by the author: dequeued below like the rest, archived nowhere.
                        let payloads = self.db.read_tx(|tx| {
                            let mut kept = Vec::with_capacity(payloads.len());
                            for payload in payloads {
                                if !is_frame_erased(
                                    tx,
                                    &cid,
                                    &payload.message_id,
                                    &payload.sender_did,
                                    &payload.plaintext_json,
                                )? && super::archive_policy::should_enqueue(tx, &payload)?
                                {
                                    kept.push(payload);
                                }
                            }
                            Ok(kept)
                        })?;
                        let mut start = 0;
                        // Up to here a chunk holds a message whose sender is not proven, which
                        // must not hold back the others.
                        let mut one_by_one_until = 0;
                        while start < payloads.len() {
                            let first = &payloads[start];
                            if first.conversation_id != cid
                                || first.expected_member_dids.is_empty()
                                || !first.expected_member_dids.contains(&first.sender_did)
                            {
                                return Err(MLSError::Cryptography(
                                    "archive missing authenticated send-time roster".into(),
                                ));
                            }
                            let mut end = start + 1;
                            while end < payloads.len()
                                && start >= one_by_one_until
                                && payloads[end].group_id_hex == first.group_id_hex
                                && payloads[end].epoch == first.epoch
                                && payloads[end].expected_member_dids == first.expected_member_dids
                            {
                                end += 1;
                            }
                            let chunk = &payloads[start..end];
                            if waiting_roster.as_ref() == Some(&first.expected_member_dids) {
                                kept.extend(chunk.iter().map(|item| item.message_id.clone()));
                                start = end;
                                continue;
                            }
                            // A verified account deletion purged that account's mailbox: its
                            // missing epoch head must not block the survivors' archive. Only the
                            // recorded `accountDeletedEntry` excludes it, never a server 404.
                            let roster: Vec<String> = self.db.read_tx(|tx| {
                                let mut kept = Vec::new();
                                for did in &first.expected_member_dids {
                                    if tx
                                        .get_labyrinth_state(
                                            &super::chat_wire::account_deletion_key(&cid, did),
                                        )?
                                        .is_none()
                                    {
                                        kept.push(did.clone());
                                    }
                                }
                                Ok(kept)
                            })?;
                            let denied = if owner_only {
                                true
                            } else {
                                match session
                                    .archive_native_sender(&cid, &roster, chunk)
                                    .await
                                    .map_err(native_archive_error)?
                                {
                                    Ok(false) => false,
                                    Ok(true) if !local_has_self => true,
                                    Ok(true) => {
                                        match gateway.verify_conversation_space_removal(&cid) {
                                            Ok(true) => true,
                                            _ => {
                                                return Err(MLSError::InvalidState(
                                                    "ArchiveFlushDenialUnverified".into(),
                                                ));
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        let error = MLSError::Cryptography(format!(
                                            "sender archive prerequisite: {error}"
                                        ));
                                        if session.awaits_sender_server() {
                                            if chunk.len() > 1 {
                                                one_by_one_until = end;
                                                continue;
                                            }
                                        } else if session.awaits_member_server() {
                                            waiting_roster =
                                                Some(first.expected_member_dids.clone());
                                        } else {
                                            return Err(error);
                                        }
                                        kept.extend(
                                            chunk.iter().map(|item| item.message_id.clone()),
                                        );
                                        tracing::warn!(%error, "labyrinth: messages wait for a member's server");
                                        waiting.get_or_insert(error);
                                        start = end;
                                        continue;
                                    }
                                }
                            };
                            if denied {
                                let items: Vec<_> = chunk
                                    .iter()
                                    .map(NativeArchiveEvidence::from_queue)
                                    .collect();
                                self.native_backup_owner_items(&mut session, &cid, &items)
                                    .await?;
                            }
                            start = end;
                        }
                        self.db.write_tx(|tx| {
                            for row in queued.iter().filter(|row| !kept.contains(&row.item_id)) {
                                tx.dequeue_conversation_item(&cid, &row.item_id)?;
                            }
                            Ok(())
                        })?;
                        committed += (queued.len() - kept.len()) as u32;
                        if let Some(row) = queued.iter().rfind(|row| kept.contains(&row.item_id)) {
                            last_waiting = Some((row.seq, row.item_id.clone()));
                        }
                    }
                    if let Some(markers) = pending_control_markers.remove(&cid) {
                        if let Err(error) = self
                            .flush_conversation_control_markers(
                                &mut session,
                                &gateway,
                                &cid,
                                owner_only,
                                local_has_self,
                                &markers,
                            )
                            .await
                        {
                            if matches!(error, MLSError::ContextClosed) {
                                return Err(error);
                            }
                            tracing::warn!(
                                conversation_id = %cid,
                                marker_count = markers.len(),
                                %error,
                                "labyrinth: best-effort control-seq marker flush deferred"
                            );
                        }
                    }
                    match waiting {
                        Some(error) => Err(error),
                        None => Ok(committed),
                    }
                }
                .await;
                match result {
                    Ok(n) => count += n,
                    Err(MLSError::ContextClosed) => {
                        session.discard_pending(&cid);
                        return Err(MLSError::ContextClosed);
                    }
                    Err(error) => {
                        session.discard_pending(&cid);
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
            for (cid, markers) in pending_control_markers {
                let ctrl_result: Result<usize, MLSError> = async {
                    self.pin_native_conversation(&cid)?;
                    let local_members = match self.list_members(&cid) {
                        Ok(members) => members,
                        Err(MLSError::GroupNotFound { .. }) => Vec::new(),
                        Err(error) => return Err(error),
                    };
                    let local_has_self =
                        local_members.iter().any(|did| did == &self.normalized_did);
                    let owner_only = match deps
                        .transport
                        .query(
                            "blue.catbird.chat.getConversationState",
                            &[("conversationId", cid.clone())],
                        )
                        .await
                    {
                        Ok(_) => !local_has_self,
                        Err(error) => match crate::labyrinth::transport::map_xrpc_error(error) {
                            labyrinth::Error::Forbidden if !local_has_self => true,
                            labyrinth::Error::Forbidden => {
                                gateway.verify_conversation_space_removal(&cid).unwrap_or(false)
                            }
                            labyrinth::Error::NotFound("conversation") if !local_has_self => true,
                            error => {
                                return Err(MLSError::Cryptography(format!(
                                    "control marker conversation state: {error}"
                                )));
                            }
                        },
                    };
                    self.flush_conversation_control_markers(
                        &mut session,
                        &gateway,
                        &cid,
                        owner_only,
                        local_has_self,
                        &markers,
                    )
                    .await
                }
                .await;
                if let Err(error) = ctrl_result {
                    session.discard_pending(&cid);
                    if matches!(error, MLSError::ContextClosed) {
                        return Err(MLSError::ContextClosed);
                    }
                    tracing::warn!(
                        conversation_id = %cid,
                        marker_count = markers.len(),
                        %error,
                        "labyrinth: best-effort control-seq marker flush deferred"
                    );
                }
            }
            if !pending_deletes.is_empty() {
                if let Err(error) = self
                    .publish_pending_deletes_for_me(&mut session, pending_deletes)
                    .await
                {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
            if !pending_read_states.is_empty() {
                match self
                    .publish_pending_read_state_advances(
                        &mut session,
                        pending_read_states,
                        &unread_changed,
                    )
                    .await
                {
                    Ok(published) => {
                        count = count.saturating_add(published);
                    }
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
            self.save_native_archive_status(&session, false)?;
            match first_error {
                Some(error) => Err(error),
                None => {
                    session.attach_epoch_sync_mark(epoch_sync_mark, true);
                    self.park_native_session(session, gateway, checkout_gen, true);
                    Ok(FlushOutcome::FullFlushed(count))
                }
            }
        });
        drop(_guard);
        if unread_changed.load(std::sync::atomic::Ordering::Acquire) {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        match flushed {
            Ok(FlushOutcome::FullFlushed(flushed_count)) => {
                self.record_idle_archive_refresh(true);
                Ok(LabyrinthFlushReport {
                    state: LabyrinthFlushState::Flushed,
                    flushed_count,
                })
            }
            Ok(FlushOutcome::ReadStateFastFlushed(flushed_count)) => Ok(LabyrinthFlushReport {
                state: LabyrinthFlushState::Flushed,
                flushed_count,
            }),
            Ok(FlushOutcome::NotEstablished) => Ok(LabyrinthFlushReport {
                state: LabyrinthFlushState::NotEstablished,
                flushed_count: 0,
            }),
            Err(error) => {
                self.record_idle_archive_refresh(false);
                Err(error)
            }
        }
    }

    /// Hide the sender's local timeline row and, when the frame was eligible for backup,
    /// publish a durable Labyrinth author redaction. A live peer's MLS timeline still needs
    /// its own authenticated tombstone to hide its copy.
    pub fn unsend_message(&self, conversation_id: &str, message_id: &str) -> Result<u32, MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        // Already erased: the marker and the erase share one transaction, so a marker covering
        // this account means done. A marker naming another sender (a peer's redaction that
        // names this id) does not.
        if self
            .db
            .read_tx(|tx| is_erased_for(tx, conversation_id, message_id, &self.normalized_did))?
        {
            return Ok(0);
        }
        let message = self
            .db
            .read_tx(|tx| tx.get_conversation_message(conversation_id, message_id))?
            .ok_or_else(|| MLSError::invalid_input("message not found"))?;
        if message.conversation_id != conversation_id
            || !message.is_own
            || message.sender_did != self.normalized_did
        {
            return Err(MLSError::invalid_input(
                "only the original sender may unsend this message",
            ));
        }
        if self
            .db
            .read_tx(|tx| is_erased_for(tx, conversation_id, message_id, &self.normalized_did))?
        {
            return Ok(0);
        }
        let local_only = self.db.read_tx(|tx| {
            let evidence =
                tx.get_labyrinth_state(&format!("native.message:{conversation_id}:{message_id}"))?;
            let frame = evidence
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<NativeArchiveEvidence>(bytes).ok());
            match frame {
                Some(frame) => Ok(!super::archive_policy::should_archive_frame(
                    tx,
                    conversation_id,
                    message.seq,
                    &frame.labyrinth_frame_json,
                )?),
                None => Ok(true),
            }
        })?;
        if local_only {
            // Marker and erase commit together: the row, its evidence and queued copies go.
            let erased = self.db.write_tx(|tx| {
                erase_message_content(
                    tx,
                    conversation_id,
                    message_id,
                    Some(&self.normalized_did),
                    EraseKind::Unsent("unsent-local"),
                    self.hooks.now_ms(),
                )
            })?;
            self.notify(PlatformChangeEvent::MessagesUpdated {
                conversation_id: conversation_id.to_owned(),
            });
            if erased.unread_changed {
                self.notify(PlatformChangeEvent::ConversationsUpdated);
            }
            return Ok(0);
        }
        if !self.labyrinth_status()?.backup_enabled {
            return Err(MLSError::InvalidState(
                "LabyrinthBackupDisabled".to_string(),
            ));
        }
        self.pin_native_conversation(conversation_id)?;
        let (count, erased) = self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            let count = session
                .unsend_native_message(conversation_id, message_id)
                .await
                .map_err(native_archive_error)?
                .map_err(|error| MLSError::Cryptography(format!("Labyrinth unsend: {error}")))?;
            // The redaction is durable. Erase the local content and write the marker in one
            // transaction: no later flush, kick rescue, restore or reindex brings it back. The
            // marker replaces the evidence for own-echo recognition in sync.
            let erased = self.db.write_tx(|tx| {
                erase_message_content(
                    tx,
                    conversation_id,
                    message_id,
                    Some(&self.normalized_did),
                    EraseKind::Unsent("unsent"),
                    self.hooks.now_ms(),
                )
            })?;
            let count = u32::try_from(count)
                .map_err(|_| MLSError::Internal("unsend count overflow".into()))?;
            Ok::<_, MLSError>((count, erased))
        })?;
        self.notify(PlatformChangeEvent::MessagesUpdated {
            conversation_id: conversation_id.to_owned(),
        });
        if erased.unread_changed {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(count)
    }

    /// Delete for me: erase `message_id`'s local content on this device now and, when the
    /// frame was archived and backup is on, publish an owner tombstone to this account's
    /// personal mailbox so its other devices erase it when they load history. Nothing is
    /// written to or removed from the conversation Space; other members keep their copies.
    ///
    /// The local erase, the durable `native.deleted` marker and the pending tombstone publish
    /// commit in one transaction before any network call. A failed publish stays queued and is
    /// retried by `flush_labyrinth_queue`. Idempotent: a second call is `Ok(())`.
    pub fn delete_message_for_me(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<(), MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let message = self
            .db
            .read_tx(|tx| tx.get_conversation_message(conversation_id, message_id))?
            .filter(|row| row.conversation_id == conversation_id);
        let Some(message) = message else {
            // Erased earlier: the row and the marker went in one transaction.
            if self
                .db
                .read_tx(|tx| is_locally_erased(tx, conversation_id, message_id))?
            {
                return Ok(());
            }
            return Err(MLSError::invalid_input("message not found"));
        };
        if serde_json::from_str::<serde_json::Value>(&message.plaintext_json)
            .ok()
            .is_some_and(|value| value["messageType"] == "system")
        {
            return Err(MLSError::invalid_input(
                "system messages cannot be deleted for me",
            ));
        }
        // Read before the erase drops the evidence: only an archived frame has copies that
        // another device of this account could restore, so only then is a tombstone needed.
        let archived = self.db.read_tx(|tx| {
            let evidence =
                tx.get_labyrinth_state(&format!("native.message:{conversation_id}:{message_id}"))?;
            match evidence
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<NativeArchiveEvidence>(bytes).ok())
            {
                Some(frame) => super::archive_policy::should_archive_frame(
                    tx,
                    conversation_id,
                    message.seq,
                    &frame.labyrinth_frame_json,
                ),
                None => Ok(false),
            }
        })?;
        let publish = archived && self.labyrinth_status()?.backup_enabled;
        let now_ms = self.hooks.now_ms();
        let pending = PendingDeleteForMe {
            conversation_id: conversation_id.to_owned(),
            message_id: message_id.to_owned(),
            timestamp_ms: u64::try_from(message.created_at_ms.max(0)).unwrap_or(0),
            sender_did: message.sender_did.clone(),
        };
        let erased = self.db.write_tx(|tx| {
            let erased = erase_message_content(
                tx,
                conversation_id,
                message_id,
                Some(&message.sender_did),
                EraseKind::DeletedForMe { published: false },
                now_ms,
            )?;
            if publish {
                tx.put_pending_op(
                    NATIVE_DELETE_FOR_ME_OP,
                    message_id,
                    &serde_json::to_string(&pending)?,
                    now_ms,
                )?;
            }
            Ok(erased)
        })?;
        self.notify(PlatformChangeEvent::MessagesUpdated {
            conversation_id: conversation_id.to_owned(),
        });
        if erased.unread_changed {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        if publish {
            let published = self.native_archive_run(async {
                let mut session = self
                    .native_archive_deps()?
                    .enable()
                    .await
                    .map_err(native_archive_error)?;
                self.publish_pending_deletes_for_me(&mut session, vec![pending])
                    .await
            });
            if let Err(error) = published {
                tracing::warn!(
                    conversation_id,
                    %error,
                    "delete for me: owner tombstone publish deferred; retried on flush"
                );
            }
        }
        Ok(())
    }

    /// Best-effort durable enqueue of a verified `I13` non-application control-entry
    /// sequence marker inside the caller's existing `write_tx` (`P2-6`).
    ///
    /// Never fails live sync: if backup policy is disabled, `#atproto_kem` is missing,
    /// the marker was already archived, or no active roster is available, this is a no-op.
    pub(super) fn enqueue_control_marker_in_tx(
        &self,
        tx: &crate::storage::SqlTx<'_>,
        conversation_id: &str,
        verified: Option<&super::chat_wire::VerifiedControlSeqReceipt>,
        now_ms: i64,
    ) {
        let Some(verified) = verified else {
            return;
        };
        if !labyrinth::message::is_valid_control_entry_kind(&verified.entry_kind) {
            return;
        }
        if tx
            .get_labyrinth_state(MISSING_ATPROTO_KEM_STATE)
            .ok()
            .flatten()
            .is_some()
        {
            return;
        }
        let seq_i64 = i64::try_from(verified.seq).unwrap_or(i64::MAX);
        if !super::archive_policy::enabled_at_seq(tx, conversation_id, seq_i64).unwrap_or(false) {
            return;
        }
        let archived_key = PendingControlSeqMarker::archived_state_key(conversation_id, verified.seq);
        if tx.get_labyrinth_state(&archived_key).ok().flatten().is_some() {
            return;
        }
        let mut member_dids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        if let Ok(Some(convo)) = tx.get_conversation(conversation_id) {
            let storage = crate::storage::OpenMlsKvStorage::new(
                crate::storage::RusqliteKvBackend(tx.conn()),
            );
            let provider = self.hooks.openmls_provider(storage);
            if let Ok(Some(group)) = openmls::group::MlsGroup::load(
                provider.storage(),
                &openmls::group::GroupId::from_slice(&convo.group_id),
            ) {
                for member in group.members() {
                    if let Ok((did, _)) = crate::push::root_did_from_credential_bytes(
                        member.credential.serialized_content(),
                    ) {
                        member_dids.insert(did);
                    }
                }
            }
        }
        if member_dids.is_empty() {
            if let Ok(Some(raw_roster)) =
                tx.get_account_meta(&format!("verified_roster:{conversation_id}"))
            {
                if let Ok(roster_val) = serde_json::from_str::<serde_json::Value>(&raw_roster) {
                    if let Some(map) = roster_val.as_object() {
                        for (did, row) in map {
                            if row.get("status").and_then(serde_json::Value::as_str)
                                == Some("active")
                            {
                                member_dids.insert(did.clone());
                            }
                        }
                    }
                }
            }
        }
        if member_dids.is_empty() {
            member_dids.insert(self.normalized_did.clone());
        }
        let pending = PendingControlSeqMarker {
            conversation_id: conversation_id.to_owned(),
            seq: verified.seq,
            entry_kind: verified.entry_kind.clone(),
            generation: verified.generation,
            epoch: verified.epoch,
            expected_member_dids: member_dids.into_iter().collect(),
            sequencer_receipt: verified.stored_receipt.clone(),
        };
        if let Ok(payload_json) = serde_json::to_string(&pending) {
            let op_key = PendingControlSeqMarker::op_key(conversation_id, verified.seq);
            if let Err(error) =
                tx.put_pending_op(NATIVE_CONTROL_MARKER_OP, &op_key, &payload_json, now_ms)
            {
                tracing::debug!(
                    conversation_id,
                    seq = verified.seq,
                    %error,
                    "labyrinth: best-effort control-seq marker enqueue skipped"
                );
            }
        }
    }

    /// Standalone best-effort enqueue for own control-entry paths outside an open `write_tx`.
    pub(super) fn enqueue_control_marker_standalone(
        &self,
        conversation_id: &str,
        verified: Option<&super::chat_wire::VerifiedControlSeqReceipt>,
    ) {
        let Some(verified) = verified else {
            return;
        };
        let now_ms = self.hooks.now_ms();
        if let Err(error) = self.db.write_tx(|tx| {
            self.enqueue_control_marker_in_tx(tx, conversation_id, Some(verified), now_ms);
            Ok(())
        }) {
            tracing::debug!(
                conversation_id,
                seq = verified.seq,
                %error,
                "labyrinth: standalone control-seq marker enqueue skipped"
            );
        }
    }

    /// Pending control-seq markers grouped by `conversation_id`, ordered by `seq`.
    fn pending_control_markers(
        &self,
    ) -> Result<std::collections::BTreeMap<String, Vec<PendingControlSeqMarker>>, MLSError> {
        self.db.read_tx(|tx| {
            let rows = tx.list_pending_ops_by_kind(NATIVE_CONTROL_MARKER_OP)?;
            let mut grouped: std::collections::BTreeMap<String, Vec<PendingControlSeqMarker>> =
                std::collections::BTreeMap::new();
            for (_op_key, raw) in rows {
                if let Ok(item) = serde_json::from_str::<PendingControlSeqMarker>(&raw) {
                    grouped
                        .entry(item.conversation_id.clone())
                        .or_default()
                        .push(item);
                }
            }
            for items in grouped.values_mut() {
                items.sort_by_key(|m| m.seq);
            }
            Ok(grouped)
        })
    }

    /// Flush verified control-seq markers for one conversation into its ConversationSpace
    /// (falling back to personal mailbox `ownerBatch` on established `owner_only` / Space
    /// removal), then dequeue and record `native.ctrl-archived:{cid}:{seq}`.
    async fn flush_conversation_control_markers(
        &self,
        session: &mut crate::labyrinth::LabyrinthSession,
        gateway: &NativeArchiveGateway,
        conversation_id: &str,
        owner_only: bool,
        local_has_self: bool,
        markers: &[PendingControlSeqMarker],
    ) -> Result<usize, MLSError> {
        if markers.is_empty() {
            return Ok(0);
        }
        let mut flushed = Vec::with_capacity(markers.len());
        let mut waiting = None;
        let mut start = 0;
        while start < markers.len() {
            let first = &markers[start];
            let mut end = start + 1;
            while end < markers.len()
                && markers[end].expected_member_dids == first.expected_member_dids
            {
                end += 1;
            }
            let chunk = &markers[start..end];
            let lab_markers: Vec<labyrinth::message::ControlSeqMarker> = chunk
                .iter()
                .map(PendingControlSeqMarker::to_labyrinth_marker)
                .collect::<Result<_, _>>()?;
            let roster: Vec<String> = self.db.read_tx(|tx| {
                let mut kept = Vec::new();
                for did in &first.expected_member_dids {
                    if tx
                        .get_labyrinth_state(&super::chat_wire::account_deletion_key(
                            conversation_id,
                            did,
                        ))?
                        .is_none()
                    {
                        kept.push(did.clone());
                    }
                }
                Ok(kept)
            })?;
            let denied = if owner_only {
                true
            } else {
                match session
                    .archive_native_control_markers(conversation_id, &roster, &lab_markers)
                    .await
                    .map_err(native_archive_error)?
                {
                    Ok(false) => false,
                    Ok(true) if !local_has_self => true,
                    Ok(true) => match gateway.verify_conversation_space_removal(conversation_id) {
                        Ok(true) => true,
                        _ => {
                            return Err(MLSError::InvalidState(
                                "ArchiveFlushDenialUnverified".into(),
                            ));
                        }
                    },
                    Err(error) => {
                        let error = MLSError::Cryptography(format!(
                            "control marker archive prerequisite: {error}"
                        ));
                        if !session.awaits_member_server() {
                            return Err(error);
                        }
                        waiting.get_or_insert(error);
                        start = end;
                        continue;
                    }
                }
            };
            if denied {
                session
                    .archive_owner_control_markers(conversation_id, &lab_markers)
                    .await
                    .map_err(native_archive_error)?
                    .map_err(owner_archive_error)?;
            }
            flushed.extend(chunk.iter().map(|m| m.seq));
            start = end;
        }
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            for seq in &flushed {
                let op_key = PendingControlSeqMarker::op_key(conversation_id, *seq);
                let archived_key =
                    PendingControlSeqMarker::archived_state_key(conversation_id, *seq);
                tx.put_labyrinth_state(&archived_key, b"1", now_ms)?;
                tx.delete_pending_op(NATIVE_CONTROL_MARKER_OP, &op_key)?;
            }
            Ok(())
        })?;
        match waiting {
            Some(error) => Err(error),
            None => Ok(flushed.len()),
        }
    }

    /// Queued owner tombstones not yet in the personal mailbox.
    fn pending_deletes_for_me(&self) -> Result<Vec<PendingDeleteForMe>, MLSError> {
        self.db.read_tx(|tx| {
            let mut statement = tx
                .conn()
                .prepare(
                    "SELECT payload_json FROM pending_ops WHERE op_kind = ?1 ORDER BY created_at_ms, op_key",
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let rows = statement
                .query_map([NATIVE_DELETE_FOR_ME_OP], |row| row.get::<_, String>(0))
                .map_err(|e| MLSError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            Ok(rows
                .iter()
                .filter_map(|raw| serde_json::from_str::<PendingDeleteForMe>(raw).ok())
                .collect())
        })
    }

    /// Publish each queued owner tombstone, then drop its pending op and mark it published.
    /// Stops at the first failure; the rest stay queued.
    async fn publish_pending_deletes_for_me(
        &self,
        session: &mut crate::labyrinth::LabyrinthSession,
        items: Vec<PendingDeleteForMe>,
    ) -> Result<u32, MLSError> {
        let mut published = 0u32;
        for item in items {
            self.pin_native_conversation(&item.conversation_id)?;
            session
                .delete_native_message_for_me(
                    &item.conversation_id,
                    &item.message_id,
                    item.timestamp_ms,
                    Some(item.sender_did.as_str()),
                )
                .await
                .map_err(native_archive_error)?
                .map_err(|error| {
                    MLSError::Cryptography(format!("Labyrinth delete for me: {error}"))
                })?;
            let now_ms = self.hooks.now_ms();
            self.db.write_tx(|tx| {
                let key = deleted_for_me_key(&item.conversation_id, &item.message_id);
                let mut marker = tx
                    .get_labyrinth_state(&key)?
                    .and_then(|raw| serde_json::from_slice::<DeletedForMeMarker>(&raw).ok())
                    .unwrap_or(DeletedForMeMarker {
                        v: 1,
                        at_ms: now_ms,
                        sender_did: item.sender_did.clone(),
                        published: false,
                    });
                marker.published = true;
                tx.put_labyrinth_state(&key, &marker.to_bytes()?, now_ms)?;
                tx.delete_message_pending_op(
                    NATIVE_DELETE_FOR_ME_OP,
                    &item.conversation_id,
                    &item.message_id,
                )?;
                Ok(())
            })?;
            published += 1;
        }
        Ok(published)
    }

    /// Apply verified history deletions to local storage: author redactions (unsend by the
    /// author, verified by Labyrinth) and this account's own delete-for-me tombstones. Each
    /// erases the local content under its durable marker in one transaction.
    fn apply_history_erasures(
        &self,
        conversation_id: &str,
        redacted: &[labyrinth::client::RedactedMessage],
        deleted_for_me: &[String],
    ) -> Result<u32, MLSError> {
        if redacted.is_empty() && deleted_for_me.is_empty() {
            return Ok(0);
        }
        let now_ms = self.hooks.now_ms();
        let (erased, unread_changed) = self.db.write_tx(|tx| {
            let mut erased = 0u32;
            let mut unread_changed = false;
            for item in redacted {
                // Labyrinth verifies the redaction's signer, not that its signer wrote the id.
                // The marker and the erase are bound to the verified author: another sender's
                // row, evidence or copy under the same id is kept.
                if is_erased_for(tx, conversation_id, &item.message_id, &item.sender)? {
                    continue;
                }
                let result = erase_message_content(
                    tx,
                    conversation_id,
                    &item.message_id,
                    Some(&item.sender),
                    EraseKind::Unsent("unsent-peer"),
                    now_ms,
                )?;
                if result.existed {
                    erased += 1;
                }
                unread_changed |= result.unread_changed;
            }
            for message_id in deleted_for_me {
                let key = deleted_for_me_key(conversation_id, message_id);
                if tx.get_labyrinth_state(&key)?.is_some() {
                    continue;
                }
                // This account's own tombstone: bound to the local row's sender when there is
                // one, otherwise to every sender.
                let result = erase_message_content(
                    tx,
                    conversation_id,
                    message_id,
                    None,
                    EraseKind::DeletedForMe { published: true },
                    now_ms,
                )?;
                if result.existed {
                    erased += 1;
                }
                unread_changed |= result.unread_changed;
            }
            Ok((erased, unread_changed))
        })?;
        if erased > 0 {
            self.notify(PlatformChangeEvent::MessagesUpdated {
                conversation_id: conversation_id.to_owned(),
            });
        }
        if unread_changed {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(erased)
    }

    pub fn rescue_conversation_on_kick(&self, conversation_id: &str) -> Result<u32, MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return self.offline_rescue_conversation_on_kick(conversation_id);
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        if !self.labyrinth_status()?.backup_enabled {
            return Ok(0);
        }
        self.pin_native_conversation(conversation_id)?;
        let (items, queued_ids, skipped) = self.db.read_tx(|tx| {
            let mut statement = tx
                .conn()
                .prepare(
                    "SELECT message_id FROM messages WHERE conversation_id = ?1 ORDER BY seq, message_id",
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let ids = statement
                .query_map([conversation_id], |row| row.get::<_, String>(0))
                .map_err(|e| MLSError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let mut items = std::collections::BTreeMap::new();
            let mut skipped = std::collections::BTreeSet::new();
            for id in ids {
                if let Some(row) = tx.get_conversation_message(conversation_id, &id)? {
                    if is_frame_erased(
                        tx,
                        conversation_id,
                        &id,
                        &row.sender_did,
                        &row.plaintext_json,
                    )? {
                        continue;
                    }
                }
                let key = format!("native.message:{conversation_id}:{id}");
                let Some(raw) = tx.get_labyrinth_state(&key)? else {
                    skipped.insert(id);
                    continue;
                };
                let Ok(item) = serde_json::from_slice::<NativeArchiveEvidence>(&raw) else {
                    skipped.insert(id);
                    continue;
                };
                if item.message_id != id || item.conversation_id != conversation_id {
                    skipped.insert(id);
                    continue;
                }
                items.insert(id, item);
            }
            let mut statement = tx
                .conn()
                .prepare(
                    "SELECT item_id, payload_bytes FROM labyrinth_queue WHERE conversation_id = ?1 ORDER BY seq, item_id",
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let queued = statement
                .query_map([conversation_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let mut queued_ids = std::collections::BTreeSet::new();
            for row in queued {
                let (id, bytes) = row.map_err(|e| MLSError::Internal(e.to_string()))?;
                let Ok(item) = serde_json::from_slice::<NativeArchiveEvidence>(&bytes) else {
                    skipped.insert(id);
                    continue;
                };
                if item.message_id != id || item.conversation_id != conversation_id {
                    skipped.insert(id);
                    continue;
                }
                queued_ids.insert(id.clone());
                items.insert(id, item);
            }
            Ok((items.into_values().collect::<Vec<_>>(), queued_ids, skipped))
        })?;
        self.native_archive_run(async {
            let (deps, gateway) = self.native_archive_deps_with_gateway()?;
            if let Err(error) = self.ensure_account_atproto_kem(&gateway, true) {
                if matches!(error, MLSError::OperationNotSupported { .. }) {
                    tracing::warn!(
                        conversation_id,
                        %error,
                        "Labyrinth kick rescue skipped: account lacks #atproto_kem"
                    );
                    return Ok(0);
                }
                return Err(error);
            }
            let mut session = match deps.enable().await {
                Ok(session) => session,
                Err(crate::orchestrator::error::OrchestratorError::InvalidInput(msg))
                    if msg == LABYRINTH_RESTORE_REQUIRED_MESSAGE =>
                {
                    tracing::warn!(
                        conversation_id,
                        "Labyrinth kick rescue skipped: encrypted backup awaits restore on this device"
                    );
                    return Ok(0);
                }
                Err(error) => {
                    let mapped = native_archive_error(error);
                    if matches!(mapped, MLSError::OperationNotSupported { .. }) {
                        tracing::warn!(
                            conversation_id,
                            %mapped,
                            "Labyrinth kick rescue skipped: encrypted backup unsupported on this account"
                        );
                        return Ok(0);
                    }
                    return Err(mapped);
                }
            };
            let mut rescued = 0u32;
            let mut completed = std::collections::BTreeSet::new();
            let mut skipped = skipped;
            for item in &items {
                match self
                    .native_backup_owner_items(
                        &mut session,
                        conversation_id,
                        std::slice::from_ref(item),
                    )
                    .await
                {
                    Ok(count) => {
                        rescued = rescued.saturating_add(count);
                        completed.insert(item.message_id.clone());
                    }
                    Err(MLSError::Cryptography(reason)) => {
                        // Only this message's own evidence is invalid: rescue the rest.
                        tracing::warn!(
                            conversation_id,
                            message_id = %item.message_id,
                            %reason,
                            "Labyrinth kick rescue skipped invalid message evidence"
                        );
                        skipped.insert(item.message_id.clone());
                    }
                    // A transport, directory, store or session failure may clear on retry. Fail
                    // the rescue so every remaining message stays pending, never reported skipped.
                    Err(error) => return Err(error),
                }
            }
            let skipped_evidence_ids = skipped.into_iter().collect::<Vec<_>>();
            self.db.write_tx(|tx| {
                for id in queued_ids.intersection(&completed) {
                    tx.dequeue_conversation_item(conversation_id, id)?;
                }
                tx.put_labyrinth_state(
                    &format!("native.rescue-report:{conversation_id}"),
                    &serde_json::to_vec(&serde_json::json!({
                        "rescuedCount": rescued,
                        "skippedEvidenceIds": &skipped_evidence_ids,
                    }))
                    .map_err(|error| MLSError::Internal(error.to_string()))?,
                    self.hooks.now_ms(),
                )
            })?;
            if !skipped_evidence_ids.is_empty() {
                tracing::warn!(
                    conversation_id,
                    skipped_evidence_ids = ?skipped_evidence_ids,
                    "Labyrinth kick rescue completed with skipped evidence"
                );
            }
            self.save_native_archive_status(&session, false)?;
            Ok(rescued)
        })
    }

    /// Hides every copy (sender, witness or owner) attributed to an account whose deletion
    /// was previously applied for `conversation_id`. Live sync and restore quarantine new
    /// deletions until historical non-revocation is proven; no
    /// Hide every restored message of any account deleted in this conversation, closing the gap
    /// server redaction covers the witness and owner copies other members already published. A
    /// copy stays only if its sequencer receipt orders it after the deletion (and is not from an
    /// ephemeral PDS repo tombstone discovered on this restore). Returns how many it hid.
    fn hide_deleted_accounts(
        db: &MlsAccountDb,
        conversation_id: &str,
        tombstoned_dids: &std::collections::BTreeSet<String>,
        messages: &mut Vec<labyrinth::client::LoadedMessage>,
    ) -> Result<usize, MLSError> {
        let senders: std::collections::BTreeSet<String> =
            messages.iter().filter_map(|m| m.sender.clone()).collect();
        use super::deletion_authority::{AppliedAccountDeletion, StoredAccountDeletion};
        let deleted: std::collections::BTreeMap<String, StoredAccountDeletion> =
            db.read_tx(|tx| {
                let mut deleted = std::collections::BTreeMap::new();
                for did in &senders {
                    if tombstoned_dids.contains(did) {
                        deleted.insert(did.clone(), StoredAccountDeletion::SeqOnly(i64::MAX));
                    } else if let Some(raw) = tx.get_labyrinth_state(
                        &super::chat_wire::account_deletion_key(conversation_id, did),
                    )? {
                        // An unreadable marker still hides: it can only widen what the deletion covers.
                        let marker = AppliedAccountDeletion::decode(&raw)
                            .unwrap_or(StoredAccountDeletion::SeqOnly(i64::MAX));
                        deleted.insert(did.clone(), marker);
                    }
                }
                Ok(deleted)
            })?;
        for m in messages.iter() {
            if let (Some(sender), Some(r)) = (m.sender.as_deref(), m.archived_receipt.as_ref()) {
                if let Some(marker) = deleted.get(sender) {
                    let seq = i64::try_from(r.signed.payload.seq).unwrap_or(i64::MAX);
                    if let Ok((_, sender_device_id)) = r.signed.payload.split_sender_device() {
                        if marker.self_deleted_device_post_entry(seq, sender_device_id) {
                            return Err(MLSError::Cryptography(
                                "archive contains frame from self-deleted device at or after accountDeletedEntry"
                                    .into(),
                            ));
                        }
                    }
                }
            }
        }
        let before = messages.len();
        // A copy stays unless the deletion covers it: ordered before the deletion and, for a
        // device-signed deletion, issued no later than its signed instant. A copy without a
        // receipt cannot show either and is hidden.
        messages.retain(|m| match m.sender.as_deref().and_then(|s| deleted.get(s)) {
            Some(marker) => m.archived_receipt.as_ref().is_some_and(|r| {
                !marker.covers(
                    i64::try_from(r.signed.payload.seq).unwrap_or(i64::MAX),
                    Some(r.signed.payload.issued_at_ms),
                )
            }),
            None => true,
        });
        Ok(before - messages.len())
    }

    /// Fetch `getConversationState["accountDeletions"]` prior to `session.load_history` so
    /// deleted accounts are already bound before `LocallyCheckedDirectory` enforces live PDS
    /// device inventory or shared MLS leaf keys. Unpinned conversations avoid DB writes here and
    /// return an in-memory map until `load_history` authenticates the sequencer receipt.
    fn preverify_conversation_deletions(
        &self,
        conversation_id: &str,
    ) -> Result<
        (
            Option<serde_json::Value>,
            std::collections::BTreeMap<String, u64>,
        ),
        MLSError,
    > {
        let device = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("archive requires UUIDv4 device_id"))?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let state = match self.conversation_state_with_deletions(conversation_id, &device, &signer)
        {
            Ok(state) => state,
            Err(MLSError::InvalidState(code))
                if matches!(
                    code.as_str(),
                    "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                ) =>
            {
                return Ok((None, std::collections::BTreeMap::new()));
            }
            Err(error) => return Err(error),
        };
        let pinned = self
            .db
            .read_tx(|tx| tx.get_conversation(conversation_id))?
            .map(|row| row.sequencer_did)
            .filter(|did| !did.is_empty());
        let candidate_sequencer = pinned.clone().or_else(|| {
            state["state"]["sequencerDid"]
                .as_str()
                .or_else(|| state["sequencerDid"].as_str())
                .filter(|did| !did.is_empty())
                .map(str::to_owned)
        });
        let mut preverified = std::collections::BTreeMap::new();
        if let Some(sequencer) = candidate_sequencer {
            let deletions = state["accountDeletions"].as_array().ok_or_else(|| {
                MLSError::Cryptography("getConversationState is missing accountDeletions".into())
            })?;
            let mut ordered_deletions: Vec<&serde_json::Value> = deletions.iter().collect();
            ordered_deletions.sort_by_key(|entry| entry["seq"].as_i64().unwrap_or(i64::MAX));
            for entry in ordered_deletions {
                let decision =
                    self.authorize_account_deletion(conversation_id, &sequencer, entry)?;
                if pinned.is_some() {
                    self.apply_account_deletion_decision(conversation_id, entry, &decision)?;
                    if let super::live_sync::live_integrity::AccountDeletionDecision::Unverified {
                        reason,
                        ..
                    } = &decision
                    {
                        if !matches!(
                            reason,
                            super::deletion_authority::UnverifiedDeletionReason::OtherConversation
                                | super::deletion_authority::UnverifiedDeletionReason::Replayed
                        ) {
                            tracing::warn!(
                                conversation_id,
                                ?reason,
                                "archive restore blocked on unverified account deletion"
                            );
                            return Err(MLSError::InvalidState("ArchiveDeletionUnverified".into()));
                        }
                    }
                } else if let super::live_sync::live_integrity::AccountDeletionDecision::Apply {
                    deleted_did,
                    write,
                    ..
                } = decision
                {
                    let ms = u64::try_from(write.signed_at_ms.max(0)).unwrap_or(0);
                    preverified
                        .entry(deleted_did)
                        .and_modify(|prev: &mut u64| *prev = (*prev).min(ms))
                        .or_insert(ms);
                }
            }
        }
        Ok((Some(state), preverified))
    }

    /// A fresh device never sees `accountDeletedEntry` in `getEntries`, so archive reads verify
    /// every deletion the conversation state lists under the pinned sequencer, or without local
    /// state under the sequencer authenticated by restored receipts. Inaccessible state holds
    /// nonempty history because the local deletion-marker set may be incomplete.
    fn apply_listed_account_deletions(
        &self,
        conversation_id: &str,
        history: &[labyrinth::client::LoadedMessage],
        prefetched_state: Option<serde_json::Value>,
    ) -> Result<std::collections::BTreeSet<String>, MLSError> {
        if history.is_empty() {
            return Ok(std::collections::BTreeSet::new());
        }
        let pinned = self
            .db
            .read_tx(|tx| tx.get_conversation(conversation_id))?
            .map(|row| row.sequencer_did)
            .filter(|did| !did.is_empty());
        let Some(sequencer) = pinned.or_else(|| {
            history
                .iter()
                .filter_map(|m| m.archived_receipt.as_ref())
                .max_by_key(|r| r.signed.payload.seq)
                .map(|r| r.signed.payload.sequencer_did.clone())
        }) else {
            return Err(MLSError::InvalidState(
                "ArchiveDeletionInventoryUnavailable".into(),
            ));
        };
        let state = match prefetched_state {
            Some(state) => state,
            None => {
                let device = self
                    .canonical_uuid_v4_device_id()
                    .ok_or_else(|| MLSError::invalid_input("archive requires UUIDv4 device_id"))?;
                let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
                match self.conversation_state_with_deletions(conversation_id, &device, &signer) {
                    Ok(state) => state,
                    // A denied or forgotten conversation state cannot prove which deletions preceded
                    // this archive. Local markers may be incomplete on a restored device, so stop
                    // before returning or importing any plaintext copies.
                    Err(MLSError::InvalidState(code))
                        if matches!(
                            code.as_str(),
                            "ConversationNotFound"
                                | "NotEntitled"
                                | "AccessOutsideMembershipInterval"
                        ) =>
                    {
                        return Err(MLSError::InvalidState(
                            "ArchiveDeletionInventoryUnavailable".into(),
                        ));
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        let deletions = state["accountDeletions"].as_array().ok_or_else(|| {
            MLSError::Cryptography("getConversationState is missing accountDeletions".into())
        })?;
        // Each listed deletion needs the deleting device's signature and historical status.
        // A key proof can verify the device key when this device holds no leaf of it.
        let mut ordered_deletions: Vec<&serde_json::Value> = deletions.iter().collect();
        ordered_deletions.sort_by_key(|entry| entry["seq"].as_i64().unwrap_or(i64::MAX));
        for entry in ordered_deletions {
            let decision = self.authorize_account_deletion(conversation_id, &sequencer, entry)?;
            self.apply_account_deletion_decision(conversation_id, entry, &decision)?;
            if let super::live_sync::live_integrity::AccountDeletionDecision::Unverified {
                reason,
                ..
            } = decision
            {
                if matches!(
                    reason,
                    super::deletion_authority::UnverifiedDeletionReason::OtherConversation
                        | super::deletion_authority::UnverifiedDeletionReason::Replayed
                ) {
                    continue;
                }
                // No archived row is made visible while a sequencer-listed deletion remains
                // unauthorised, including after DID-key rotation or missing revocation proof.
                tracing::warn!(
                    conversation_id,
                    ?reason,
                    "archive restore blocked on unverified account deletion"
                );
                return Err(MLSError::InvalidState("ArchiveDeletionUnverified".into()));
            }
        }
        // PDS completeness check for foreign message senders whose deletion may have been
        // omitted from `getConversationState["accountDeletions"]`.
        let senders: std::collections::BTreeSet<&str> = history
            .iter()
            .filter_map(|message| message.sender.as_deref())
            .collect();
        let now_ms = u64::try_from(self.hooks.now_ms()).unwrap_or_default();
        let uncached: Vec<&str> = senders
            .into_iter()
            .filter(|sender| !self.sender_recently_not_deleted(sender, now_ms))
            .collect();
        // Every PDS check finishes before anything is recorded (`I6`).
        let checked = self.verify_foreign_senders(conversation_id, &uncached);
        let mut tombstoned_dids = std::collections::BTreeSet::new();
        let mut not_deleted = Vec::new();
        for (sender, outcome) in uncached.into_iter().zip(checked) {
            let (tombstoned, conversation_independent) = outcome?;
            if tombstoned {
                tombstoned_dids.insert(sender.to_owned());
            } else if conversation_independent {
                not_deleted.push(sender);
            }
        }
        self.remember_senders_not_deleted(&not_deleted, now_ms);
        Ok(tombstoned_dids)
    }

    /// Runs [`Self::verify_foreign_sender_pds_deletion`] for each sender, concurrently when
    /// there is more than one (each is an independent PDS), in `senders` order.
    fn verify_foreign_senders(
        &self,
        conversation_id: &str,
        senders: &[&str],
    ) -> Vec<Result<(bool, bool), MLSError>> {
        const MAX_CONCURRENT_SENDER_CHECKS: usize = 8;
        if senders.len() <= 1 || cfg!(feature = "sim") {
            // Simulations replay one deterministic request order.
            return senders
                .iter()
                .map(|sender| self.verify_foreign_sender_pds_deletion(conversation_id, sender))
                .collect();
        }
        let mut out = Vec::with_capacity(senders.len());
        for chunk in senders.chunks(MAX_CONCURRENT_SENDER_CHECKS) {
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|sender| {
                        scope.spawn(move || {
                            self.verify_foreign_sender_pds_deletion(conversation_id, sender)
                        })
                    })
                    .collect();
                for handle in handles {
                    out.push(handle.join().unwrap_or_else(|_| {
                        Err(MLSError::InvalidState(
                            "ArchiveDeletionInventoryUnavailable".into(),
                        ))
                    }));
                }
            });
        }
        out
    }

    /// Whether `sender` was found not deleted on its PDS within the last ten minutes (`B3`).
    fn sender_recently_not_deleted(&self, sender: &str, now_ms: u64) -> bool {
        let key = format!("{SENDER_NOT_DELETED_PREFIX}{sender}");
        self.db
            .read_tx(|tx| tx.get_account_meta(&key))
            .ok()
            .flatten()
            .and_then(|raw| raw.parse::<u64>().ok())
            .is_some_and(|at| at <= now_ms && now_ms - at < SENDER_NOT_DELETED_TTL_MS)
    }

    fn remember_senders_not_deleted(&self, senders: &[&str], now_ms: u64) {
        if senders.is_empty() {
            return;
        }
        let recorded = self.db.write_tx(|tx| {
            for sender in senders {
                tx.put_account_meta(
                    &format!("{SENDER_NOT_DELETED_PREFIX}{sender}"),
                    &now_ms.to_string(),
                    now_ms as i64,
                )?;
            }
            Ok(())
        });
        if let Err(error) = recorded {
            tracing::warn!(%error, "sender deletion checks not cached");
        }
    }

    fn list_pds_revocations_or_tombstone(
        &self,
        pds_endpoint: &str,
        did: &str,
        expected_records: usize,
    ) -> Result<Option<Vec<serde_json::Value>>, MLSError> {
        let base = pds_endpoint.trim_end_matches('/');
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::BTreeSet::new();
        let mut all_records = Vec::new();
        let mut total_bytes = 0;
        // A server may return fewer records than requested. Each page must make progress,
        // and the signed tree bounds the total number of values that can legitimately arrive.
        let max_pages = expected_records.saturating_add(1);
        for page_idx in 0..max_pages {
            let mut url = format!(
                "{base}/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit={}",
                super::chat_wire::urlencode_form_component(did),
                super::chat_wire::urlencode_form_component(
                    super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                ),
                super::chat_wire::PDS_LIST_RECORDS_PAGE_LIMIT,
            );
            if let Some(ref c) = cursor {
                url.push_str(&format!(
                    "&cursor={}",
                    super::chat_wire::urlencode_form_component(c)
                ));
            }
            let resp = self
                .transport
                .get_public(&url, super::chat_wire::MAX_PDS_LIST_PAGE_BYTES)
                .map_err(|_| {
                    MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into())
                })?;
            if resp.status >= 400 {
                let err_code = serde_json::from_slice::<serde_json::Value>(&resp.body)
                    .ok()
                    .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned));
                if matches!(resp.status, 400 | 404)
                    && matches!(err_code.as_deref(), Some("RepoNotFound" | "RepoTakendown"))
                {
                    return Ok(None);
                }
                return Err(MLSError::InvalidState(
                    "ArchiveDeletionInventoryUnavailable".into(),
                ));
            }
            super::chat_wire::account_pds_page_bytes(&mut total_bytes, resp.body.len())?;
            let (page_records, next_cursor) = super::chat_wire::parse_pds_list_records_page(
                did,
                super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                &resp.body,
            )?;
            let empty_page = page_records.is_empty();
            all_records.extend(page_records);
            if all_records.len() > expected_records || empty_page && next_cursor.is_some() {
                return Err(MLSError::InvalidState("ArchiveDeletionUnverified".into()));
            }
            match next_cursor {
                None => return Ok(Some(all_records)),
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) || page_idx + 1 == max_pages {
                        return Err(MLSError::InvalidState(
                            "ArchiveDeletionInventoryUnavailable".into(),
                        ));
                    }
                    cursor = Some(next);
                }
            }
        }
        Ok(Some(all_records))
    }

    /// Returns `Ok(true)` if `sender_did`'s PDS repo returned a terminal tombstone (`RepoNotFound`
    /// or `RepoTakendown`), `Ok(false)` if the live PDS has no self-deletion revocation record, or
    /// fails closed (`ArchiveDeletionUnverified` / `ArchiveDeletionInventoryUnavailable`) if the live
    /// PDS carries an unsequenced self-deletion record omitted by `getConversationState`.
    fn verify_foreign_sender_pds_deletion(
        &self,
        conversation_id: &str,
        sender_did: &str,
    ) -> Result<(bool, bool), MLSError> {
        let Some(doc_bytes) = self.resolve_did_document(sender_did).ok().flatten() else {
            return Err(MLSError::InvalidState(
                "ArchiveDeletionInventoryUnavailable".into(),
            ));
        };
        let Some(pds_endpoint) =
            super::chat_wire::extract_pds_endpoint_from_did_doc(&doc_bytes, sender_did)
        else {
            return Err(MLSError::InvalidState(
                "ArchiveDeletionInventoryUnavailable".into(),
            ));
        };
        let unavailable = || MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into());
        let unverified = || MLSError::InvalidState("ArchiveDeletionUnverified".into());
        let atproto_key = chat_wire::extract_atproto_key_from_did_doc(sender_did, &doc_bytes)
            .ok_or_else(unavailable)?;
        let fetch_sync = |method: &str, cid: Option<&str>| {
            let mut url = format!(
                "{}/xrpc/com.atproto.sync.{method}?did={}",
                pds_endpoint.trim_end_matches('/'),
                super::chat_wire::urlencode_form_component(sender_did)
            );
            if let Some(cid) = cid {
                url.push_str("&cids=");
                url.push_str(&super::chat_wire::urlencode_form_component(cid));
            }
            self.transport
                .get_public(&url, crate::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES)
                .map_err(|_| unavailable())
        };
        let head = fetch_sync("getLatestCommit", None)?;
        if matches!(head.status, 400 | 404)
            && serde_json::from_slice::<serde_json::Value>(&head.body)
                .ok()
                .is_some_and(|body| {
                    matches!(
                        body["error"].as_str(),
                        Some("RepoNotFound" | "RepoTakendown")
                    )
                })
        {
            return Ok((true, false));
        }
        if head.status != 200 {
            return Err(unavailable());
        }
        let head: serde_json::Value =
            serde_json::from_slice(&head.body).map_err(|_| unavailable())?;
        let head_cid = head["cid"].as_str().ok_or_else(unavailable)?;
        let head_rev = head["rev"].as_str().ok_or_else(unavailable)?;
        let mut inventory = crate::labyrinth::repo_proof::RevocationInventory::new(
            sender_did,
            head_cid,
            head_rev,
            &atproto_key,
        )
        .map_err(|_| unverified())?;
        let authenticated = loop {
            let Some(cid) = inventory.next_block() else {
                break inventory.finish().map_err(|_| unverified())?;
            };
            let reply = fetch_sync("getBlocks", Some(&cid))?;
            if reply.status == 200 {
                inventory.ingest(&reply.body).map_err(|_| unverified())?;
                continue;
            }
            let unsupported = matches!(reply.status, 404 | 405 | 501)
                || matches!(reply.status, 400)
                    && serde_json::from_slice::<serde_json::Value>(&reply.body)
                        .ok()
                        .is_some_and(|value| {
                            matches!(
                                value["error"].as_str(),
                                Some("MethodNotImplemented" | "XRPCNotSupported")
                            )
                        });
            if !unsupported {
                return Err(unavailable());
            }
            let snapshot = fetch_sync("getRepo", None)?;
            if snapshot.status != 200 {
                return Err(unavailable());
            }
            break crate::labyrinth::repo_proof::verify_revocation_inventory(
                &snapshot.body,
                sender_did,
                head_cid,
                head_rev,
                &atproto_key,
            )
            .map_err(|_| unverified())?;
        };
        crate::labyrinth::repo_proof::observe_pds_repo_rev_floor(
            &self.db,
            sender_did,
            head_rev,
            self.hooks.now_ms(),
        )
        .map_err(MLSError::Cryptography)?;
        let records = self
            .list_pds_revocations_or_tombstone(&pds_endpoint, sender_did, authenticated.len())?
            .ok_or_else(unavailable)?;
        let rev_prefix = format!(
            "at://{sender_did}/{}/",
            super::deletion_authority::DEVICE_REVOCATION_COLLECTION
        );
        // A self-deletion is judged against this conversation's applied deletions, so only a
        // sender with none is cacheable as "not deleted" across conversations.
        let mut saw_self_deletion = false;
        let mut listed = Vec::with_capacity(records.len());
        for row in &records {
            let rkey = row["uri"]
                .as_str()
                .and_then(|uri| uri.strip_prefix(&rev_prefix))
                .ok_or_else(unverified)?;
            let cid = row["cid"].as_str().ok_or_else(unverified)?;
            let (actual, _) =
                crate::labyrinth::repo_proof::encode_atproto_json_record_dagcbor(&row["value"])
                    .map_err(|_| unverified())?;
            if actual.to_string() != cid {
                return Err(unverified());
            }
            listed.push((rkey.to_owned(), cid.to_owned()));
        }
        listed.sort_unstable();
        if listed != authenticated {
            return Err(unverified());
        }
        for rec_entry in &records {
            let Some(uri) = rec_entry.get("uri").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(rkey) = uri
                .strip_prefix(&rev_prefix)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('/'))
            else {
                continue;
            };
            let Some(val) = rec_entry.get("value") else {
                continue;
            };
            let is_self_deletion = val.get("actorDeviceId").and_then(serde_json::Value::as_str)
                == Some(rkey)
                && val
                    .get("targetDeviceId")
                    .and_then(serde_json::Value::as_str)
                    == Some(rkey)
                && val
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|r| {
                        r.starts_with(
                            super::deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX,
                        )
                    });
            if !is_self_deletion {
                continue;
            }
            saw_self_deletion = true;
            let Some(rev_cid) = rec_entry
                .get("cid")
                .and_then(serde_json::Value::as_str)
                .filter(|c| !c.is_empty())
            else {
                return Err(MLSError::InvalidState("ArchiveDeletionUnverified".into()));
            };
            let device_car = self
                .fetch_pds_record_car(
                    &pds_endpoint,
                    sender_did,
                    super::deletion_authority::DEVICE_RECORD_COLLECTION,
                    rkey,
                )
                .map_err(|_| {
                    MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into())
                })?;
            let revocation_car = self
                .fetch_pds_record_car(
                    &pds_endpoint,
                    sender_did,
                    super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                    rkey,
                )
                .map_err(|_| {
                    MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into())
                })?;
            let (_, dev_rev) = crate::labyrinth::repo_proof::verify_car_record_proof_with_rev(
                &device_car,
                sender_did,
                super::deletion_authority::DEVICE_RECORD_COLLECTION,
                rkey,
                &atproto_key,
            )
            .map_err(|_| MLSError::InvalidState("ArchiveDeletionUnverified".into()))?;
            crate::labyrinth::repo_proof::observe_pds_repo_rev_floor(
                &self.db,
                sender_did,
                &dev_rev,
                self.hooks.now_ms(),
            )
            .map_err(MLSError::Cryptography)?;
            let (_, rev_rev) = crate::labyrinth::repo_proof::verify_car_record_json_match_with_rev(
                &revocation_car,
                sender_did,
                super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                rkey,
                Some(rev_cid),
                val,
                &atproto_key,
            )
            .map_err(|_| MLSError::InvalidState("ArchiveDeletionUnverified".into()))?;
            crate::labyrinth::repo_proof::observe_pds_repo_rev_floor(
                &self.db,
                sender_did,
                &rev_rev,
                self.hooks.now_ms(),
            )
            .map_err(MLSError::Cryptography)?;
            let verified = super::deletion_authority::verify_foreign_self_deletion_from_cars(
                &device_car,
                &revocation_car,
                sender_did,
                rkey,
                &doc_bytes,
            )
            .ok_or_else(|| MLSError::InvalidState("ArchiveDeletionUnverified".into()))?;
            // A matching operation must have passed sequencer and device proof
            // verification specifically in this conversation.
            let recorded = self
                .db
                .read_tx(|tx| {
                    tx.get_labyrinth_state(&super::chat_wire::account_deletion_key(
                        conversation_id,
                        sender_did,
                    ))
                })?
                .and_then(|raw| super::deletion_authority::AppliedAccountDeletion::decode(&raw));
            if !recorded
                .as_ref()
                .and_then(|m| m.operation(&verified.operation_id))
                .is_some_and(|op| op.actor_device_id == verified.actor_device_id)
            {
                return Err(unverified());
            }
        }
        Ok((false, !saw_self_deletion))
    }

    pub fn open_rescued_owner_batch(
        &self,
        batch_json: &[u8],
    ) -> Result<Vec<(String, Option<String>, Vec<u8>)>, MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return self.offline_open_rescued_owner_batch(batch_json);
        }
        let batch: labyrinth::records::OwnerBatch = serde_json::from_slice(batch_json)
            .map_err(|e| MLSError::Cryptography(e.to_string()))?;
        self.pin_native_conversation(&batch.thread_id)?;
        let conversation_id = batch.thread_id.clone();
        let (prefetched_state, preverified_deletions) =
            self.preverify_conversation_deletions(&conversation_id)?;
        let mut messages = self.native_archive_run(async {
            let mut session = self
                .native_archive_deps_preverified(preverified_deletions)?
                .open()
                .await
                .map_err(native_archive_error)?
                .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
            session
                .open_owner_record(batch)
                .await
                .map_err(native_archive_error)
        })?;
        let tombstoned_dids =
            self.apply_listed_account_deletions(&conversation_id, &messages, prefetched_state)?;
        Self::hide_deleted_accounts(&self.db, &conversation_id, &tombstoned_dids, &mut messages)?;
        messages
            .into_iter()
            .map(|message| {
                if message.archived_receipt.is_none() || message.frame_nonce.is_none() {
                    return Err(MLSError::Cryptography(
                        "owner frame missing I13 evidence".into(),
                    ));
                }
                crate::orchestrator::MLSMessagePayload::decode(&message.frame).map_err(|e| {
                    MLSError::Cryptography(format!("invalid canonical owner frame: {e}"))
                })?;
                Ok((message.message_id, message.sender, message.frame))
            })
            .collect()
    }

    pub fn restore_conversation_from_owner_mailbox(
        &self,
        conversation_id: &str,
    ) -> Result<u32, MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return self.offline_restore_conversation_from_owner_mailbox(conversation_id);
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.restore_conversation_under_archive_lock(conversation_id)
            .map(|restored| restored.count)
    }

    /// Ask for `conversation_id`'s earlier history to be restored by the next archive flush.
    ///
    /// A Welcome join used to restore inline, which held the sync that joined for the whole
    /// mailbox and Space read (seconds) before any message could arrive. The join records
    /// the request instead and [`Self::flush_labyrinth_queue_report`], which the platform
    /// already runs in the background after every change, performs it.
    pub(super) fn defer_join_history_restore(&self, conversation_id: &str) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            let mut pending = read_join_restores(tx.get_account_meta(JOIN_RESTORE_PENDING_KEY)?);
            pending.insert(conversation_id.to_owned(), 0);
            tx.put_account_meta(
                JOIN_RESTORE_PENDING_KEY,
                &serde_json::to_string(&pending)?,
                now_ms,
            )
        })
    }

    /// Run every restore a join deferred. A restore that fails stays requested for the next
    /// flush, up to [`JOIN_RESTORE_MAX_ATTEMPTS`]; its failure never fails the flush, as the
    /// inline restore's never failed the join.
    fn run_deferred_join_restores(&self, restore: impl Fn(&str) -> Result<u32, MLSError>) {
        let Ok(pending) = self
            .db
            .read_tx(|tx| Ok(read_join_restores(tx.get_account_meta(JOIN_RESTORE_PENDING_KEY)?)))
        else {
            return;
        };
        for conversation_id in pending.keys() {
            if self.is_handle_closed() {
                return;
            }
            let outcome = restore(conversation_id);
            if let Err(error) = &outcome {
                tracing::warn!(conversation_id, %error, "deferred join history restore failed");
            }
            let now_ms = self.hooks.now_ms();
            let _ = self.db.write_tx(|tx| {
                let mut pending =
                    read_join_restores(tx.get_account_meta(JOIN_RESTORE_PENDING_KEY)?);
                let attempts = pending.get(conversation_id).copied().unwrap_or(0) + 1;
                if outcome.is_ok() || attempts >= JOIN_RESTORE_MAX_ATTEMPTS {
                    pending.remove(conversation_id);
                } else {
                    pending.insert(conversation_id.clone(), attempts);
                }
                if pending.is_empty() {
                    tx.delete_account_meta(JOIN_RESTORE_PENDING_KEY)
                } else {
                    tx.put_account_meta(
                        JOIN_RESTORE_PENDING_KEY,
                        &serde_json::to_string(&pending)?,
                        now_ms,
                    )
                }
            });
        }
    }

    fn restore_conversation_under_archive_lock(
        &self,
        conversation_id: &str,
    ) -> Result<RestoredHistory, MLSError> {
        self.pin_native_conversation(conversation_id)?;
        let local_has_self = match self.list_members(conversation_id) {
            Ok(members) => Some(members.iter().any(|did| did == &self.normalized_did)),
            Err(MLSError::GroupNotFound { .. }) => None,
            Err(error) => return Err(error),
        };
        let (prefetched_state, preverified_deletions) =
            self.preverify_conversation_deletions(conversation_id)?;
        let restored = self.native_archive_run(async {
            let deps = self.native_archive_deps_preverified(preverified_deletions)?;
            // A verified local roster that excludes this account is sufficient removal proof.
            // Without MLS state, the home DS's ConversationNotFound or NotEntitled is only a lead
            // (`Some(conversation unknown)`): authenticated owner evidence must pin the
            // conversation Space, and that Space's own authority must deny this account. An
            // unknown conversation without owner evidence has nothing to restore. Generic
            // 400/401/403 and directory errors fail closed.
            let (owner_only, denial_lead) = match local_has_self {
                Some(has_self) => (!has_self, None),
                None => match deps
                    .transport
                    .query(
                        "blue.catbird.chat.getConversationState",
                        &[("conversationId", conversation_id.to_owned())],
                    )
                    .await
                {
                    Ok(_) => (false, None),
                    Err(error)
                        if matches!(error.status, 400 | 404)
                            && error.error.as_deref() == Some("ConversationNotFound") =>
                    {
                        (false, Some(true))
                    }
                    Err(error)
                        if error.status == 400
                            && error.error.as_deref() == Some("NotEntitled") =>
                    {
                        (false, Some(false))
                    }
                    Err(error)
                        if error.status == 0
                            && self
                                .load_offline_thread_bindings(conversation_id)
                                .ok()
                                .flatten()
                                .is_some() =>
                    {
                        (false, None)
                    }
                    Err(error) => {
                        return Err(native_archive_error(crate::labyrinth::map_error(
                            crate::labyrinth::transport::map_xrpc_error(error),
                        )))
                    }
                },
            };
            // Use the fresh open only for this immediate read. Owner evidence or a
            // change in offline bindings forces a new sync before reading history.
            let mut session = deps
                .open_for_native_restore()
                .await
                .map_err(native_archive_error)?
                .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
            if let Some(bindings) = self.load_offline_thread_bindings(conversation_id)? {
                session
                    .import_thread_bindings(bindings)
                    .map_err(native_archive_error)?;
            }
            if owner_only {
                // The owner mailbox carries this account's delete-for-me tombstones. They
                // must reach `apply_history_erasures` here too, or a message another device
                // deleted after this one left the conversation stays on this device.
                return session
                    .load_owner_history_page(conversation_id)
                    .await
                    .map(|page| {
                        if !page.missing_receipt_seqs.is_empty() {
                            tracing::warn!(
                                conversation_id,
                                missing_count = page.missing_receipt_seqs.len(),
                                missing_receipt_seqs = ?page.missing_receipt_seqs,
                                "labyrinth restore (owner-only): missing I13 receipt sequence gaps detected"
                            );
                        }
                        (
                            page.messages,
                            0,
                            page.redacted,
                            page.deleted_for_me,
                            page.control_seqs,
                            page.missing_receipt_seqs,
                        )
                    })
                    .map_err(native_archive_error);
            }
            if let Some(conversation_unknown) = denial_lead {
                let page = session
                    .load_owner_history_page(conversation_id)
                    .await
                    .map_err(native_archive_error)?;
                if conversation_unknown && page.messages.is_empty() {
                    return Ok((
                        page.messages,
                        0,
                        page.redacted,
                        page.deleted_for_me,
                        page.control_seqs,
                        page.missing_receipt_seqs,
                    ));
                }
                let owner = page.messages;
                self.pin_native_conversation_from_owner_history(conversation_id, &owner)?;
                // `denial_lead` requires fresh authority refusal (`relaySpaceCredential` signed
                // `catbird-space-denial+jwt`); evict any pre-removal cached Space JWT so the
                // subsequent read asks the Space authority directly.
                self.space_auth_cache.clear();
            }
            let (session, history) = session
                .load_history(conversation_id, labyrinth::store::TimeRange::ALL)
                .await
                .map_err(native_archive_error)?;
            let exported_bindings = session.export_thread_bindings(conversation_id);
            if !exported_bindings.receipt_key_bindings.is_empty()
                || !exported_bindings.member_device_bindings.is_empty()
            {
                let _ = self.persist_offline_thread_bindings(&exported_bindings);
            }
            if denial_lead.is_some() && history.space_readable {
                return Err(MLSError::InvalidState(
                    "ArchiveRemovalUnverified".into(),
                ));
            }
            if history.undecryptable != 0 {
                return Err(MLSError::Cryptography("conversation archive contains corrupt or unverified frames".into()));
            }
            if history.not_recipient != 0 {
                tracing::debug!(conversation_id, skipped = history.not_recipient,
                    "labyrinth restore: skipped authenticated records outside this account's recipient interval");
            }
            if !history.shredded.is_empty() {
                tracing::debug!(conversation_id, skipped = history.shredded.len(),
                    "labyrinth restore: skipped records whose key material was intentionally shredded");
            }
            if !history.missing_receipt_seqs.is_empty() {
                tracing::warn!(
                    conversation_id,
                    missing_count = history.missing_receipt_seqs.len(),
                    missing_receipt_seqs = ?history.missing_receipt_seqs,
                    "labyrinth restore: missing I13 receipt sequence gaps detected"
                );
            }
            Ok((
                history.messages,
                history.rejected,
                history.redacted,
                history.deleted_for_me,
                history.control_seqs,
                history.missing_receipt_seqs,
            ))
        })?;
        let (
            mut history,
            rejected,
            redacted,
            deleted_for_me,
            control_seqs,
            missing_receipt_seqs,
        ) = restored;
        self.verify_restored_v6_bindings_against_local_conversation(conversation_id, &history)?;
        self.apply_history_erasures(conversation_id, &redacted, &deleted_for_me)?;
        if rejected > 0 {
            tracing::warn!(
                conversation_id,
                rejected,
                "labyrinth restore: ignored witness copies that contradict accepted archive copies"
            );
        }
        let tombstoned_dids =
            self.apply_listed_account_deletions(conversation_id, &history, prefetched_state)?;
        let accounted_seqs = self.db.read_tx(|tx| {
            super::missed_history::accounted_seqs(
                tx,
                conversation_id,
                history.iter().filter_map(|message| {
                    let receipt = &message.archived_receipt.as_ref()?.signed.payload;
                    Some(super::missed_history::ArchivedAs {
                        sender: message.sender.as_deref(),
                        seq: receipt.seq,
                        issued_at_ms: receipt.issued_at_ms,
                    })
                }),
                control_seqs,
                &tombstoned_dids,
            )
        })?;
        let deleted =
            Self::hide_deleted_accounts(&self.db, conversation_id, &tombstoned_dids, &mut history)?;
        if deleted > 0 {
            tracing::info!(
                conversation_id,
                deleted,
                "labyrinth restore: hid archive copies of deleted accounts' messages"
            );
        }
        let copies = native_restore_copies(conversation_id, &self.normalized_did, history)?;
        let (count, skipped, gaps_changed) = self.db.write_tx(|tx| {
            // Erased on this device: a restore never brings back a copy its marker covers.
            let copies = retain_unerased_copies(tx, conversation_id, &copies)?;
            let mut chosen = Vec::new();
            let mut skipped = 0usize;
            for group in copies.values() {
                let message_id = &group[0].0.message_id;
                let local = tx.get_conversation_message(conversation_id, message_id)?;
                // A placeholder under the original message id is the ordinary undecryptable
                // case. A pruned entry has no message id on the wire, so its unavailable
                // placeholder is keyed by entry id; replace that distinct row only when the
                // exact signed receipt and original-sender attestation bind it to one copy.
                let mut gap_key = None;
                for key in [
                    super::chat_wire::undecryptable_evidence_key(conversation_id, message_id),
                    super::chat_wire::unavailable_message_key(conversation_id, message_id),
                ] {
                    if gap_key.is_none() && tx.get_labyrinth_state(&key)?.is_some() {
                        gap_key = Some(key);
                    }
                }
                let direct_gap = local.is_some() && gap_key.is_some();
                let bound_placeholder = if local.is_none() {
                    bound_unavailable_placeholder(tx, conversation_id, group)?
                } else {
                    None
                };
                if let Some((_, evidence_key)) = &bound_placeholder {
                    gap_key = Some(evidence_key.clone());
                }
                let replaced_placeholder_id = bound_placeholder
                    .as_ref()
                    .map(|(placeholder, _)| placeholder.message_id.clone());
                let effective_local = local.as_ref().or_else(|| {
                    bound_placeholder
                        .as_ref()
                        .map(|(placeholder, _)| placeholder)
                });
                let gap = direct_gap || bound_placeholder.is_some();
                match select_restore_copy(group, effective_local, gap) {
                    Some(copy) => chosen.push((
                        copy,
                        local.is_none() || gap,
                        if gap { gap_key } else { None },
                        replaced_placeholder_id,
                    )),
                    None => skipped += 1,
                }
            }
            chosen.sort_by(|((a, _, _), _, _, _), ((b, _, _), _, _, _)| {
                a.seq
                    .cmp(&b.seq)
                    .then_with(|| a.message_id.cmp(&b.message_id))
            });
            let mut count: u32 = 0;
            let mut resolved_message_ids = std::collections::BTreeSet::new();
            for ((row, evidence, _), write, gap_key, replaced_placeholder_id) in &chosen {
                resolved_message_ids.insert(row.message_id.clone());
                if let Some(placeholder_id) = replaced_placeholder_id {
                    resolved_message_ids.insert(placeholder_id.clone());
                    tx.conn()
                        .execute(
                            "DELETE FROM messages WHERE conversation_id = ?1 AND message_id = ?2",
                            rusqlite::params![conversation_id, placeholder_id],
                        )
                        .map_err(|e| {
                            MLSError::Internal(format!(
                                "replace authenticated unavailable placeholder: {e}"
                            ))
                        })?;
                }
                if *write {
                    tx.insert_message(row)?;
                    count += 1;
                }
                // The verified copy now stands in for the authenticated gap row.
                if let Some(gap_key) = gap_key {
                    tx.conn()
                        .execute(
                            "DELETE FROM labyrinth_state WHERE state_key = ?1",
                            [gap_key],
                        )
                        .map_err(|e| {
                            MLSError::Internal(format!("clear undecryptable evidence: {e}"))
                        })?;
                }
                tx.put_labyrinth_state(
                    &format!("native.message:{conversation_id}:{}", row.message_id),
                    &serde_json::to_vec(evidence).map_err(|e| MLSError::Internal(e.to_string()))?,
                    self.hooks.now_ms(),
                )?;
            }
            // Archive recovery does not create MLS state or advance a live delivery cursor.
            if tx.get_conversation(conversation_id)?.is_none() {
                if let Some(((row, _, receipt), _, _, _)) = chosen.last() {
                    tx.upsert_conversation(&ConversationRow {
                        conversation_id: conversation_id.into(),
                        group_id: row.group_id.clone(),
                        generation: i64::try_from(receipt.generation).map_err(|_| {
                            MLSError::Cryptography("archive generation overflow".into())
                        })?,
                        epoch: row.epoch,
                        last_seq: 0,
                        sequencer_did: receipt.sequencer_did.clone(),
                        space_uri: None,
                        title: None,
                        unread_count: 0,
                        updated_at_ms: self.hooks.now_ms(),
                    })?;
                }
            }
            let gaps_changed = super::history_gaps::reconcile_archive_restore(
                tx,
                conversation_id,
                &missing_receipt_seqs,
                &accounted_seqs,
                &resolved_message_ids,
                self.hooks.now_ms(),
            )?;
            Ok((count, skipped, gaps_changed))
        })?;
        if skipped > 0 {
            tracing::warn!(
                conversation_id,
                skipped,
                "labyrinth restore: skipped message ids whose archive copies disagree"
            );
        }
        self.notify_archive_restore_changes(conversation_id, count, gaps_changed);
        Ok(RestoredHistory {
            count,
            accounted_seqs,
        })
    }

    fn notify_archive_restore_changes(
        &self,
        conversation_id: &str,
        restored_count: u32,
        gaps_changed: bool,
    ) {
        if restored_count > 0 {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        if restored_count > 0 || gaps_changed {
            self.notify(PlatformChangeEvent::MessagesUpdated {
                conversation_id: conversation_id.into(),
            });
        }
    }

    fn verify_restored_v6_bindings_against_local_conversation(
        &self,
        conversation_id: &str,
        messages: &[labyrinth::client::LoadedMessage],
    ) -> Result<(), MLSError> {
        if !messages.iter().any(|m| m.mls_binding.is_some()) {
            return Ok(());
        }
        let convo = self.db.read_tx(|tx| tx.get_conversation(conversation_id))?;
        let Some(convo) = convo else {
            return Ok(());
        };
        let convo_gen = u64::try_from(convo.generation).ok();
        let canonical_space = convo
            .space_uri
            .as_deref()
            .and_then(|raw| labyrinth::store::space::SpaceRef::parse(raw).ok())
            .map(|r| r.to_string());
        for msg in messages {
            if msg.mls_binding.is_none() {
                continue;
            }
            let same_gen = convo_gen.is_some_and(|g| {
                msg.archived_receipt
                    .as_ref()
                    .is_some_and(|r| r.generation == g)
            });
            let expected_gid = same_gen.then_some(convo.group_id.as_slice());
            let expected_space = same_gen.then_some(canonical_space.as_deref()).flatten();
            super::partridge_leaf_ext::verify_loaded_message_mls_binding(
                msg,
                expected_gid,
                expected_space,
                None,
            )?;
        }
        Ok(())
    }

    /// **Explicit user-triggered Hard Shred Compaction Cut** (`Workstream D §2`).
    ///
    /// Strictly user-triggered — never run on background timers or automatic eviction schedules.
    /// 1. Runs `labyrinth::Labyrinth::hard_shred_compaction_cut_with_report`, cutting Epoch
    ///    `k + 1` with `encrypted_prev_root = None`, sealing the surviving punctured `table`,
    ///    and re-targeting active virtual recovery devices / shares.
    /// 2. Zeroizes and evicts all pre-cut epoch roots from SQLCipher / `StateVault`.
    /// 3. Updates local `partridge_epoch_anchor:{own_did}` and `0xFF02`
    ///    `PartridgeEpochFloorExt` to Epoch `k + 1`, and marks all active MLS conversations
    ///    with `partridge_leaf_refresh_needed:{cid}` for a lightweight `self_update` refresh.
    pub fn hard_shred_partridge_vault(
        &self,
        table: &labyrinth::vault_key_table::VaultKeyTable,
    ) -> Result<PartridgeHardShredReport, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        self.ensure_recovery_share_home_service_pin()?;
        let _receipt_guard = self.lock_recovery_receipts()?;
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.evict_native_session();
        let existing_genesis = self.db.read_tx(|tx| {
            super::partridge_leaf_ext::load_partridge_genesis_id(tx, &self.normalized_did)
        })?;
        let (session, report, resolved_genesis, own_pub) = self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            let genesis_id = match existing_genesis {
                Some(g) => Some(g),
                None => session.resolve_own_genesis_id().await.ok(),
            };
            self.finish_pending_removals(&mut session).await?;
            let report = session
                .hard_shred_partridge_vault(table)
                .await
                .map_err(native_archive_error)?;
            let own_pub = session.latest_public().ok();
            Ok::<_, MLSError>((session, report, genesis_id, own_pub))
        })?;
        let now_ms = self.hooks.now_ms();
        let (evicted_pre_cut_root_count, marked_conversations_for_leaf_refresh, new_leaf_ext) =
            self.db.write_tx(|tx| {
                // 1. Zeroize & delete every pre-cut cached `owner_epoch_root:<seq>` row in SQLCipher.
                let pre_cut_keys: Vec<String> = {
                    let mut stmt = tx
                        .conn()
                        .prepare(
                            "SELECT state_key FROM labyrinth_state WHERE state_key LIKE 'owner_epoch_root:%'",
                        )
                        .map_err(|e| {
                            MLSError::Internal(format!("scan pre-cut owner_epoch_root keys: {e}"))
                        })?;
                    let rows = stmt
                        .query_map([], |row| row.get::<_, String>(0))
                        .map_err(|e| {
                            MLSError::Internal(format!("query pre-cut owner_epoch_root keys: {e}"))
                        })?;
                    let mut keys = Vec::new();
                    for row in rows {
                        let k = row.map_err(|e| {
                            MLSError::Internal(format!("read owner_epoch_root key: {e}"))
                        })?;
                        if let Some(seq_str) = k.strip_prefix("owner_epoch_root:") {
                            if let Ok(seq) = seq_str.parse::<u64>() {
                                if seq < report.new_epoch {
                                    keys.push(k);
                                }
                            }
                        }
                    }
                    keys
                };
                for key in &pre_cut_keys {
                    tx.conn()
                        .execute(
                            "UPDATE labyrinth_state SET value_bytes = zeroblob(length(value_bytes)) WHERE state_key = ?1",
                            [key],
                        )
                        .map_err(|e| {
                            MLSError::Internal(format!("zeroize pre-cut root {key}: {e}"))
                        })?;
                    tx.conn()
                        .execute("DELETE FROM labyrinth_state WHERE state_key = ?1", [key])
                        .map_err(|e| {
                            MLSError::Internal(format!("evict pre-cut root {key}: {e}"))
                        })?;
                }

                // 2. Update status_json + monotonic anchor + 0xFF02 leaf ext snapshot to Epoch k + 1.
                if let Some(raw) = tx.get_labyrinth_state("status_json")? {
                    if let Ok(mut st) = serde_json::from_slice::<LabyrinthBackupStatus>(&raw) {
                        st.archive_established = true;
                        st.epoch_seq = report.new_epoch;
                        st.pending_directory_epoch = session.pending_directory_epoch();
                        if session.directory_publish_attempted() {
                            st.directory_publication_retry_count =
                                st.directory_publication_retry_count.saturating_add(1);
                        }
                        st.directory_publication_error =
                            session.directory_publish_error().map(str::to_owned);
                        st.directory_publication_stalled = st.pending_directory_epoch.is_some()
                            && st.directory_publication_error.is_some();
                        if report.rekeyed_recovery_code.is_some() {
                            st.has_recovery_code = true;
                            st.recovery_needs_attention = true;
                        }
                        if !report.rekeyed_passkeys.is_empty() {
                            st.has_passkey_prf = false;
                        }
                        tx.put_labyrinth_state(
                            "status_json",
                            &serde_json::to_vec(&st)
                                .map_err(|e| MLSError::Internal(e.to_string()))?,
                            now_ms,
                        )?;
                    }
                }
                let mut new_leaf_ext = None;
                if let Some(ref own_pub) = own_pub {
                    let anchor_key = chat_wire::partridge_epoch_anchor_key(&self.normalized_did);
                    tx.put_account_meta(
                        &anchor_key,
                        &chat_wire::encode_partridge_epoch_anchor(own_pub.seq, &own_pub.head),
                        now_ms,
                    )?;
                    if let Some(genesis_id) = resolved_genesis {
                        let ext = super::partridge_leaf_ext::PartridgeEpochFloorExt {
                            genesis_id,
                            epoch_floor: own_pub.seq,
                            epoch_pk_hash:
                                super::partridge_leaf_ext::derive_partridge_epoch_pk_hash(
                                    &own_pub.keys.enc.to_bytes(),
                                ),
                        };
                        let _ =
                            super::partridge_leaf_ext::persist_own_partridge_epoch_floor_ext_tx(
                                tx,
                                &self.normalized_did,
                                &ext,
                                now_ms,
                            )?;
                        new_leaf_ext = Some(ext);
                    }
                }

                // 3. Mark all active MLS conversations for a lightweight 0xFF02 self_update refresh.
                let marked =
                    super::partridge_leaf_ext::mark_active_conversations_for_leaf_refresh_tx(
                        tx,
                        report.new_epoch,
                        now_ms,
                    )?;
                Ok((pre_cut_keys.len(), marked, new_leaf_ext))
            })?;
        self.evict_native_session();
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
            epoch_seq: report.new_epoch,
        });
        Ok(PartridgeHardShredReport {
            new_epoch: report.new_epoch,
            evicted_pre_cut_root_count,
            marked_conversations_for_leaf_refresh,
            new_leaf_ext,
            rekeyed_recovery_code: report.rekeyed_recovery_code,
            rekeyed_passkeys: report
                .rekeyed_passkeys
                .into_iter()
                .map(|id| id.to_vec())
                .collect(),
            exclusions: report
                .exclusions
                .into_iter()
                .map(|excluded| LabyrinthRotationExclusion {
                    device_key_hex: excluded.device_key.map(hex::encode),
                    reason: excluded.reason,
                    recovery_method: excluded
                        .recovery_method
                        .map(|method| method.as_str().to_owned()),
                })
                .collect(),
        })
    }

    /// Load and authenticate the active [`labyrinth::vault_key_table::VaultKeyTable`] from the
    /// most recent Hard Shred Compaction Cut epoch (`Workstream D §2`), if any.
    pub fn load_vault_key_table(
        &self,
    ) -> Result<Option<labyrinth::vault_key_table::VaultKeyTable>, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .open()
                .await
                .map_err(native_archive_error)?
                .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
            session
                .load_vault_key_table()
                .await
                .map_err(native_archive_error)
        })
    }

    /// Archive an owner-mode message under a GGM puncturable slot `(conversation_id, bucket_id,
    /// slot_index)` in `table` (`Workstream D §2`).
    #[allow(clippy::too_many_arguments)]
    pub fn archive_owner_ggm(
        &self,
        conversation_id: &str,
        message_id: &str,
        timestamp_ms: u64,
        frame: &[u8],
        bucket_id: u32,
        slot_index: u16,
        table: &labyrinth::vault_key_table::VaultKeyTable,
    ) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            session
                .archive_owner_ggm(
                    conversation_id,
                    message_id,
                    timestamp_ms,
                    frame,
                    bucket_id,
                    slot_index,
                    table,
                )
                .await
                .map_err(native_archive_error)
        })
    }

    /// Archive an `I13` receipt-committed owner-mode message under a GGM puncturable slot
    /// `(conversation_id, bucket_id, slot_index)` in `table` (`Workstream D §2`).
    #[allow(clippy::too_many_arguments)]
    pub fn archive_owner_ggm_committed(
        &self,
        conversation_id: &str,
        message_id: &str,
        timestamp_ms: u64,
        frame_nonce: &[u8; 32],
        frame: &[u8],
        receipt: &labyrinth::message::ArchivedReceipt,
        bucket_id: u32,
        slot_index: u16,
        table: &labyrinth::vault_key_table::VaultKeyTable,
    ) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            session
                .archive_owner_ggm_committed(
                    conversation_id,
                    message_id,
                    timestamp_ms,
                    frame_nonce,
                    frame,
                    receipt,
                    bucket_id,
                    slot_index,
                    table,
                )
                .await
                .map_err(native_archive_error)
        })
    }

    /// Permanently puncture `(conversation_id, bucket_id, slot_index)` in `table` so that slot's
    /// derived message key becomes cryptographically uncomputable after the next explicit
    /// [`Self::hard_shred_partridge_vault`] compaction cut (`Workstream D §2`).
    pub fn puncture_vault_message_key(
        &self,
        table: &mut labyrinth::vault_key_table::VaultKeyTable,
        conversation_id: &str,
        bucket_id: u32,
        slot_index: u16,
    ) -> Result<bool, MLSError> {
        crate::labyrinth::LabyrinthSession::puncture_vault_message_key(
            table,
            conversation_id,
            bucket_id,
            slot_index,
        )
        .map_err(native_archive_error)
    }

    fn rotate_native_archive(
        &self,
        target_device_id: Option<&str>,
    ) -> Result<NativeRotationResult, MLSError> {
        let key = target_device_id.map(|id| {
            hex::decode(id.trim()).ok().and_then(|raw| <[u8; 32]>::try_from(raw).ok())
                .ok_or_else(|| MLSError::invalid_input("target_device_id must resolve to a 32-byte Labyrinth device key; UUID-only revocation is not supported"))
        }).transpose()?;
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            let now_ms = self.hooks.now_ms();
            if let Some((remote_seq, remote_root)) =
                self.rotate_mailbox_epoch_if_supported(key.as_ref(), now_ms)?
            {
                self.db.write_tx(|tx| {
                    tx.put_labyrinth_state(
                        &owner_epoch_root_key(remote_seq),
                        remote_root.as_slice(),
                        now_ms,
                    )
                })?;
                return Ok(NativeRotationResult {
                    new_epoch: remote_seq,
                    exclusions: Vec::new(),
                    rekeyed_recovery_code: None,
                    rekeyed_passkeys: Vec::new(),
                });
            }
            if target_device_id.is_some() {
                return Err(MLSError::invalid_input(
                    "revocation requires an authenticated mailbox device key",
                ));
            }
            let next_seq = self.labyrinth_status()?.epoch_seq.saturating_add(1);
            self.db.write_tx(|tx| {
                let _ = ensure_owner_epoch_root(tx, next_seq, now_ms, &self.hooks)?;
                Ok(())
            })?;
            return Ok(NativeRotationResult {
                new_epoch: next_seq,
                exclusions: Vec::new(),
                rekeyed_recovery_code: None,
                rekeyed_passkeys: Vec::new(),
            });
        }
        // Even a v2 method invokes the configured share store on removal.
        // Prove the account's home DS before a rotation can reach that path;
        // a v3 share must never be silently left live on an unproven service.
        self.ensure_recovery_share_home_service_pin()?;
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            // Targeted revocation and ordinary rotation both report every dropped member,
            // including recovery bundles past their TTL.
            let report = match key {
                Some(key) => session.revoke_device(key).await,
                None => session.rotate_epoch().await,
            }
            .map_err(native_archive_error)?;
            if let Err(error) =
                self.save_native_archive_status(&session, report.rekeyed_recovery_code.is_some())
            {
                tracing::warn!(%error, "archive rotation committed but status refresh failed");
            }
            Ok(NativeRotationResult {
                new_epoch: report.new_epoch,
                exclusions: report
                    .exclusions
                    .into_iter()
                    .map(|excluded| LabyrinthRotationExclusion {
                        device_key_hex: excluded.device_key.map(hex::encode),
                        reason: excluded.reason,
                        recovery_method: excluded
                            .recovery_method
                            .map(|method| method.as_str().to_owned()),
                    })
                    .collect(),
                rekeyed_recovery_code: report.rekeyed_recovery_code,
                rekeyed_passkeys: report
                    .rekeyed_passkeys
                    .into_iter()
                    .map(|id| id.to_vec())
                    .collect(),
            })
        })
    }

    pub fn restore_with_passkey_prf(
        &self,
        credential_id: Vec<u8>,
        prf_output_32: Vec<u8>,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        if credential_id.is_empty() || prf_output_32.len() != 32 {
            return Err(MLSError::invalid_input(
                "passkey PRF restore requires non-empty credential_id and 32-byte PRF output",
            ));
        }
        let prf_output_32 = Zeroizing::new(prf_output_32);
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return self.offline_restore_with_passkey_prf(&credential_id, &prf_output_32);
        }
        if self
            .db
            .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))?
            .is_none()
        {
            self.enroll_device(
                &super::REQUIRED_LABYRINTH_OAUTH_SCOPES
                    .iter()
                    .map(|scope| (*scope).to_owned())
                    .collect::<Vec<_>>(),
            )?;
        }
        let requires_share = self.native_archive_run(async {
            self.native_archive_deps()?
                .passkey_recovery_requires_share(&credential_id, &prf_output_32)
                .await
                .map_err(native_archive_error)
        })?;
        if requires_share {
            self.ensure_recovery_share_home_service_pin()?;
        }
        let status = {
            let _guard = self
                .outbox_flush_lock
                .lock()
                .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
            self.native_archive_run(async {
                let session = self
                    .native_archive_deps()?
                    .restore_with_passkey_prf(&credential_id, &prf_output_32)
                    .await
                    .map_err(native_archive_error)?;
                self.persist_recovery_chain_proof_from_session(&session)
                    .await;
                self.save_native_archive_status(&session, false)
            })?
        };
        let now_ms = self.hooks.now_ms();
        let updated = self.db.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("archive status missing".into()))?;
            let mut st: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            st.has_passkey_prf = true;
            st.rotation_exclusions
                .retain(|exclusion| exclusion.recovery_method.as_deref() != Some("passkey"));
            tx.put_labyrinth_state("passkey_credential_id", &credential_id, now_ms)?;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms,
            )?;
            Ok(st)
        })?;
        self.finish_pending_approval_after_archive_promotion(
            status.pending_directory_epoch.is_none(),
        );
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
            epoch_seq: updated.epoch_seq,
        });
        Ok(updated)
    }

    pub(super) fn ensure_native_archive_ready_for_otc_offer(&self) -> Result<(), MLSError> {
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return Ok(());
        }
        if self
            .db
            .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))?
            .is_none()
        {
            return Ok(());
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let deps = self.native_archive_deps()?;
            let session = match deps.clone().open().await.map_err(native_archive_error)? {
                Some(session) => session,
                None => deps.enable().await.map_err(native_archive_error)?,
            };
            let status = self.save_native_archive_status(&session, false)?;
            if let Some(error) = status.directory_publication_error {
                return Err(MLSError::InvalidState(format!(
                    "archive directory is not ready for an OTC offer: {error}"
                )));
            }
            if let Some(epoch) = status.pending_directory_epoch {
                return Err(MLSError::InvalidState(format!(
                    "archive epoch {epoch} is still pending directory publication"
                )));
            }
            Ok(())
        })
    }

    pub(super) fn start_live_otc_pairing(
        &self,
        six_digit_code: &str,
    ) -> Result<OtcInitiatedSession, MLSError> {
        let parsed = labyrinth::otc::OneTimeCode::parse(six_digit_code)
            .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;
        let code_digest: [u8; 32] = sha2::Sha256::digest(parsed.as_str().as_bytes()).into();
        if self
            .db
            .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))?
            .is_none()
        {
            self.enroll_device(
                &super::REQUIRED_LABYRINTH_OAUTH_SCOPES
                    .iter()
                    .map(|scope| (*scope).to_owned())
                    .collect::<Vec<_>>(),
            )?;
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let now_ms = self.hooks.now_ms().max(0) as u64;
        let (initiator, session_id_hex, expires_at_ms, ek_len) =
            self.native_archive_run(async {
                self.native_archive_deps()?
                    .start_otc_session(parsed.as_str(), now_ms)
                    .await
                    .map_err(native_archive_error)
            })?;
        let expires_at_i64 = i64::try_from(expires_at_ms).unwrap_or(i64::MAX);
        let pending_record = PendingOtcInitiator {
            session_id_hex: session_id_hex.clone(),
            initiator,
            initiator_mlkem768_ek_len: ek_len,
            code_digest,
            finished_reply_digest: None,
            expires_at_ms: expires_at_i64,
        };
        self.save_pending_otc_initiator_to_db(&pending_record)?;
        let mut guard = self
            .pending_otc_initiator
            .lock()
            .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))?;
        *guard = Some(pending_record);
        Ok(OtcInitiatedSession {
            session_id_hex,
            expires_at_ms: expires_at_i64,
            initiator_mlkem768_ek_len: ek_len,
        })
    }

    pub(super) fn respond_live_otc_pairing(
        &self,
        session_id_hex: &str,
        six_digit_code: Option<&str>,
    ) -> Result<(), MLSError> {
        let now_ms = self.hooks.now_ms();
        let mem_digits = self
            .pending_otc_offer_digits
            .lock()
            .map_err(|_| MLSError::lock_poisoned("pending_otc_offer_digits"))?
            .clone();
        let resolved_digits = self.db.write_tx(|tx| {
            let maybe_offer = tx.get_labyrinth_state("pending_otc_offer")?;
            if let Some(raw_offer) = maybe_offer {
                let mut offer: serde_json::Value = serde_json::from_slice(&raw_offer)
                    .map_err(|e| MLSError::Internal(format!("parse pending_otc_offer: {e}")))?;
                let expires_at_ms = offer["expires_at_ms"].as_i64().unwrap_or(0);
                if now_ms >= expires_at_ms {
                    let _ = tx.conn().execute(
                        "DELETE FROM labyrinth_state WHERE state_key IN ('pending_otc_offer', 'pending_otc_digits')",
                        [],
                    );
                    return Ok(Err(MLSError::InvalidState("OTC offer expired".into())));
                }
                let attempts = offer["attempts"].as_u64().unwrap_or(0);
                if attempts >= u64::from(labyrinth::otc::MAX_ATTEMPTS) {
                    let _ = tx.conn().execute(
                        "DELETE FROM labyrinth_state WHERE state_key IN ('pending_otc_offer', 'pending_otc_digits')",
                        [],
                    );
                    return Ok(Err(MLSError::insufficient_permissions(
                        "OTC offer exceeded maximum attempts",
                    )));
                }
                let salt_bytes = hex::decode(
                    offer["salt_hex"]
                        .as_str()
                        .ok_or_else(|| MLSError::Internal("pending_otc_offer missing salt_hex".into()))?,
                )
                .map_err(|e| MLSError::Internal(format!("decode OTC salt_hex: {e}")))?;
                let expected_digest = offer["code_digest_hex"]
                    .as_str()
                    .ok_or_else(|| {
                        MLSError::Internal("pending_otc_offer missing code_digest_hex".into())
                    })?
                    .to_owned();
                let candidate = match six_digit_code {
                    Some(provided) => labyrinth::otc::OneTimeCode::parse(provided)
                        .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?
                        .as_str()
                        .to_owned(),
                    None => mem_digits
                        .as_ref()
                        .map(|z| z.as_str().to_owned())
                        .ok_or_else(|| {
                            MLSError::InvalidState(
                                "Active OTC offer requires six_digit_code after client restart"
                                    .into(),
                            )
                        })?,
                };
                let mut hasher = sha2::Sha256::new();
                hasher.update(b"catbird.otc.offer.v1\0");
                hasher.update(&salt_bytes);
                hasher.update(candidate.as_bytes());
                let candidate_digest = hex::encode(hasher.finalize());
                let next_attempts = attempts.saturating_add(1);
                offer["attempts"] = serde_json::json!(next_attempts);
                tx.put_labyrinth_state(
                    "pending_otc_offer",
                    &serde_json::to_vec(&offer)
                        .map_err(|e| MLSError::Internal(e.to_string()))?,
                    now_ms,
                )?;
                {
                    use subtle::ConstantTimeEq as _;
                    let digest_eq = candidate_digest.len() == expected_digest.len()
                        && bool::from(
                            candidate_digest
                                .as_bytes()
                                .ct_eq(expected_digest.as_bytes()),
                        );
                    if !digest_eq {
                        return Ok(Err(MLSError::insufficient_permissions(
                            "OTC code does not match active offer",
                        )));
                    }
                }
                return Ok(Ok(zeroize::Zeroizing::new(candidate)));
            }
            let Some(provided) = six_digit_code else {
                return Err(MLSError::InvalidState(
                    "No active OTC offer on this device; pass six_digit_code or call initiate_otc_pairing first".into(),
                ));
            };
            let parsed = labyrinth::otc::OneTimeCode::parse(provided)
                .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;
            // P1 S6: persist reverse-flow 3-attempt counter per session in SQLCipher so
            // repeated calls across restarts cannot exceed `labyrinth::otc::MAX_ATTEMPTS`.
            let reverse_key = format!("otc_reverse_attempts:{session_id_hex}");
            let mut reverse_attempts = 0u64;
            if let Some(raw_rev) = tx.get_labyrinth_state(&reverse_key)? {
                if let Ok(rev_val) = serde_json::from_slice::<serde_json::Value>(&raw_rev) {
                    let rev_exp = rev_val["expires_at_ms"].as_i64().unwrap_or(0);
                    if now_ms < rev_exp {
                        reverse_attempts = rev_val["attempts"].as_u64().unwrap_or(0);
                    }
                }
            }
            if reverse_attempts >= u64::from(labyrinth::otc::MAX_ATTEMPTS) {
                return Ok(Err(MLSError::insufficient_permissions(
                    "OTC reverse-flow session exceeded maximum attempts",
                )));
            }
            let next_rev = serde_json::json!({
                "attempts": reverse_attempts.saturating_add(1),
                "expires_at_ms": now_ms.saturating_add(10 * 60 * 1000),
            });
            tx.put_labyrinth_state(
                &reverse_key,
                &serde_json::to_vec(&next_rev)
                    .map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms,
            )?;
            Ok(Ok(zeroize::Zeroizing::new(parsed.as_str().to_owned())))
        })?;
        let digits = match resolved_digits {
            Ok(d) => d,
            Err(err) => {
                if matches!(err, MLSError::InvalidState(_))
                    || matches!(err, MLSError::InsufficientPermissions { .. })
                {
                    let still_active = self
                        .db
                        .read_tx(|tx| tx.get_labyrinth_state("pending_otc_offer"))?
                        .is_some();
                    if !still_active {
                        if let Ok(mut guard) = self.pending_otc_offer_digits.lock() {
                            *guard = None;
                        }
                    }
                }
                return Err(err);
            }
        };
        self.ensure_native_archive_ready_for_otc_offer()?;
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let deps = self.native_archive_deps()?;
            let mailbox = deps.open_mailbox_store().map_err(native_archive_error)?;
            let mut session = deps
                .open()
                .await
                .map_err(native_archive_error)?
                .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
            session
                .respond_otc_session(
                    &mailbox,
                    session_id_hex,
                    digits.as_str(),
                    now_ms.max(0) as u64,
                )
                .await
                .map_err(native_archive_error)?;
            self.save_native_archive_status(&session, false)?;
            Ok::<_, MLSError>(())
        })?;
        let _ = self.db.write_tx(|tx| {
            let reverse_key = format!("otc_reverse_attempts:{session_id_hex}");
            let _ = tx.conn().execute(
                "DELETE FROM labyrinth_state WHERE state_key IN ('pending_otc_offer', 'pending_otc_digits', ?1)",
                [reverse_key],
            );
            Ok(())
        });
        if let Ok(mut guard) = self.pending_otc_offer_digits.lock() {
            *guard = None;
        }
        Ok(())
    }

    /// Lists unanswered, unexpired remote OTC pairing sessions in `OwnerMailbox`, excluding
    /// any session initiated by this device's own signing key, sorted newest first.
    pub fn list_pending_otc_sessions(&self) -> Result<Vec<PendingOtcSessionInfo>, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return Ok(Vec::new());
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let now_ms = self.hooks.now_ms().max(0) as u64;
        self.native_archive_run(async {
            let deps = self.native_archive_deps()?;
            let own_pubkey = deps.signer.public_key();
            let sessions = deps
                .list_pending_otc_sessions(now_ms)
                .await
                .map_err(native_archive_error)?;
            let mut out = Vec::new();
            for session in sessions {
                if session.initiator_device_key_pubkey.0.as_slice() == own_pubkey.as_slice() {
                    continue;
                }
                let created_at_ms = labyrinth::records::ms_from_datetime(&session.created_at)
                    .map_err(|_| MLSError::Internal("Malformed OTC createdAt".into()))?;
                let expires_at_ms = labyrinth::records::ms_from_datetime(&session.expires_at)
                    .map_err(|_| MLSError::Internal("Malformed OTC expiresAt".into()))?;
                out.push(PendingOtcSessionInfo {
                    session_id_hex: session.session_id,
                    initiator_device_key_pubkey: session.initiator_device_key_pubkey.0,
                    created_at_ms: i64::try_from(created_at_ms).unwrap_or(i64::MAX),
                    expires_at_ms: i64::try_from(expires_at_ms).unwrap_or(i64::MAX),
                });
            }
            Ok(out)
        })
    }

    /// Generates a fresh 6-digit OTC code and starts a live 2-device OTC session in `OwnerMailbox`.
    pub fn start_otc_pairing_with_generated_code(&self) -> Result<OtcInitiatedPairing, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return Err(MLSError::InvalidState(
                "Live OTC pairing is unavailable in offline test archive mode".into(),
            ));
        }
        let code = self
            .hooks
            .with_labyrinth_rng(labyrinth::otc::OneTimeCode::generate)
            .map_err(|e| MLSError::Cryptography(format!("generate OneTimeCode: {e}")))?;
        let six_digit_code = code.as_str().to_owned();
        let formatted_code = code.format_grouped();
        let initiated = self.start_live_otc_pairing(&six_digit_code)?;
        Ok(OtcInitiatedPairing {
            session_id_hex: initiated.session_id_hex,
            six_digit_code,
            formatted_code,
            expires_at_ms: initiated.expires_at_ms,
            initiator_mlkem768_ek_len: initiated.initiator_mlkem768_ek_len,
        })
    }

    /// Polls `OwnerMailbox` for a responder reply to the active live OTC session.
    ///
    /// The pending session survives `WaitingForApproval`, a wrong code typed on this device,
    /// and a transport or backend failure at any point, including after the reply has
    /// arrived: the next poll retries the same reply. It ends on completion, expiry,
    /// cancellation, a reply that fails authentication, and a reply that differs from the
    /// one already tried.
    pub fn poll_otc_pairing(
        &self,
        six_digit_code: &str,
    ) -> Result<OtcPairingPollOutcome, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            return Err(MLSError::InvalidState(
                "Live OTC pairing is unavailable in offline test archive mode".into(),
            ));
        }
        let parsed = labyrinth::otc::OneTimeCode::parse(six_digit_code)
            .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;
        self.poll_live_otc_pairing(parsed.as_str())
    }

    /// Clears any local pending OTC initiator state and any local pending responder offer.
    pub fn cancel_otc_pairing(&self) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[cfg(any(test, feature = "test-utils", feature = "sim"))]
        if self.offline_archive_for_test {
            *self
                .pending_otc_initiator
                .lock()
                .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))? = None;
            *self
                .pending_otc_offer_digits
                .lock()
                .map_err(|_| MLSError::lock_poisoned("pending_otc_offer_digits"))? = None;
            self.db.write_tx(|tx| {
                let _ = tx.conn().execute(
                    "DELETE FROM labyrinth_state WHERE state_key IN ('pending_otc_offer', 'pending_otc_digits', 'pending_otc_initiator')",
                    [],
                );
                Ok(())
            })?;
            return Ok(());
        }
        *self
            .pending_otc_initiator
            .lock()
            .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))? = None;
        *self
            .pending_otc_offer_digits
            .lock()
            .map_err(|_| MLSError::lock_poisoned("pending_otc_offer_digits"))? = None;
        self.db.write_tx(|tx| {
            let _ = tx.conn().execute(
                "DELETE FROM labyrinth_state WHERE state_key IN ('pending_otc_offer', 'pending_otc_digits', 'pending_otc_initiator')",
                [],
            );
            Ok(())
        })?;
        Ok(())
    }

    pub(super) fn poll_live_otc_pairing(
        &self,
        six_digit_code: &str,
    ) -> Result<OtcPairingPollOutcome, MLSError> {
        use subtle::ConstantTimeEq as _;
        self.load_pending_otc_initiator_if_needed()?;
        let provided_digest: [u8; 32] = sha2::Sha256::digest(six_digit_code.as_bytes()).into();
        let now_i64 = self.hooks.now_ms();
        let (session_id_hex, ek_len) = {
            let mut guard = self
                .pending_otc_initiator
                .lock()
                .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))?;
            let Some(pending) = guard.as_ref() else {
                return Err(MLSError::InvalidState(
                    "No pending live OTC initiator session".into(),
                ));
            };
            if now_i64 >= pending.expires_at_ms {
                *guard = None;
                drop(guard);
                self.delete_pending_otc_initiator_from_db();
                return Ok(OtcPairingPollOutcome::Expired);
            }
            if !bool::from(pending.code_digest.ct_eq(&provided_digest)) {
                return Err(MLSError::insufficient_permissions(
                    "OTC code does not match initiated session",
                ));
            }
            (
                pending.session_id_hex.clone(),
                pending.initiator_mlkem768_ek_len,
            )
        };
        let session_id = hex::decode(&session_id_hex)
            .map_err(|_| MLSError::Internal("invalid OTC session_id_hex".into()))?;
        let (new_epoch_seq, kem_ct_len, promoted) = {
            let _guard = self
                .outbox_flush_lock
                .lock()
                .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
            let now_ms = self.hooks.now_ms().max(0) as u64;
            let reply = self.native_archive_run(async {
                self.native_archive_deps()?
                    .fetch_otc_responder_reply(&session_id_hex, now_ms)
                    .await
                    .map_err(native_archive_error)
            })?;
            let (responder_msg, sealed_payload, kem_ct_len) = match reply {
                crate::labyrinth::OtcReplyPoll::Pending => {
                    return Ok(OtcPairingPollOutcome::WaitingForApproval);
                }
                crate::labyrinth::OtcReplyPoll::Expired => {
                    self.clear_pending_otc_initiator(&session_id_hex)?;
                    return Ok(OtcPairingPollOutcome::Expired);
                }
                crate::labyrinth::OtcReplyPoll::Ready {
                    responder_msg,
                    sealed_payload,
                    kem_ct_len,
                } => (responder_msg, sealed_payload, kem_ct_len),
            };
            let reply_digest = otc_reply_digest(&responder_msg, &sealed_payload);
            // The pending session keeps its own copy until completion succeeds, so a
            // transport failure below can be retried against this same reply.
            let initiator = {
                let mut guard = self
                    .pending_otc_initiator
                    .lock()
                    .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))?;
                let Some(pending) = guard.as_mut().filter(|pending| {
                    pending.session_id_hex == session_id_hex
                        && bool::from(pending.code_digest.ct_eq(&provided_digest))
                }) else {
                    return Err(MLSError::InvalidState(
                        "No pending live OTC initiator session".into(),
                    ));
                };
                match pending.finished_reply_digest {
                    Some(tried) if !bool::from(tried.ct_eq(&reply_digest)) => {
                        *guard = None;
                        drop(guard);
                        self.delete_pending_otc_initiator_from_db();
                        return Err(MLSError::InvalidState(
                            "OTC responder reply changed after it was first read; start pairing again"
                                .into(),
                        ));
                    }
                    None => {
                        pending.finished_reply_digest = Some(reply_digest);
                        let _ = self.save_pending_otc_initiator_to_db(pending);
                    }
                    Some(_) => {}
                }
                pending.initiator.clone()
            };
            // The flag on a failure says whether the same reply may be tried again.
            let completed = self.native_archive_run(async {
                let (session, new_epoch, kem_ct_len) = self
                    .native_archive_deps()
                    .map_err(|error| (error, true))?
                    .complete_otc_session_with_reply(
                        initiator,
                        &session_id_hex,
                        responder_msg,
                        sealed_payload,
                        kem_ct_len,
                    )
                    .await
                    .map_err(|failure| {
                        (
                            native_archive_error(failure.error),
                            failure.may_retry_same_reply,
                        )
                    })?;
                // The enrollment is committed on the server from here on.
                self.persist_recovery_chain_proof_from_session(&session)
                    .await;
                let status = self
                    .save_native_archive_status(&session, false)
                    .map_err(|error| (error, false))?;
                Ok::<_, (MLSError, bool)>((
                    status.epoch_seq.max(new_epoch),
                    kem_ct_len,
                    status.pending_directory_epoch.is_none(),
                ))
            });
            match completed {
                Ok(completed) => {
                    self.clear_pending_otc_initiator(&session_id_hex)?;
                    completed
                }
                Err((error, may_retry_same_reply)) => {
                    if !may_retry_same_reply {
                        self.clear_pending_otc_initiator(&session_id_hex)?;
                    }
                    return Err(error);
                }
            }
        };
        let ts = self.hooks.now_ms();
        self.db.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("archive status missing".into()))?;
            let mut st: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            st.epoch_seq = new_epoch_seq;
            if !st.active_device_ids.contains(&self.config.device_id) {
                st.active_device_ids.push(self.config.device_id.clone());
            }
            tx.upsert_mutation_journal(&MutationJournalRow {
                journal_id: format!("otc-epoch-{new_epoch_seq}"),
                op_type: "epoch_rotation".to_string(),
                epoch_seq: new_epoch_seq,
                state_json: serde_json::json!({
                    "trigger": "otc_pq_pairing",
                    "sessionId": session_id_hex,
                })
                .to_string(),
                status: "completed".to_string(),
                created_at_ms: ts,
                updated_at_ms: ts,
            })?;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )
        })?;
        self.finish_pending_approval_after_archive_promotion(promoted);
        self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
            epoch_seq: new_epoch_seq,
        });
        Ok(OtcPairingPollOutcome::Completed {
            completion: OtcPairingCompletion {
                session_id,
                initiator_mlkem768_ek_len: ek_len,
                responder_mlkem768_ct_len: kem_ct_len,
                new_epoch_seq,
            },
        })
    }

    /// Persist the active live OTC initiator inside SQLCipher (`P1 A2`) so cross-process
    /// CLI workflows (`otc-start` → `otc-complete`) retain the ephemeral ML-KEM-768/CPace state
    /// with TTL enforcement and zeroize-on-consume semantics.
    fn save_pending_otc_initiator_to_db(
        &self,
        pending: &PendingOtcInitiator,
    ) -> Result<(), MLSError> {
        let secret_bytes = pending.initiator.to_secret_bytes();
        let secret_b64 = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(&*secret_bytes),
        );
        let payload = zeroize::Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "session_id_hex": pending.session_id_hex,
                "initiator_secret_b64": secret_b64.as_str(),
                "initiator_mlkem768_ek_len": pending.initiator_mlkem768_ek_len,
                "code_digest_hex": hex::encode(pending.code_digest),
                "finished_reply_digest_hex": pending.finished_reply_digest.map(hex::encode),
                "expires_at_ms": pending.expires_at_ms,
            }))
            .map_err(|e| MLSError::Internal(format!("serialize pending_otc_initiator: {e}")))?,
        );
        self.db.write_tx(|tx| {
            tx.put_labyrinth_state("pending_otc_initiator", &payload, self.hooks.now_ms())
        })
    }

    pub(super) fn load_pending_otc_initiator_if_needed(&self) -> Result<(), MLSError> {
        {
            let guard = self
                .pending_otc_initiator
                .lock()
                .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))?;
            if guard.is_some() {
                return Ok(());
            }
        }
        let Some(raw) = self
            .db
            .read_tx(|tx| tx.get_labyrinth_state("pending_otc_initiator"))?
            .map(zeroize::Zeroizing::new)
        else {
            return Ok(());
        };
        let parsed: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                self.delete_pending_otc_initiator_from_db();
                return Ok(());
            }
        };
        let expires_at_ms = parsed["expires_at_ms"].as_i64().unwrap_or(0);
        if self.hooks.now_ms() >= expires_at_ms {
            self.delete_pending_otc_initiator_from_db();
            return Ok(());
        }
        let (Some(session_id_hex), Some(secret_b64), Some(ek_len), Some(code_digest_hex)) = (
            parsed["session_id_hex"].as_str(),
            parsed["initiator_secret_b64"].as_str(),
            parsed["initiator_mlkem768_ek_len"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok()),
            parsed["code_digest_hex"].as_str(),
        ) else {
            self.delete_pending_otc_initiator_from_db();
            return Ok(());
        };
        let secret_bytes = match base64::engine::general_purpose::STANDARD
            .decode(secret_b64)
            .map(zeroize::Zeroizing::new)
        {
            Ok(b) => b,
            Err(_) => {
                self.delete_pending_otc_initiator_from_db();
                return Ok(());
            }
        };
        let initiator = match labyrinth::otc::Initiator::from_secret_bytes(&secret_bytes) {
            Ok(init) => init,
            Err(_) => {
                self.delete_pending_otc_initiator_from_db();
                return Ok(());
            }
        };
        let code_digest: [u8; 32] = match hex::decode(code_digest_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
        {
            Some(d) => d,
            None => {
                self.delete_pending_otc_initiator_from_db();
                return Ok(());
            }
        };
        let finished_reply_digest = parsed["finished_reply_digest_hex"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        let mut guard = self
            .pending_otc_initiator
            .lock()
            .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))?;
        if guard.is_none() {
            *guard = Some(PendingOtcInitiator {
                session_id_hex: session_id_hex.to_owned(),
                initiator,
                initiator_mlkem768_ek_len: ek_len,
                code_digest,
                finished_reply_digest,
                expires_at_ms,
            });
        }
        Ok(())
    }

    fn delete_pending_otc_initiator_from_db(&self) {
        let _ = self.db.write_tx(|tx| {
            let _ = tx.conn().execute(
                "DELETE FROM labyrinth_state WHERE state_key = 'pending_otc_initiator'",
                [],
            );
            Ok(())
        });
    }

    /// Drops the pending live OTC session if it is still `session_id_hex` (both RAM and SQLCipher).
    fn clear_pending_otc_initiator(&self, session_id_hex: &str) -> Result<(), MLSError> {
        let mut cleared = false;
        {
            let mut guard = self
                .pending_otc_initiator
                .lock()
                .map_err(|_| MLSError::lock_poisoned("pending_otc_initiator"))?;
            if guard
                .as_ref()
                .is_some_and(|pending| pending.session_id_hex == session_id_hex)
            {
                *guard = None;
                cleared = true;
            }
        }
        if cleared {
            self.delete_pending_otc_initiator_from_db();
        }
        Ok(())
    }

    pub(super) fn complete_live_otc_pairing(
        &self,
        six_digit_code: &str,
    ) -> Result<OtcPairingCompletion, MLSError> {
        match self.poll_live_otc_pairing(six_digit_code)? {
            OtcPairingPollOutcome::Completed { completion } => Ok(completion),
            OtcPairingPollOutcome::WaitingForApproval => Err(MLSError::invalid_input(
                "OTC session awaiting responder completion from enrolled device",
            )),
            OtcPairingPollOutcome::Expired => Err(MLSError::invalid_input("OTC session expired")),
        }
    }

    /// Loads the decrypted Labyrinth archive history page for `conversation_id`,
    /// preserving `missing_receipt_seqs` (`P2-6`) alongside messages and erasure metadata.
    pub fn load_labyrinth_history_page(
        &self,
        conversation_id: &str,
    ) -> Result<crate::labyrinth::session::HistoryPage, MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.pin_native_conversation(conversation_id)?;
        let (_prefetched_state, preverified_deletions) =
            self.preverify_conversation_deletions(conversation_id)?;
        self.native_archive_run(async {
            let deps = self.native_archive_deps_preverified(preverified_deletions)?;
            let mut session = deps
                .open()
                .await
                .map_err(native_archive_error)?
                .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
            let page = session
                .load_history(conversation_id, labyrinth::store::TimeRange::ALL)
                .await
                .map_err(native_archive_error)?;
            if !page.missing_receipt_seqs.is_empty() {
                tracing::warn!(
                    conversation_id,
                    missing_count = page.missing_receipt_seqs.len(),
                    missing_receipt_seqs = ?page.missing_receipt_seqs,
                    "labyrinth history load: missing I13 receipt sequence gaps detected"
                );
            }
            Ok::<_, MLSError>(page)
        })
    }

    /// Re-verifies local history rows for `conversation_id` against authenticated Space and
    /// `OwnerMailbox` records carrying ES256 sequencer receipts (`I13`), purging any local
    /// unverified history rows that lack or contradict verified archive evidence and importing
    /// missing verified archive rows.
    pub fn verify_and_reindex_history(&self, conversation_id: &str) -> Result<u32, MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.pin_native_conversation(conversation_id)?;
        let (prefetched_state, preverified_deletions) =
            self.preverify_conversation_deletions(conversation_id)?;
        let history = self.native_archive_run(async {
            let deps = self.native_archive_deps_preverified(preverified_deletions)?;
            let mut session = deps
                .open()
                .await
                .map_err(native_archive_error)?
                .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
            let page = session
                .load_history(conversation_id, labyrinth::store::TimeRange::ALL)
                .await
                .map_err(native_archive_error)?;
            if page.undecryptable != 0 {
                return Err(MLSError::Cryptography(
                    "conversation archive contains corrupt or unverified frames".into(),
                ));
            }
            if !page.missing_receipt_seqs.is_empty() {
                tracing::warn!(
                    conversation_id,
                    missing_count = page.missing_receipt_seqs.len(),
                    missing_receipt_seqs = ?page.missing_receipt_seqs,
                    "labyrinth reindex: missing I13 receipt sequence gaps detected"
                );
            }
            Ok::<_, MLSError>((
                page.messages,
                page.redacted,
                page.deleted_for_me,
                page.control_seqs,
                page.missing_receipt_seqs,
            ))
        })?;
        let (mut history, redacted, deleted_for_me, control_seqs, missing_receipt_seqs) = history;
        self.verify_restored_v6_bindings_against_local_conversation(conversation_id, &history)?;
        self.apply_history_erasures(conversation_id, &redacted, &deleted_for_me)?;
        let tombstoned_dids =
            self.apply_listed_account_deletions(conversation_id, &history, prefetched_state)?;
        let accounted_seqs = self.db.read_tx(|tx| {
            super::missed_history::accounted_seqs(
                tx,
                conversation_id,
                history.iter().filter_map(|message| {
                    let receipt = &message.archived_receipt.as_ref()?.signed.payload;
                    Some(super::missed_history::ArchivedAs {
                        sender: message.sender.as_deref(),
                        seq: receipt.seq,
                        issued_at_ms: receipt.issued_at_ms,
                    })
                }),
                control_seqs,
                &tombstoned_dids,
            )
        })?;
        Self::hide_deleted_accounts(&self.db, conversation_id, &tombstoned_dids, &mut history)?;
        let copies = native_restore_copies(conversation_id, &self.normalized_did, history)?;
        let verified = self.db.write_tx(|tx| {
            let copies = retain_unerased_copies(tx, conversation_id, &copies)?;
            let mut chosen_by_id = std::collections::BTreeMap::new();
            for group in copies.values() {
                let message_id = &group[0].0.message_id;
                let local = tx.get_conversation_message(conversation_id, message_id)?;
                let raw_evidence = tx.get_labyrinth_state(&format!(
                    "native.message:{conversation_id}:{message_id}"
                ))?;
                let retained_receipt = raw_evidence
                    .as_deref()
                    .and_then(|raw| serde_json::from_slice::<NativeArchiveEvidence>(raw).ok())
                    .filter(|evidence| {
                        evidence.conversation_id == conversation_id
                            && evidence.message_id == *message_id
                    })
                    .and_then(|evidence| evidence.sequencer_receipt_json)
                    .and_then(|json| {
                        serde_json::from_str::<super::chat_wire::StoredArchivedReceipt>(&json).ok()
                    });
                let has_local_evidence = retained_receipt.is_some();
                let mut gap_key = None;
                for key in [
                    super::chat_wire::undecryptable_evidence_key(conversation_id, message_id),
                    super::chat_wire::unavailable_message_key(conversation_id, message_id),
                ] {
                    if gap_key.is_none() && tx.get_labyrinth_state(&key)?.is_some() {
                        gap_key = Some(key);
                    }
                }
                let direct_gap = local.is_some() && gap_key.is_some();
                let bound_placeholder = if local.is_none() {
                    bound_unavailable_placeholder(tx, conversation_id, group)?
                } else {
                    None
                };
                if let Some((_, evidence_key)) = &bound_placeholder {
                    gap_key = Some(evidence_key.clone());
                }
                let effective_local = if has_local_evidence || direct_gap {
                    local.as_ref()
                } else {
                    bound_placeholder
                        .as_ref()
                        .map(|(placeholder, _)| placeholder)
                };
                let gap = direct_gap || bound_placeholder.is_some();
                // Earlier reindex versions wrote verified evidence beside an unchanged stale
                // display row. The same freshly verified receipt also identifies the repair copy.
                let receipt_copy = retained_receipt
                    .as_ref()
                    .and_then(|receipt| group.iter().find(|(_, _, signed)| signed == receipt));
                if let Some(copy) =
                    receipt_copy.or_else(|| select_restore_copy(group, effective_local, gap))
                {
                    chosen_by_id.insert(
                        message_id.clone(),
                        (
                            copy,
                            gap.then_some(gap_key).flatten(),
                            bound_placeholder.map(|(placeholder, _)| placeholder.message_id),
                        ),
                    );
                }
            }
            let replaced_placeholders: std::collections::BTreeSet<_> = chosen_by_id
                .values()
                .filter_map(|(_, _, placeholder_id)| placeholder_id.clone())
                .collect();
            // Rebuild rows without local evidence from the authenticated copy.
            // Scan by primary key inside this transaction so equal sequences,
            // page boundaries and deletions cannot drop rows between batches.
            let mut after: Option<String> = None;
            loop {
                let mut statement = tx
                    .conn()
                    .prepare(
                        "SELECT message_id FROM messages WHERE conversation_id = ?1
                     AND (?2 IS NULL OR message_id > ?2)
                     ORDER BY message_id LIMIT 500",
                    )
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let ids = statement
                    .query_map(rusqlite::params![conversation_id, after], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(|e| MLSError::Internal(e.to_string()))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let Some(last) = ids.last() else { break };
                after = Some(last.clone());
                for id in ids {
                    if replaced_placeholders.contains(&id)
                        || tx
                            .get_labyrinth_state(&format!("native.message:{conversation_id}:{id}"))?
                            .is_some()
                    {
                        continue;
                    }
                    if let Some(row) = tx.get_conversation_message(conversation_id, &id)? {
                        if is_frame_erased(
                            tx,
                            conversation_id,
                            &id,
                            &row.sender_did,
                            &row.plaintext_json,
                        )? {
                            continue;
                        }
                    }
                    if let Some(row) = tx.get_conversation_message(conversation_id, &id)? {
                        if is_stored_unavailable_placeholder(tx, conversation_id, &row)? {
                            continue;
                        }
                    }
                    tx.conn()
                        .execute(
                            "DELETE FROM messages WHERE conversation_id=?1 AND message_id=?2",
                            rusqlite::params![conversation_id, id],
                        )
                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                }
            }
            let mut count = 0u32;
            let mut resolved_message_ids = std::collections::BTreeSet::new();
            for ((row, evidence, evidence_receipt), gap_key, replaced_placeholder_id) in
                chosen_by_id.into_values()
            {
                resolved_message_ids.insert(row.message_id.clone());
                if let Some(placeholder_id) = replaced_placeholder_id {
                    resolved_message_ids.insert(placeholder_id.clone());
                    tx.conn()
                        .execute(
                            "DELETE FROM messages WHERE conversation_id = ?1 AND message_id = ?2",
                            rusqlite::params![conversation_id, placeholder_id],
                        )
                        .map_err(|e| {
                            MLSError::Internal(format!(
                                "replace authenticated unavailable placeholder: {e}"
                            ))
                        })?;
                }
                tx.insert_message_with_commitment(
                    row,
                    Some(&evidence_receipt.archive_commitment),
                    evidence.sequencer_receipt_json.as_deref(),
                )?;
                if let Some(gap_key) = gap_key {
                    tx.conn()
                        .execute(
                            "DELETE FROM labyrinth_state WHERE state_key = ?1",
                            [&gap_key],
                        )
                        .map_err(|e| {
                            MLSError::Internal(format!("clear undecryptable evidence: {e}"))
                        })?;
                }
                tx.put_labyrinth_state(
                    &format!("native.message:{conversation_id}:{}", row.message_id),
                    &serde_json::to_vec(&evidence)
                        .map_err(|e| MLSError::Internal(e.to_string()))?,
                    self.hooks.now_ms(),
                )?;
                count = count.saturating_add(1);
            }
            let _ = super::history_gaps::reconcile_archive_restore(
                tx,
                conversation_id,
                &missing_receipt_seqs,
                &accounted_seqs,
                &resolved_message_ids,
                self.hooks.now_ms(),
            )?;
            Ok(count)
        })?;
        self.notify(PlatformChangeEvent::MessagesUpdated {
            conversation_id: conversation_id.to_owned(),
        });
        Ok(verified)
    }

    pub fn propose_peer_repin(&self, peer_did: &str) -> Result<PeerRepinProposalInfo, MLSError> {
        const PEER_REPIN_HOLD_MS: i64 = 72 * 60 * 60 * 1000;
        let peer_did = super::normalize_account_did(peer_did)?;
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let proposal = self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            session
                .propose_repin(&peer_did)
                .await
                .map_err(native_archive_error)
        })?;
        let offered_head_hex = hex::encode(proposal.offered_head);
        let hold_key = format!("native.repin_hold:{peer_did}:{offered_head_hex}");
        let now_ms = self.hooks.now_ms();
        let first_seen_ms = self.db.write_tx(|tx| {
            if let Some(raw) = tx.get_labyrinth_state(&hold_key)? {
                if let Some(ts) = std::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    return Ok(ts);
                }
            }
            tx.put_labyrinth_state(&hold_key, now_ms.to_string().as_bytes(), now_ms)?;
            Ok(now_ms)
        })?;
        let eligible_at_ms = first_seen_ms.saturating_add(PEER_REPIN_HOLD_MS);
        let hold_remaining_ms = (eligible_at_ms - now_ms).max(0);
        Ok(PeerRepinProposalInfo {
            did: proposal.did,
            previous_seq: proposal.pinned_seq,
            old_safety_number: proposal.old_safety_number,
            offered_seq: proposal.offered_seq,
            offered_head_hex,
            safety_number: proposal.new_safety_number,
            eligible_at_ms,
            hold_remaining_ms,
        })
    }

    pub fn repin_peer(&self, peer_did: &str, confirmed_head: Vec<u8>) -> Result<(), MLSError> {
        const PEER_REPIN_HOLD_MS: i64 = 72 * 60 * 60 * 1000;
        let peer_did = super::normalize_account_did(peer_did)?;
        let head: [u8; 32] = confirmed_head
            .try_into()
            .map_err(|_| MLSError::invalid_input("confirmed_head must be 32 bytes"))?;
        let head_hex = hex::encode(head);
        let hold_key = format!("native.repin_hold:{peer_did}:{head_hex}");
        let now_ms = self.hooks.now_ms();
        let first_seen_ms = self
            .db
            .read_tx(|tx| tx.get_labyrinth_state(&hold_key))?
            .and_then(|raw| String::from_utf8(raw).ok()?.parse::<i64>().ok())
            .ok_or_else(|| {
                MLSError::InvalidState(
                    "PeerRepinProposalRequired: call propose_peer_repin before repin_peer".into(),
                )
            })?;
        let eligible_at_ms = first_seen_ms.saturating_add(PEER_REPIN_HOLD_MS);
        if now_ms < eligible_at_ms {
            return Err(MLSError::InvalidState(format!(
                "PeerRepinHoldActive: {}ms remaining before peer chain reset can be accepted",
                eligible_at_ms - now_ms
            )));
        }
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let mut session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            session
                .repin_peer(&peer_did, head)
                .await
                .map_err(native_archive_error)?;
            let updated_peer_anchor = session.peer_pin_anchor(&peer_did);
            self.save_native_archive_status(&session, false)?;
            if let Some((seq, pinned_head)) = updated_peer_anchor {
                let anchor_key = chat_wire::partridge_epoch_anchor_key(&peer_did);
                let encoded = chat_wire::encode_partridge_epoch_anchor(seq, &pinned_head);
                self.db.write_tx(|tx| {
                    tx.put_account_meta(&anchor_key, &encoded, self.hooks.now_ms())
                })?;
            }
            Ok::<_, MLSError>(())
        })?;
        self.db.write_tx(|tx| {
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    [&hold_key],
                )
                .map_err(|e| MLSError::Internal(format!("clear repin_hold: {e}")))?;
            Ok(())
        })
    }

    pub fn upload_conversation_attachment(
        &self,
        conversation_id: &str,
        plaintext: Vec<u8>,
        mime_type: String,
    ) -> Result<UploadedConversationAttachment, MLSError> {
        if conversation_id.trim().is_empty() {
            return Err(MLSError::invalid_input("conversation_id must not be empty"));
        }
        if plaintext.is_empty() {
            return Err(MLSError::invalid_input(
                "attachment plaintext must not be empty",
            ));
        }
        let encrypted = crate::blob_crypto::encrypt_blob(&plaintext)
            .map_err(|e| MLSError::Cryptography(format!("encrypt attachment: {e}")))?;
        let meta = labyrinth::attachment::AttachmentCiphertextMeta::from_ciphertext(
            &encrypted.ciphertext,
            (!mime_type.is_empty()).then(|| mime_type.clone()),
        )
        .map_err(|e| MLSError::invalid_input(format!("attachment metadata: {e}")))?;
        self.pin_native_conversation(conversation_id)?;
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let created_at = labyrinth::records::datetime_from_ms(self.hooks.now_ms().max(0) as u64);
        let (space_uri, cid, rkey) = self.native_archive_run(async {
            use labyrinth::store::ThreadStore as _;
            let deps = self.native_archive_deps()?;
            let store = deps
                .resolving_thread_store()
                .map_err(native_archive_error)?;
            let out = store
                .upload_conversation_attachment_blob(
                    conversation_id,
                    &encrypted.ciphertext,
                    &meta,
                    &created_at,
                )
                .await
                .map_err(|e| native_archive_error(crate::labyrinth::map_error(e)))?;
            crate::labyrinth::SessionDeps::persist_writer_rev_floors(
                &*deps.placements,
                &deps.did,
                &store.export_writer_rev_floors(),
            );
            Ok::<_, MLSError>(out)
        })?;
        let locator = format!("{space_uri}|{}|{cid}", self.normalized_did);
        Ok(UploadedConversationAttachment {
            locator,
            space_uri,
            repo_did: self.normalized_did.clone(),
            cid,
            rkey,
            symmetric_key: encrypted.key,
            iv: encrypted.iv,
            ciphertext_sha256: meta.sha256.to_vec(),
            ciphertext_size: meta.ciphertext_size,
            mime_type,
        })
    }

    /// Download, verify, and decrypt a conversation attachment stored in the conversation Space.
    ///
    /// Performs read-only Space manifest and bounded blob fetches without acquiring
    /// `outbox_flush_lock` so concurrent reads do not block outgoing sends.
    pub fn download_conversation_attachment(
        &self,
        conversation_id: &str,
        author_did: &str,
        rkey: &str,
        symmetric_key: &[u8],
        iv: &[u8],
        ciphertext_sha256: &[u8],
    ) -> Result<DownloadedConversationAttachment, MLSError> {
        if conversation_id.trim().is_empty() {
            return Err(MLSError::invalid_input("conversation_id must not be empty"));
        }
        if author_did.trim().is_empty() {
            return Err(MLSError::invalid_input("author_did must not be empty"));
        }
        if rkey.trim().is_empty() {
            return Err(MLSError::invalid_input("rkey must not be empty"));
        }
        if symmetric_key.len() != 32 {
            return Err(MLSError::invalid_input("symmetric_key must be 32 bytes"));
        }
        if iv.len() != 12 {
            return Err(MLSError::invalid_input("iv must be 12 bytes"));
        }
        let expected_sha256: [u8; 32] = ciphertext_sha256
            .try_into()
            .map_err(|_| MLSError::invalid_input("ciphertext_sha256 must be 32 bytes"))?;
        self.pin_native_conversation(conversation_id)?;
        let (mime_type, ciphertext) = self.native_archive_run(async {
            use labyrinth::store::ThreadStore as _;
            let deps = self.native_archive_deps()?;
            let store = deps
                .resolving_thread_store()
                .map_err(native_archive_error)?;
            let (manifest, ciphertext) = store
                .download_attachment_verified_with_manifest(
                    conversation_id,
                    author_did,
                    rkey,
                    Some(&expected_sha256),
                )
                .await
                .map_err(|e| match e {
                    labyrinth::Error::Decrypt => MLSError::Cryptography(
                        "attachment manifest or ciphertext sha256 mismatch".into(),
                    ),
                    other => native_archive_error(crate::labyrinth::map_error(other)),
                })?;
            crate::labyrinth::SessionDeps::persist_writer_rev_floors(
                &*deps.placements,
                &deps.did,
                &store.export_writer_rev_floors(),
            );
            Ok::<_, MLSError>((manifest.mime_type_hint, ciphertext))
        })?;
        let expected_sha256_hex = hex::encode(ciphertext_sha256);
        let plaintext =
            crate::blob_crypto::decrypt_blob(&ciphertext, symmetric_key, iv, &expected_sha256_hex)
                .map_err(|e| MLSError::Cryptography(format!("decrypt attachment: {e}")))?;
        Ok(DownloadedConversationAttachment {
            plaintext,
            mime_type,
        })
    }

    /// Encode a recorded 16-bit LE mono PCM file to Opus-in-OGG, extract duration and waveform,
    /// encrypt the Opus payload once, and upload it as an `audio/ogg` conversation attachment.
    #[cfg(feature = "voice")]
    pub fn upload_voice_message(
        &self,
        conversation_id: &str,
        pcm_path: &str,
        sample_rate: u32,
    ) -> Result<UploadedVoiceAttachment, MLSError> {
        if conversation_id.trim().is_empty() {
            return Err(MLSError::invalid_input("conversation_id must not be empty"));
        }
        let encoded = crate::voice::encode_voice_message(pcm_path, sample_rate)
            .map_err(|e| MLSError::invalid_input(e.to_string()))?;
        let uploaded = self.upload_conversation_attachment(
            conversation_id,
            encoded.opus_data,
            "audio/ogg".to_string(),
        )?;
        Ok(UploadedVoiceAttachment {
            locator: uploaded.locator,
            space_uri: uploaded.space_uri,
            repo_did: uploaded.repo_did,
            cid: uploaded.cid,
            rkey: uploaded.rkey,
            symmetric_key: uploaded.symmetric_key,
            iv: uploaded.iv,
            ciphertext_sha256: uploaded.ciphertext_sha256,
            ciphertext_size: uploaded.ciphertext_size,
            mime_type: uploaded.mime_type,
            duration_ms: encoded.duration_ms,
            waveform: encoded.waveform,
        })
    }

    /// Download, verify, and decrypt a Space-hosted voice attachment and decode its Opus-in-OGG
    /// payload to 48 kHz 16-bit LE mono PCM bytes.
    #[cfg(feature = "voice")]
    pub fn download_and_decode_voice_message(
        &self,
        conversation_id: &str,
        author_did: &str,
        rkey: &str,
        symmetric_key: &[u8],
        iv: &[u8],
        ciphertext_sha256: &[u8],
    ) -> Result<Vec<u8>, MLSError> {
        let downloaded = self.download_conversation_attachment(
            conversation_id,
            author_did,
            rkey,
            symmetric_key,
            iv,
            ciphertext_sha256,
        )?;
        crate::voice::decode_opus_to_pcm(&downloaded.plaintext)
            .map_err(|e| MLSError::invalid_input(e.to_string()))
    }

    /// The cached enabled session when it is still this device's current one, else a freshly
    /// enabled session. The caller returns it with [`Self::park_native_session`].
    async fn checkout_native_session(
        &self,
    ) -> Result<
        (
            crate::labyrinth::LabyrinthSession,
            Arc<NativeArchiveGateway>,
            u64,
        ),
        MLSError,
    > {
        self.checkout_native_session_inner(true)
            .await?
            .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))
    }

    /// Like [`Self::checkout_native_session`] but never creates an archive: `None` when this
    /// device has no saved session (the `open` semantics read-only listings rely on).
    async fn checkout_existing_native_session(
        &self,
    ) -> Result<
        Option<(
            crate::labyrinth::LabyrinthSession,
            Arc<NativeArchiveGateway>,
            u64,
        )>,
        MLSError,
    > {
        self.checkout_native_session_inner(false).await
    }

    async fn checkout_native_session_inner(
        &self,
        create: bool,
    ) -> Result<
        Option<(
            crate::labyrinth::LabyrinthSession,
            Arc<NativeArchiveGateway>,
            u64,
        )>,
        MLSError,
    > {
        let (cached, checkout_gen, epoch_sync_mark) = self
            .cached_native_session
            .take_for_checkout()
            .map_err(|_| MLSError::lock_poisoned("native session cache"))?;
        if let Some(cached) = cached {
            let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
            let device_id = self.canonical_uuid_v4_device_id();
            if !self.is_handle_closed()
                && cached.did == self.normalized_did
                && device_id.as_deref() == Some(cached.device_id.as_str())
                && signer.public() == cached.session.transport_key().as_slice()
                && cached.session.is_current().unwrap_or(false)
            {
                let mut session = cached.session;
                cached.gateway.reset_operation_caches();
                session
                    .refresh_epochs_if_due()
                    .await
                    .map_err(native_archive_error)?;
                return Ok(Some((session, cached.gateway, checkout_gen)));
            }
        }
        let (mut deps, gateway) = self.native_archive_deps_with_gateway()?;
        deps.epoch_sync_mark = Some(epoch_sync_mark);
        if !create {
            return Ok(deps
                .open()
                .await
                .map_err(native_archive_error)?
                .map(|session| (session, gateway, checkout_gen)));
        }
        self.ensure_account_atproto_kem(&gateway, true)?;
        let session = deps.enable().await.map_err(native_archive_error)?;
        Ok(Some((session, gateway, checkout_gen)))
    }

    /// Keeps a session for the next operation when the one it served succeeded; a failure
    /// (verification errors included) drops it, so the next operation opens afresh.
    fn park_native_session(
        &self,
        session: crate::labyrinth::LabyrinthSession,
        gateway: Arc<NativeArchiveGateway>,
        checkout_gen: u64,
        succeeded: bool,
    ) {
        if !succeeded {
            return;
        }
        let Some(device_id) = self.canonical_uuid_v4_device_id() else {
            return;
        };
        let _ = self.cached_native_session.park(
            CachedNativeSession {
                session,
                gateway,
                did: self.normalized_did.clone(),
                device_id,
            },
            checkout_gen,
            succeeded,
            self.is_handle_closed(),
        );
    }

    /// Drops the cached session (account data deleted, backup restarted, or restored).
    pub(crate) fn evict_native_session(&self) {
        self.cached_native_session.evict();
    }

    /// Enqueue or coalesce a `NATIVE_READ_STATE_ADVANCE_OP` entry inside an existing SQLite write
    /// transaction when Labyrinth backup is enabled and `candidate_seq` advances past both the
    /// stored `native.read_watermark:` value and any already-queued entry for `conv_id_db`.
    pub(crate) fn maybe_enqueue_pending_read_state_tx(
        &self,
        tx: &crate::storage::SqlTx<'_>,
        conv_id_db: &str,
        candidate_seq: u64,
    ) -> Result<(), MLSError> {
        if candidate_seq == 0 {
            return Ok(());
        }
        let backup_enabled = tx
            .get_labyrinth_state("status_json")?
            .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
            .is_some_and(|st| st.backup_enabled);
        if !backup_enabled {
            return Ok(());
        }
        let watermark_key = format!("{READ_WATERMARK_PREFIX}{conv_id_db}");
        if let Some(raw) = tx.get_account_meta(&watermark_key)? {
            if let Ok(watermark) = serde_json::from_str::<MailboxReadStateRecord>(&raw) {
                if watermark.conversation_id == conv_id_db
                    && candidate_seq <= watermark.read_through_seq
                {
                    return Ok(());
                }
            }
        }
        if let Some(raw) = tx.get_pending_op(NATIVE_READ_STATE_ADVANCE_OP, conv_id_db)? {
            if let Ok(existing) = serde_json::from_str::<PendingReadStateAdvance>(&raw) {
                if existing.conversation_id == conv_id_db
                    && candidate_seq <= existing.read_through_seq
                {
                    return Ok(());
                }
            }
        }
        let payload = serde_json::to_string(&PendingReadStateAdvance {
            conversation_id: conv_id_db.to_string(),
            read_through_seq: candidate_seq,
        })
        .map_err(|e| MLSError::Internal(e.to_string()))?;
        tx.put_pending_op(
            NATIVE_READ_STATE_ADVANCE_OP,
            conv_id_db,
            &payload,
            self.hooks.now_ms(),
        )
    }

    /// Delete a queued `NATIVE_READ_STATE_ADVANCE_OP` entry if its queued `read_through_seq` is
    /// covered by `covered_seq` (or if its payload is malformed). Leaves a higher concurrently
    /// queued sequence intact for the next flush.
    fn delete_pending_read_state_if_covered_tx(
        tx: &crate::storage::SqlTx<'_>,
        conversation_id: &str,
        covered_seq: u64,
    ) -> Result<(), MLSError> {
        let conv_id_db = Self::normalize_conversation_id(conversation_id);
        let Some(raw) = tx.get_pending_op(NATIVE_READ_STATE_ADVANCE_OP, &conv_id_db)? else {
            return Ok(());
        };
        let should_delete = match serde_json::from_str::<PendingReadStateAdvance>(&raw) {
            Ok(existing) => existing.read_through_seq <= covered_seq,
            Err(_) => true,
        };
        if should_delete {
            tx.delete_pending_op_if_payload(NATIVE_READ_STATE_ADVANCE_OP, &conv_id_db, &raw)?;
        }
        Ok(())
    }

    /// Queued read-state advances not yet published to `OwnerMailbox`.
    fn pending_read_state_advances(&self) -> Result<Vec<PendingReadStateAdvance>, MLSError> {
        self.db.read_tx(|tx| {
            let rows = tx.list_pending_ops_by_kind(NATIVE_READ_STATE_ADVANCE_OP)?;
            Ok(rows
                .into_iter()
                .filter_map(|(_, raw)| serde_json::from_str::<PendingReadStateAdvance>(&raw).ok())
                .collect())
        })
    }

    /// Publish each queued read-state advance to `OwnerMailbox`, update `native.read_watermark:`,
    /// reconcile the resulting record into local `conversations.unread_count`, and delete the
    /// completed `pending_ops` row if not superseded by a newer local read mark.
    ///
    /// Filters already-covered items first in a single read transaction, publishes uncovered
    /// items over the network (stopping at the first failure), and commits all covered and
    /// completed updates in one `self.db.write_tx` call — including partial progress on mid-batch
    /// network errors so completed advances are never repeated.
    async fn publish_pending_read_state_advances(
        &self,
        session: &mut crate::labyrinth::LabyrinthSession,
        items: Vec<PendingReadStateAdvance>,
        unread_changed: &std::sync::atomic::AtomicBool,
    ) -> Result<u32, MLSError> {
        let (covered, to_publish) = self.db.read_tx(|tx| {
            let mut covered = Vec::new();
            let mut to_publish = Vec::new();
            for item in items {
                if let Some(watermark) = Self::read_watermark_tx(tx, &item.conversation_id) {
                    if item.read_through_seq <= watermark.read_through_seq {
                        covered.push((item.conversation_id, watermark));
                        continue;
                    }
                }
                to_publish.push(item);
            }
            Ok((covered, to_publish))
        })?;

        let mut completed = Vec::with_capacity(to_publish.len());
        let mut network_err = None;
        for item in to_publish {
            match session
                .advance_read_state(&item.conversation_id, item.read_through_seq)
                .await
                .map_err(native_archive_error)
            {
                Ok(state) => {
                    completed.push((
                        item.conversation_id,
                        MailboxReadStateRecord {
                            conversation_id: state.conversation_id,
                            read_through_seq: state.read_through_seq,
                            updated_at: state.updated_at,
                        },
                    ));
                }
                Err(error) => {
                    network_err = Some(error);
                    break;
                }
            }
        }

        if !covered.is_empty() || !completed.is_empty() {
            let now = self.hooks.now_ms();
            let any_changed = self.db.write_tx(|tx| {
                let mut any_changed = false;
                for (pending_conv_id, watermark) in &covered {
                    Self::delete_pending_read_state_if_covered_tx(
                        tx,
                        pending_conv_id,
                        watermark.read_through_seq,
                    )?;
                    let seq_i64 = i64::try_from(watermark.read_through_seq).unwrap_or(i64::MAX);
                    if Self::reconcile_local_read_state_tx(tx, &watermark.conversation_id, seq_i64)?
                        .is_some_and(|(_, changed)| changed)
                    {
                        any_changed = true;
                    }
                }
                for (pending_conv_id, advanced) in &completed {
                    Self::store_read_watermark_tx(tx, advanced, now)?;
                    Self::delete_pending_read_state_if_covered_tx(
                        tx,
                        pending_conv_id,
                        advanced.read_through_seq,
                    )?;
                    let seq_i64 = i64::try_from(advanced.read_through_seq).unwrap_or(i64::MAX);
                    if Self::reconcile_local_read_state_tx(tx, &advanced.conversation_id, seq_i64)?
                        .is_some_and(|(_, changed)| changed)
                    {
                        any_changed = true;
                    }
                }
                Ok(any_changed)
            })?;
            if any_changed {
                unread_changed.store(true, std::sync::atomic::Ordering::Release);
            }
        }

        if let Some(error) = network_err {
            return Err(error);
        }
        Ok(completed.len() as u32)
    }

    fn read_watermark_tx(
        tx: &crate::storage::SqlReadTx<'_>,
        conversation_id: &str,
    ) -> Option<MailboxReadStateRecord> {
        let key = format!("{READ_WATERMARK_PREFIX}{conversation_id}");
        let raw = tx.get_account_meta(&key).ok().flatten()?;
        serde_json::from_str::<MailboxReadStateRecord>(&raw)
            .ok()
            .filter(|record| record.conversation_id == conversation_id)
    }

    fn read_watermark(&self, conversation_id: &str) -> Option<MailboxReadStateRecord> {
        self.db
            .read_tx(|tx| Ok(Self::read_watermark_tx(tx, conversation_id)))
            .ok()
            .flatten()
    }

    fn store_read_watermark_tx(
        tx: &crate::storage::SqlTx<'_>,
        record: &MailboxReadStateRecord,
        now_ms: i64,
    ) -> Result<(), MLSError> {
        let key = format!("{READ_WATERMARK_PREFIX}{}", record.conversation_id);
        let raw = serde_json::to_string(record).map_err(|e| MLSError::Internal(e.to_string()))?;
        tx.put_account_meta(&key, &raw, now_ms)
    }

    pub(crate) fn clear_read_watermarks(&self) {
        let cleared = self.db.write_tx(|tx| {
            for (key, _) in tx.list_account_meta_prefix(READ_WATERMARK_PREFIX)? {
                tx.delete_account_meta(&key)?;
            }
            for (op_key, _) in tx.list_pending_ops_by_kind(NATIVE_READ_STATE_ADVANCE_OP)? {
                tx.delete_pending_op(NATIVE_READ_STATE_ADVANCE_OP, &op_key)?;
            }
            Ok(())
        });
        if let Err(error) = cleared {
            tracing::warn!(%error, "read-state watermarks not cleared");
        }
    }

    pub fn get_read_state(
        &self,
        conversation_id: &str,
    ) -> Result<Option<MailboxReadStateRecord>, MLSError> {
        let guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let record = self.native_archive_run(async {
            let (mut session, gateway, checkout_gen) = self.checkout_native_session().await?;
            let state = session.get_read_state(conversation_id).await;
            self.park_native_session(session, gateway, checkout_gen, state.is_ok());
            let state = state.map_err(native_archive_error)?;
            Ok::<_, MLSError>(state.map(|s| MailboxReadStateRecord {
                conversation_id: s.conversation_id,
                read_through_seq: s.read_through_seq,
                updated_at: s.updated_at,
            }))
        })?;
        let now = self.hooks.now_ms();
        let changed = self.db.write_tx(|tx| {
            match record.as_ref() {
                Some(rec) => {
                    Self::store_read_watermark_tx(tx, rec, now)?;
                    Self::delete_pending_read_state_if_covered_tx(
                        tx,
                        &rec.conversation_id,
                        rec.read_through_seq,
                    )?;
                    let seq_i64 = i64::try_from(rec.read_through_seq).unwrap_or(i64::MAX);
                    Ok(
                        Self::reconcile_local_read_state_tx(tx, &rec.conversation_id, seq_i64)?
                            .is_some_and(|(_, changed)| changed),
                    )
                }
                None => {
                    // A mailbox value below the watermark means the mailbox was started afresh
                    // (on any device), so drop the stale watermark.
                    let key = format!("{READ_WATERMARK_PREFIX}{conversation_id}");
                    tx.delete_account_meta(&key)?;
                    Ok(false)
                }
            }
        })?;
        drop(guard);
        if changed {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(record)
    }

    pub fn advance_read_state(
        &self,
        conversation_id: &str,
        candidate_seq: u64,
    ) -> Result<MailboxReadStateRecord, MLSError> {
        let guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        // `readState` is a MAX CRDT: a candidate at or below what this device already advanced
        // to cannot move it, so skip the mailbox round trips (`B4`).
        if let Some(watermark) = self.read_watermark(conversation_id) {
            if candidate_seq <= watermark.read_through_seq {
                let changed = self.db.write_tx(|tx| {
                    Self::delete_pending_read_state_if_covered_tx(
                        tx,
                        &watermark.conversation_id,
                        watermark.read_through_seq,
                    )?;
                    let seq_i64 = i64::try_from(watermark.read_through_seq).unwrap_or(i64::MAX);
                    Ok(Self::reconcile_local_read_state_tx(
                        tx,
                        &watermark.conversation_id,
                        seq_i64,
                    )?
                    .is_some_and(|(_, changed)| changed))
                })?;
                drop(guard);
                if changed {
                    self.notify(PlatformChangeEvent::ConversationsUpdated);
                }
                return Ok(watermark);
            }
        }
        let advanced = self.native_archive_run(async {
            let (mut session, gateway, checkout_gen) = self.checkout_native_session().await?;
            let s = session
                .advance_read_state(conversation_id, candidate_seq)
                .await;
            self.park_native_session(session, gateway, checkout_gen, s.is_ok());
            let s = s.map_err(native_archive_error)?;
            Ok::<_, MLSError>(MailboxReadStateRecord {
                conversation_id: s.conversation_id,
                read_through_seq: s.read_through_seq,
                updated_at: s.updated_at,
            })
        })?;
        let now = self.hooks.now_ms();
        let changed = self.db.write_tx(|tx| {
            Self::store_read_watermark_tx(tx, &advanced, now)?;
            Self::delete_pending_read_state_if_covered_tx(
                tx,
                &advanced.conversation_id,
                advanced.read_through_seq,
            )?;
            let seq_i64 = i64::try_from(advanced.read_through_seq).unwrap_or(i64::MAX);
            Ok(
                Self::reconcile_local_read_state_tx(tx, &advanced.conversation_id, seq_i64)?
                    .is_some_and(|(_, changed)| changed),
            )
        })?;
        drop(guard);
        if changed {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(advanced)
    }

    pub fn list_read_states(&self) -> Result<Vec<MailboxReadStateRecord>, MLSError> {
        let guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let records = self.native_archive_run(async {
            let (mut session, gateway, checkout_gen) = self.checkout_native_session().await?;
            let list = session.list_read_states().await;
            self.park_native_session(session, gateway, checkout_gen, list.is_ok());
            let list = list.map_err(native_archive_error)?;
            Ok::<_, MLSError>(
                list.into_iter()
                    .map(|s| MailboxReadStateRecord {
                        conversation_id: s.conversation_id,
                        read_through_seq: s.read_through_seq,
                        updated_at: s.updated_at,
                    })
                    .collect::<Vec<_>>(),
            )
        })?;
        let now = self.hooks.now_ms();
        let any_changed = self.db.write_tx(|tx| {
            // Replace every watermark with the complete set of read states the mailbox listed,
            // so a watermark from a mailbox that was since started afresh never outlives a full
            // listing.
            for (key, _) in tx.list_account_meta_prefix(READ_WATERMARK_PREFIX)? {
                tx.delete_account_meta(&key)?;
            }
            let mut any_changed = false;
            for record in &records {
                Self::store_read_watermark_tx(tx, record, now)?;
                Self::delete_pending_read_state_if_covered_tx(
                    tx,
                    &record.conversation_id,
                    record.read_through_seq,
                )?;
                let seq_i64 = i64::try_from(record.read_through_seq).unwrap_or(i64::MAX);
                if Self::reconcile_local_read_state_tx(tx, &record.conversation_id, seq_i64)?
                    .is_some_and(|(_, changed)| changed)
                {
                    any_changed = true;
                }
            }
            Ok(any_changed)
        })?;
        drop(guard);
        if any_changed {
            self.notify(PlatformChangeEvent::ConversationsUpdated);
        }
        Ok(records)
    }

    pub(crate) fn upload_pending_owner_mailbox_invite_link_secret(
        &self,
        invite_link_id: &str,
    ) -> Result<(), MLSError> {
        let now = labyrinth::records::datetime_from_ms(self.hooks.now_ms().max(0) as u64);
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let pending_key = super::live_invite_links::invite_secret_upload_key(invite_link_id);
        let (pending, record) = self.db.read_tx(|tx| {
            if tx.get_account_meta(&pending_key)?.is_none() {
                return Ok((false, None));
            }
            let Some(raw) = tx.get_account_meta(
                &super::invite_link::local_invite_link_secret_key(invite_link_id),
            )?
            else {
                return Ok((true, None));
            };
            let record: super::invite_link::AdminInviteLinkSecretRecord =
                serde_json::from_str(&raw)?;
            let links = super::live_sync::stored_invite_links(tx, &record.conversation_id)?;
            Ok((
                true,
                links.active.contains_key(invite_link_id).then_some(record),
            ))
        })?;
        if let Some(record) = record {
            self.native_archive_run(async {
                let (mut session, gateway, checkout_gen) = self.checkout_native_session().await?;
                let outcome = async {
                    session
                        .put_invite_link_secret(&record, &now)
                        .await
                        .map_err(native_archive_error)
                }
                .await;
                self.park_native_session(session, gateway, checkout_gen, outcome.is_ok());
                outcome
            })?;
        }
        if pending {
            self.db
                .write_tx(|tx| tx.delete_account_meta(&pending_key))?;
        }
        Ok(())
    }

    pub(crate) fn list_owner_mailbox_invite_link_secrets(
        &self,
    ) -> Result<Vec<super::invite_link::AdminInviteLinkSecretRecord>, MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let (mut session, gateway, checkout_gen) = self.checkout_native_session().await?;
            let outcome = async {
                session
                    .list_invite_link_secrets()
                    .await
                    .map_err(native_archive_error)
            }
            .await;
            self.park_native_session(session, gateway, checkout_gen, outcome.is_ok());
            outcome
        })
    }

    pub(crate) fn delete_owner_mailbox_invite_link_secret(
        &self,
        invite_link_id: &str,
    ) -> Result<(), MLSError> {
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        self.native_archive_run(async {
            let (mut session, gateway, checkout_gen) = self.checkout_native_session().await?;
            let outcome = async {
                session
                    .delete_invite_link_secret(invite_link_id)
                    .await
                    .map_err(native_archive_error)
            }
            .await;
            self.park_native_session(session, gateway, checkout_gen, outcome.is_ok());
            outcome
        })
    }

    /// Fail-closed full account deletion (`D-3`): persists retry state, publishes a self-signed
    /// `blue.catbird.chat.deviceRevocation/{own_device_id}` record on PDS (aborting before DS call
    /// if a sibling device already revoked this device), fetches and locally verifies CARv1 proofs
    /// for `device` + `deviceRevocation`, purges remote OwnerMailbox/PDS/DS state with both
    /// proofs attached, and finally wipes local SQLCipher + Keychain state.
    pub fn delete_account_data(&self) -> Result<(), MLSError> {
        self.delete_account_data_impl(false)
    }

    pub fn delete_account_data_for_hosted_account(&self) -> Result<(), MLSError> {
        self.delete_account_data_impl(true)
    }

    fn delete_account_data_impl(&self, require_peer_completion: bool) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        #[derive(serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct DeleteAccountRetryState {
            operation_id: String,
            #[serde(alias = "signedAtMs")]
            created_at_ms: i64,
        }
        const RETRY_META_KEY: &str = "delete_account_retry_state";
        {
            let _guard = self
                .outbox_flush_lock
                .lock()
                .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
            // Under the lock every read-state call also holds (see Start fresh).
            self.evict_native_session();
            self.clear_read_watermarks();
            if self.is_device_pending_approval()? {
                return Err(MLSError::PendingDeviceAccess {
                    reason: "DevicePendingApproval".into(),
                });
            }
            let deps = self.native_archive_deps()?;
            let own_device_id = self
                .canonical_uuid_v4_device_id()
                .ok_or_else(|| MLSError::invalid_input("archive requires UUIDv4 device_id"))?;
            let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
            let signer_pk: [u8; 32] = signer
                .public()
                .try_into()
                .map_err(|_| MLSError::Cryptography("archive chat key is not Ed25519".into()))?;

            let existing_retry = self
                .db
                .read_tx(|tx| tx.get_account_meta(RETRY_META_KEY))?
                .and_then(|raw| serde_json::from_str::<DeleteAccountRetryState>(&raw).ok())
                .and_then(|state| {
                    let op_vec = hex::decode(&state.operation_id).ok()?;
                    let op_id: [u8; 16] = op_vec.try_into().ok()?;
                    let _ = chrono::DateTime::from_timestamp_millis(state.created_at_ms)?;
                    Some((op_id, state.operation_id, state.created_at_ms))
                });
            let (operation_id, op_hex, created_at_ms) = match existing_retry {
                Some(loaded) => loaded,
                None => {
                    // Probe PDS for an existing deviceRevocation record (e.g. sibling revocation)
                    // before persisting local retry state so we never poison `RETRY_META_KEY`.
                    let probe_url = format!(
                        "{}/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                        self.pds_base(),
                        super::chat_wire::urlencode_form_component(&self.normalized_did),
                        super::chat_wire::urlencode_form_component(
                            super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                        ),
                        super::chat_wire::urlencode_form_component(&own_device_id),
                    );
                    if let Ok(probe_resp) = self.transport.execute_http(PlatformHttpRequest {
                        method: "GET".to_string(),
                        url: probe_url,
                        headers: Vec::new(),
                        body: None,
                    }) {
                        if probe_resp.status == 200
                            && serde_json::from_slice::<serde_json::Value>(&probe_resp.body)
                                .ok()
                                .and_then(|v| v.get("value").cloned())
                                .is_some()
                        {
                            return Err(MLSError::InvalidState(format!(
                                "EnrollmentPdsRecordConflict:{}/{own_device_id}",
                                super::deletion_authority::DEVICE_REVOCATION_COLLECTION
                            )));
                        }
                    }
                    let mut op_id = [0u8; 16];
                    self.hooks
                        .with_labyrinth_rng(|| labyrinth::encoding::random(&mut op_id))
                        .map_err(|e| native_archive_error(crate::labyrinth::map_error(e)))?;
                    let created_at_ms = self.hooks.now_ms().max(0);
                    let _ = chrono::DateTime::from_timestamp_millis(created_at_ms).ok_or_else(
                        || MLSError::Cryptography("invalid archive deletion clock".into()),
                    )?;
                    let op_hex = hex::encode(op_id);
                    let serialized = serde_json::to_string(&DeleteAccountRetryState {
                        operation_id: op_hex.clone(),
                        created_at_ms,
                    })
                    .map_err(|e| {
                        MLSError::Internal(format!("serialize delete_account_retry_state: {e}"))
                    })?;
                    let now_ms = self.hooks.now_ms();
                    self.db
                        .write_tx(|tx| tx.put_account_meta(RETRY_META_KEY, &serialized, now_ms))?;
                    (op_id, op_hex, created_at_ms)
                }
            };

            let now_ms = self.hooks.now_ms().max(created_at_ms);
            let write_signed_at_ms = if now_ms.saturating_sub(created_at_ms) > 120_000 {
                now_ms
            } else {
                created_at_ms
            };
            let created_at =
                chrono::DateTime::from_timestamp_millis(created_at_ms).ok_or_else(|| {
                    MLSError::Cryptography("invalid archive deletion creation clock".into())
                })?;
            let write_signed_at = chrono::DateTime::from_timestamp_millis(write_signed_at_ms)
                .ok_or_else(|| MLSError::Cryptography("invalid archive deletion clock".into()))?;
            let created_at_str = created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let reason = format!(
                "{}{op_hex}",
                super::deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX
            );
            let create_body = super::chat_wire::build_pds_device_revocation_create_record_body_at(
                &self.normalized_did,
                &own_device_id,
                &own_device_id,
                &created_at_str,
                &signer,
                Some(&reason),
            )?;
            if let Err(error) = self.publish_pds_record_create_only(
                super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                &own_device_id,
                create_body,
                |existing| {
                    super::deletion_authority::verify_self_deletion_revocation_json(
                        &self.normalized_did,
                        &own_device_id,
                        &op_hex,
                        write_signed_at,
                        &signer_pk,
                        existing,
                    )
                },
            ) {
                if matches!(
                    &error,
                    MLSError::InvalidState(code)
                        if code.starts_with("EnrollmentPdsRecordConflict:")
                ) {
                    let _ = self
                        .db
                        .write_tx(|tx| tx.delete_account_meta(RETRY_META_KEY));
                }
                return Err(error);
            }

            let doc_bytes = self
                .resolve_did_document(&self.normalized_did)?
                .ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "DID document not found for own account `{}`",
                        self.normalized_did
                    ))
                })?;
            let pds_endpoint = super::chat_wire::extract_pds_endpoint_from_did_doc(
                &doc_bytes,
                &self.normalized_did,
            )
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "no #atproto_pds service in DID document for `{}`",
                    self.normalized_did
                ))
            })?;
            let key_proof = self.fetch_pds_record_car(
                &pds_endpoint,
                &self.normalized_did,
                super::deletion_authority::DEVICE_RECORD_COLLECTION,
                &own_device_id,
            )?;
            let proved_key = super::deletion_authority::device_key_from_key_proof(
                &key_proof,
                &self.normalized_did,
                &own_device_id,
                write_signed_at_ms,
                &doc_bytes,
            );
            if proved_key.as_deref() != Some(signer_pk.as_slice()) {
                return Err(MLSError::insufficient_permissions(format!(
                    "own blue.catbird.chat.device/{own_device_id} CARv1 proof failed local verification"
                )));
            }
            let revocation_proof = self.fetch_pds_record_car(
                &pds_endpoint,
                &self.normalized_did,
                super::deletion_authority::DEVICE_REVOCATION_COLLECTION,
                &own_device_id,
            )?;
            if let Err(reason) = super::deletion_authority::verify_self_deletion_revocation_car_at(
                &revocation_proof,
                &self.normalized_did,
                &own_device_id,
                &op_hex,
                write_signed_at,
                &signer_pk,
                &doc_bytes,
            ) {
                return Err(MLSError::insufficient_permissions(format!(
                    "own blue.catbird.chat.deviceRevocation/{own_device_id} CARv1 proof failed local verification: {reason:?}"
                )));
            }
            let prepared = crate::labyrinth::PreparedAccountDeletion {
                operation_id,
                signed_at: write_signed_at,
                key_proof,
                revocation_proof,
            };
            self.native_archive_run(async {
                let cleanup = if require_peer_completion {
                    deps.confirm_hosted_account_erasure(&prepared)
                        .await
                        .map_err(|error| {
                            let code = if error.error.as_deref() == Some("PeerErasurePending") {
                                "PeerErasurePending"
                            } else {
                                "PeerErasureUnverified"
                            };
                            MLSError::InvalidState(code.into())
                        })?;
                    deps.finish_confirmed_account_erasure().await
                } else {
                    deps.delete_account_remote_prepared(&prepared).await
                };
                cleanup.map_err(|e| native_archive_error(crate::labyrinth::map_error(e)))
            })?;
        }
        if require_peer_completion {
            // The provider may still reject or expire the account confirmation. Keep the
            // operation and signing authority until the caller completes provider deletion.
            Ok(())
        } else {
            self.sign_out_and_wipe()
        }
    }

    fn extract_own_device_views(resp: &serde_json::Value) -> Vec<&serde_json::Value> {
        resp.get("items")
            .and_then(serde_json::Value::as_array)
            .or_else(|| resp.get("devices").and_then(serde_json::Value::as_array))
            .map(|arr| {
                arr.iter()
                    .map(|item| item.get("device").unwrap_or(item))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn decode_device_pubkey_field(field: &serde_json::Value) -> Vec<u8> {
        super::chat_wire::json_bytes(field)
            .ok()
            .or_else(|| {
                field
                    .get("$bytes")
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| field.as_str())
                    .and_then(|b64| {
                        BASE64_STANDARD
                            .decode(b64)
                            .ok()
                            .or_else(|| BASE64_STANDARD.decode(b64.trim_end_matches('=')).ok())
                    })
            })
            .unwrap_or_default()
    }

    /// Clean single-device retirement (`#29` §c / `Y-8` / `P0-6`): leaves active MLS conversations
    /// when this device is the account's sole active device, unconditionally publishes this
    /// device's PDS `blue.catbird.chat.deviceRevocation/<device_id>` record before revoking this
    /// device on `mls-ds` (even when `>= 2` active devices exist, preventing
    /// `revoked_on_ds_without_pds_revocation`), and wipes local SQLCipher + Keychain state WITHOUT
    /// touching the account's `OwnerMailbox` Space or recovery methods.
    ///
    /// The `mls-ds` self-revocation matters: a wiped device whose row stays `active` keeps
    /// vetoing every pending sibling's recovery while it still looks awake, and then holds it
    /// behind the full notice period, although nothing can ever approve from it again.
    pub fn retire_current_device(&self) -> Result<(), MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let _directory_change = self.own_device_directory_change();
        // A device that never enrolled has nothing on the server to revoke.
        if self
            .db
            .read_tx(|tx| tx.get_account_meta("enrolled_signer_json"))?
            .is_none()
        {
            return self.sign_out_and_wipe();
        }
        let own_device_id = self.canonical_uuid_v4_device_id().ok_or_else(|| {
            MLSError::invalid_input("retire_current_device requires UUIDv4 device_id")
        })?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        // A completed self-revocation disables ordinary signed reads. Only the exact
        // signed request can recover a lost response, including across process death.
        // Keep it until wipe. Only wipe without a 200 revokeDevice confirmation when the
        // server explicitly confirms this device is not active or already revoked (never on
        // transient/unknown failures or a failed PDS revocation record).
        const PENDING: &str = "native.pending_self_revocation";
        const FIRST_EXECUTION_PAST_SKEW_MS: i64 = 300_000;
        const FIRST_EXECUTION_FUTURE_SKEW_MS: i64 = 60_000;
        let request = match self.db.read_tx(|tx| tx.get_account_meta(PENDING))? {
            Some(request) => request,
            None => {
                let _ = self.flush_labyrinth_queue();
                // Query own-device inventory to detect whether the server already holds this
                // device as `pending_approval` or `revoked`, or whether this is the sole active
                // device that should leave conversations first. Transient/unknown read failures
                // fall through to the explicit `revokeDevice` confirmation below (fail-closed).
                let ds_state = match self.query_signed_chat_ds(
                    "blue.catbird.chat.getOwnDevices",
                    &[("actorDeviceId", &own_device_id), ("limit", "100")],
                    &own_device_id,
                    &signer,
                ) {
                    Ok(inventory) => {
                        self.classify_retiring_device_inventory(
                            &inventory,
                            &own_device_id,
                            &signer,
                            auth_gen,
                        )?
                    }
                    Err(ref error) if Self::is_server_confirmed_inactive_device_error(error) => {
                        RetiringDeviceDsState::ConfirmedInactive(None)
                    }
                    Err(_) => RetiringDeviceDsState::Unavailable,
                };
                match ds_state {
                    RetiringDeviceDsState::ConfirmedInactive(inventory) => {
                        self.publish_own_pds_device_revocation(
                            &own_device_id,
                            &signer,
                            inventory.as_ref(),
                        )?;
                        return self.sign_out_and_wipe();
                    }
                    RetiringDeviceDsState::Active(inventory) => {
                        if super::chat_wire::is_only_active_device(&inventory, &own_device_id) {
                            if let Ok(convs) = self.list_conversations(None, 500) {
                                for conv in convs {
                                    let _ = self.leave_conversation(&conv.conversation_id);
                                }
                            }
                        }
                        self.publish_own_pds_device_revocation(
                            &own_device_id,
                            &signer,
                            Some(&inventory),
                        )?;
                    }
                    RetiringDeviceDsState::Unavailable => {
                        self.publish_own_pds_device_revocation(&own_device_id, &signer, None)?;
                    }
                }
                let request = self.prepare_self_revocation(&own_device_id, &signer, auth_gen)?;
                self.db.write_tx(|tx| {
                    // A competing handle may already have reserved a request.
                    if let Some(existing) = tx.get_account_meta(PENDING)? {
                        return Ok(existing);
                    }
                    tx.put_account_meta(PENDING, &request, self.hooks.now_ms())?;
                    Ok(request)
                })?
            }
        };
        let (body, signed_at_ms) =
            self.verify_self_revocation_request(&request, &own_device_id, &signer, auth_gen)?;
        let url = format!("{}/xrpc/blue.catbird.chat.revokeDevice", self.ds_base());
        let (response, confirmed_key_id) = match self.execute_json_post_with_pending_commit(
            url.clone(),
            request.as_bytes().to_vec(),
            None,
        ) {
            Ok(response) => (response, body["keyId"].clone()),
            Err(error) => {
                // On `mls-ds`, exact completed self-revocation replays return `200 OK`.
                // `DeviceRevoked`, `DevicePendingApproval`, or `DeviceNotRegistered` here
                // explicitly confirm the device is already revoked or never active on DS
                // (PDS revocation already succeeded before `PENDING` was written).
                if Self::is_server_confirmed_inactive_device_error(&error) {
                    return self.sign_out_and_wipe();
                }
                // `mls-ds` `revokeDevice` does not declare `DevicePendingApproval` and maps a
                // pending-approval actor to `NotAuthorized`. Probe `getOwnDevices` and wipe
                // only when the server explicitly confirms the device is not active/revoked.
                if matches!(&error, MLSError::NotAuthorized { .. }) {
                    match self.query_signed_chat_ds(
                        "blue.catbird.chat.getOwnDevices",
                        &[("actorDeviceId", &own_device_id), ("limit", "100")],
                        &own_device_id,
                        &signer,
                    ) {
                        Ok(inventory)
                            if matches!(
                                self.classify_retiring_device_inventory(
                                    &inventory,
                                    &own_device_id,
                                    &signer,
                                    auth_gen,
                                ),
                                Ok(RetiringDeviceDsState::ConfirmedInactive(_))
                            ) =>
                        {
                            return self.sign_out_and_wipe();
                        }
                        Err(ref probe_err)
                            if Self::is_server_confirmed_inactive_device_error(probe_err) =>
                        {
                            return self.sign_out_and_wipe();
                        }
                        _ => return Err(error),
                    }
                }
                let now_ms = self.hooks.now_ms();
                let outside_first_execution_window = !(now_ms
                    .saturating_sub(FIRST_EXECUTION_PAST_SKEW_MS)
                    ..=now_ms.saturating_add(FIRST_EXECUTION_FUTURE_SKEW_MS))
                    .contains(&signed_at_ms);
                let expired_rejection = match &error {
                    MLSError::InvalidState(code) if code == "SignedOperationExpired" => true,
                    MLSError::InvalidSignature { .. } => outside_first_execution_window,
                    _ => false,
                };
                if !expired_rejection {
                    return Err(error);
                }
                // Completed idempotent replays bypass `signedAt` freshness on `mls-ds`, while
                // expired first executions fail `validate_first_execution_signed_at` (`401
                // InvalidSignature`). Before superseding the stored request, prove via an
                // authenticated `getOwnDevices` read whether `mls-ds` still holds this exact
                // device row as `active` at `auth_gen` (so the prior attempt never committed)
                // or explicitly confirms it is no longer active / already revoked.
                let inventory = match self.query_signed_chat_ds(
                    "blue.catbird.chat.getOwnDevices",
                    &[("actorDeviceId", &own_device_id), ("limit", "100")],
                    &own_device_id,
                    &signer,
                ) {
                    Ok(inventory) => inventory,
                    Err(ref probe_err)
                        if Self::is_server_confirmed_inactive_device_error(probe_err) =>
                    {
                        return self.sign_out_and_wipe();
                    }
                    Err(probe_err) => return Err(probe_err),
                };
                let inventory = match self.classify_retiring_device_inventory(
                    &inventory,
                    &own_device_id,
                    &signer,
                    auth_gen,
                )? {
                    RetiringDeviceDsState::ConfirmedInactive(_) => {
                        return self.sign_out_and_wipe();
                    }
                    RetiringDeviceDsState::Active(inventory) => inventory,
                    RetiringDeviceDsState::Unavailable => unreachable!(),
                };
                if super::chat_wire::is_only_active_device(&inventory, &own_device_id) {
                    if let Ok(convs) = self.list_conversations(None, 500) {
                        for conv in convs {
                            let _ = self.leave_conversation(&conv.conversation_id);
                        }
                    }
                }
                let fresh = self.prepare_self_revocation(&own_device_id, &signer, auth_gen)?;
                let replacement = self.db.write_tx(|tx| match tx.get_account_meta(PENDING)? {
                    Some(current) if current != request => Ok(current),
                    _ => {
                        tx.put_account_meta(PENDING, &fresh, self.hooks.now_ms())?;
                        Ok(fresh)
                    }
                })?;
                let (replacement_body, _) = self.verify_self_revocation_request(
                    &replacement,
                    &own_device_id,
                    &signer,
                    auth_gen,
                )?;
                let response = match self.execute_json_post_with_pending_commit(
                    url,
                    replacement.into_bytes(),
                    None,
                ) {
                    Ok(response) => response,
                    Err(ref fresh_err)
                        if Self::is_server_confirmed_inactive_device_error(fresh_err) =>
                    {
                        return self.sign_out_and_wipe();
                    }
                    Err(fresh_err) => return Err(fresh_err),
                };
                (response, replacement_body["keyId"].clone())
            }
        };
        let result: serde_json::Value = serde_json::from_slice(&response.body)?;
        let device = &result["device"];
        if device["deviceId"] != own_device_id
            || device["keyId"] != confirmed_key_id
            || device["status"] != "revoked"
        {
            return Err(MLSError::InvalidState(
                "Self-revocation not confirmed".into(),
            ));
        }
        self.sign_out_and_wipe()
    }

    fn is_server_confirmed_inactive_device_error(error: &MLSError) -> bool {
        matches!(
            error,
            MLSError::DeviceRevoked { .. }
                | MLSError::PendingDeviceAccess { .. }
                | MLSError::DeviceNotRegistered { .. }
        )
    }

    fn classify_retiring_device_inventory(
        &self,
        inventory: &serde_json::Value,
        own_device_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
    ) -> Result<RetiringDeviceDsState, MLSError> {
        let own =
            super::chat_wire::own_device_view(inventory, own_device_id, signer.public())
                .ok_or_else(|| MLSError::InvalidState("No active retiring device".into()))?;
        if own["device"]["authGeneration"] != auth_gen {
            return Err(MLSError::InvalidState(
                "Retiring device generation changed".into(),
            ));
        }
        match own["device"]["status"].as_str() {
            Some("active") => Ok(RetiringDeviceDsState::Active(inventory.clone())),
            Some("pending_approval") | Some("revoked") => {
                Ok(RetiringDeviceDsState::ConfirmedInactive(Some(inventory.clone())))
            }
            _ => Err(MLSError::InvalidState("No active retiring device".into())),
        }
    }

    fn publish_own_pds_device_revocation(
        &self,
        own_device_id: &str,
        signer: &SignatureKeyPair,
        inventory: Option<&serde_json::Value>,
    ) -> Result<(), MLSError> {
        let mut enrolled_map = std::collections::BTreeMap::new();
        if let Some(inventory) = inventory {
            for item in Self::extract_own_device_views(inventory) {
                if let Some(dev_id) = item["deviceId"].as_str() {
                    let pk = Self::decode_device_pubkey_field(&item["signaturePublicKey"]);
                    if pk.len() == 32 {
                        enrolled_map.insert(dev_id.to_owned(), pk);
                    }
                }
            }
        }
        enrolled_map.insert(own_device_id.to_owned(), signer.public().to_vec());
        let body = super::chat_wire::build_pds_device_revocation_create_record_body_at(
            &self.normalized_did,
            own_device_id,
            own_device_id,
            &self.hooks.now_rfc3339_millis(),
            signer,
            Some("retired"),
        )?;
        self.publish_pds_record_create_only(
            "blue.catbird.chat.deviceRevocation",
            own_device_id,
            body,
            |existing_val| {
                if super::chat_wire::verify_pds_device_revocation_record(
                    &self.normalized_did,
                    own_device_id,
                    existing_val,
                    &enrolled_map,
                )
                .is_ok()
                {
                    return true;
                }
                // When this device was already revoked on DS by a sibling, `getOwnDevices`
                // returned `DeviceRevoked` without an inventory. Resolve the account's verified
                // PDS device directory so an existing sibling-signed revocation record still
                // verifies instead of deadlocking sign-out.
                if let Ok(pds_keys) =
                    self.authorized_pds_device_keys_reusing_verified_directory(&self.normalized_did)
                {
                    let mut pds_enrolled = enrolled_map.clone();
                    for record in pds_keys {
                        pds_enrolled.insert(record.device_id, record.signature_public_key);
                    }
                    return super::chat_wire::verify_pds_device_revocation_record(
                        &self.normalized_did,
                        own_device_id,
                        existing_val,
                        &pds_enrolled,
                    )
                    .is_ok();
                }
                false
            },
        )
    }

    fn verify_self_revocation_request(
        &self,
        request: &str,
        own_device_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
    ) -> Result<(serde_json::Value, i64), MLSError> {
        let payload: serde_json::Value = serde_json::from_str(request)?;
        let (body, _) = super::chat_wire::verify_signed_mutation_body_and_digest(
            &payload["signedRequest"],
            crate::chat_v2::transcript::SignedMutationKind::DeviceRevocation,
            signer.public(),
        )?;
        if body["actorDid"] != self.normalized_did
            || body["actorDeviceId"] != own_device_id
            || body["targetDeviceId"] != own_device_id
            || body["authGeneration"] != auth_gen
            || body["targetAuthGeneration"] != auth_gen
        {
            return Err(MLSError::InvalidState(
                "Self-revocation identity changed".into(),
            ));
        }
        let signed_at_ms = body["signedAt"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.timestamp_millis())
            .ok_or_else(|| MLSError::Cryptography("Self-revocation signedAt invalid".into()))?;
        Ok((body, signed_at_ms))
    }

    fn prepare_self_revocation(
        &self,
        own_device_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
    ) -> Result<String, MLSError> {
        let key_id = crate::orchestrator::canonical_transport::derive_key_id(signer.public());
        let revoke_body = serde_json::json!({
            "$type": "blue.catbird.chat.defs#deviceRevocationBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\0",
            "actorDid": self.normalized_did,
            "actorDeviceId": own_device_id,
            "authGeneration": auth_gen,
            "targetDeviceId": own_device_id,
            "targetAuthGeneration": auth_gen,
            "idempotencyKey": self.hooks.uuid_v4().to_string(),
            "keyId": key_id,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        let prepared = super::chat_wire::sign_clean_chat_mutation(
            &self.normalized_did,
            own_device_id,
            Some(auth_gen),
            crate::orchestrator::canonical_transport::CanonicalOperation::RevokeDevice,
            &revoke_body,
            signer,
        )?;
        String::from_utf8(prepared.body.unwrap_or_default())
            .map_err(|e| MLSError::Internal(format!("encode self-revocation: {e}")))
    }

    /// Unified account device inventory combining `mls-ds` `getOwnDevices` (`deviceName`,
    /// `status`, `lastActiveAt`, `dormantAt`) with `OwnerMailbox` `device` records.
    pub fn list_devices(&self) -> Result<Vec<RegisteredDeviceInfo>, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let own_device_id = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("list_devices requires UUIDv4 device_id"))?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        // Compare the home DS inventory with the account's independently resolved PDS records.
        // A PDS-only chat.device is surfaced as a row so the UI can alert on a ghost device even
        // when the home DS omits it or is temporarily unavailable. Every record and revocation
        // must have a CAR proof under the account DID's #atproto key; a bare PDS list is not
        // authoritative enough to decide whether a device is unrecognized.
        // A directory proven within the last minute is reused; enrolling or revoking one of
        // this account's devices drops it at once (`own_device_directory_change`).
        let mut pds_by_device: std::collections::BTreeMap<String, Vec<u8>> = self
            .authorized_pds_device_keys_reusing_verified_directory(&self.normalized_did)?
            .into_iter()
            .map(|record| (record.device_id, record.signature_public_key))
            .collect();
        // P0 S4: best-effort firehose witness cross-check on own account devices.
        let witness_report = self
            .cross_check_witness_for_did(&self.normalized_did, &pds_by_device)
            .unwrap_or_default();
        let witness_divergent: std::collections::BTreeSet<&str> = witness_report
            .divergent_device_keys
            .iter()
            .map(String::as_str)
            .collect();
        let ds_resp = match self.query_signed_chat_ds(
            "blue.catbird.chat.getOwnDevices",
            &[("actorDeviceId", &own_device_id), ("limit", "100")],
            &own_device_id,
            &signer,
        ) {
            Ok(response) => Some(response),
            Err(error) if super::live_plane::is_chat_ds_auth_error(&error) => {
                self.mark_device_unregistered_if_applicable(&error);
                return Err(error);
            }
            Err(error) => {
                tracing::warn!(%error, "home DS device inventory unavailable; showing verified PDS records");
                None
            }
        };
        let mailbox_by_transport: std::collections::BTreeMap<[u8; 32], String> =
            if self.is_device_pending_approval()? {
                std::collections::BTreeMap::new()
            } else {
                let _guard = self
                    .outbox_flush_lock
                    .lock()
                    .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
                self.native_archive_run(async {
                    let Ok(deps) = self.native_archive_deps() else {
                        return std::collections::BTreeMap::new();
                    };
                    match deps.list_mailbox_devices().await {
                        Ok(devs) => devs
                            .into_iter()
                            .filter(|d| !d.r#virtual && d.revoked_at.is_none())
                            .filter_map(|d| {
                                let binding = d.chat_binding().ok().flatten()?;
                                let dev_key = hex::encode(&d.device_key_pubkey.0);
                                Some((binding.transport_public_key, dev_key))
                            })
                            .collect(),
                        Err(_) => std::collections::BTreeMap::new(),
                    }
                })
            };
        let mut out = Vec::new();
        for item in ds_resp
            .as_ref()
            .map(Self::extract_own_device_views)
            .unwrap_or_default()
        {
            let Some(device_id) = item["deviceId"].as_str().map(str::to_owned) else {
                continue;
            };
            let pubkey_bytes = Self::decode_device_pubkey_field(&item["signaturePublicKey"]);
            let labyrinth_device_key_hex = <[u8; 32]>::try_from(pubkey_bytes.as_slice())
                .ok()
                .and_then(|pk| mailbox_by_transport.get(&pk).cloned());
            let key_id = item["keyId"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    crate::orchestrator::canonical_transport::derive_key_id(&pubkey_bytes)
                });
            // The home DS cannot label an arbitrary row as this device to suppress the alert.
            let is_current = device_id == own_device_id;
            let pds_key = pds_by_device.remove(&device_id);
            let recognized_key = self
                .db
                .read_tx(|tx| tx.get_account_meta(&format!("recognized_own_device:{device_id}")))?;
            let status = item["status"].as_str().unwrap_or("unknown").to_owned();
            let unrecognized = witness_divergent.contains(device_id.as_str())
                || if status == "revoked" {
                    // A still-authorized PDS record contradicts a revoked DS row.
                    pds_key.is_some()
                } else {
                    pds_key.as_deref() != Some(pubkey_bytes.as_slice())
                        || (is_current && pubkey_bytes.as_slice() != signer.public())
                        || (!is_current
                            && recognized_key.as_deref()
                                != Some(hex::encode(&pubkey_bytes).as_str()))
                };
            // Trust hints apply only to an active sibling whose DS key is the PDS-proved key and
            // that the firehose witness does not dispute. Every other row keeps its alert.
            let key_hex = hex::encode(&pubkey_bytes);
            let (predates_this_device, admitted_this_device) = if !is_current
                && status == "active"
                && pds_key.as_deref() == Some(pubkey_bytes.as_slice())
                && !witness_divergent.contains(device_id.as_str())
            {
                self.db.read_tx(|tx| {
                    super::own_device_trust::sibling_trust_hints(
                        |key| tx.get_account_meta(key),
                        &device_id,
                        &key_hex,
                    )
                })?
            } else {
                (false, false)
            };
            out.push(RegisteredDeviceInfo {
                device_id,
                device_name: item["deviceName"].as_str().map(str::to_owned),
                signature_public_key: pubkey_bytes,
                key_id,
                auth_generation: item["authGeneration"].as_i64().unwrap_or(1),
                status,
                created_at: item["createdAt"].as_str().unwrap_or("").to_owned(),
                last_active_at: item["lastActiveAt"].as_str().map(str::to_owned),
                dormant_at: item["dormantAt"].as_str().map(str::to_owned),
                labyrinth_device_key_hex,
                is_current_device: is_current,
                unrecognized,
                predates_this_device,
                admitted_this_device,
            });
        }
        for (device_id, signature_public_key) in pds_by_device {
            let key_id =
                crate::orchestrator::canonical_transport::derive_key_id(&signature_public_key);
            let is_current_device = device_id == own_device_id;
            let recognized_key = self
                .db
                .read_tx(|tx| tx.get_account_meta(&format!("recognized_own_device:{device_id}")))?;
            let unrecognized = if is_current_device {
                signature_public_key.as_slice() != signer.public()
            } else {
                recognized_key.as_deref() != Some(hex::encode(&signature_public_key).as_str())
            };
            out.push(RegisteredDeviceInfo {
                is_current_device,
                device_id,
                device_name: None,
                signature_public_key,
                key_id,
                auth_generation: 0,
                status: if ds_resp.is_some() {
                    "pds_only"
                } else {
                    "ds_unavailable"
                }
                .to_owned(),
                created_at: String::new(),
                last_active_at: None,
                dormant_at: None,
                labyrinth_device_key_hex: None,
                unrecognized: ds_resp.is_some() || unrecognized,
                predates_this_device: false,
                admitted_this_device: false,
            });
        }
        // Surface any active device observed by the firehose witness that the PDS omitted
        // (split-view hiding attack) as an unrecognized `witness_only` entry.
        for missing_id in &witness_report.missing_from_pds_devices {
            if !out.iter().any(|d| &d.device_id == missing_id) {
                out.push(RegisteredDeviceInfo {
                    device_id: missing_id.clone(),
                    device_name: None,
                    signature_public_key: Vec::new(),
                    key_id: String::new(),
                    auth_generation: 0,
                    status: "witness_only".to_owned(),
                    created_at: String::new(),
                    last_active_at: None,
                    dormant_at: None,
                    labyrinth_device_key_hex: None,
                    is_current_device: false,
                    unrecognized: true,
                    predates_this_device: false,
                    admitted_this_device: false,
                });
            }
        }
        // P0 S4: proactively emit high-urgency own-device alerts whenever any unrecognized,
        // `pds_only`, `witness_only`, or `pending_approval` sibling device is observed.
        // Each device is reported once per session, however many reads observe it.
        // A sibling that is only not yet confirmed here (active, keys agree, undisputed, and
        // either in this device's enrollment snapshot or the device that admitted it) is
        // shown without the alert; it can still be confirmed or removed.
        for dev in &out {
            let only_unconfirmed_here = dev.predates_this_device || dev.admitted_this_device;
            if (dev.unrecognized && !only_unconfirmed_here) || dev.status == "pending_approval" {
                self.notify_unrecognized_own_device(&dev.device_id, &dev.status);
            }
        }
        Ok(out)
    }

    /// Unified peer-device revocation across `mls-ds` (`chat.revokeDevice`), active local MLS
    /// groups, `LabyrinthSession::revoke_chat_device` (atomic recovery-method re-key), and
    /// best-effort PDS `blue.catbird.chat.device/<target_device_id>` cleanup.
    pub fn revoke_device(
        &self,
        target_device_id: &str,
    ) -> Result<DeviceRevocationReport, MLSError> {
        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let _directory_change = self.own_device_directory_change();
        let target_trimmed = target_device_id.trim();
        if target_trimmed.is_empty() {
            return Err(MLSError::invalid_input(
                "target_device_id must not be empty",
            ));
        }
        let own_device_id = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("revoke_device requires UUIDv4 device_id"))?;
        if target_trimmed == own_device_id {
            return Err(MLSError::invalid_input(
                "cannot revoke current device via revoke_device; use retire_current_device to sign out cleanly",
            ));
        }
        let (actor_signer, actor_auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let own_devices = self.query_signed_chat_ds(
            "blue.catbird.chat.getOwnDevices",
            &[("actorDeviceId", &own_device_id), ("limit", "100")],
            &own_device_id,
            &actor_signer,
        )?;
        // `list_devices` also shows devices that exist only as verified PDS
        // `blue.catbird.chat.device` records (status `pds_only`): leftovers from an install
        // whose home DS row is gone. The DS has nothing to revoke for those, so removing one
        // publishes the PDS revocation alone, which takes it out of the verified directory.
        let mut pds_directory: Option<Vec<crate::push::AuthorizedPeerDeviceKey>> = None;
        let (target_auth_gen, target_pubkey_opt, already_revoked, pds_only) =
            match Self::extract_own_device_views(&own_devices)
                .into_iter()
                .find(|d| d["deviceId"].as_str() == Some(target_trimmed))
            {
                Some(entry) => (
                    entry["authGeneration"].as_i64().unwrap_or(1).max(1),
                    <[u8; 32]>::try_from(
                        Self::decode_device_pubkey_field(&entry["signaturePublicKey"]).as_slice(),
                    )
                    .ok(),
                    entry["status"].as_str() == Some("revoked"),
                    false,
                ),
                None => {
                    let directory =
                        self.fetch_and_cache_authorized_pds_device_keys(&self.normalized_did)?;
                    let pubkey = match directory.iter().find(|r| r.device_id == target_trimmed) {
                        Some(record) => record.signature_public_key.clone(),
                        // An earlier attempt published the revocation, which takes the device
                        // out of the directory, but did not finish.
                        None => self
                            .unfinished_device_removals()?
                            .get(target_trimmed)
                            .and_then(|key| hex::decode(key).ok())
                            .ok_or_else(|| {
                                MLSError::invalid_input(
                                    "target_device_id is neither on the home DS nor an authorized PDS device",
                                )
                            })?,
                    };
                    let pubkey = <[u8; 32]>::try_from(pubkey.as_slice()).ok();
                    pds_directory = Some(directory);
                    (1, pubkey, false, true)
                }
            };
        // A pending device holds no archive secret, so it cannot rotate the archive away from a
        // PDS-only key; its PDS revocation still removes the key from every verified directory.
        let rotate_pubkey_opt = if pds_only && self.is_device_pending_approval()? {
            None
        } else {
            target_pubkey_opt
        };
        let _receipt_guard = self.lock_recovery_receipts()?;
        let (prior_needs_attention, recovery_generation) = if rotate_pubkey_opt.is_some() {
            // Fail before changing server or live-group state if a v3 share
            // cannot be deleted on the proven home service. Reserve a durable
            // reminder for a replacement code before any rotation can start.
            self.ensure_recovery_share_home_service_pin()?;
            self.begin_recovery_generation()?
        } else {
            let status = self.labyrinth_status()?;
            (status.recovery_needs_attention, status.recovery_generation)
        };

        if !already_revoked && !pds_only {
            let actor_key_id =
                crate::orchestrator::canonical_transport::derive_key_id(actor_signer.public());
            let revoke_body = serde_json::json!({
                "$type": "blue.catbird.chat.defs#deviceRevocationBody",
                "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\0",
                "actorDid": self.normalized_did,
                "actorDeviceId": own_device_id,
                "authGeneration": actor_auth_gen,
                "targetDeviceId": target_trimmed,
                "targetAuthGeneration": target_auth_gen,
                "idempotencyKey": self.hooks.uuid_v4().to_string(),
                "keyId": actor_key_id,
                "signedAt": self.hooks.now_rfc3339_millis(),
            });
            let _ = self.submit_signed_chat_op(
                &own_device_id,
                Some(actor_auth_gen),
                crate::orchestrator::canonical_transport::CanonicalOperation::RevokeDevice,
                &revoke_body,
                &actor_signer,
            )?;
        }
        // For a PDS-only device the home DS lists nothing, so nothing is left to revoke there.
        let ds_revoked = true;
        // Save the removal before anything else can fail. Once its record is published, a
        // PDS-only device is listed nowhere, so nothing else could finish it.
        if let Some(key) = rotate_pubkey_opt {
            self.update_unfinished_device_removals(|removals| {
                removals.insert(target_trimmed.to_owned(), hex::encode(key));
            })?;
        }

        let groups_updated = self
            .remove_specific_device_from_active_groups(target_trimmed)
            .unwrap_or(0);

        // Before the backup key change: that can fail partway, and peers must stop trusting the
        // removed device either way.
        let mut pds_record_deleted = false;
        {
            let mut enrolled_map = std::collections::BTreeMap::new();
            for record in pds_directory.iter().flatten() {
                enrolled_map.insert(
                    record.device_id.clone(),
                    record.signature_public_key.clone(),
                );
            }
            enrolled_map.insert(own_device_id.clone(), actor_signer.public().to_vec());
            for item in Self::extract_own_device_views(&own_devices) {
                if let Some(dev_id) = item["deviceId"].as_str() {
                    let pk = Self::decode_device_pubkey_field(&item["signaturePublicKey"]);
                    if pk.len() == 32 {
                        enrolled_map.insert(dev_id.to_owned(), pk);
                    }
                }
            }
            let created_at = self.hooks.now_rfc3339_millis();
            if let Ok(body) = super::chat_wire::build_pds_device_revocation_create_record_body_at(
                &self.normalized_did,
                &own_device_id,
                target_trimmed,
                &created_at,
                &actor_signer,
                Some("revoked_by_sibling"),
            ) {
                pds_record_deleted = self
                    .publish_pds_record_create_only(
                        "blue.catbird.chat.deviceRevocation",
                        target_trimmed,
                        body,
                        |existing_val| {
                            super::chat_wire::verify_pds_device_revocation_record(
                                &self.normalized_did,
                                target_trimmed,
                                existing_val,
                                &enrolled_map,
                            )
                            .is_ok()
                        },
                    )
                    .is_ok();
            }
            let own_cache_key = format!("authorized_device_keys:{}", self.normalized_did);
            let _ = self
                .db
                .write_tx(|tx| tx.delete_account_meta(&own_cache_key));
        }

        let mut labyrinth_rotated = false;
        let mut new_epoch_seq = None;
        let mut rekeyed_recovery_code = None;
        let mut rekeyed_passkey_ids = Vec::new();
        let mut collected_exclusions = Vec::new();
        if let Some(chat_pubkey) = rotate_pubkey_opt {
            let _guard = self
                .outbox_flush_lock
                .lock()
                .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
            let reports = self.native_archive_run(async {
                let mut session = self
                    .native_archive_deps()?
                    .enable()
                    .await
                    .map_err(native_archive_error)?;
                let out = session
                    .revoke_chat_device(chat_pubkey)
                    .await
                    .map_err(native_archive_error)?;
                if let Err(error) = self.save_native_archive_status(
                    &session,
                    out.iter().any(|r| r.rekeyed_recovery_code.is_some()),
                ) {
                    tracing::warn!(%error, "chat device revocation committed but archive status refresh failed");
                }
                Ok::<_, MLSError>(out)
            })
            .inspect_err(|_| {
                // The removal is saved but unfinished. Do not let a recent successful refresh
                // delay the background retry, which is the only one once the app lists the
                // device as removed.
                self.record_idle_archive_refresh(false);
            })?;
            if let Err(error) = self.update_unfinished_device_removals(|removals| {
                removals.remove(target_trimmed);
            }) {
                tracing::warn!(%error, "finished device removal stays queued for a harmless recheck");
            }
            for rep in reports {
                labyrinth_rotated = true;
                new_epoch_seq = Some(rep.new_epoch);
                if rep.rekeyed_recovery_code.is_some() {
                    rekeyed_recovery_code = rep.rekeyed_recovery_code;
                }
                for pk_id in rep.rekeyed_passkeys {
                    rekeyed_passkey_ids.push(pk_id.to_vec());
                }
                for excluded in rep.exclusions {
                    collected_exclusions.push(LabyrinthRotationExclusion {
                        device_key_hex: excluded.device_key.map(hex::encode),
                        reason: excluded.reason,
                        recovery_method: excluded.recovery_method.map(|m| m.as_str().to_owned()),
                    });
                }
            }
        }

        let now_ms = self.hooks.now_ms();
        let status = self.db.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut st: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            st.active_device_ids.retain(|d| d != target_trimmed);
            // With a chat key to revoke, an archive session opened before this point.
            st.archive_established |= rotate_pubkey_opt.is_some();
            if let Some(seq) = new_epoch_seq {
                st.epoch_seq = seq;
            }
            if !collected_exclusions.is_empty() {
                st.rotation_exclusions = collected_exclusions;
            }
            if !rekeyed_passkey_ids.is_empty() {
                st.has_passkey_prf = false;
            }
            st.recovery_needs_attention = prior_needs_attention || rekeyed_recovery_code.is_some();
            if rekeyed_recovery_code.is_some() {
                st.has_recovery_code = true;
            }
            tx.upsert_mutation_journal(&MutationJournalRow {
                journal_id: format!("revoke-{target_trimmed}-{}", st.epoch_seq),
                op_type: "device_revocation".to_string(),
                epoch_seq: st.epoch_seq,
                state_json: serde_json::json!({ "revokedDeviceId": target_trimmed }).to_string(),
                status: "completed".to_string(),
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            })?;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms,
            )?;
            Ok(st)
        });
        match status {
            Ok(status) => self.notify(PlatformChangeEvent::LabyrinthStatusChanged {
                epoch_seq: status.epoch_seq,
            }),
            Err(error) => {
                tracing::warn!(%error, "chat device revocation committed but UI status update failed");
                if let Some(epoch_seq) = new_epoch_seq {
                    self.notify(PlatformChangeEvent::LabyrinthStatusChanged { epoch_seq });
                }
            }
        }

        // A PDS-only device has no home-DS row, so the PDS revocation record is the only
        // thing that removes it. Reporting success without it would leave the row in place.
        if pds_only && !pds_record_deleted {
            return Err(MLSError::Internal(
                "could not publish the device revocation to the PDS; try again".into(),
            ));
        }

        Ok(DeviceRevocationReport {
            target_device_id: target_trimmed.to_owned(),
            recovery_generation,
            ds_revoked,
            groups_updated,
            labyrinth_rotated,
            new_epoch_seq,
            pds_record_deleted,
            rekeyed_recovery_code,
            rekeyed_passkey_ids,
        })
    }

    /// Deterministically enroll a disposable chat device, publish a valid newest `EpochPublic`
    /// attested by that device to `mls-ds` (`publishEpochHead`), and immediately revoke that
    /// chat device (`blue.catbird.chat.revokeDevice`) so `DsDirectoryStore::latest(did)` returns
    /// a self-valid head whose attester is NOT a current chat device (`[CB-18]` / `P5`).
    /// Returns `(epoch_head, storage_device_key_hex)`; revoke that storage
    /// device after the exposure probe to close the untrusted-head window.
    #[cfg(feature = "sim")]
    pub fn sim_publish_unauthorized_epoch(
        &self,
        rogue_seed: u64,
    ) -> Result<(Vec<u8>, String), MLSError> {
        use labyrinth::store::MailboxDirectory as _;

        if self.is_handle_closed() {
            return Err(MLSError::ContextClosed);
        }
        let actor_dev_id = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::InvalidState("canonical UUIDv4 device_id required".into()))?;
        let (actor_signer, actor_auth_gen) = self.load_enrolled_signer_and_auth_gen()?;

        let derive = |tag: &[u8]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(b"catbird.sim.p5.rogue\0");
            h.update(self.normalized_did.as_bytes());
            h.update([0u8]);
            h.update(rogue_seed.to_le_bytes());
            h.update(tag);
            h.finalize().into()
        };
        let mut rogue_uuid = [0u8; 16];
        rogue_uuid.copy_from_slice(&derive(b"device_uuid")[..16]);
        rogue_uuid[6] = (rogue_uuid[6] & 0x0f) | 0x40;
        rogue_uuid[8] = (rogue_uuid[8] & 0x3f) | 0x80;
        let mut rogue_dev_id = uuid::Uuid::from_bytes(rogue_uuid).hyphenated().to_string();
        if rogue_dev_id == actor_dev_id {
            rogue_uuid[0] ^= 0x01;
            rogue_dev_id = uuid::Uuid::from_bytes(rogue_uuid).hyphenated().to_string();
        }

        let rogue_seed_bytes = derive(b"ed25519_signer");
        let rogue_dalek = ed25519_dalek::SigningKey::from_bytes(&rogue_seed_bytes);
        let rogue_pub = rogue_dalek.verifying_key().to_bytes();
        let rogue_mls_signer = SignatureKeyPair::from_raw(
            CIPHERSUITE.signature_algorithm(),
            rogue_seed_bytes.to_vec(),
            rogue_pub.to_vec(),
        );

        // 1. Temporarily enroll the rogue chat device on home `mls-ds` (never added to any group).
        let now_secs = self.hooks.now_secs();
        let kps_json = {
            let mem_provider = self
                .hooks
                .openmls_provider(openmls_memory_storage::MemoryStorage::default());
            let scoped_id = format!("{}#{rogue_dev_id}", self.normalized_did);
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: rogue_mls_signer.public().into(),
            };
            let caps = Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[CIPHERSUITE]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            );
            let mut items: Vec<(Vec<u8>, serde_json::Value)> = Vec::with_capacity(2);
            for _ in 0..2 {
                let kp_bundle = KeyPackage::builder()
                    .key_package_lifetime(Lifetime::init(
                        now_secs.saturating_sub(60),
                        now_secs + 29 * 86_400,
                    ))
                    .leaf_node_capabilities(caps.clone())
                    .build(
                        CIPHERSUITE,
                        &mem_provider,
                        &rogue_mls_signer,
                        cred_with_key.clone(),
                    )
                    .map_err(|e| MLSError::Cryptography(format!("build rogue KP: {e:?}")))?;
                let kp_bytes = MlsMessageOut::from(kp_bundle.key_package().clone())
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize rogue KP: {e:?}")))?;
                let kp_ref = kp_bundle
                    .key_package()
                    .hash_ref(mem_provider.crypto())
                    .map_err(|e| MLSError::Cryptography(format!("rogue KP hash_ref: {e:?}")))?
                    .as_slice()
                    .to_vec();
                items.push((
                    kp_ref.clone(),
                    serde_json::json!({
                        "framing": "mlsMessage",
                        "contentType": "keyPackage",
                        "bytes": { "$bytes": BASE64_STANDARD.encode(&kp_bytes) },
                        "sha256": BASE64_STANDARD.encode(Sha256::digest(&kp_bytes)),
                        "keyPackageRef": { "$bytes": BASE64_STANDARD.encode(&kp_ref) },
                    }),
                ));
            }
            items.sort_by(|a, b| a.0.cmp(&b.0));
            items.into_iter().map(|(_, v)| v).collect::<Vec<_>>()
        };

        let rogue_key_id = crate::orchestrator::canonical_transport::derive_key_id(&rogue_pub);
        let enroll_body = serde_json::json!({
            "$type": "blue.catbird.chat.defs#deviceEnrollmentBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-ENROLL\0",
            "actorDid": self.normalized_did,
            "deviceId": rogue_dev_id,
            "deviceName": "RogueSim",
            "keyId": rogue_key_id,
            "signaturePublicKey": { "$bytes": BASE64_STANDARD.encode(rogue_pub) },
            "expectedAuthGeneration": 0,
            "capability": {
                "protocolVersion": "1",
                "mlsVersion": "1.0",
                "cipherSuite": crate::CLEAN_CHAT_CIPHERSUITE_NAME,
                "credentialType": "basic",
                "addByValue": "supported",
                "updatePath": "supported",
                "removeByValue": "supported",
                "ratchetTreeGroupInfo": "supported",
                "externalPubGroupInfo": "presentButExternalCommitsForbidden",
                "applicationFrameProfile": "dagCborApplication1",
                "controlProfile": "publicGroup1",
                "attachmentProfile": "aes256GcmBlob1",
                "metadataProfile": "exporterAes256Gcm1",
                "typingProfile": "signedClearEphemeral1"
            },
            "keyPackages": kps_json,
            "idempotencyKey": self.hooks.uuid_v4().to_string(),
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        let enroll_resp = self.submit_signed_chat_op(
            &rogue_dev_id,
            None,
            crate::orchestrator::canonical_transport::CanonicalOperation::EnrollDevice,
            &enroll_body,
            &rogue_mls_signer,
        )?;
        let rogue_auth_gen = enroll_resp
            .get("device")
            .and_then(|d| d.get("authGeneration"))
            .and_then(|g| g.as_i64())
            .or_else(|| enroll_resp.get("authGeneration").and_then(|g| g.as_i64()))
            .unwrap_or(1)
            .max(1);
        if enroll_resp
            .get("device")
            .and_then(|d| d.get("status"))
            .and_then(|s| s.as_str())
            == Some("pending_approval")
            || enroll_resp.get("status").and_then(|s| s.as_str()) == Some("pending_approval")
        {
            let _ = self.approve_device_with_key(&rogue_dev_id, &rogue_pub, rogue_auth_gen);
        }

        // 2. Enroll the disposable storage device through the real recovery protocol.
        // The primary retains its own transport-bound session and is carried into
        // the new mailbox epoch. Only the disposable session uses the rogue signer;
        // putting it in native.session would make every later primary open fail.
        let _guard = self
            .outbox_flush_lock
            .lock()
            .map_err(|_| MLSError::lock_poisoned("archive lifecycle"))?;
        let (head_vec, storage_device_key) = self.native_archive_run(async {
            let mut primary_session = self
                .native_archive_deps()?
                .enable()
                .await
                .map_err(native_archive_error)?;
            let recovery_code = Zeroizing::new(
                primary_session
                    .create_recovery_code()
                    .await
                    .map_err(native_archive_error)?,
            );
            let mut rogue_cfg = self.config.clone();
            rogue_cfg.account_did = self.normalized_did.clone();
            rogue_cfg.device_id = rogue_dev_id.clone();
            let rogue_arc_signer = Arc::new(NativeArchiveSigner(rogue_mls_signer));
            let rogue_auth_cache = Arc::new(NativeSpaceAuthCache::default());
            let rogue_gateway = Arc::new(NativeArchiveGateway {
                config: rogue_cfg,
                db: self.db.clone(),
                transport: self.transport.clone(),
                signer: rogue_arc_signer.clone(),
                hooks: self.hooks.clone(),
                verified_inventories: Mutex::new(std::collections::BTreeMap::new()),
                star_snapshots: Mutex::new(std::collections::BTreeMap::new()),
                credential_failures: Arc::clone(&rogue_auth_cache.credential_failures),
                auth_cache: rogue_auth_cache,
            });
            let rogue_xrpc = Arc::new(
                crate::labyrinth::GatewayXrpcTransport::new(
                    rogue_gateway.clone(),
                    rogue_arc_signer.clone(),
                    self.normalized_did.clone(),
                    rogue_dev_id.clone(),
                )
                .with_clock(Arc::new(NativeArchiveClock(self.hooks.clone()))),
            );
            let rogue_deps = crate::labyrinth::SessionDeps {
                did: self.normalized_did.clone(),
                transport: rogue_xrpc,
                signer: rogue_arc_signer,
                vault: Arc::new(NativeArchiveVault {
                    db: self.db.clone(),
                    namespace: "native.sim.rogue.session",
                    hooks: self.hooks.clone(),
                }),
                placements: Arc::new(NativeArchiveVault {
                    db: self.db.clone(),
                    namespace: "native.sim.rogue.placements",
                    hooks: self.hooks.clone(),
                }),
                pds: Some(rogue_gateway.clone()),
                space: Some(Arc::new(crate::labyrinth::SpaceXrpcTransport::new(
                    rogue_gateway,
                ))),
                local_authority: None,
                sequencer_receipt_key: None,
                default_conversation_authority_did: None,
                epoch_sync_mark: None,
            };
            let session = rogue_deps
                .clone()
                .restore_with_recovery_code(&recovery_code)
                .await
                .map_err(native_archive_error)?;
            self.save_native_archive_status(&session, false)?;
            let published = rogue_deps
                .ds_directory()
                .latest(&self.normalized_did)
                .await
                .map_err(|e| MLSError::Internal(format!("query rogue latest epoch head: {e}")))?
                .ok_or_else(|| {
                    MLSError::Internal("rogue enable did not publish epoch head to mls-ds".into())
                })?;
            Ok::<_, MLSError>((published.head.to_vec(), session.device_key_hex()))
        })?;

        // 3. Immediately revoke the rogue chat device using the primary enrolled device so its
        //    transport key has `revokedAt != None` in `getChatDeviceKeys` (`!is_current()`).
        let actor_key_id =
            crate::orchestrator::canonical_transport::derive_key_id(actor_signer.public());
        let revoke_body = serde_json::json!({
            "$type": "blue.catbird.chat.defs#deviceRevocationBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\0",
            "actorDid": self.normalized_did,
            "actorDeviceId": actor_dev_id,
            "authGeneration": actor_auth_gen,
            "targetDeviceId": rogue_dev_id,
            "targetAuthGeneration": rogue_auth_gen,
            "idempotencyKey": self.hooks.uuid_v4().to_string(),
            "keyId": actor_key_id,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });
        let _ = self.submit_signed_chat_op(
            &actor_dev_id,
            Some(actor_auth_gen),
            crate::orchestrator::canonical_transport::CanonicalOperation::RevokeDevice,
            &revoke_body,
            &actor_signer,
        )?;

        Ok((head_vec, storage_device_key))
    }
}

/// Restore over real Labyrinth verification: a member's relabelled witness copies, or its own
/// copy colliding with another member's message id, never fail or alter restore.
#[cfg(all(test, feature = "labyrinth"))]
mod native_restore_tests {
    use super::{
        block_on_sync, native_restore_copies, parse_mailbox_keys_record, select_restore_copy,
        MessageRow,
    };
    use crate::client::chat_wire::unavailable_placeholder_matches_restore_copy;
    use base64::Engine as _;
    use labyrinth::client::{Backends, Clock, Labyrinth};
    use labyrinth::message::{ArchivedReceipt, OriginalSenderArchiveAttestation};
    use labyrinth::protocol::receipt::{
        compute_archive_commitment, expected_receipt_key_id, sign_sequencer_receipt,
        SequencerReceiptPayload,
    };
    use labyrinth::sign::TransportSigner;
    use labyrinth::store::memory::MemoryBackend;
    use labyrinth::store::{SequencerReceiptKey, TimeRange};

    const CONVERSATION: &str = "5f0f6c1e-7a4b-4c1d-9e2f-3a4b5c6d7e8f";
    const SEQUENCER: &str = "did:web:ds.example";
    const DEVICE: &str = "6f1d2c3b-4a59-4687-8796-a5b4c3d2e1f0";
    const ALICE: &str = "did:plc:alice";
    const BOB: &str = "did:plc:bob";
    const CAROL: &str = "did:plc:carol";

    #[test]
    fn repo_status_tells_an_outage_from_an_account_in_service() {
        for (status, body, down) in [
            (200, r#"{"did":"did:plc:a","active":true,"rev":"r"}"#, false),
            (200, r#"{"active":false,"status":"deactivated"}"#, true),
            (200, "<html>parked</html>", true),
            (400, r#"{"error":"RepoNotFound"}"#, true),
            (400, r#"{"error":"RepoTakendown"}"#, true),
            (400, r#"{"error":"InvalidRequest"}"#, false),
            (403, r#"{"error":"Forbidden"}"#, false),
            (404, r#"{"error":"MethodNotImplemented"}"#, false),
            (404, "404 page not found", true),
            (429, r#"{"error":"RateLimitExceeded"}"#, true),
            (501, r#"{"error":"MethodNotImplemented"}"#, false),
            (502, "bad gateway", true),
            (503, r#"{"error":"NotAvailable"}"#, true),
        ] {
            assert_eq!(
                super::NativeLocalAuthority::is_repo_status_out_of_service(status, body.as_bytes()),
                down,
                "{status} {body}"
            );
        }
    }

    #[test]
    fn mailbox_keys_relay_cannot_substitute_a_peer_record() {
        let response = serde_json::json!({
            "uri": format!(
                "at://{CAROL}/{}/epoch-7",
                labyrinth::records::nsid::MAILBOX_KEYS
            ),
            "cid": "bafy-substituted",
            "value": {"epoch": 7}
        });
        assert!(matches!(
            parse_mailbox_keys_record(&response, ALICE, "epoch-7"),
            Err(labyrinth::Error::Malformed("mailboxKeys relay URI binding"))
        ));
    }

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            1_791_000_000_000
        }
    }

    struct ChatKey(ed25519_dalek::SigningKey);
    impl TransportSigner for ChatKey {
        fn transport_public_key(&self) -> [u8; 32] {
            self.0.verifying_key().to_bytes()
        }
        fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
            use ed25519_dalek::Signer as _;
            self.0.sign(msg).to_bytes()
        }
    }

    struct Sent {
        frame: Vec<u8>,
        nonce: [u8; 32],
        receipt: ArchivedReceipt,
    }

    struct World {
        net: MemoryBackend,
        sequencer: p256::ecdsa::SigningKey,
    }

    impl World {
        fn new() -> Self {
            let net = MemoryBackend::new();
            net.enable_server_order();
            let sequencer = p256::ecdsa::SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();
            net.set_sequencer_receipt_key(
                CONVERSATION,
                SequencerReceiptKey {
                    did: SEQUENCER.into(),
                    public_key_sec1: sequencer
                        .verifying_key()
                        .to_sec1_point(true)
                        .as_bytes()
                        .to_vec(),
                },
            );
            Self { net, sequencer }
        }

        fn join(&self, did: &str, seed: u8) -> Labyrinth {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            let public = key.verifying_key().to_bytes();
            self.net.register_chat_device(did, public);
            let backends = Backends {
                mailbox: Box::new(self.net.mailbox(did)),
                threads: Box::new(self.net.threads(did)),
                directory: Box::new(self.net.directory()),
                publishers: vec![],
                clock: Box::new(FixedClock),
            };
            let lab = block_on_sync(Labyrinth::initialize(did, Box::new(ChatKey(key)), backends))
                .unwrap();
            self.net.add_leaf(CONVERSATION, did, public);
            lab
        }

        /// The sequencer orders `sender`'s canonical text frame and receipts it.
        fn sequence(&self, sender: &str, id: &str, text: &str) -> Sent {
            let frame =
                serde_json::to_vec(&crate::orchestrator::MLSMessagePayload::text(text)).unwrap();
            let mut nonce = [0u8; 32];
            for (n, b) in nonce.iter_mut().zip(id.bytes().cycle()) {
                *n = b;
            }
            let seq = self.net.append_chat_entry(CONVERSATION);
            let payload = SequencerReceiptPayload {
                sequencer_did: SEQUENCER.into(),
                conversation_id: CONVERSATION.into(),
                group_id: vec![0x99; 32],
                epoch: 1,
                sender_device_did_url: format!("{sender}#{DEVICE}"),
                entry_id: format!("entry-{id}"),
                archive_commitment: compute_archive_commitment(&nonce, &frame),
                seq,
                issued_at_ms: 1_791_000_000_000 + seq as i64,
            };
            let signed = sign_sequencer_receipt(
                &self.sequencer,
                &expected_receipt_key_id(SEQUENCER),
                &payload,
            )
            .unwrap();
            let seed = match sender {
                ALICE => 1,
                BOB => 2,
                CAROL => 3,
                _ => panic!("sender fixture has no key"),
            };
            let sender_key = ChatKey(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]));
            let attestation = OriginalSenderArchiveAttestation::sign(
                sender.to_owned(),
                DEVICE.to_owned(),
                CONVERSATION,
                id,
                &payload.archive_commitment,
                &sender_key,
            );
            Sent {
                frame,
                nonce,
                receipt: ArchivedReceipt::new(signed, attestation),
            }
        }
    }

    /// `lab` archives `m`'s exact frame, nonce and receipt under `id`.
    fn try_archive(lab: &mut Labyrinth, id: &str, m: &Sent, ts: u64) -> labyrinth::Result<()> {
        let roster = block_on_sync(lab.resolve_roster(&[ALICE, BOB, CAROL]))?;
        block_on_sync(lab.archive_outgoing_committed(
            CONVERSATION,
            &roster,
            id,
            ts,
            &m.nonce,
            &m.frame,
            &m.receipt,
        ))?;
        block_on_sync(lab.flush())?;
        Ok(())
    }

    fn archive(lab: &mut Labyrinth, id: &str, m: &Sent, ts: u64) {
        try_archive(lab, id, m, ts).unwrap();
    }

    /// `(messageId, sender, frame)` restore would import for `lab` next to `local` rows.
    fn restored(lab: &mut Labyrinth, local: &[MessageRow]) -> Vec<(String, String, Vec<u8>)> {
        let history = block_on_sync(lab.load_thread(CONVERSATION, TimeRange::ALL)).unwrap();
        assert!(
            history.undecryptable.is_empty(),
            "{:?}",
            history.undecryptable
        );
        let copies = native_restore_copies(CONVERSATION, BOB, history.messages).unwrap();
        copies
            .values()
            .filter_map(|group| {
                select_restore_copy(
                    group,
                    local
                        .iter()
                        .find(|row| row.message_id == group[0].0.message_id),
                    false,
                )
            })
            .map(|(row, _, _)| {
                (
                    row.message_id.clone(),
                    row.sender_did.clone(),
                    row.plaintext_json.clone().into_bytes(),
                )
            })
            .collect()
    }

    #[test]
    fn unavailable_placeholder_replacement_requires_the_exact_archived_receipt_tuple() {
        let w = World::new();
        let mut alice = w.join(ALICE, 1);
        let mut bob = w.join(BOB, 2);
        let _carol = w.join(CAROL, 3);
        let sent = w.sequence(ALICE, "gap-message", "restored");
        archive(&mut alice, "gap-message", &sent, 100);

        let history =
            block_on_sync(bob.load_thread(CONVERSATION, TimeRange::ALL)).expect("load history");
        // A sibling device of the sender stored the pruned placeholder as not-own, while the
        // restored account-level archive row is own. That UI bit is not receipt authority.
        let copies = native_restore_copies(CONVERSATION, ALICE, history.messages)
            .expect("verified restore copies");
        let copy = &copies["gap-message"][0];
        let (row, _, receipt) = copy;
        let bytes = |value: &[u8]| {
            serde_json::json!({
                "$bytes": base64::engine::general_purpose::STANDARD.encode(value)
            })
        };
        let unavailable = super::super::chat_wire::UnavailableEntryEvidence {
            version: 1,
            conversation_id: CONVERSATION.into(),
            message_id: receipt.entry_id.clone(),
            entry_id: receipt.entry_id.clone(),
            seq: i64::try_from(receipt.seq).unwrap(),
            generation: i64::try_from(receipt.generation).unwrap(),
            epoch: i64::try_from(receipt.epoch).unwrap(),
            sender_did: row.sender_did.clone(),
            sender_device_id: row.sender_device_id.clone(),
            reason: super::super::chat_wire::PAYLOAD_PRUNED_REASON.into(),
            receipt: serde_json::json!({
                "kid": receipt.key_id,
                "sequencerDid": receipt.sequencer_did,
                "conversationId": receipt.conversation_id,
                "generation": receipt.generation,
                "groupId": bytes(&receipt.group_id),
                "epoch": receipt.epoch,
                "seq": receipt.seq,
                "entryId": receipt.entry_id,
                "senderDid": row.sender_did,
                "senderDeviceId": row.sender_device_id,
                "archiveCommitment": bytes(&receipt.archive_commitment),
                "issuedAtMs": receipt.issued_at_ms,
                "signature": bytes(&receipt.signature),
            }),
            recorded_at_ms: 1_791_000_000_123,
        };
        let placeholder = unavailable
            .placeholder_row(&receipt.group_id, false)
            .expect("placeholder");
        assert!(unavailable_placeholder_matches_restore_copy(
            CONVERSATION,
            &placeholder,
            &unavailable,
            &copy.0,
            &copy.2,
        )
        .expect("match"));

        let mut wrong_coordinate = unavailable.clone();
        wrong_coordinate.seq += 1;
        assert!(!unavailable_placeholder_matches_restore_copy(
            CONVERSATION,
            &placeholder,
            &wrong_coordinate,
            &copy.0,
            &copy.2,
        )
        .expect("mismatch"));
    }

    #[test]
    fn restore_yields_exactly_the_genuine_messages_despite_relabelled_witness_copies() {
        let w = World::new();
        let mut alice = w.join(ALICE, 1);
        let mut bob = w.join(BOB, 2);
        let mut carol = w.join(CAROL, 3);
        let m1 = w.sequence(ALICE, "m1", "hello");
        let m2 = w.sequence(ALICE, "m2", "world");
        archive(&mut alice, "m1", &m1, 100);
        archive(&mut alice, "m2", &m2, 110);
        // Sender attestation binds the message id, so relabelled witness
        // copies are rejected before they reach the archive.
        assert_eq!(
            try_archive(&mut carol, "m1", &m2, 120).unwrap_err(),
            labyrinth::Error::BadSignature
        );
        assert_eq!(
            try_archive(&mut carol, "m3", &m1, 130).unwrap_err(),
            labyrinth::Error::BadSignature
        );
        assert_eq!(
            restored(&mut bob, &[]),
            [
                ("m1".to_owned(), ALICE.to_owned(), m1.frame.clone()),
                ("m2".to_owned(), ALICE.to_owned(), m2.frame.clone()),
            ]
        );
    }

    #[test]
    fn a_member_cannot_publish_a_colliding_own_copy() {
        let w = World::new();
        let mut alice = w.join(ALICE, 1);
        let mut bob = w.join(BOB, 2);
        let mut carol = w.join(CAROL, 3);
        let m1 = w.sequence(ALICE, "m1", "hello");
        let m2 = w.sequence(ALICE, "m2", "world");
        let c1 = w.sequence(CAROL, "c1", "mine");
        archive(&mut alice, "m1", &m1, 100);
        archive(&mut alice, "m2", &m2, 110);
        assert_eq!(
            try_archive(&mut carol, "m1", &c1, 120).unwrap_err(),
            labyrinth::Error::BadSignature
        );
        assert_eq!(
            restored(&mut bob, &[]),
            [
                ("m1".to_owned(), ALICE.to_owned(), m1.frame.clone()),
                ("m2".to_owned(), ALICE.to_owned(), m2.frame.clone()),
            ]
        );
    }

    /// Production readers get no sequencer redactions; the authenticated `accountDeletedEntry`
    /// live sync recorded decides. Every copy attributed to the deleted account that its receipt
    /// orders before the entry is hidden, in Space and owner history alike: its own copy, another
    /// member's published witness copy of a message it never archived, and re-archived owner
    /// copies. If a legacy marker cannot identify the deleted actor, a later frame from that
    /// account requires a verified backfill before it can be shown.
    #[test]
    fn a_sequenced_account_deletion_hides_every_published_copy_of_its_messages() {
        use super::{CatbirdMlsClient, MLSError};
        use crate::storage::{MlsAccountDb, OpenMode};
        fn visible(
            db: &MlsAccountDb,
            lab: &mut Labyrinth,
            deletion_cid: &str,
            owner: bool,
        ) -> Result<Vec<String>, MLSError> {
            let history = if owner {
                block_on_sync(lab.load_owner_thread(CONVERSATION))
            } else {
                block_on_sync(lab.load_thread(CONVERSATION, TimeRange::ALL))
            }
            .unwrap();
            assert!(
                history.undecryptable.is_empty(),
                "{:?}",
                history.undecryptable
            );
            let mut messages = history.messages;
            CatbirdMlsClient::hide_deleted_accounts(
                db,
                deletion_cid,
                &std::collections::BTreeSet::new(),
                &mut messages,
            )?;
            Ok(messages.into_iter().map(|m| m.message_id).collect())
        }
        let w = World::new();
        let mut alice = w.join(ALICE, 1);
        let mut bob = w.join(BOB, 2);
        let mut carol = w.join(CAROL, 3);
        let a1 = w.sequence(ALICE, "a1", "own copy");
        let a2 = w.sequence(ALICE, "a2", "never archived by alice");
        let b1 = w.sequence(BOB, "b1", "bob stays");
        archive(&mut alice, "a1", &a1, 100);
        archive(&mut carol, "a1", &a1, 110);
        archive(&mut carol, "a2", &a2, 120);
        archive(&mut bob, "b1", &b1, 130);
        assert_eq!(
            block_on_sync(bob.rearchive_thread_before_leave(CONVERSATION)).unwrap(),
            3
        );
        let dir = tempfile::tempdir().unwrap();
        let db = MlsAccountDb::open_native(dir.path().join("deleted.db"), &[7; 32], OpenMode::App)
            .unwrap();
        // Published copies stay visible until this device holds the deletion entry.
        assert_eq!(
            visible(&db, &mut bob, CONVERSATION, false).unwrap(),
            ["a1", "a2", "b1"]
        );
        assert_eq!(
            visible(&db, &mut bob, CONVERSATION, true).unwrap(),
            ["a1", "a2", "b1"]
        );

        // The archive was loaded before sync applied the deletion.
        let already_loaded = block_on_sync(bob.load_thread(CONVERSATION, TimeRange::ALL)).unwrap();
        let copies = native_restore_copies(CONVERSATION, BOB, already_loaded.messages).unwrap();
        let deleted_at = i64::try_from(w.net.append_chat_entry(CONVERSATION)).unwrap();
        db.write_tx(|tx| {
            super::super::live_sync::record_account_deletion(tx, CONVERSATION, ALICE, deleted_at, 1)
        })
        .unwrap();
        let kept = db
            .write_tx(|tx| super::retain_unerased_copies(tx, CONVERSATION, &copies))
            .unwrap();
        assert_eq!(kept.keys().map(String::as_str).collect::<Vec<_>>(), ["b1"]);
        let a3 = w.sequence(ALICE, "a3", "after the deletion");
        archive(&mut alice, "a3", &a3, 200);
        assert_eq!(
            visible(&db, &mut bob, "00000000-0000-4000-8000-00000000ffff", false).unwrap(),
            ["a1", "a2", "b1", "a3"],
            "another conversation's authority hides no archive copy"
        );
        assert!(
            matches!(
                visible(&db, &mut bob, CONVERSATION, false),
                Err(MLSError::Cryptography(_))
            ),
            "the legacy seq-only marker must quarantine a later frame with an unresolved actor"
        );
        assert_eq!(visible(&db, &mut bob, CONVERSATION, true).unwrap(), ["b1"]);
    }

    fn encode_ed25519_multikey(vk: &ed25519_dalek::VerifyingKey) -> String {
        let mut raw = Vec::with_capacity(34);
        raw.extend_from_slice(&[0xed, 0x01]);
        raw.extend_from_slice(vk.as_bytes());
        multibase::encode(multibase::Base::Base58Btc, raw)
    }

    struct MockWitnessHttp {
        calls: std::sync::Mutex<Vec<String>>,
        response: std::sync::Mutex<crate::labyrinth::decoupled::HttpResponse>,
    }

    impl MockWitnessHttp {
        fn new(status: u16, body: serde_json::Value) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                calls: std::sync::Mutex::new(Vec::new()),
                response: std::sync::Mutex::new(crate::labyrinth::decoupled::HttpResponse {
                    status,
                    headers: Vec::new(),
                    body: serde_json::to_vec(&body).unwrap(),
                }),
            })
        }

        fn call_count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }

    #[async_trait::async_trait]
    impl crate::labyrinth::decoupled::HttpTransport for MockWitnessHttp {
        async fn send(
            &self,
            req: crate::labyrinth::decoupled::HttpRequest,
        ) -> Result<crate::labyrinth::decoupled::HttpResponse, String> {
            self.calls.lock().unwrap().push(req.url);
            Ok(self.response.lock().unwrap().clone())
        }
    }

    fn seed_cached_account_did_doc(
        client: &super::CatbirdMlsClient,
        witness_endpoint: &str,
        recovery_endpoint: Option<&str>,
    ) {
        let now_ms = client.hooks.now_ms();
        let mut services = vec![serde_json::json!({
            "id": "#labyrinth_witness",
            "type": "LabyrinthWitness",
            "serviceEndpoint": witness_endpoint,
        })];
        if let Some(rec) = recovery_endpoint {
            services.push(serde_json::json!({
                "id": "#labyrinth_recovery",
                "type": "LabyrinthRecoveryCustodian",
                "serviceEndpoint": rec,
            }));
        }
        let doc = serde_json::json!({
            "id": client.normalized_did,
            "service": services,
        });
        let meta = serde_json::json!({
            "fetchedAtMs": now_ms,
            "source": crate::client::did_resolution::DID_DOC_CACHE_SOURCE,
        });
        let doc_key = crate::client::did_resolution::did_doc_cache_key(&client.normalized_did);
        let meta_key = crate::client::did_resolution::did_doc_meta_key(&client.normalized_did);
        let kp = openmls_basic_credential::SignatureKeyPair::new(
            openmls::prelude::SignatureScheme::ED25519,
        )
        .unwrap();
        let kp_json = serde_json::to_string(&kp).unwrap();
        client
            .db
            .write_tx(|tx| {
                tx.put_account_meta("enrolled_signer_json", &kp_json, now_ms)?;
                tx.put_account_meta(&doc_key, &doc.to_string(), now_ms)?;
                tx.put_account_meta(&meta_key, &meta.to_string(), now_ms)?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn ensure_recovery_share_home_service_pin_rejects_invalid_witness_endpoints() {
        use crate::client::did_resolution::identity_unit_tests::{
            open_client, IdentityMockTransport,
        };

        for bad_endpoint in [
            "http://witness.example.com",
            "https://127.0.0.1",
            "https://10.0.0.5",
            "https://[::1]",
            "https://singlelabel",
            "https://witness.local",
            "https://witness.internal",
            "https://localhost",
        ] {
            let transport = IdentityMockTransport::new();
            let (_dir, client) = open_client(transport.clone());
            seed_cached_account_did_doc(&client, bad_endpoint, Some("https://rec.example.com"));
            let mock_http = MockWitnessHttp::new(200, serde_json::json!({}));

            let err = client
                .ensure_recovery_share_home_service_pin_with_http(Some(mock_http.clone()))
                .expect_err(&format!("must reject invalid witness endpoint {bad_endpoint}"));
            assert!(
                matches!(err, super::MLSError::InvalidInput { .. }),
                "expected InvalidInput for {bad_endpoint}, got {err:?}"
            );
            assert_eq!(
                mock_http.call_count(),
                0,
                "must not send witness request for invalid endpoint {bad_endpoint}"
            );
            assert!(
                transport.urls().is_empty(),
                "must not fetch DID doc for invalid endpoint {bad_endpoint}"
            );
        }
    }

    #[test]
    fn ensure_recovery_share_home_service_pin_resolves_witness_did_key_and_pins_binding() {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        use base64::Engine as _;
        use crate::client::did_resolution::identity_unit_tests::{
            json_response, open_client, IdentityMockTransport,
        };
        use ed25519_dalek::{Signer as _, SigningKey};

        const WITNESS_URL: &str = "https://witness.example.com";
        const WITNESS_DID: &str = "did:web:witness.example.com";
        const WITNESS_DOC_URL: &str = "https://witness.example.com/.well-known/did.json";

        let other_sk = SigningKey::from_bytes(&[0x10; 32]);
        let witness_sk_1 = SigningKey::from_bytes(&[0x21; 32]);
        let witness_sk_2 = SigningKey::from_bytes(&[0x22; 32]);
        let fake_payload_sk = SigningKey::from_bytes(&[0x99; 32]);

        let witness_did_doc = serde_json::json!({
            "id": WITNESS_DID,
            "verificationMethod": [
                {
                    "id": format!("{WITNESS_DID}#atproto"),
                    "type": "Multikey",
                    "controller": WITNESS_DID,
                    "publicKeyMultibase": encode_ed25519_multikey(&other_sk.verifying_key()),
                },
                {
                    "id": format!("{WITNESS_DID}#labyrinth-witness-1"),
                    "type": "Multikey",
                    "controller": WITNESS_DID,
                    "publicKeyMultibase": encode_ed25519_multikey(&witness_sk_1.verifying_key()),
                },
                {
                    "id": format!("{WITNESS_DID}#labyrinth-witness-2"),
                    "type": "Multikey",
                    "controller": WITNESS_DID,
                    "publicKeyMultibase": encode_ed25519_multikey(&witness_sk_2.verifying_key()),
                }
            ]
        });

        // Case 1: Default `#labyrinth-witness-1` key selected from multi-key DID doc,
        // and untrusted `witnessVerifyingKey` in JSON payload is ignored.
        {
            let transport = IdentityMockTransport::new();
            transport.queue(WITNESS_DOC_URL, json_response(200, &witness_did_doc));
            let (_dir, client) = open_client(transport.clone());
            seed_cached_account_did_doc(&client, WITNESS_URL, Some("https://rec.example.com"));

            let (signer, _) = client.load_enrolled_signer_and_auth_gen().unwrap();
            let archive_signer = super::NativeArchiveSigner(signer);
            let mut binding = labyrinth::protocol::bindings::RecoveryCustodianBinding {
                account_did: client.normalized_did.clone(),
                custodian_did: "did:web:rec2.example.com".into(),
                share_generation: 2,
                prev_custodian_did: Some("did:web:rec1.example.com".into()),
                epoch_number: 2,
                signer_device_id: client.config.device_id.clone(),
                signature: Vec::new(),
            };
            binding.signature = crate::labyrinth::ChatKeySigner::sign(
                &archive_signer,
                &binding.canonical_signable_bytes(),
            )
            .unwrap()
            .to_vec();
            let sig = witness_sk_1
                .sign(&crate::labyrinth::recovery_shares::witness_custodian_signing_bytes(
                    WITNESS_DID,
                    &binding,
                ))
                .to_bytes();

            let mock_http = MockWitnessHttp::new(
                200,
                serde_json::json!({
                    "binding": binding,
                    "witnessDid": WITNESS_DID,
                    "witnessSignature": STANDARD_NO_PAD.encode(sig),
                    "witnessVerifyingKey": fake_payload_sk.verifying_key().to_bytes().to_vec(),
                }),
            );
            client
                .ensure_recovery_share_home_service_pin_with_http(Some(mock_http.clone()))
                .expect("valid witnessed binding must pin");
            assert_eq!(mock_http.call_count(), 1);
            assert!(transport.urls().iter().any(|u| u == WITNESS_DOC_URL));

            let placements = super::NativeArchiveVault {
                db: client.db.clone(),
                namespace: "native.placements",
                hooks: client.hooks.clone(),
            };
            let pinned = crate::labyrinth::recovery_shares::load_pinned_custodian_binding(
                &placements,
                &client.normalized_did,
            )
            .unwrap()
            .expect("pinned custodian binding");
            assert_eq!(pinned.custodian_did, "did:web:rec2.example.com");
            assert_eq!(pinned.share_generation, 2);
        }

        // Case 2: Multi-key DID doc selects `#labyrinth-witness-2` via `witnessKeyId`.
        {
            let transport = IdentityMockTransport::new();
            transport.queue(WITNESS_DOC_URL, json_response(200, &witness_did_doc));
            let (_dir, client) = open_client(transport);
            seed_cached_account_did_doc(&client, WITNESS_URL, Some("https://rec.example.com"));

            let (signer, _) = client.load_enrolled_signer_and_auth_gen().unwrap();
            let archive_signer = super::NativeArchiveSigner(signer);
            let mut binding = labyrinth::protocol::bindings::RecoveryCustodianBinding {
                account_did: client.normalized_did.clone(),
                custodian_did: "did:web:rec3.example.com".into(),
                share_generation: 3,
                prev_custodian_did: Some("did:web:rec2.example.com".into()),
                epoch_number: 3,
                signer_device_id: client.config.device_id.clone(),
                signature: Vec::new(),
            };
            binding.signature = crate::labyrinth::ChatKeySigner::sign(
                &archive_signer,
                &binding.canonical_signable_bytes(),
            )
            .unwrap()
            .to_vec();
            let sig = witness_sk_2
                .sign(&crate::labyrinth::recovery_shares::witness_custodian_signing_bytes(
                    WITNESS_DID,
                    &binding,
                ))
                .to_bytes();

            let mock_http = MockWitnessHttp::new(
                200,
                serde_json::json!({
                    "binding": binding,
                    "witnessDid": WITNESS_DID,
                    "witnessKeyId": format!("{WITNESS_DID}#labyrinth-witness-2"),
                    "witnessSignature": STANDARD_NO_PAD.encode(sig),
                }),
            );
            client
                .ensure_recovery_share_home_service_pin_with_http(Some(mock_http))
                .expect("witnessKeyId #labyrinth-witness-2 must verify and pin");

            let placements = super::NativeArchiveVault {
                db: client.db.clone(),
                namespace: "native.placements",
                hooks: client.hooks.clone(),
            };
            let pinned = crate::labyrinth::recovery_shares::load_pinned_custodian_binding(
                &placements,
                &client.normalized_did,
            )
            .unwrap()
            .expect("pinned custodian binding");
            assert_eq!(pinned.custodian_did, "did:web:rec3.example.com");
            assert_eq!(pinned.share_generation, 3);
        }

        // Case 3: Forged witness signature fails closed and never pins.
        {
            let transport = IdentityMockTransport::new();
            transport.queue(WITNESS_DOC_URL, json_response(200, &witness_did_doc));
            let (_dir, client) = open_client(transport);
            seed_cached_account_did_doc(&client, WITNESS_URL, Some("https://rec.example.com"));

            let (signer, _) = client.load_enrolled_signer_and_auth_gen().unwrap();
            let archive_signer = super::NativeArchiveSigner(signer);
            let mut binding = labyrinth::protocol::bindings::RecoveryCustodianBinding {
                account_did: client.normalized_did.clone(),
                custodian_did: "did:web:evil.example.com".into(),
                share_generation: 4,
                prev_custodian_did: Some("did:web:rec3.example.com".into()),
                epoch_number: 4,
                signer_device_id: client.config.device_id.clone(),
                signature: Vec::new(),
            };
            binding.signature = crate::labyrinth::ChatKeySigner::sign(
                &archive_signer,
                &binding.canonical_signable_bytes(),
            )
            .unwrap()
            .to_vec();
            let forged_sig = fake_payload_sk
                .sign(&crate::labyrinth::recovery_shares::witness_custodian_signing_bytes(
                    WITNESS_DID,
                    &binding,
                ))
                .to_bytes();

            let mock_http = MockWitnessHttp::new(
                200,
                serde_json::json!({
                    "binding": binding,
                    "witnessDid": WITNESS_DID,
                    "witnessKeyId": format!("{WITNESS_DID}#labyrinth-witness-1"),
                    "witnessSignature": STANDARD_NO_PAD.encode(forged_sig),
                    "witnessVerifyingKey": fake_payload_sk.verifying_key().to_bytes().to_vec(),
                }),
            );
            let err = client
                .ensure_recovery_share_home_service_pin_with_http(Some(mock_http))
                .expect_err("forged witness signature must be rejected");
            assert!(
                matches!(err, super::MLSError::Cryptography(_)),
                "expected Cryptography error, got {err:?}"
            );

            let placements = super::NativeArchiveVault {
                db: client.db.clone(),
                namespace: "native.placements",
                hooks: client.hooks.clone(),
            };
            assert!(
                crate::labyrinth::recovery_shares::load_pinned_custodian_binding(
                    &placements,
                    &client.normalized_did,
                )
                .unwrap()
                .is_none(),
                "forged witness response must never pin a custodian binding"
            );
        }

        // Case 4: Witness DID document without an Ed25519 key never queries the witness.
        {
            let transport = IdentityMockTransport::new();
            let no_key_doc = serde_json::json!({
                "id": WITNESS_DID,
                "verificationMethod": []
            });
            transport.queue(WITNESS_DOC_URL, json_response(200, &no_key_doc));
            let (_dir, client) = open_client(transport);
            seed_cached_account_did_doc(&client, WITNESS_URL, Some("https://rec.example.com"));

            let mock_http = MockWitnessHttp::new(200, serde_json::json!({}));
            client
                .ensure_recovery_share_home_service_pin_with_http(Some(mock_http.clone()))
                .expect("falls back cleanly to self-signed gen-1 custodian binding");
            assert_eq!(
                mock_http.call_count(),
                0,
                "must not query witness when DID document has no Ed25519 key"
            );

            let placements = super::NativeArchiveVault {
                db: client.db.clone(),
                namespace: "native.placements",
                hooks: client.hooks.clone(),
            };
            let pinned = crate::labyrinth::recovery_shares::load_pinned_custodian_binding(
                &placements,
                &client.normalized_did,
            )
            .unwrap()
            .expect("fallback gen-1 binding pinned");
            assert_eq!(pinned.custodian_did, "did:web:rec.example.com");
            assert_eq!(pinned.share_generation, 1);
        }
    }

    #[test]
    fn existing_configured_account_compatibility_across_store_reopen_and_multi_key_witness() {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        use base64::Engine as _;
        use crate::client::did_resolution::identity_unit_tests::{
            json_response, IdentityMockTransport,
        };
        use crate::client::traits::PlatformKeyStore;
        use crate::labyrinth::decoupled::{parse_did_doc_ed25519_key, WitnessDirectoryClient};
        use crate::labyrinth::recovery_shares::{
            load_pinned_custodian_binding, verify_and_pin_custodian_binding,
            witness_custodian_signing_bytes, WitnessedCustodianBinding,
        };
        use crate::labyrinth::service_auth::PdsServiceAuth;
        use crate::MLSError;
        use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};

        const ACCOUNT_DID: &str = "did:plc:existingacctaaaaaaaaaaaa";
        const DEVICE_ID: &str = "11111111-1111-4111-8111-111111111111";
        const HOME_DS_DID: &str = "did:web:ds.example.net";
        const HOME_DS_URL: &str = "https://ds.example.net";
        const PDS_URL: &str = "https://pds.example.net";
        const WITNESS_URL: &str = "https://witness.example.com";
        const WITNESS_DID: &str = "did:web:witness.example.com";
        const WITNESS_DOC_URL: &str = "https://witness.example.com/.well-known/did.json";

        struct ReopenKeyStore(Mutex<HashMap<String, Vec<u8>>>);
        impl PlatformKeyStore for ReopenKeyStore {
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
            fn delete_account_keys(&self, _: String) -> Result<(), MLSError> {
                Ok(())
            }
            fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
                Ok(None)
            }
            fn store_cached_chat_dpop_token(&self, _: String, _: String, _: i64) -> Result<(), MLSError> {
                Ok(())
            }
        }

        let open_existing_account = |dir: &tempfile::TempDir,
                                     ks: Arc<ReopenKeyStore>,
                                     transport: Arc<IdentityMockTransport>| {
            let cfg = super::CatbirdMlsClientConfig {
                account_did: ACCOUNT_DID.into(),
                device_id: DEVICE_ID.into(),
                storage_root: dir.path().to_string_lossy().into_owned(),
                home_ds_did: HOME_DS_DID.into(),
                home_ds_endpoint: HOME_DS_URL.into(),
                pds_endpoint: PDS_URL.into(),
            };
            super::CatbirdMlsClient::open(cfg, ks, transport, None).expect("open existing account")
        };

        let witness_sk_1 = SigningKey::from_bytes(&[0x31; 32]);
        let witness_sk_2 = SigningKey::from_bytes(&[0x32; 32]);
        let forged_sk = SigningKey::from_bytes(&[0x99; 32]);
        let witness_did_doc = serde_json::json!({
            "id": WITNESS_DID,
            "verificationMethod": [
                {
                    "id": format!("{WITNESS_DID}#labyrinth-witness-1"),
                    "type": "Multikey",
                    "controller": WITNESS_DID,
                    "publicKeyMultibase": encode_ed25519_multikey(&witness_sk_1.verifying_key()),
                },
                {
                    "id": format!("{WITNESS_DID}#labyrinth-witness-2"),
                    "type": "Multikey",
                    "controller": WITNESS_DID,
                    "publicKeyMultibase": encode_ed25519_multikey(&witness_sk_2.verifying_key()),
                }
            ]
        });
        let witness_did_doc_bytes = serde_json::to_vec(&witness_did_doc).unwrap();
        let default_witness_vk = parse_did_doc_ed25519_key(
            &witness_did_doc_bytes,
            Some(WITNESS_DID),
            Some("#labyrinth-witness-1"),
        )
        .expect("extract #labyrinth-witness-1");

        // Phase A: Existing configured account with a pre-existing gen-1 custodian pin in SQLCipher.
        // Reopening preserves the pin, and advancing gen-1 -> gen-2 through the updated
        // WitnessDirectoryClient path requires the witness DID document for rotated multi-key
        // responses while keeping all fail-closed checks enforced.
        {
            let dir = tempfile::tempdir().unwrap();
            let ks = Arc::new(ReopenKeyStore(Mutex::new(HashMap::new())));

            let (signer_vk, archive_signer_bytes) = {
                let transport = IdentityMockTransport::new();
                let client = open_existing_account(&dir, ks.clone(), transport);
                seed_cached_account_did_doc(&client, WITNESS_URL, Some("https://rec1.example.com"));

                let (signer, _) = client.load_enrolled_signer_and_auth_gen().unwrap();
                let pub_bytes: [u8; 32] = signer.public().try_into().unwrap();
                let signer_vk = VerifyingKey::from_bytes(&pub_bytes).unwrap();
                let archive_signer = super::NativeArchiveSigner(signer);

                // Seed a pre-1cb456e7 persisted gen-1 custodian pin in native.placements.
                let mut gen1 = labyrinth::protocol::bindings::RecoveryCustodianBinding {
                    account_did: client.normalized_did.clone(),
                    custodian_did: "did:web:rec1.example.com".into(),
                    share_generation: 1,
                    prev_custodian_did: None,
                    epoch_number: 1,
                    signer_device_id: DEVICE_ID.into(),
                    signature: Vec::new(),
                };
                gen1.signature = crate::labyrinth::ChatKeySigner::sign(
                    &archive_signer,
                    &gen1.canonical_signable_bytes(),
                )
                .unwrap()
                .to_vec();
                let placements = super::NativeArchiveVault {
                    db: client.db.clone(),
                    namespace: "native.placements",
                    hooks: client.hooks.clone(),
                };
                verify_and_pin_custodian_binding(&placements, &gen1, &signer_vk, None)
                    .expect("seed existing gen-1 pin");

                // Prepare signed gen-2 rotation binding using the same enrolled account key.
                let mut gen2 = labyrinth::protocol::bindings::RecoveryCustodianBinding {
                    account_did: client.normalized_did.clone(),
                    custodian_did: "did:web:rec2.example.com".into(),
                    share_generation: 2,
                    prev_custodian_did: Some("did:web:rec1.example.com".into()),
                    epoch_number: 2,
                    signer_device_id: DEVICE_ID.into(),
                    signature: Vec::new(),
                };
                gen2.signature = crate::labyrinth::ChatKeySigner::sign(
                    &archive_signer,
                    &gen2.canonical_signable_bytes(),
                )
                .unwrap()
                .to_vec();
                (signer_vk, serde_json::to_vec(&gen2).unwrap())
            };

            // Reopen the existing configured account from disk.
            let transport = IdentityMockTransport::new();
            let reopened = open_existing_account(&dir, ks.clone(), transport.clone());
            let unexpected_http = MockWitnessHttp::new(500, serde_json::json!({}));
            reopened
                .ensure_recovery_share_home_service_pin_with_http(Some(unexpected_http.clone()))
                .expect("reopened existing account must preserve its existing custodian pin");
            assert_eq!(
                unexpected_http.call_count(),
                0,
                "existing pinned store must not overwrite or re-query witness on reopen"
            );

            let placements = super::NativeArchiveVault {
                db: reopened.db.clone(),
                namespace: "native.placements",
                hooks: reopened.hooks.clone(),
            };
            let persisted = load_pinned_custodian_binding(&placements, &reopened.normalized_did)
                .unwrap()
                .expect("existing gen-1 pin still present");
            assert_eq!(persisted.custodian_did, "did:web:rec1.example.com");
            assert_eq!(persisted.share_generation, 1);

            let gen2: labyrinth::protocol::bindings::RecoveryCustodianBinding =
                serde_json::from_slice(&archive_signer_bytes).unwrap();
            let gen2_witness_sig = witness_sk_2
                .sign(&witness_custodian_signing_bytes(WITNESS_DID, &gen2))
                .to_bytes();
            let multi_key_http = MockWitnessHttp::new(
                200,
                serde_json::json!({
                    "binding": gen2,
                    "witnessDid": WITNESS_DID,
                    "witnessKeyId": format!("{WITNESS_DID}#labyrinth-witness-2"),
                    "witnessSignature": STANDARD_NO_PAD.encode(gen2_witness_sig),
                }),
            );
            let auth = Arc::new(PdsServiceAuth::new(
                reopened.transport.clone(),
                reopened.config.pds_endpoint.clone(),
            ));

            // Without `.with_witness_did_document(...)`, rotated `#labyrinth-witness-2` fails closed.
            let single_key_client = WitnessDirectoryClient::with_transport(
                reopened.normalized_did.clone(),
                WITNESS_DID,
                WITNESS_URL,
                default_witness_vk,
                multi_key_http.clone(),
                auth.clone(),
            );
            assert!(
                reopened
                    .native_archive_run(
                        single_key_client.get_custodian_binding(&reopened.normalized_did)
                    )
                    .is_err(),
                "multi-key witness response must fail closed when witness DID doc is not supplied"
            );

            // With `.with_witness_did_document(...)`, rotated `#labyrinth-witness-2` verifies and
            // advances the existing store's pin from gen-1 to gen-2.
            let multi_key_client = WitnessDirectoryClient::with_transport(
                reopened.normalized_did.clone(),
                WITNESS_DID,
                WITNESS_URL,
                default_witness_vk,
                multi_key_http,
                auth,
            )
            .with_witness_did_document(witness_did_doc_bytes.clone());
            let witnessed_gen2 = reopened
                .native_archive_run(
                    multi_key_client.get_custodian_binding(&reopened.normalized_did),
                )
                .expect("multi-key witness response with DID doc must verify")
                .expect("witnessed gen-2 binding");
            verify_and_pin_custodian_binding(
                &placements,
                &witnessed_gen2.binding,
                &signer_vk,
                Some(&witnessed_gen2),
            )
            .expect("existing store advances cleanly from gen-1 to gen-2");

            let updated = load_pinned_custodian_binding(&placements, &reopened.normalized_did)
                .unwrap()
                .expect("gen-2 pin persisted");
            assert_eq!(updated.custodian_did, "did:web:rec2.example.com");
            assert_eq!(updated.share_generation, 2);

            // Mandatory verification checks remain enforced on the upgraded store:
            // unkeyed witness binding, forged witness signature, and rollback all fail closed.
            let unkeyed = WitnessedCustodianBinding {
                witness_verifying_key: None,
                ..witnessed_gen2.clone()
            };
            assert!(
                verify_and_pin_custodian_binding(&placements, &gen2, &signer_vk, Some(&unkeyed))
                    .is_err()
            );
            let forged_sig = forged_sk
                .sign(&witness_custodian_signing_bytes(WITNESS_DID, &gen2))
                .to_bytes()
                .to_vec();
            let forged = WitnessedCustodianBinding {
                witness_signature: forged_sig,
                ..witnessed_gen2
            };
            assert!(
                verify_and_pin_custodian_binding(&placements, &gen2, &signer_vk, Some(&forged))
                    .is_err()
            );
            assert!(
                verify_and_pin_custodian_binding(&placements, &persisted, &signer_vk, None).is_err(),
                "rollback to gen-1 must remain rejected"
            );
        }

        // Phase B: Existing configured account without a prior custodian pin reopens and pins
        // through the updated `ensure_recovery_share_home_service_pin` multi-key DID-resolution path.
        {
            let dir = tempfile::tempdir().unwrap();
            let ks = Arc::new(ReopenKeyStore(Mutex::new(HashMap::new())));

            let gen2_bytes = {
                let transport = IdentityMockTransport::new();
                let client = open_existing_account(&dir, ks.clone(), transport);
                seed_cached_account_did_doc(&client, WITNESS_URL, Some("https://rec1.example.com"));
                let (signer, _) = client.load_enrolled_signer_and_auth_gen().unwrap();
                let archive_signer = super::NativeArchiveSigner(signer);
                let mut gen2 = labyrinth::protocol::bindings::RecoveryCustodianBinding {
                    account_did: client.normalized_did.clone(),
                    custodian_did: "did:web:rec2.example.com".into(),
                    share_generation: 2,
                    prev_custodian_did: Some("did:web:rec1.example.com".into()),
                    epoch_number: 2,
                    signer_device_id: DEVICE_ID.into(),
                    signature: Vec::new(),
                };
                gen2.signature = crate::labyrinth::ChatKeySigner::sign(
                    &archive_signer,
                    &gen2.canonical_signable_bytes(),
                )
                .unwrap()
                .to_vec();
                serde_json::to_vec(&gen2).unwrap()
            };

            let gen2: labyrinth::protocol::bindings::RecoveryCustodianBinding =
                serde_json::from_slice(&gen2_bytes).unwrap();
            let sig = witness_sk_2
                .sign(&witness_custodian_signing_bytes(WITNESS_DID, &gen2))
                .to_bytes();

            let transport = IdentityMockTransport::new();
            transport.queue(WITNESS_DOC_URL, json_response(200, &witness_did_doc));
            let reopened = open_existing_account(&dir, ks.clone(), transport.clone());
            let mock_http = MockWitnessHttp::new(
                200,
                serde_json::json!({
                    "binding": gen2,
                    "witnessDid": WITNESS_DID,
                    "witnessKeyId": format!("{WITNESS_DID}#labyrinth-witness-2"),
                    "witnessSignature": STANDARD_NO_PAD.encode(sig),
                }),
            );
            reopened
                .ensure_recovery_share_home_service_pin_with_http(Some(mock_http.clone()))
                .expect("existing unpinned configured account must pin via updated multi-key path");
            assert_eq!(mock_http.call_count(), 1);
            assert!(transport.urls().iter().any(|u| u == WITNESS_DOC_URL));
            drop(reopened);

            // Reopen once more to confirm the newly pinned custodian survives restart.
            let reopened_again =
                open_existing_account(&dir, ks, IdentityMockTransport::new());
            let placements = super::NativeArchiveVault {
                db: reopened_again.db.clone(),
                namespace: "native.placements",
                hooks: reopened_again.hooks.clone(),
            };
            let pinned =
                load_pinned_custodian_binding(&placements, &reopened_again.normalized_did)
                    .unwrap()
                    .expect("pinned binding must persist across reopen");
            assert_eq!(pinned.custodian_did, "did:web:rec2.example.com");
            assert_eq!(pinned.share_generation, 2);
        }
    }

    #[test]
    fn archive_restore_gap_mutation_emits_messages_updated_for_conversation() {
        use crate::client::traits::{
            PlatformChangeEvent, PlatformChangeObserver, PlatformHttpRequest, PlatformHttpResponse,
            PlatformKeyStore, PlatformTransport,
        };
        use crate::client::{CatbirdMlsClient, CatbirdMlsClientConfig};
        use crate::error::MLSError;
        use std::collections::BTreeSet;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct TestKeyStore(Mutex<Option<Vec<u8>>>);
        impl PlatformKeyStore for TestKeyStore {
            fn load_or_create_db_key(&self, _: String) -> Result<Vec<u8>, MLSError> {
                let mut key = self.0.lock().unwrap();
                Ok(key.get_or_insert_with(|| vec![0x42; 32]).clone())
            }
            fn load_signature_keypair(&self, _: String) -> Result<Option<Vec<u8>>, MLSError> {
                Ok(None)
            }
            fn store_signature_keypair(&self, _: String, _: Vec<u8>) -> Result<(), MLSError> {
                Ok(())
            }
            fn delete_account_keys(&self, _: String) -> Result<(), MLSError> {
                Ok(())
            }
            fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
                Ok(None)
            }
            fn store_cached_chat_dpop_token(
                &self,
                _: String,
                _: String,
                _: i64,
            ) -> Result<(), MLSError> {
                Ok(())
            }
        }

        struct NoopTransport;
        impl PlatformTransport for NoopTransport {
            fn execute_http(&self, _: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
                Err(MLSError::Internal("unused in test".into()))
            }
            fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
                Ok(())
            }
        }

        #[derive(Default)]
        struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);
        impl PlatformChangeObserver for RecordingObserver {
            fn on_change(&self, event: PlatformChangeEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        const CID_A: &str = "conv-archive-gap-a";
        const CID_B: &str = "conv-archive-gap-b";

        let dir = tempfile::tempdir().unwrap();
        let observer = Arc::new(RecordingObserver::default());
        let client = CatbirdMlsClient::open(
            CatbirdMlsClientConfig {
                storage_root: dir.path().display().to_string(),
                account_did: "did:plc:archivegaptestaaaaaaaaaa".to_owned(),
                device_id: "00000000-0000-4000-8000-0000000000aa".to_owned(),
                home_ds_did: "did:web:ds.example.test".to_owned(),
                home_ds_endpoint: "https://ds.example.test".to_owned(),
                pds_endpoint: "https://pds.example.test".to_owned(),
            },
            Arc::new(TestKeyStore::default()),
            Arc::new(NoopTransport),
            Some(observer.clone()),
        )
        .unwrap();

        // Recording a gap with 0 restored messages must still trigger MessagesUpdated for CID_A.
        let changed = client
            .db
            .write_tx(|tx| {
                super::super::history_gaps::reconcile_archive_restore(
                    tx,
                    CID_A,
                    &[4, 5],
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    1_000,
                )
            })
            .unwrap();
        assert!(changed);
        client.notify_archive_restore_changes(CID_A, 0, changed);
        assert_eq!(
            *observer.0.lock().unwrap(),
            vec![PlatformChangeEvent::MessagesUpdated {
                conversation_id: CID_A.to_owned(),
            }]
        );

        // No-op restore (0 messages, no gap change) must not emit any refresh.
        observer.0.lock().unwrap().clear();
        let changed_again = client
            .db
            .write_tx(|tx| {
                super::super::history_gaps::reconcile_archive_restore(
                    tx,
                    CID_A,
                    &[4, 5],
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    2_000,
                )
            })
            .unwrap();
        assert!(!changed_again);
        client.notify_archive_restore_changes(CID_A, 0, changed_again);
        assert!(observer.0.lock().unwrap().is_empty());

        // Resolving the gap while restoring messages emits ConversationsUpdated + one MessagesUpdated.
        let cleared = client
            .db
            .write_tx(|tx| {
                super::super::history_gaps::reconcile_archive_restore(
                    tx,
                    CID_A,
                    &[],
                    &BTreeSet::from([4, 5]),
                    &BTreeSet::new(),
                    3_000,
                )
            })
            .unwrap();
        assert!(cleared);
        client.notify_archive_restore_changes(CID_A, 2, cleared);
        assert_eq!(
            *observer.0.lock().unwrap(),
            vec![
                PlatformChangeEvent::ConversationsUpdated,
                PlatformChangeEvent::MessagesUpdated {
                    conversation_id: CID_A.to_owned(),
                },
            ]
        );
        assert!(client.list_history_gaps(CID_A).unwrap().is_empty());
        assert!(client.list_history_gaps(CID_B).unwrap().is_empty());
    }

    #[test]
    fn invalid_labyrinth_witness_endpoints_are_ignored() {
        for bad in [
            "http://witness.example.com",
            "https://127.0.0.1",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1",
            "https://[::1]",
            "https://db.internal",
            "https://service.local",
            "https://singlelabel",
            "https://user@witness.example.com",
            "https://witness.example.com/?q=1",
            "https://witness.example.com/#frag",
        ] {
            let doc = serde_json::json!({
                "service": [{
                    "id": "#labyrinth_witness",
                    "type": "LabyrinthWitness",
                    "serviceEndpoint": bad,
                }]
            });
            assert_eq!(
                super::extract_validated_witness_endpoint(&doc),
                None,
                "invalid #labyrinth_witness endpoint {bad} must be ignored"
            );
        }

        let valid_doc = serde_json::json!({
            "service": [{
                "id": "#labyrinth_witness",
                "type": "LabyrinthWitness",
                "serviceEndpoint": "https://witness.catbird.blue/",
            }]
        });
        assert_eq!(
            super::extract_validated_witness_endpoint(&valid_doc).as_deref(),
            Some("https://witness.catbird.blue")
        );
    }
}

/// Extract and validate the `#labyrinth_witness` (`LabyrinthWitness`) `serviceEndpoint`
/// from a DID document, ignoring any malformed or non-public URL before instantiating
/// [`crate::labyrinth::decoupled::WitnessDirectoryClient`].
#[cfg(test)]
pub(crate) fn extract_validated_witness_endpoint(doc_val: &serde_json::Value) -> Option<String> {
    let services = doc_val["service"].as_array()?;
    let mut witness_endpoint = None;
    for svc in services {
        let id = svc["id"].as_str().unwrap_or_default();
        let stype = svc["type"].as_str().unwrap_or_default();
        if id.ends_with("#labyrinth_witness") || stype == "LabyrinthWitness" {
            if let Some(ep) = svc["serviceEndpoint"].as_str() {
                if let Some(valid_ep) = crate::client::did_url::validated_public_endpoint(ep) {
                    witness_endpoint = Some(valid_ep);
                } else {
                    tracing::warn!(
                        target: "catbird_mls::native_archive",
                        "ignoring invalid #labyrinth_witness serviceEndpoint in DID document"
                    );
                }
            }
        }
    }
    witness_endpoint
}
