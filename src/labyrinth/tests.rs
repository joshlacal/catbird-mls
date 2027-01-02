//! Spaces-only unit tests for `catbird_mls::labyrinth` (`MemorySpaceHost` + 6-endpoint DS directory).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use labyrinth::records::EpochPublicDef;
use labyrinth::store::pds::MemoryPublicRepoHost;
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::TimeRange;

use super::flush::flush_queue;
use super::queue::{enqueue, ArchiveQueueStore, PendingArchive};
use super::session::{LocalConversationAuthority, LocalGroupSnapshot, SessionDeps};
use super::signer::ChatKeySigner;
use super::state::StateVault;
use super::status::ArchiveStatus;
use super::transport::{GatewayXrpcTransport, LabyrinthGateway};
use super::LabyrinthRequest;
use crate::orchestrator::canonical_transport::{GatewayResponse, PreparedRequest};
use crate::orchestrator::error::Result as OrchResult;
use crate::MLSError;

struct TestChatSigner {
    signing: SigningKey,
}

impl TestChatSigner {
    fn from_seed(seed: u8) -> Self {
        Self {
            signing: SigningKey::from_bytes(&[seed; 32]),
        }
    }
}

impl ChatKeySigner for TestChatSigner {
    fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        Ok(self.signing.sign(msg).to_bytes())
    }
}

#[derive(Default)]
pub(super) struct MemoryVault {
    entries: Mutex<HashMap<String, Vec<u8>>>,
}

impl StateVault for MemoryVault {
    fn load(&self, key: &str) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.entries.lock().unwrap().get(key).cloned())
    }

    fn compare_exchange(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, MLSError> {
        let mut map = self.entries.lock().unwrap();
        if map.get(key).map(Vec::as_slice) != expected {
            return Ok(false);
        }
        map.insert(key.to_owned(), next.to_vec());
        Ok(true)
    }

    fn delete(&self, key: &str) -> Result<(), MLSError> {
        self.entries.lock().unwrap().remove(key);
        Ok(())
    }
}

#[derive(Default)]
struct MemoryQueueStore {
    rows: Mutex<Vec<PendingArchive>>,
    status: Mutex<HashMap<String, ArchiveStatus>>,
}

impl ArchiveQueueStore for MemoryQueueStore {
    fn put(&self, row: &PendingArchive) -> OrchResult<()> {
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|r| !(r.did == row.did && r.message_id == row.message_id));
        rows.push(row.clone());
        Ok(())
    }

    fn list(&self, did: &str) -> OrchResult<Vec<PendingArchive>> {
        let mut out: Vec<_> = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.did == did)
            .cloned()
            .collect();
        out.sort_by_key(|r| r.timestamp_ms);
        Ok(out)
    }

    fn remove(&self, did: &str, message_id: &str) -> OrchResult<()> {
        self.rows
            .lock()
            .unwrap()
            .retain(|r| !(r.did == did && r.message_id == message_id));
        Ok(())
    }

    fn load_status(&self, did: &str) -> OrchResult<ArchiveStatus> {
        Ok(self
            .status
            .lock()
            .unwrap()
            .get(did)
            .cloned()
            .unwrap_or_default())
    }

    fn save_status(&self, did: &str, status: &ArchiveStatus) -> OrchResult<()> {
        self.status
            .lock()
            .unwrap()
            .insert(did.to_owned(), status.clone());
        Ok(())
    }
}

#[derive(Default)]
struct MockDsState {
    heads: HashMap<String, Vec<EpochPublicDef>>,
    chat_keys: HashMap<String, Vec<[u8; 32]>>,
    conversations: HashMap<String, (String, Vec<String>)>,
    did_docs: HashMap<String, Vec<u8>>,
    recovery_shares: HashMap<(String, [u8; 16]), ([u8; 32], [u8; 32])>,
    publish_epoch_failures: usize,
    own_head_reads: usize,
    /// `(conversationId, did)` to the seq that added the leaf of that DID; 0 when absent.
    leaf_joined_seq: HashMap<(String, String), u64>,
    /// Conversations whose member devices the server refuses to list, with status and error.
    refused_member_devices: HashMap<String, (u16, &'static str)>,
}

struct MockSixEndpointGateway {
    actor_did: String,
    state: Arc<Mutex<MockDsState>>,
}

fn query_param(path: &str, key: &str) -> Option<String> {
    let (_, query) = path.split_once('?')?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(v.replace("%3A", ":").replace("%2F", "/"));
        }
    }
    None
}

#[async_trait::async_trait]
impl LabyrinthGateway for MockSixEndpointGateway {
    async fn submit_labyrinth(&self, request: LabyrinthRequest) -> Result<GatewayResponse, String> {
        let mut st = self.state.lock().unwrap();
        match request.nsid.as_str() {
            "blue.catbird.partridge.getRecoveryShareCapabilities" => Ok(GatewayResponse {
                status: 200,
                content_type: Some("application/json".into()),
                body: serde_json::to_vec(&serde_json::json!({
                    "supported": true,
                    "version": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
                    "hpkeSuite": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_PQ_SUITE,
                    "keyId": "fixture-kek",
                }))
                .unwrap(),
            }),
            "blue.catbird.partridge.putRecoveryShare" => {
                let parsed: serde_json::Value =
                    serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                        .map_err(|e| e.to_string())?;
                let vid: [u8; 16] = crate::client::chat_wire::json_bytes(&parsed["vdeviceId"])
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "vdeviceId length".to_string())?;
                let share: [u8; 32] =
                    crate::client::chat_wire::json_bytes(&parsed["share"])
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "share length".to_string())?;
                let verifier: [u8; 32] =
                    crate::client::chat_wire::json_bytes(&parsed["fetchVerifier"])
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "fetchVerifier length".to_string())?;
                st.recovery_shares
                    .insert((self.actor_did.clone(), vid), (share, verifier));
                Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: serde_json::to_vec(&serde_json::json!({
                        "vdeviceId": parsed["vdeviceId"],
                    }))
                    .unwrap(),
                })
            }
            "blue.catbird.partridge.getRecoveryShare" => {
                let parsed: serde_json::Value =
                    serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                        .map_err(|e| e.to_string())?;
                let vid: [u8; 16] = crate::client::chat_wire::json_bytes(&parsed["vdeviceId"])
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "vdeviceId length".to_string())?;
                let token: [u8; 32] = crate::client::chat_wire::json_bytes(&parsed["fetchToken"])
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "fetchToken length".to_string())?;
                let pk: [u8; labyrinth_protocol::limits::RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN] =
                    crate::client::chat_wire::json_bytes(&parsed["recipientPublicKey"])
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "recipientPublicKey length".to_string())?;
                let expected = labyrinth::recovery_share::fetch_verifier(
                    &self.actor_did,
                    &vid,
                    &token,
                );
                let Some((share, verifier)) =
                    st.recovery_shares.get(&(self.actor_did.clone(), vid)).copied()
                else {
                    return Ok(GatewayResponse {
                        status: 404,
                        content_type: Some("application/json".into()),
                        body: br#"{"error":"RecoveryShareUnavailable"}"#.to_vec(),
                    });
                };
                if verifier != expected {
                    return Ok(GatewayResponse {
                        status: 404,
                        content_type: Some("application/json".into()),
                        body: br#"{"error":"RecoveryShareUnavailable"}"#.to_vec(),
                    });
                }
                let (enc, sealed) = labyrinth_protocol::recovery_transit::seal_recovery_share(
                    &self.actor_did,
                    &vid,
                    &pk,
                    &share,
                )
                .map_err(|e| format!("{e:?}"))?;
                Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: serde_json::to_vec(&serde_json::json!({
                        "vdeviceId": { "$bytes": STANDARD_NO_PAD.encode(vid) },
                        "enc": { "$bytes": STANDARD_NO_PAD.encode(enc) },
                        "sealedShare": { "$bytes": STANDARD_NO_PAD.encode(sealed) },
                    }))
                    .unwrap(),
                })
            }
            "blue.catbird.partridge.deleteRecoveryShare" => {
                if let Ok(parsed) =
                    serde_json::from_slice::<serde_json::Value>(request.body.as_deref().unwrap_or(b"{}"))
                {
                    if let Ok(bytes) = crate::client::chat_wire::json_bytes(&parsed["vdeviceId"]) {
                        if let Ok(vid) = <[u8; 16]>::try_from(bytes) {
                            st.recovery_shares.remove(&(self.actor_did.clone(), vid));
                        }
                    }
                }
                Ok(GatewayResponse {
                    status: 404,
                    content_type: Some("application/json".into()),
                    body: br#"{"error":"RecoveryShareNotFound"}"#.to_vec(),
                })
            }
            "blue.catbird.partridge.publishEpochHead" => {
                if st.publish_epoch_failures > 0 {
                    st.publish_epoch_failures -= 1;
                    return Err("injected publishEpochHead failure".into());
                }
                let parsed: serde_json::Value =
                    serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                        .map_err(|e| e.to_string())?;
                let epoch: EpochPublicDef =
                    serde_json::from_value(parsed["epoch"].clone()).map_err(|e| e.to_string())?;
                let list = st.heads.entry(self.actor_did.clone()).or_default();
                list.retain(|e| e.epoch_number != epoch.epoch_number);
                list.push(epoch);
                list.sort_by_key(|e| e.epoch_number);
                Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: b"{}".to_vec(),
                })
            }
            "blue.catbird.partridge.purgeMailbox" | "blue.catbird.partridge.deleteAccountData" => {
                st.heads.remove(&self.actor_did);
                Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: b"{}".to_vec(),
                })
            }
            "blue.catbird.partridge.getEpochHead" => {
                let did = query_param(&request.path, "did").unwrap_or_default();
                if did == self.actor_did {
                    st.own_head_reads += 1;
                }
                let seq =
                    query_param(&request.path, "epochNumber").and_then(|s| s.parse::<u64>().ok());
                let list = st.heads.get(&did).cloned().unwrap_or_default();
                let found = match seq {
                    Some(n) => list.iter().find(|e| e.epoch_number == n).cloned(),
                    None => list.last().cloned(),
                };
                match found {
                    Some(epoch) => {
                        let chain: Vec<_> = list
                            .iter()
                            .filter(|e| e.epoch_number <= epoch.epoch_number)
                            .cloned()
                            .collect();
                        let floor_seq = chain.first().map(|e| e.epoch_number).unwrap_or(0);
                        Ok(GatewayResponse {
                            status: 200,
                            content_type: Some("application/json".into()),
                            body: serde_json::to_vec(&serde_json::json!({
                                "epoch": epoch,
                                "chain": chain,
                                "floorSeq": floor_seq,
                                "receivedAt": "2026-10-31T00:00:00Z"
                            }))
                            .unwrap(),
                        })
                    }
                    None => Ok(GatewayResponse {
                        status: 404,
                        content_type: Some("application/json".into()),
                        body: br#"{"error":"EpochNotFound","message":"none"}"#.to_vec(),
                    }),
                }
            }
            "blue.catbird.partridge.getChatDeviceKeys" => {
                let did = query_param(&request.path, "did").unwrap_or_default();
                let keys = st.chat_keys.get(&did).cloned().unwrap_or_default();
                let items: Vec<_> = keys
                    .into_iter()
                    .map(|k| {
                        serde_json::json!({
                            "signingPublicKey": { "$bytes": STANDARD_NO_PAD.encode(k) }
                        })
                    })
                    .collect();
                Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: serde_json::to_vec(&serde_json::json!({ "items": items })).unwrap(),
                })
            }
            "blue.catbird.partridge.getMemberDevices" => {
                let did = query_param(&request.path, "did").unwrap_or_default();
                let keys = st.chat_keys.get(&did).cloned().unwrap_or_default();
                let thread = query_param(&request.path, "threadId").unwrap_or_default();
                if let Some((status, error)) = st.refused_member_devices.get(&thread) {
                    return Ok(GatewayResponse {
                        status: *status,
                        content_type: Some("application/json".into()),
                        body: serde_json::to_vec(&serde_json::json!({ "error": error })).unwrap(),
                    });
                }
                let joined = st
                    .leaf_joined_seq
                    .get(&(thread, did.clone()))
                    .copied()
                    .unwrap_or(0);
                let items: Vec<_> = keys
                    .into_iter()
                    .map(|k| {
                        serde_json::json!({
                            "signingPublicKey": { "$bytes": STANDARD_NO_PAD.encode(k) },
                            "joinedSeq": joined
                        })
                    })
                    .collect();
                Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: serde_json::to_vec(&serde_json::json!({ "items": items })).unwrap(),
                })
            }
            other => Err(format!("unexpected labyrinth endpoint: {other}")),
        }
    }

    async fn submit_canonical(
        &self,
        request: PreparedRequest,
        _headers: Vec<(String, String)>,
    ) -> Result<GatewayResponse, String> {
        let st = self.state.lock().unwrap();
        let conv_id = query_param(&request.path, "conversationId").unwrap_or_default();
        match st.conversations.get(&conv_id) {
            Some((sequencer_did, members)) => {
                let participants: Vec<_> = members
                    .iter()
                    .map(|d| {
                        serde_json::json!({
                            "userDid": d,
                            "status": "active",
                            "leafCount": 1
                        })
                    })
                    .collect();
                Ok(GatewayResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    body: serde_json::to_vec(&serde_json::json!({
                        "state": {
                            "sequencerDid": sequencer_did,
                            "coordinates": { "generation": 0 },
                            "participants": participants
                        }
                    }))
                    .unwrap(),
                })
            }
            None => Ok(GatewayResponse {
                status: 404,
                content_type: Some("application/json".into()),
                body: br#"{"error":"ConversationNotFound","message":"gone"}"#.to_vec(),
            }),
        }
    }

    async fn resolve_did_document(&self, did: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.state.lock().unwrap().did_docs.get(did).cloned())
    }
}

struct StaticAuthority(LocalGroupSnapshot);

#[async_trait::async_trait]
impl LocalConversationAuthority for StaticAuthority {
    async fn current_group_snapshot(
        &self,
        _conversation_id: &str,
        _queued_group_id_hex: Option<&str>,
    ) -> OrchResult<Option<LocalGroupSnapshot>> {
        Ok(Some(self.0.clone()))
    }
}

fn build_deps(
    did: &str,
    device_id: &str,
    seed: u8,
    ds_state: Arc<Mutex<MockDsState>>,
    space_host: &MemorySpaceHost,
    pds_host: &MemoryPublicRepoHost,
    local_authority: Option<Arc<dyn LocalConversationAuthority>>,
) -> SessionDeps {
    let signer = Arc::new(TestChatSigner::from_seed(seed));
    ds_state
        .lock()
        .unwrap()
        .chat_keys
        .entry(did.to_owned())
        .or_default()
        .push(signer.public_key());
    let gw = Arc::new(MockSixEndpointGateway {
        actor_did: did.to_owned(),
        state: ds_state,
    });
    let placements = Arc::new(MemoryVault::default());
    let mut binding = labyrinth::protocol::bindings::RecoveryCustodianBinding {
        account_did: did.to_owned(),
        custodian_did: "did:web:fixture-recovery.example".to_owned(),
        share_generation: 1,
        prev_custodian_did: None,
        epoch_number: 0,
        signer_device_id: device_id.to_owned(),
        signature: Vec::new(),
    };
    binding
        .validate_structure()
        .expect("valid custodian binding");
    let msg = binding.canonical_signable_bytes();
    binding.signature = signer.signing.sign(&msg).to_bytes().to_vec();
    super::recovery_shares::verify_and_pin_custodian_binding(
        placements.as_ref(),
        &binding,
        &signer.signing.verifying_key(),
        None,
    )
    .expect("fixture custodian binding pin");
    SessionDeps {
        did: did.to_owned(),
        transport: Arc::new(
            GatewayXrpcTransport::new(gw, signer.clone(), did.to_owned(), device_id.to_owned())
                .with_home_ds_did("did:web:fixture-home.example".into()),
        ),
        signer,
        vault: Arc::new(MemoryVault::default()),
        pds: Some(Arc::new(pds_host.client(did))),
        space: Some(Arc::new(space_host.client(did))),
        placements,
        local_authority,
        sequencer_receipt_key: None,
        default_conversation_authority_did: None,
        epoch_sync_mark: None,
    }
}

#[tokio::test]
async fn checkpoint_and_session_save_use_the_same_state_format() {
    let did = "did:plc:archiveowner000000000000000";
    let deps = build_deps(
        did,
        "dev-a1",
        11,
        Arc::new(Mutex::new(MockDsState::default())),
        &MemorySpaceHost::default(),
        &MemoryPublicRepoHost::default(),
        None,
    );
    let header = if cfg!(feature = "state-v4-compat") {
        b"LBYS\x04"
    } else {
        b"LBYS\x05"
    };
    let mut session = deps.clone().enable().await.unwrap();
    assert!(deps.vault.load(did).unwrap().unwrap().starts_with(header));
    let binding = labyrinth::protocol::bindings::MemberDeviceKeyBinding {
        account_did: did.to_owned(),
        device_id: "dev-a1".to_owned(),
        signing_public_key: deps.signer.public_key(),
        joined_seq: 1,
        removed_seq: None,
    };
    // Interrupt after the synchronous security checkpoint, before finish() can
    // overwrite it. A restart must find the new proof in the selected format.
    session
        .labyrinth_mut()
        .register_member_device_binding("thread", binding.clone())
        .unwrap();
    drop(session);
    assert!(deps.vault.load(did).unwrap().unwrap().starts_with(header));
    let resumed = deps.clone().open().await.unwrap().unwrap();
    assert_eq!(
        resumed
            .export_thread_bindings("thread")
            .member_device_bindings,
        vec![binding]
    );
    assert!(deps.vault.load(did).unwrap().unwrap().starts_with(header));
}

#[tokio::test]
async fn fresh_device_must_restore_existing_mailbox_before_genesis_writes() {
    let did = "did:plc:archiveowner000000000000000";
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default()));
    let first = build_deps(
        did,
        "dev-a1",
        11,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    first.clone().enable().await.expect("first device genesis");
    assert_eq!(first.list_mailbox_devices().await.unwrap().len(), 1);

    let fresh = build_deps(did, "dev-a2", 12, ds_state, &space_host, &pds_host, None);
    let presence = fresh.recovery_presence().await.unwrap();
    assert!(!presence.local_state);
    assert!(presence.mailbox_epoch);
    assert!(presence.pds_head);
    assert!(presence.ds_head);
    assert!(presence.requires_recovery());
    assert!(fresh.clone().try_enable().await.unwrap().is_none());
    assert!(first.clone().try_enable().await.unwrap().is_some());
    let error = fresh.enable().await.err().expect("must refuse new genesis");
    assert!(error.to_string().contains("restore"));
    assert_eq!(first.list_mailbox_devices().await.unwrap().len(), 1);
}

#[tokio::test]
async fn revoked_device_surfaces_rekeyed_code_when_ds_head_publish_fails() {
    let did = "did:plc:revokecodeowner000000000000";
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default()));
    let first = build_deps(
        did,
        "dev-a1",
        21,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut first_session = first.clone().enable().await.expect("first device genesis");
    let code = first_session
        .create_recovery_code()
        .await
        .expect("create v2 recovery method");
    let second = build_deps(
        did,
        "dev-a2",
        22,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut second_session = second
        .restore_with_recovery_code(&code)
        .await
        .expect("restore second device");
    ds_state.lock().unwrap().publish_epoch_failures = 1;

    let report = second_session
        .revoke_device(first_session.device_key_pub())
        .await
        .expect("mailbox rotation remains committed despite DS publication failure");
    assert!(report.rekeyed_recovery_code.is_some());
    assert!(second_session.pending_directory_epoch().is_some());
    assert_eq!(report.new_epoch, second_session.latest_epoch());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn immediate_history_refresh_is_scoped_to_one_enrolled_read() {
    let did = "did:plc:archiveowner000000000000000";
    let thread = "11111111-2222-4333-8444-555555555555";
    let ds = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            thread.to_owned(),
            ("did:web:ds.catbird.test".to_owned(), vec![did.to_owned()]),
        )]),
        ..Default::default()
    }));
    let deps = build_deps(
        did,
        "dev-a1",
        11,
        ds.clone(),
        &MemorySpaceHost::default(),
        &MemoryPublicRepoHost::default(),
        None,
    );
    let take_heads = || std::mem::take(&mut ds.lock().unwrap().own_head_reads);
    let read = || deps.clone().open_and_load_history(thread, TimeRange::ALL);
    assert!(read().await.unwrap().is_none());
    assert_eq!(take_heads(), 0, "no enrollment on a history read");
    let mut baseline = deps.clone().enable().await.unwrap();
    take_heads();
    baseline.refresh_epochs_if_due().await.unwrap();
    let one_sync = take_heads();
    assert!(one_sync > 0);
    drop(baseline);
    let mut separate = deps.clone().open().await.unwrap().unwrap();
    separate.load_history(thread, TimeRange::ALL).await.unwrap();
    let both = take_heads();
    drop(separate);
    for _ in 0..2 {
        let page = read().await.unwrap().unwrap();
        assert!(page.messages.is_empty());
        let calls = take_heads();
        assert!(calls >= one_sync, "each call needs its own refresh");
        assert_eq!(calls + one_sync, both);
    }

    let mut marked = deps.clone();
    marked.epoch_sync_mark = Some(Default::default());
    marked.clone().open().await.unwrap().unwrap();
    take_heads();
    marked
        .open_and_load_history(thread, TimeRange::ALL)
        .await
        .unwrap()
        .unwrap();
    assert!(
        take_heads() >= one_sync,
        "cached open still needs a refresh"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn native_restore_reuses_only_the_immediately_preceding_forced_sync() {
    use labyrinth::protocol::bindings::MemberDeviceKeyBinding;

    let did = "did:plc:archiveowner000000000000000";
    let thread = "11111111-2222-4333-8444-555555555555";
    let ds = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            thread.to_owned(),
            ("did:web:ds.catbird.test".to_owned(), vec![did.to_owned()]),
        )]),
        ..Default::default()
    }));
    let deps = build_deps(
        did,
        "dev-a1",
        11,
        ds.clone(),
        &MemorySpaceHost::default(),
        &MemoryPublicRepoHost::default(),
        None,
    );
    let take_heads = || std::mem::take(&mut ds.lock().unwrap().own_head_reads);
    let mut baseline = deps.clone().enable().await.unwrap();
    take_heads();
    baseline.refresh_epochs_if_due().await.unwrap();
    let one_sync = take_heads();
    assert!(one_sync > 0);
    baseline.load_history(thread, TimeRange::ALL).await.unwrap();
    let full_read = take_heads();
    assert!(full_read >= one_sync);
    drop(baseline);

    let open = || deps.clone().open_for_native_restore();
    let opened = open().await.unwrap().unwrap();
    assert!(take_heads() >= one_sync, "open must still catch up");
    let (mut session, page) = opened.load_history(thread, TimeRange::ALL).await.unwrap();
    assert!(page.messages.is_empty());
    assert_eq!(take_heads() + one_sync, full_read);
    session.load_history(thread, TimeRange::ALL).await.unwrap();
    assert_eq!(take_heads(), full_read, "later reads must sync again");

    let mut bindings = session.export_thread_bindings(thread);
    bindings
        .member_device_bindings
        .push(MemberDeviceKeyBinding {
            account_did: did.to_owned(),
            device_id: "dev-a1".to_owned(),
            signing_public_key: deps.signer.public_key(),
            joined_seq: 1,
            removed_seq: None,
        });
    drop(session);
    let mut changed = open().await.unwrap().unwrap();
    changed.import_thread_bindings(bindings.clone()).unwrap();
    take_heads();
    changed.load_history(thread, TimeRange::ALL).await.unwrap();
    assert_eq!(take_heads(), full_read, "new bindings require another sync");

    let mut repeated = open().await.unwrap().unwrap();
    repeated.import_thread_bindings(bindings.clone()).unwrap();
    take_heads();
    repeated.load_history(thread, TimeRange::ALL).await.unwrap();
    assert_eq!(take_heads() + one_sync, full_read);

    let mut invalid = open().await.unwrap().unwrap();
    bindings.member_device_bindings[0].device_id.clear();
    assert!(invalid.import_thread_bindings(bindings).is_err());

    let mut owner = open().await.unwrap().unwrap();
    take_heads();
    owner.load_owner_history_page(thread).await.unwrap();
    assert!(take_heads() >= one_sync);
    owner.load_history(thread, TimeRange::ALL).await.unwrap();
    assert_eq!(
        take_heads(),
        full_read,
        "owner evidence requires another sync"
    );

    let mut marked = deps.clone();
    marked.epoch_sync_mark = Some(Default::default());
    marked.clone().open().await.unwrap().unwrap();
    let cached = marked.open_for_native_restore().await.unwrap().unwrap();
    take_heads();
    cached.load_history(thread, TimeRange::ALL).await.unwrap();
    assert_eq!(take_heads(), full_read, "cached open must not waive a sync");

    // The first publication fails during rotation. With two failures the
    // reconcile inside open also fails, leaving the retry to load_history.
    for failures in [1, 2] {
        let mut pending = deps.clone().open().await.unwrap().unwrap();
        ds.lock().unwrap().publish_epoch_failures = failures;
        assert!(pending.rotate_epoch().await.is_err());
        assert!(pending.pending_directory_epoch().is_some());
        drop(pending);
        let retry = open().await.unwrap().unwrap();
        take_heads();
        let (reconciled, _) = retry.load_history(thread, TimeRange::ALL).await.unwrap();
        assert!(reconciled.pending_directory_epoch().is_none());
        assert!(
            take_heads() >= one_sync,
            "a publication retry must still sync"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn native_restore_catches_sibling_rotation_between_open_and_history_read() {
    let alice = "did:plc:alice0000000000000000000";
    let bob = "did:plc:bob000000000000000000000";
    let thread = "11111111-2222-4333-8444-555555555555";
    let spaces = MemorySpaceHost::default();
    let repo = MemoryPublicRepoHost::default();
    let ds = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            thread.to_owned(),
            (
                "did:web:ds.catbird.test".to_owned(),
                vec![alice.to_owned(), bob.to_owned()],
            ),
        )]),
        ..Default::default()
    }));
    let device = |did, id, seed| build_deps(did, id, seed, ds.clone(), &spaces, &repo, None);
    let phone = device(alice, "dev-a1", 11);
    let mut initial = phone.clone().enable().await.unwrap();
    let code = initial.create_recovery_code().await.unwrap();
    drop(initial);
    let mut sibling = device(alice, "dev-a2", 12)
        .restore_with_recovery_code(&code)
        .await
        .unwrap();
    let mut sender = device(bob, "dev-b1", 22).enable().await.unwrap();
    let recipients = [alice.to_owned()];
    sender
        .archive_sent(thread, &recipients, "one", 1_700_000_001_000, b"before")
        .await
        .unwrap();

    // Start at the same epoch so the open is eligible for the single-use fast path.
    let saved = phone.clone().open().await.unwrap().unwrap();
    let old_epoch = saved.latest_epoch();
    let bindings = saved.export_thread_bindings(thread);
    assert_eq!(old_epoch, sibling.latest_epoch());
    drop(saved);
    let mut opened = phone
        .clone()
        .open_for_native_restore()
        .await
        .unwrap()
        .unwrap();

    // Interleave a real publication and a second send without timing or scheduler tricks.
    let new_epoch = sibling.rotate_epoch().await.unwrap().new_epoch;
    assert!(new_epoch > old_epoch);
    sender
        .archive_sent(thread, &recipients, "two", 1_700_000_002_000, b"after")
        .await
        .unwrap();
    opened.import_thread_bindings(bindings).unwrap();
    let assert_complete = |page: &super::session::HistoryPage| {
        assert_eq!(
            (page.undecryptable, page.not_recipient, page.rejected),
            (0, 0, 0)
        );
        assert_eq!(page.messages.len(), 2);
        assert_eq!(page.messages[0].message_id, "one");
        assert_eq!(page.messages[0].frame, b"before");
        assert_eq!(page.messages[1].message_id, "two");
        assert_eq!(page.messages[1].frame, b"after");
    };
    let (session, page) = opened.load_history(thread, TimeRange::ALL).await.unwrap();
    assert_complete(&page);
    assert_eq!(session.latest_epoch(), new_epoch);
    drop(session);

    // Reopening from the same device's vault must still return both frames exactly once.
    let reopened = phone.open_for_native_restore().await.unwrap().unwrap();
    let (session, page) = reopened.load_history(thread, TimeRange::ALL).await.unwrap();
    assert_complete(&page);
    assert_eq!(session.latest_epoch(), new_epoch);
}

#[tokio::test]
async fn spaces_only_enable_archive_flush_restore_and_rearchive_before_leave() {
    let alice = "did:plc:alice0000000000000000000";
    let bob = "did:plc:bob000000000000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "11111111-2222-4333-8444-555555555555";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let authority: Arc<dyn LocalConversationAuthority> =
        Arc::new(StaticAuthority(LocalGroupSnapshot {
            group_id_hex: "aa11".into(),
            epoch: 1,
            member_dids: vec![alice.to_owned(), bob.to_owned()],
        }));

    let alice_d1 = build_deps(
        alice,
        "dev-a1",
        11,
        ds_state.clone(),
        &space_host,
        &pds_host,
        Some(authority),
    );
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        22,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");
    let recovery_code = alice_s1
        .create_recovery_code()
        .await
        .expect("recovery code");

    let queue = MemoryQueueStore::default();
    let row = PendingArchive::new(alice, conv_id, "msg-1", 1_700_000_001_000, b"hello spaces")
        .with_mls_snapshot("aa11", 1, vec![alice.to_owned(), bob.to_owned()]);
    assert!(enqueue(&queue, &row).expect("enqueue"));

    let report = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("flush_queue");
    assert_eq!(report.archived, 1);
    assert_eq!(report.failed_conversations, 0);

    // Bob reads the conversation Space resolved from getConversationState.
    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 1);
    assert_eq!(bob_hist.messages[0].frame, b"hello spaces");

    #[cfg(not(target_arch = "wasm32"))]
    {
        // The native restore also verifies and returns the actual sender frame.
        let opened = bob_d1.open_for_native_restore().await.unwrap().unwrap();
        let (_, page) = opened.load_history(conv_id, TimeRange::ALL).await.unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].frame, b"hello spaces");
    }

    // Alice's second device restores via 40-char recovery code (`Gate 3`).
    let alice_d2 = build_deps(
        alice,
        "dev-a2",
        12,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut alice_s2 = alice_d2
        .restore_with_recovery_code(&recovery_code)
        .await
        .expect("alice restore");
    let d2_hist = alice_s2
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("d2 load_history");
    assert_eq!(d2_hist.messages.len(), 1);
    assert_eq!(d2_hist.messages[0].frame, b"hello spaces");

    // Gate 5 / [CB-22]: re-archive before leave copies into personal mailbox Space and clears sender repo.
    let copied = alice_s2
        .rearchive_before_leave(conv_id)
        .await
        .expect("rearchive_before_leave");
    assert_eq!(copied, 1);
}

#[tokio::test]
async fn fault_line_1_session_persists_mek_pin_and_revocation_before_flush_or_publish_error() {
    let alice = "did:plc:alicefl10000000000000000";
    let bob = "did:plc:bobfl1000000000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "22222222-3333-4444-8555-666666666666";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let alice_d1 = build_deps(
        alice,
        "dev-a1",
        31,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        32,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let _bob_s1 = bob_d1.clone().enable().await.expect("bob enable");
    let state_before = alice_d1
        .vault
        .load(alice)
        .expect("load alice state")
        .expect("alice state present");

    // Revoke Alice's Space write permission on the conversation Space BEFORE archive_conversation
    // flushes, forcing `flush_thread` inside `archive_conversation` to fail AFTER `MEK` and
    // `[CB-29]` peer pins for Bob have mutated in memory!
    let convo_space =
        labyrinth::store::space::SpaceRef::conversation(ds_did, &format!("{conv_id}-0"));
    space_host.revoke_space_member(&convo_space, alice);

    let archive_res = alice_s1
        .archive_conversation(
            conv_id,
            std::slice::from_ref(&bob.to_owned()),
            &[(
                "msg-crash-1".to_owned(),
                1_700_000_010_000,
                b"survives flush failure".to_vec(),
            )],
        )
        .await
        .expect("try_finish succeeds and checkpoints state");
    assert!(matches!(archive_res, Err(labyrinth::Error::Forbidden)));

    // VaultStateSink + try_finish MUST have persisted the newly minted MEK and Bob's peer pin
    // into `vault` BEFORE the network flush error surfaced.
    let state_after = alice_d1
        .vault
        .load(alice)
        .expect("load alice state after err")
        .expect("alice state still present");
    assert_ne!(
        state_before, state_after,
        "vault must checkpoint mutated MEK and peer pins even when network flush fails"
    );

    // Reopen session from vault after simulated crash, restore Space membership, and archive a
    // second item: Bob's pin and MEK are intact without re-pinning!
    space_host.grant_space_member(&convo_space, alice);
    space_host.grant_space_member(&convo_space, bob);
    let mut reopened = alice_d1
        .clone()
        .open()
        .await
        .expect("reopen alice_d1")
        .expect("alice_d1 session present");
    let after_reopen = reopened
        .archive_conversation(
            conv_id,
            std::slice::from_ref(&bob.to_owned()),
            &[(
                "msg-crash-2".to_owned(),
                1_700_000_011_000,
                b"after reopen".to_vec(),
            )],
        )
        .await
        .expect("try_finish after reopen");
    assert!(after_reopen.is_ok(), "archive after reopen must succeed");
}

#[tokio::test]
async fn partial_directory_publish_is_durable_visible_and_retried_on_reopen() {
    let alice = "did:plc:alicepublishretry000000000";
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default()));
    let deps = build_deps(
        alice,
        "dev-a1",
        41,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut session = deps.clone().enable().await.expect("enable");

    ds_state.lock().unwrap().publish_epoch_failures = 1;
    assert!(session.rotate_epoch().await.is_err());
    assert_eq!(session.pending_directory_epoch(), Some(1));
    assert!(session.directory_publish_attempted());
    assert!(session.directory_publish_error().is_some());
    drop(session);

    let reopened = deps
        .open()
        .await
        .expect("reopen after partial publication")
        .expect("saved session");
    assert_eq!(reopened.pending_directory_epoch(), None);
    assert!(reopened.directory_publish_attempted());
    assert_eq!(reopened.directory_publish_error(), None);
    let state = ds_state.lock().unwrap();
    assert_eq!(
        state
            .heads
            .get(alice)
            .and_then(|heads| heads.last())
            .map(|head| head.epoch_number),
        Some(1)
    );
}

#[tokio::test]
async fn fault_line_2_kick_outbox_fallback_and_cached_history_rescue_import_with_sender_attribution(
) {
    let alice = "did:plc:alicefl20000000000000000";
    let bob = "did:plc:bobfl2000000000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "33333333-4444-4555-8666-777777777777";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let alice_d1 = build_deps(
        alice,
        "dev-a1",
        41,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        42,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let _bob_s1 = bob_d1.clone().enable().await.expect("bob enable");
    let recovery_code = alice_s1
        .create_recovery_code()
        .await
        .expect("recovery code");

    // Queue an outbox message on Alice, then kick Alice from both DS conversation roster and Space!
    let queue = MemoryQueueStore::default();
    let row = PendingArchive::new(
        alice,
        conv_id,
        "msg-kicked-outbox",
        1_700_000_020_000,
        b"queued before kick",
    )
    .with_mls_snapshot("bb22", 1, vec![alice.to_owned(), bob.to_owned()]);
    assert!(enqueue(&queue, &row).expect("enqueue"));

    ds_state.lock().unwrap().conversations.insert(
        conv_id.to_owned(),
        (ds_did.to_owned(), vec![bob.to_owned()]),
    );
    let convo_space =
        labyrinth::store::space::SpaceRef::conversation(ds_did, &format!("{conv_id}-0"));
    space_host.revoke_space_member(&convo_space, alice);

    // 1. Outbox flush falls back to owner-mode (`v5` `KIND_ATTRIBUTED_FRAME`) in Alice's personal mailbox Space!
    let report = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("flush_queue fallback");
    assert_eq!(report.archived, 1);
    assert_eq!(report.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());

    // 2. Rescue Bob's locally cached pre-kick message into Alice's personal mailbox Space, preserving `sender_did = bob`!
    let owner_res = alice_s1
        .archive_owner_fallback(
            conv_id,
            &[(
                "msg-bob-cached".to_owned(),
                1_700_000_019_000,
                bob.to_owned(),
                b"from bob before kick".to_vec(),
            )],
        )
        .await
        .expect("archive_owner_fallback finish");
    assert_eq!(owner_res.expect("owner fallback count"), 1);

    // 3. Alice's second device restores via recovery code while still kicked (`Forbidden` on conversation Space)
    // and recovers BOTH messages from her personal mailbox with exact sender attribution (`bob` vs `alice`)!
    let alice_d2 = build_deps(
        alice,
        "dev-a2",
        43,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut alice_s2 = alice_d2
        .restore_with_recovery_code(&recovery_code)
        .await
        .expect("alice_d2 restore");
    let hist = alice_s2
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("load_history on kicked conversation");
    assert_eq!(hist.messages.len(), 2);
    assert_eq!(hist.messages[0].message_id, "msg-bob-cached");
    assert_eq!(hist.messages[0].sender.as_deref(), Some(bob));
    assert_eq!(hist.messages[0].frame, b"from bob before kick");
    assert_eq!(hist.messages[1].message_id, "msg-kicked-outbox");
    assert_eq!(hist.messages[1].sender.as_deref(), Some(alice));
    assert_eq!(hist.messages[1].frame, b"queued before kick");
}

#[tokio::test]
async fn fault_line_3_session_heals_unanchored_squatted_epoch_and_preserves_anchored_revocation_quarantine(
) {
    use labyrinth::store::space::SpaceRpc as _;

    let alice = "did:plc:alicefl30000000000000000";
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default()));

    let alice_d1 = build_deps(
        alice,
        "dev-a1",
        51,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let recovery_code = alice_s1
        .create_recovery_code()
        .await
        .expect("create_recovery_code commits share-backed epoch");
    let committed_epoch = alice_s1.latest_epoch();
    assert!(
        committed_epoch >= 1,
        "share-backed create_recovery_code advances epoch from genesis"
    );

    // Inject an unanchored squatted epoch at `committed_epoch + 1` into Alice's personal mailbox
    // Space (simulating an aborted rotation or rogue unanchored write `[CB-40]`).
    let squatted_epoch = committed_epoch + 1;
    let squatted_rkey = format!("{squatted_epoch:012}");
    let mailbox_space = labyrinth::store::space::SpaceRef::mailbox(alice);
    let mut squatted_val = space_host
        .record(
            &mailbox_space,
            alice,
            labyrinth::records::nsid::EPOCH,
            "000000000000",
        )
        .expect("genesis epoch 0 present");
    squatted_val["epochNumber"] = serde_json::json!(squatted_epoch);
    squatted_val["signatureDeviceId"] = serde_json::json!("rogue000000000000000000000000000");
    space_host
        .client(alice)
        .procedure(
            "com.atproto.space.applyWrites",
            &serde_json::to_vec(&serde_json::json!({
                "repo": alice,
                "space": mailbox_space.to_string(),
                "writes": [{
                    "$type": "com.atproto.space.applyWrites#create",
                    "collection": labyrinth::records::nsid::EPOCH,
                    "rkey": squatted_rkey,
                    "value": squatted_val
                }]
            }))
            .unwrap(),
        )
        .await
        .expect("inject squatted epoch");

    // Restoring `alice_d2` automatically heals the unanchored squat and rotates cleanly!
    let alice_d2 = build_deps(
        alice,
        "dev-a2",
        52,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut alice_s2 = alice_d2
        .restore_with_recovery_code(&recovery_code)
        .await
        .expect("restore_with_recovery_code heals squatted epoch and rotates cleanly");
    assert!(alice_s2.latest_epoch() >= squatted_epoch);

    // Now legitimately revoke `alice_d1` from `alice_s2` (anchoring the new epoch in PDS + DS).
    let d1_key = alice_s1.device_key_pub();
    let new_ep = alice_s2
        .revoke_device(d1_key)
        .await
        .expect("legitimate revoke_device");

    // `alice_d1.open()` MUST quarantine (fail with `Err`) and MUST NOT delete the anchored revocation epoch!
    let open_res = alice_d1.clone().open().await;
    assert!(
        open_res.is_err(),
        "revoked device must error on open, never delete anchored epoch"
    );
    assert!(
        space_host
            .record(
                &mailbox_space,
                alice,
                labyrinth::records::nsid::EPOCH,
                &format!("{:012}", new_ep.new_epoch),
            )
            .is_some(),
        "directory-anchored revocation epoch must remain intact in Space"
    );
}

#[tokio::test]
async fn fault_line_5_federated_ds_directory_resolves_per_thread_sequencer_and_did_doc_receipt_keys(
) {
    use labyrinth::store::{MailboxDirectory as _, SequencerReceiptKey};
    use p256::ecdsa::SigningKey as P256SigningKey;

    let alice = "did:plc:alicefl50000000000000000";
    let home_ds = "did:web:home-ds.catbird.test";
    let foreign_ds = "did:web:foreign-ds.catbird.test";
    let unknown_ds = "did:web:unknown-ds.catbird.test";
    let home_conv = "conv-home-1";
    let foreign_conv = "conv-foreign-2";
    let unknown_conv = "conv-unknown-3";

    let home_p256_sk = P256SigningKey::from_bytes((&[62u8; 32]).into()).unwrap();
    let home_p256: [u8; 33] = home_p256_sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();

    let foreign_p256_sk = P256SigningKey::from_bytes((&[72u8; 32]).into()).unwrap();
    let foreign_p256: [u8; 33] = foreign_p256_sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .unwrap();

    // Encode foreign DS `#mls-receipt-1` (`[0x80, 0x24]` + 33-byte SEC1 P-256) as
    // `Multikey` (`Base58Btc`).
    let mut p256_mc = Vec::with_capacity(35);
    p256_mc.extend_from_slice(&[0x80, 0x24]);
    p256_mc.extend_from_slice(&foreign_p256);
    let foreign_receipt_mb = multibase::encode(multibase::Base::Base58Btc, &p256_mc);

    let foreign_did_doc = serde_json::json!({
        "id": foreign_ds,
        "verificationMethod": [
            {
                "id": format!("{foreign_ds}#mls-receipt-1"),
                "type": "Multikey",
                "controller": foreign_ds,
                "publicKeyMultibase": foreign_receipt_mb,
            },
        ]
    });

    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([
            (
                home_conv.to_owned(),
                (home_ds.to_owned(), vec![alice.to_owned()]),
            ),
            (
                foreign_conv.to_owned(),
                (foreign_ds.to_owned(), vec![alice.to_owned()]),
            ),
            (
                unknown_conv.to_owned(),
                (unknown_ds.to_owned(), vec![alice.to_owned()]),
            ),
        ]),
        did_docs: HashMap::from([(
            foreign_ds.to_owned(),
            serde_json::to_vec(&foreign_did_doc).unwrap(),
        )]),
        ..Default::default()
    }));

    let signer = Arc::new(TestChatSigner::from_seed(88));
    let gw = Arc::new(MockSixEndpointGateway {
        actor_did: alice.to_owned(),
        state: ds_state,
    });
    let transport = Arc::new(GatewayXrpcTransport::new(
        gw,
        signer,
        alice.to_owned(),
        "dev-fl5".to_owned(),
    ));

    let home_rcpt_key = SequencerReceiptKey {
        did: home_ds.to_owned(),
        public_key_sec1: home_p256.to_vec(),
    };
    let dir = super::transport::DsDirectoryStore::new(transport, Some(home_rcpt_key.clone()));

    // Home conversation resolves the home DS receipt key.
    assert_eq!(
        dir.sequencer_receipt_key(home_conv).await.unwrap(),
        Some(home_rcpt_key)
    );

    // Federated conversation resolves foreign DS's DID document Multikeys, NOT home DS keys!
    assert_eq!(
        dir.sequencer_receipt_key(foreign_conv).await.unwrap(),
        Some(SequencerReceiptKey {
            did: foreign_ds.to_owned(),
            public_key_sec1: foreign_p256.to_vec(),
        })
    );

    // Unknown federated DS with unresolvable DID doc MUST return `None`, NEVER falling back to home DS!
    assert_eq!(dir.sequencer_receipt_key(unknown_conv).await.unwrap(), None);
}

#[tokio::test]
async fn fault_line_5_did_document_url_ssrf_and_fail_closed_on_403_503_with_placement_recovery() {
    use labyrinth::store::{MailboxDirectory as _, SequencerReceiptKey};
    use p256::ecdsa::SigningKey as P256SigningKey;

    use super::space::{thread_placement_key, ThreadPlacement};
    use super::transport::did_document_url;

    // 1. Validate SSRF-hardened `did_document_url`.
    assert_eq!(
        did_document_url("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap(),
        "https://plc.directory/did:plc:z72i7hdynmk6r22z27h6tvur"
    );
    assert_eq!(
        did_document_url("did:web:foreign-ds.catbird.test").unwrap(),
        "https://foreign-ds.catbird.test/.well-known/did.json"
    );
    assert_eq!(
        did_document_url("did:web:foreign-ds.catbird.test%3A443").unwrap(),
        "https://foreign-ds.catbird.test/.well-known/did.json"
    );
    assert_eq!(
        did_document_url("did:web:foreign-ds.catbird.test:services:mls").unwrap(),
        "https://foreign-ds.catbird.test/services/mls/did.json"
    );
    for bad in [
        "did:web:localhost",
        "did:web:127.0.0.1",
        "did:web:169.254.169.254",
        "did:web:metadata.internal",
        "did:web:printer.local",
        "did:web:evil.example%3A8080",
        "did:web:user@evil.example",
        "did:web:evil.example:..",
        "did:web:evil.example:%2e%2e",
        "did:web:evil.example:foo%2fbar",
        "did:plc:short",
        "did:key:z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP",
    ] {
        assert!(
            did_document_url(bad).is_err(),
            "expected SSRF/malformed DID rejection for {bad}"
        );
    }

    // 2. Custom gateway simulating 503 outage and 403 post-kick on `getConversationState`.
    struct StatusGateway {
        status: u16,
        foreign_did: String,
        foreign_doc: Vec<u8>,
    }
    #[async_trait::async_trait]
    impl LabyrinthGateway for StatusGateway {
        async fn submit_labyrinth(
            &self,
            _request: LabyrinthRequest,
        ) -> Result<GatewayResponse, String> {
            Err("unused".into())
        }
        async fn submit_canonical(
            &self,
            _request: PreparedRequest,
            _headers: Vec<(String, String)>,
        ) -> Result<GatewayResponse, String> {
            let body = if self.status == 403 {
                br#"{"error":"Forbidden","message":"removed from conversation"}"#.to_vec()
            } else {
                br#"{"error":"ServiceUnavailable","message":"ds down"}"#.to_vec()
            };
            Ok(GatewayResponse {
                status: self.status,
                content_type: Some("application/json".into()),
                body,
            })
        }
        async fn resolve_did_document(&self, did: &str) -> Result<Option<Vec<u8>>, String> {
            if did == self.foreign_did {
                Ok(Some(self.foreign_doc.clone()))
            } else {
                Ok(None)
            }
        }
    }

    let alice = "did:plc:alicefl5hard000000000000";
    let home_ds = "did:web:home-ds.catbird.test";
    let foreign_ds = "did:web:foreign-ds.catbird.test";
    let kicked_conv = "conv-foreign-kicked";

    let home_p256 = P256SigningKey::from_bytes((&[0x32u8; 32]).into())
        .unwrap()
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();

    let foreign_p256 = P256SigningKey::from_bytes((&[0x42u8; 32]).into())
        .unwrap()
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();

    let mut p256_mc = vec![0x80, 0x24];
    p256_mc.extend_from_slice(&foreign_p256);
    let foreign_doc = serde_json::to_vec(&serde_json::json!({
        "id": foreign_ds,
        "verificationMethod": [
            {
                "id": format!("{foreign_ds}#mls-receipt-1"),
                "type": "Multikey",
                "controller": foreign_ds,
                "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, &p256_mc),
            }
        ]
    }))
    .unwrap();

    let home_rcpt = SequencerReceiptKey {
        did: home_ds.to_owned(),
        public_key_sec1: home_p256,
    };

    // Case A: 503 outage on `getConversationState` MUST propagate `Err`, NEVER returning home DS keys!
    let signer = Arc::new(TestChatSigner::from_seed(91));
    let transport_503 = Arc::new(GatewayXrpcTransport::new(
        Arc::new(StatusGateway {
            status: 503,
            foreign_did: foreign_ds.to_owned(),
            foreign_doc: foreign_doc.clone(),
        }),
        signer.clone(),
        alice.to_owned(),
        "dev-503".into(),
    ));
    let dir_503 = super::transport::DsDirectoryStore::new(transport_503, Some(home_rcpt.clone()));
    assert!(dir_503.sequencer_receipt_key(kicked_conv).await.is_err());

    // Case B: 403 Forbidden WITHOUT saved ThreadPlacement MUST return `Ok(None)`, NEVER home DS keys!
    let transport_403 = Arc::new(GatewayXrpcTransport::new(
        Arc::new(StatusGateway {
            status: 403,
            foreign_did: foreign_ds.to_owned(),
            foreign_doc: foreign_doc.clone(),
        }),
        signer,
        alice.to_owned(),
        "dev-403".into(),
    ));
    let empty_placements: Arc<dyn StateVault> = Arc::new(MemoryVault::default());
    let dir_403_no_pin =
        super::transport::DsDirectoryStore::new(transport_403.clone(), Some(home_rcpt.clone()))
            .with_placements(alice, empty_placements);
    assert_eq!(
        dir_403_no_pin
            .sequencer_receipt_key(kicked_conv)
            .await
            .unwrap(),
        None
    );

    // Case C: 403 Forbidden WITH saved foreign conversation Space ThreadPlacement recovers
    // `foreign_ds` and resolves the foreign DS's DID document keys after kick!
    let pinned_placements = Arc::new(MemoryVault::default());
    let mut pins = std::collections::BTreeMap::new();
    pins.insert(
        kicked_conv.to_owned(),
        ThreadPlacement {
            space: Some(format!(
                "at:space/{foreign_ds}/blue.catbird.partridge.conversation/{kicked_conv}-0"
            )),
            generation: 0,
            group_id: None,
            sequencer_did: None,
        },
    );
    pinned_placements
        .compare_exchange(
            &thread_placement_key(alice),
            None,
            &serde_json::to_vec(&pins).unwrap(),
        )
        .unwrap();

    let dir_403_pinned = super::transport::DsDirectoryStore::new(transport_403, Some(home_rcpt))
        .with_placements(alice, pinned_placements);
    assert_eq!(
        dir_403_pinned
            .sequencer_receipt_key(kicked_conv)
            .await
            .unwrap(),
        Some(SequencerReceiptKey {
            did: foreign_ds.to_owned(),
            public_key_sec1: foreign_p256,
        })
    );
}

#[tokio::test]
async fn fault_line_2_transient_pds_outage_during_deleted_convo_owner_rescue_retains_rows() {
    use labyrinth::store::space::{SpaceError, SpaceRpc};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FlakyWriteSpaceRpc {
        inner: Arc<dyn SpaceRpc>,
        fail_writes: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl SpaceRpc for FlakyWriteSpaceRpc {
        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
            self.inner.query(nsid, params).await
        }
        async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(SpaceError::named(
                    503,
                    "ServiceUnavailable",
                    "transient PDS Space outage",
                ));
            }
            self.inner.procedure(nsid, payload).await
        }
    }

    let alice = "did:plc:alicefl2pds5030000000000";
    let gone_conv = "99999999-8888-4777-8666-555555555555";
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default())); // `gone_conv` returns 404 ConversationNotFound

    let fail_writes = Arc::new(AtomicBool::new(false));
    let mut alice_deps = build_deps(alice, "dev-a1", 61, ds_state, &space_host, &pds_host, None);
    alice_deps.space = Some(Arc::new(FlakyWriteSpaceRpc {
        inner: Arc::new(space_host.client(alice)),
        fail_writes: fail_writes.clone(),
    }));

    let mut session = alice_deps.clone().enable().await.expect("enable");
    let queue = MemoryQueueStore::default();
    let row = PendingArchive::new(
        alice,
        gone_conv,
        "msg-deleted-convo-503",
        1_700_000_099_000,
        b"do not drop me on pds 503",
    )
    .with_mls_snapshot("9988", 1, vec![alice.to_owned()]);
    assert!(enqueue(&queue, &row).unwrap());

    // Simulate transient PDS outage while `gone_conv` is 404 on mls-ds:
    fail_writes.store(true, Ordering::SeqCst);
    let report_fail = flush_queue(&mut session, &alice_deps, &queue)
        .await
        .expect("flush_queue handles transient pds error without dropping");
    assert_eq!(
        report_fail.dropped, 0,
        "transient PDS outage must NEVER drop queued rows"
    );
    assert_eq!(report_fail.quarantined, 0);
    assert_eq!(report_fail.archived, 0);
    assert_eq!(report_fail.failed_conversations, 1);
    assert_eq!(queue.list(alice).unwrap().len(), 1);

    // When PDS recovers, retry rescues the row into Alice's personal mailbox Space!
    fail_writes.store(false, Ordering::SeqCst);
    let report_ok = flush_queue(&mut session, &alice_deps, &queue)
        .await
        .expect("retry flush_queue succeeds");
    assert_eq!(report_ok.archived, 1);
    assert_eq!(report_ok.dropped, 0);
    assert!(queue.list(alice).unwrap().is_empty());

    // The conversation no longer exists, so only the owner archive is readable (a missing
    // active Space is an error for `load_history`).
    let hist = session
        .load_owner_history(gone_conv)
        .await
        .expect("load rescued history");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].frame, b"do not drop me on pds 503");
}

/// A PDS that has no mailbox Space until `createSpace`, as the Spaces reference PDS and
/// Swan both behave: reads and writes of a Space that was never created answer
/// `SpaceNotFound`.
struct UncreatedMailboxRpc {
    inner: Arc<dyn labyrinth::store::space::SpaceRpc>,
    created: std::sync::atomic::AtomicBool,
    /// Every `createSpace` body received, in order.
    creations: Mutex<Vec<serde_json::Value>>,
    /// Calls other than `createSpace` that arrived before the Space existed.
    early_calls: Mutex<Vec<String>>,
    /// When set, `createSpace` is refused with this error name.
    refuse_create: Option<&'static str>,
}

impl UncreatedMailboxRpc {
    fn new(inner: Arc<dyn labyrinth::store::space::SpaceRpc>) -> Self {
        Self {
            inner,
            created: std::sync::atomic::AtomicBool::new(false),
            creations: Mutex::new(Vec::new()),
            early_calls: Mutex::new(Vec::new()),
            refuse_create: None,
        }
    }

    fn missing(&self, nsid: &str) -> Option<labyrinth::store::space::SpaceError> {
        if self.created.load(std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        self.early_calls.lock().unwrap().push(nsid.to_owned());
        Some(labyrinth::store::space::SpaceError::named(
            400,
            "SpaceNotFound",
            "Space not found",
        ))
    }
}

#[async_trait::async_trait]
impl labyrinth::store::space::SpaceRpc for UncreatedMailboxRpc {
    async fn query(
        &self,
        nsid: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        if let Some(error) = self.missing(nsid) {
            return Err(error);
        }
        self.inner.query(nsid, params).await
    }

    async fn procedure(
        &self,
        nsid: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        use labyrinth::store::space::SpaceError;
        use std::sync::atomic::Ordering;

        if nsid == "com.atproto.space.createSpace" {
            let body: serde_json::Value =
                serde_json::from_slice(payload).expect("createSpace body is JSON");
            self.creations.lock().unwrap().push(body);
            if let Some(code) = self.refuse_create {
                return Err(SpaceError::named(400, code, "refused"));
            }
            if self.created.swap(true, Ordering::SeqCst) {
                return Err(SpaceError::named(
                    400,
                    "SpaceAlreadyExists",
                    "Space already exists",
                ));
            }
            return Ok(
                br#"{"space":"at:space/did:plc:fixture/blue.catbird.partridge.mailbox/self"}"#
                    .to_vec(),
            );
        }
        if let Some(error) = self.missing(nsid) {
            return Err(error);
        }
        self.inner.procedure(nsid, payload).await
    }
}

fn mailbox_space_deps(did: &str, seed: u8) -> (SessionDeps, Arc<UncreatedMailboxRpc>) {
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default()));
    let deps = build_deps(did, "dev-m1", seed, ds_state, &space_host, &pds_host, None);
    let rpc = Arc::new(UncreatedMailboxRpc::new(
        deps.space.clone().expect("fixture has a Space client"),
    ));
    (deps, rpc)
}

#[tokio::test]
async fn enable_creates_the_personal_mailbox_space_before_using_it() {
    let did = "did:plc:mailboxspaceowner00000000000";
    let (mut deps, rpc) = mailbox_space_deps(did, 61);
    deps.space = Some(rpc.clone());

    deps.clone()
        .enable()
        .await
        .expect("a new account enables its backup on a PDS with no mailbox Space yet");

    assert_eq!(
        *rpc.creations.lock().unwrap(),
        vec![serde_json::json!({
            "spaceType": "blue.catbird.partridge.mailbox",
            "skey": "self",
            "policy": { "$type": "com.atproto.personalspace.policy" },
        })],
        "exactly one owner-only mailbox Space is created, keyed `self`"
    );
    assert!(
        rpc.early_calls.lock().unwrap().is_empty(),
        "nothing reads or writes the mailbox before it exists: {:?}",
        rpc.early_calls.lock().unwrap()
    );
    assert_eq!(deps.list_mailbox_devices().await.unwrap().len(), 1);
}

#[tokio::test]
async fn enable_accepts_a_mailbox_space_that_already_exists() {
    let did = "did:plc:mailboxspaceexists0000000000";
    let (mut deps, rpc) = mailbox_space_deps(did, 62);
    // The Space exists (another device, or an earlier attempt, created it) but is empty.
    rpc.created.store(true, std::sync::atomic::Ordering::SeqCst);
    deps.space = Some(rpc.clone());

    deps.clone()
        .enable()
        .await
        .expect("`SpaceAlreadyExists` is not a failure");

    assert_eq!(rpc.creations.lock().unwrap().len(), 1);
    assert_eq!(deps.list_mailbox_devices().await.unwrap().len(), 1);
}

#[tokio::test]
async fn enable_reports_a_refused_mailbox_space_creation_and_writes_nothing() {
    let did = "did:plc:mailboxspacerefused000000000";
    let (mut deps, rpc) = mailbox_space_deps(did, 63);
    let mut refusing = UncreatedMailboxRpc::new(rpc.inner.clone());
    refusing.refuse_create = Some("NotAuthorized");
    let refusing = Arc::new(refusing);
    deps.space = Some(refusing.clone());

    let error = deps
        .clone()
        .enable()
        .await
        .err()
        .expect("a refused createSpace fails enable");

    let text = error.to_string();
    assert!(
        text.contains("createSpace") && text.contains("NotAuthorized"),
        "the failure names the step and the server's reason: {text}"
    );
    assert!(
        refusing.early_calls.lock().unwrap().is_empty(),
        "nothing is read or written after a refused creation: {:?}",
        refusing.early_calls.lock().unwrap()
    );
}

#[tokio::test]
async fn owner_mailbox_invite_link_secret_roundtrip_and_delete() {
    let did = "did:plc:invitelinkowner0000000000000";
    let (mut deps, rpc) = mailbox_space_deps(did, 64);
    deps.space = Some(rpc.clone());

    let mut session = deps.enable().await.expect("enable mailbox session");
    let link_id_1 = "11111111-1111-4111-8111-111111111111";
    let link_id_2 = "22222222-2222-4222-8222-222222222222";
    let cid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let sequencer = "did:web:chat.catbird.blue";
    let secret_1 = [0x42u8; 32];
    let secret_2 = [0x99u8; 32];

    let rec_1 = crate::client::invite_link::AdminInviteLinkSecretRecord::new(
        link_id_1.to_owned(),
        cid.to_owned(),
        sequencer.to_owned(),
        &secret_1,
        "2026-12-02T00:00:00.000Z".to_owned(),
    )
    .expect("construct secret record 1");
    let rec_2 = crate::client::invite_link::AdminInviteLinkSecretRecord::new(
        link_id_2.to_owned(),
        cid.to_owned(),
        sequencer.to_owned(),
        &secret_2,
        "2026-12-02T00:01:00.000Z".to_owned(),
    )
    .expect("construct secret record 2");

    session
        .put_invite_link_secret(&rec_1, "2026-12-02T00:00:00.000Z")
        .await
        .expect("put inviteLinkSecret 1");
    session
        .put_invite_link_secret(&rec_2, "2026-12-02T00:01:00.000Z")
        .await
        .expect("put inviteLinkSecret 2");

    let fetched = session
        .get_invite_link_secret(link_id_1)
        .await
        .expect("get inviteLinkSecret 1")
        .expect("record 1 present");
    assert_eq!(fetched.invite_link_id, link_id_1);
    assert_eq!(fetched.conversation_id, cid);
    assert_eq!(fetched.sequencer_did, sequencer);
    assert_eq!(*fetched.invite_secret_bytes().unwrap(), secret_1);
    assert_eq!(fetched.invite_url().unwrap(), rec_1.invite_url().unwrap());

    let listed = session
        .list_invite_link_secrets()
        .await
        .expect("list inviteLinkSecrets");
    assert_eq!(listed.len(), 2);

    // Tampering with rkey/AAD binding must fail closed: putting rec_1's envelope under another
    // rkey cannot decrypt because rkey is authenticated in DNDK-GCM AAD.
    let space_uri = labyrinth::store::space::SpaceRef::mailbox(did).to_string();
    let raw_bytes = rpc
        .inner
        .query(
            "com.atproto.space.getRecord",
            &[
                ("space", space_uri.clone()),
                ("repo", did.to_owned()),
                (
                    "collection",
                    "blue.catbird.partridge.inviteLinkSecret".to_owned(),
                ),
                ("rkey", link_id_1.to_owned()),
            ],
        )
        .await
        .expect("fetch raw encrypted envelope");
    let raw_json: serde_json::Value = serde_json::from_slice(&raw_bytes).unwrap();
    let envelope = raw_json.get("value").unwrap_or(&raw_json);
    let swapped_rkey = "33333333-3333-4333-8333-333333333333";
    // Updating an existing inviteLinkSecret rkey succeeds via applyWrites#update fallback.
    session
        .put_invite_link_secret(&rec_1, "2026-12-02T00:02:00.000Z")
        .await
        .expect("upsert inviteLinkSecret 1");

    let put_swapped = serde_json::to_vec(&serde_json::json!({
        "space": space_uri,
        "repo": did,
        "validate": false,
        "writes": [{
            "$type": "com.atproto.space.applyWrites#create",
            "collection": "blue.catbird.partridge.inviteLinkSecret",
            "rkey": swapped_rkey,
            "value": envelope,
        }],
    }))
    .unwrap();
    rpc.inner
        .procedure("com.atproto.space.applyWrites", &put_swapped)
        .await
        .unwrap();
    assert!(
        session.get_invite_link_secret(swapped_rkey).await.is_err(),
        "swapped rkey must fail DNDK-GCM AAD verification"
    );

    // Delete is idempotent and removes the record.
    session
        .delete_invite_link_secret(link_id_1)
        .await
        .expect("delete inviteLinkSecret 1");
    session
        .delete_invite_link_secret(link_id_1)
        .await
        .expect("idempotent second delete");
    assert!(session
        .get_invite_link_secret(link_id_1)
        .await
        .expect("get deleted record")
        .is_none());
}

#[tokio::test]
async fn try_enable_caches_existing_mailbox_space_and_self_heals_after_external_delete() {
    let did = "did:plc:mailboxcacheowner00000000000";
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default()));

    // Device 1 establishes the account's archive.
    let deps_1 = build_deps(
        did,
        "dev-m1",
        71,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let _session_1 = deps_1.enable().await.expect("device 1 enables archive");

    // Fresh Device 2 sees existing remote history (`try_enable` -> `Ok(None)`). Repeated
    // attempts (simulating background outbox drains) must NOT spam `createSpace` (`SpaceAlreadyExists`).
    let mut deps_2 = build_deps(
        did,
        "dev-m2",
        72,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let rpc_2 = Arc::new(UncreatedMailboxRpc::new(
        deps_2.space.clone().expect("fixture has a Space client"),
    ));
    rpc_2
        .created
        .store(true, std::sync::atomic::Ordering::SeqCst);
    deps_2.space = Some(rpc_2.clone());

    for _ in 0..4 {
        assert!(
            deps_2
                .clone()
                .try_enable()
                .await
                .expect("recovery check succeeds")
                .is_none(),
            "fresh device must require recovery when remote history exists"
        );
    }
    assert_eq!(
        rpc_2.creations.lock().unwrap().len(),
        1,
        "createSpace must be called at most once once SpaceAlreadyExists is observed"
    );

    // Self-healing: if a fresh account had `mailbox_space_exists` cached but the Space was
    // externally deleted, `try_enable` clears the stale cache, recreates the Space once, and succeeds.
    let heal_did = "did:plc:mailboxselfheal000000000000";
    let (mut heal_deps, heal_rpc) = mailbox_space_deps(heal_did, 73);
    heal_deps.space = Some(heal_rpc.clone());
    // Seed a stale `mailbox_space_exists` marker while the Space does not exist on the host.
    let key = format!("mailbox_space_exists:{heal_did}");
    heal_deps
        .placements
        .compare_exchange(&key, None, b"1")
        .expect("seed stale space marker");
    assert!(!heal_rpc.created.load(std::sync::atomic::Ordering::SeqCst));

    heal_deps
        .clone()
        .enable()
        .await
        .expect("try_enable self-heals when cached Space was externally deleted");
    assert_eq!(
        heal_rpc.creations.lock().unwrap().len(),
        1,
        "self-healing recreates the Space exactly once"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn p2_6_session_control_markers_eliminate_false_gaps_and_surface_genuine_censorship() {
    use base64::engine::general_purpose::STANDARD;
    use labyrinth::message::ControlSeqMarker;
    use labyrinth::protocol::receipt::{
        compute_archive_commitment, expected_receipt_key_id, sign_sequencer_receipt,
        SequencerReceiptPayload,
    };
    use labyrinth::store::SequencerReceiptKey;
    use p256::ecdsa::SigningKey;

    let alice = "did:plc:p26alice00000000000000000";
    let bob = "did:plc:p26bob0000000000000000000";
    let alice_dev = "11111111-2222-4333-8444-555555555501";
    let bob_dev = "11111111-2222-4333-8444-555555555502";
    let ds_did = "did:web:mls.catbird.blue";
    let conv_clean = "11111111-1111-4111-8111-111111111111";
    let conv_gap = "22222222-2222-4222-8222-222222222222";

    let seq_sk = SigningKey::from_bytes((&[0x61u8; 32]).into()).expect("valid p256 key");
    let seq_pk_sec1 = seq_sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    let seq_rk = SequencerReceiptKey {
        did: ds_did.to_owned(),
        public_key_sec1: seq_pk_sec1,
    };
    let kid = expected_receipt_key_id(ds_did);

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([
            (
                conv_clean.to_owned(),
                (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
            ),
            (
                conv_gap.to_owned(),
                (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
            ),
        ]),
        ..Default::default()
    }));

    let mut alice_deps = build_deps(
        alice,
        alice_dev,
        61,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_deps.sequencer_receipt_key = Some(seq_rk.clone());
    let mut bob_deps = build_deps(
        bob,
        bob_dev,
        62,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    bob_deps.sequencer_receipt_key = Some(seq_rk);

    let alice_signer = TestChatSigner::from_seed(61);
    let mut alice_s = alice_deps.clone().enable().await.expect("alice enable");
    let mut bob_s = bob_deps.clone().enable().await.expect("bob enable");
    let members = vec![alice.to_owned(), bob.to_owned()];

    let make_queued_app = |conv_id: &str,
                           msg_id: &str,
                           seq: u64,
                           epoch: u64,
                           ts_ms: i64,
                           nonce_byte: u8,
                           text: &str|
     -> crate::client::QueuedLabyrinthArchivePayload {
        let frame_json = format!(r#"{{"version":1,"messageType":"text","text":"{text}"}}"#);
        let nonce = [nonce_byte; 32];
        let commitment = compute_archive_commitment(&nonce, frame_json.as_bytes());
        let payload = SequencerReceiptPayload {
            sequencer_did: ds_did.to_owned(),
            conversation_id: conv_id.to_owned(),
            group_id: vec![0x7au8; 32],
            epoch,
            sender_device_did_url: format!("{alice}#{alice_dev}"),
            entry_id: format!("app-{conv_id}-{seq}"),
            archive_commitment: commitment,
            seq,
            issued_at_ms: ts_ms,
        };
        let signed = sign_sequencer_receipt(&seq_sk, &kid, &payload).expect("sign app receipt");
        let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            alice,
            alice_dev,
            &alice_signer.public_key(),
            conv_id,
            msg_id,
            &commitment,
        );
        let att_sig = alice_signer.sign(&transcript).expect("sign attestation");
        let att = crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope {
            sender_did: alice.to_owned(),
            sender_device_id: alice_dev.to_owned(),
            sender_transport_public_key: alice_signer.public_key().to_vec(),
            signature: att_sig.to_vec(),
        };
        let stored_rcpt = crate::client::chat_wire::StoredArchivedReceipt {
            sequencer_did: ds_did.to_owned(),
            conversation_id: conv_id.to_owned(),
            group_id: payload.group_id,
            epoch,
            sender_device_did_url: payload.sender_device_did_url,
            entry_id: payload.entry_id,
            archive_commitment: commitment.to_vec(),
            seq,
            issued_at_ms: ts_ms,
            key_id: signed.key_id,
            signature: signed.signature.to_vec(),
            generation: 1,
            original_sender_attestation: Some(att.clone()),
        };
        crate::client::QueuedLabyrinthArchivePayload {
            version: 1,
            message_id: msg_id.to_owned(),
            conversation_id: conv_id.to_owned(),
            group_id_hex: hex::encode([0x7au8; 32]),
            epoch: epoch as i64,
            expected_member_dids: members.clone(),
            seq: seq as i64,
            sender_did: alice.to_owned(),
            sender_device_id: alice_dev.to_owned(),
            sequencer_did: ds_did.to_owned(),
            space_uri: None,
            plaintext_json: frame_json.clone(),
            labyrinth_frame_json: frame_json,
            mls_ciphertext_b64: String::new(),
            frame_nonce_b64: Some(STANDARD.encode(nonce)),
            sequencer_receipt_json: Some(serde_json::to_string(&stored_rcpt).unwrap()),
            original_sender_attestation_json: Some(serde_json::to_string(&att).unwrap()),
            created_at_ms: ts_ms,
        }
    };

    let make_ctrl_marker =
        |conv_id: &str, entry_kind: &str, seq: u64, epoch: u64, ts_ms: i64| -> ControlSeqMarker {
            let payload = SequencerReceiptPayload {
                sequencer_did: ds_did.to_owned(),
                conversation_id: conv_id.to_owned(),
                group_id: vec![0x7au8; 32],
                epoch,
                sender_device_did_url: format!("{alice}#{alice_dev}"),
                entry_id: format!("ctrl-{conv_id}-{seq}"),
                archive_commitment: [seq as u8; 32],
                seq,
                issued_at_ms: ts_ms,
            };
            let signed =
                sign_sequencer_receipt(&seq_sk, &kid, &payload).expect("sign ctrl receipt");
            ControlSeqMarker {
                seq,
                entry_kind: entry_kind.to_owned(),
                generation: 1,
                epoch,
                sequencer_receipt: signed,
            }
        };

    // Case 1: Clean epoch boundary — msg(seq=1) -> Commit marker(seq=2) -> msg(seq=3).
    let m1 = make_queued_app(conv_clean, "m1", 1, 0, 1_791_300_001_000, 0x11, "before");
    let c2 = make_ctrl_marker(
        conv_clean,
        "blue.catbird.chat.defs#commitEntry",
        2,
        1,
        1_791_300_002_000,
    );
    let m3 = make_queued_app(conv_clean, "m3", 3, 1, 1_791_300_003_000, 0x33, "after");

    let take_own_heads = || std::mem::take(&mut ds_state.lock().unwrap().own_head_reads);
    take_own_heads();
    assert!(!alice_s
        .archive_native_sender(conv_clean, &members, &[m1, m3])
        .await
        .expect("archive clean msgs")
        .expect("not denied"));
    let sender_reads = take_own_heads();
    alice_s
        .resolve_roster_report(&[])
        .await
        .expect("fresh own roster");
    let one_audit = take_own_heads();
    assert!(one_audit > 0);
    assert_eq!(
        sender_reads,
        2 * one_audit,
        "one fresh roster before sealing and one fresh check before publishing"
    );
    assert!(alice_s
        .archive_control_markers(conv_clean, &members, &[c2])
        .await
        .expect("archive clean ctrl")
        .expect("ctrl ok")
        .is_empty());

    let clean_hist = bob_s
        .load_history(conv_clean, TimeRange::ALL)
        .await
        .expect("bob load_history clean");
    assert_eq!(clean_hist.undecryptable, 0);
    assert_eq!(clean_hist.messages.len(), 2);
    assert!(
        clean_hist.missing_receipt_seqs.is_empty(),
        "Commit control marker at seq=2 must yield empty missing_receipt_seqs: {:?}",
        clean_hist.missing_receipt_seqs
    );

    let (clean_page, next_cursor) = bob_s
        .load_history_page(conv_clean, None, 10, true)
        .await
        .expect("bob load_history_page clean");
    assert!(next_cursor.is_none());
    assert_eq!(clean_page.messages.len(), 2);
    assert!(clean_page.missing_receipt_seqs.is_empty());

    // Owner fallback via rearchive_before_leave also preserves gap-free continuity.
    let rearchived = bob_s
        .rearchive_before_leave(conv_clean)
        .await
        .expect("rearchive clean");
    assert_eq!(rearchived, 2);
    let owner_clean = bob_s
        .load_owner_history_page(conv_clean)
        .await
        .expect("owner history clean");
    assert_eq!(owner_clean.messages.len(), 2);
    assert!(owner_clean.missing_receipt_seqs.is_empty());

    // Case 2: Censored message right next to an epoch boundary —
    // msg(seq=1) -> Commit marker(seq=2) -> [dropped msg(seq=3)] -> msg(seq=4).
    let g1 = make_queued_app(conv_gap, "g1", 1, 0, 1_791_300_011_000, 0x12, "g1");
    let gc2 = make_ctrl_marker(
        conv_gap,
        "blue.catbird.chat.defs#commitEntry",
        2,
        1,
        1_791_300_012_000,
    );
    let g4 = make_queued_app(conv_gap, "g4", 4, 1, 1_791_300_014_000, 0x42, "g4");

    assert!(!alice_s
        .archive_native_sender(conv_gap, &members, &[g1, g4])
        .await
        .expect("archive gap msgs")
        .expect("not denied"));
    assert!(alice_s
        .archive_control_markers(conv_gap, &members, &[gc2])
        .await
        .expect("archive gap ctrl")
        .expect("ctrl ok")
        .is_empty());

    let gap_hist = bob_s
        .load_history(conv_gap, TimeRange::ALL)
        .await
        .expect("bob load_history gap");
    assert_eq!(gap_hist.undecryptable, 0);
    assert_eq!(gap_hist.messages.len(), 2);
    assert_eq!(
        gap_hist.missing_receipt_seqs,
        vec![3],
        "censored seq=3 adjacent to Commit seq=2 must surface in HistoryPage.missing_receipt_seqs"
    );

    let (gap_page, _) = bob_s
        .load_history_page(conv_gap, None, 10, true)
        .await
        .expect("bob load_history_page gap");
    assert_eq!(gap_page.missing_receipt_seqs, vec![3]);

    let _ = bob_s
        .rearchive_before_leave(conv_gap)
        .await
        .expect("rearchive gap");
    let owner_gap = bob_s
        .load_owner_history_page(conv_gap)
        .await
        .expect("owner history gap");
    assert_eq!(owner_gap.missing_receipt_seqs, vec![3]);

    // Case 3: the leaf for Bob joins at seq=3, after the control entry at seq=2 (the invitation
    // acceptance). The native writer keeps only markers from the leaf period, so the history
    // stays readable.
    let conv_join = "33333333-3333-4333-8333-333333333333";
    {
        let mut st = ds_state.lock().unwrap();
        st.conversations.insert(
            conv_join.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        );
        st.leaf_joined_seq
            .insert((conv_join.to_owned(), bob.to_owned()), 3);
    }
    let j4 = make_queued_app(conv_join, "j4", 4, 1, 1_791_300_024_000, 0x44, "j4");
    assert!(!alice_s
        .archive_native_sender(conv_join, &members, &[j4])
        .await
        .expect("archive join msg")
        .expect("not denied"));
    let markers: Vec<_> = [2, 3]
        .into_iter()
        .map(|seq| {
            make_ctrl_marker(
                conv_join,
                "blue.catbird.chat.defs#commitEntry",
                seq,
                1,
                1_791_300_020_000 + seq as i64 * 1000,
            )
        })
        .collect();
    assert!(!bob_s
        .archive_native_control_markers(conv_join, &members, &markers)
        .await
        .expect("bob archives markers")
        .expect("not denied"));
    let joined_hist = alice_s
        .load_history(conv_join, TimeRange::ALL)
        .await
        .expect("alice load_history after join");
    assert_eq!(joined_hist.undecryptable, 0);
    assert_eq!(joined_hist.messages.len(), 1);
    // The marker Bob wrote at seq=3 closes the gap before the message at seq=4.
    assert!(joined_hist.missing_receipt_seqs.is_empty());

    // Case 4: without a leaf list the markers must not count as archived.
    for refusal in [(404, "ConversationNotFound"), (400, "NotEntitled")] {
        ds_state
            .lock()
            .unwrap()
            .refused_member_devices
            .insert(conv_join.to_owned(), refusal);
        assert!(bob_s
            .archive_native_control_markers(conv_join, &members, &markers)
            .await
            .expect("bob asks for his leaf period")
            .expect("reported as a denial"));
    }
}

#[tokio::test]
async fn workstream_d_v6_mls_bound_archive_restore_tamper_rejection_and_v4_v5_coexistence() {
    use base64::engine::general_purpose::STANDARD;
    use labyrinth::message::{sequencer_receipt_hash, ArchivedReceipt, MlsTranscriptBinding};
    use labyrinth::store::SequencerReceiptKey;
    use labyrinth_protocol::receipt::{
        compute_archive_commitment, expected_receipt_key_id, sign_sequencer_receipt,
        SequencerReceiptPayload,
    };
    use p256::ecdsa::SigningKey;

    let alice = "did:plc:wd1balice0000000000000000";
    let bob = "did:plc:wd1bbob000000000000000000";
    let alice_dev = "11111111-1111-4111-8111-111111111101";
    let bob_dev = "22222222-2222-4222-8222-222222222202";
    let ds_did = "did:web:mls.catbird.blue";
    let conv_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let group_id = vec![0x42u8; 32];
    let expected_space_uri =
        format!("at:space/{ds_did}/blue.catbird.partridge.conversation/{conv_id}-0");

    let seq_sk = SigningKey::from_bytes((&[0x71u8; 32]).into()).expect("valid p256 key");
    let seq_rk = SequencerReceiptKey {
        did: ds_did.to_owned(),
        public_key_sec1: seq_sk
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec(),
    };
    let kid = expected_receipt_key_id(ds_did);

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let mut alice_deps = build_deps(
        alice,
        alice_dev,
        71,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_deps.sequencer_receipt_key = Some(seq_rk.clone());
    let mut bob_deps = build_deps(
        bob,
        bob_dev,
        72,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    bob_deps.sequencer_receipt_key = Some(seq_rk);

    let alice_signer = TestChatSigner::from_seed(71);
    let mut alice_s = alice_deps.clone().enable().await.expect("alice enable");
    let mut bob_s = bob_deps.clone().enable().await.expect("bob enable");
    let members = vec![alice.to_owned(), bob.to_owned()];

    let make_receipt_and_queued =
        |msg_id: &str, seq: u64, epoch: u64, ts_ms: i64, nonce_byte: u8, text: &str| {
            let frame_json = format!(r#"{{"version":1,"messageType":"text","text":"{text}"}}"#);
            let nonce = [nonce_byte; 32];
            let commitment = compute_archive_commitment(&nonce, frame_json.as_bytes());
            let payload = SequencerReceiptPayload {
                sequencer_did: ds_did.to_owned(),
                conversation_id: conv_id.to_owned(),
                group_id: group_id.clone(),
                epoch,
                sender_device_did_url: format!("{alice}#{alice_dev}"),
                entry_id: format!("entry-{msg_id}"),
                archive_commitment: commitment,
                seq,
                issued_at_ms: ts_ms,
            };
            let signed = sign_sequencer_receipt(&seq_sk, &kid, &payload).expect("sign receipt");
            let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                alice,
                alice_dev,
                &alice_signer.public_key(),
                conv_id,
                msg_id,
                &commitment,
            );
            let att_sig = alice_signer.sign(&transcript).expect("sign att");
            let att = labyrinth::message::OriginalSenderArchiveAttestation {
                sender_did: alice.to_owned(),
                sender_device_id: alice_dev.to_owned(),
                sender_transport_public_key: alice_signer.public_key(),
                signature: att_sig,
            };
            let archived = ArchivedReceipt {
                signed: signed.clone(),
                generation: 0,
                original_sender_attestation: att.clone(),
            };
            let stored_rcpt = crate::client::chat_wire::StoredArchivedReceipt {
            sequencer_did: ds_did.to_owned(),
            conversation_id: conv_id.to_owned(),
            group_id: group_id.clone(),
            epoch,
            sender_device_did_url: payload.sender_device_did_url.clone(),
            entry_id: payload.entry_id.clone(),
            archive_commitment: commitment.to_vec(),
            seq,
            issued_at_ms: ts_ms,
            key_id: signed.key_id,
            signature: signed.signature.to_vec(),
            generation: 0,
            original_sender_attestation: Some(
                crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope::from_labyrinth(
                    &att,
                ),
            ),
        };
            let queued = crate::client::QueuedLabyrinthArchivePayload {
                version: 1,
                message_id: msg_id.to_owned(),
                conversation_id: conv_id.to_owned(),
                group_id_hex: hex::encode(&group_id),
                epoch: epoch as i64,
                expected_member_dids: members.clone(),
                seq: seq as i64,
                sender_did: alice.to_owned(),
                sender_device_id: alice_dev.to_owned(),
                sequencer_did: ds_did.to_owned(),
                space_uri: Some(expected_space_uri.clone()),
                plaintext_json: frame_json.clone(),
                labyrinth_frame_json: frame_json.clone(),
                mls_ciphertext_b64: String::new(),
                frame_nonce_b64: Some(STANDARD.encode(nonce)),
                sequencer_receipt_json: Some(serde_json::to_string(&stored_rcpt).unwrap()),
                original_sender_attestation_json: Some(
                    serde_json::to_string(
                        stored_rcpt.original_sender_attestation.as_ref().unwrap(),
                    )
                    .unwrap(),
                ),
                created_at_ms: ts_ms,
            };
            (frame_json.into_bytes(), nonce, archived, queued)
        };

    // 1. Archive a legacy v5 receipt-committed message directly (no MlsTranscriptBinding).
    let (v5_frame, v5_nonce, v5_archived, _) =
        make_receipt_and_queued("msg-v5", 1, 2, 1_791_400_001_000, 0x11, "legacy v5");
    {
        let member_refs: Vec<&str> = members.iter().map(String::as_str).collect();
        let roster = alice_s
            .lab_mut()
            .resolve_roster(&member_refs)
            .await
            .expect("roster");
        alice_s
            .lab_mut()
            .archive_outgoing_committed(
                conv_id,
                &roster,
                "msg-v5",
                1_791_400_001_000,
                &v5_nonce,
                &v5_frame,
                &v5_archived,
            )
            .await
            .expect("archive v5");
        alice_s
            .lab_mut()
            .flush_thread(conv_id)
            .await
            .expect("flush v5");
    }

    // The browser transport can write a witness copy on another device. The v6
    // binding names the original sender from the receipt, never that writer.
    {
        let (_, nonce, archived, queued) =
            make_receipt_and_queued("msg-web", 9, 2, 1_791_400_001_100, 0x15, "web");
        let mek = labyrinth::mek::Mek::generate(&[[42; 32]]).unwrap();
        let signer = openmls_basic_credential::SignatureKeyPair::new(
            crate::CLEAN_CHAT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let build = |item: &crate::client::QueuedLabyrinthArchivePayload| {
            crate::client::chat_wire::build_space_apply_writes_for_queue_payload(
                item, &mek, &signer, bob,
            )
        };
        let (space, body) = build(&queued).unwrap();
        assert_eq!(space, expected_space_uri);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let batch: labyrinth::records::Batch =
            serde_json::from_value(json["writes"][0]["value"].clone()).unwrap();
        let sealed = batch.to_messages().unwrap();
        let open = |uri| {
            labyrinth::message::open_sender_committed_with_binding(
                &sealed[0],
                conv_id,
                &mek,
                Some(uri),
            )
        };
        let (actual_nonce, frame, binding) = open(&space).unwrap();
        assert_eq!(actual_nonce, nonce);
        assert_eq!(frame, queued.labyrinth_frame_json.as_bytes());
        assert_eq!(
            binding.unwrap(),
            MlsTranscriptBinding::from_receipt(&space, &archived).unwrap()
        );
        assert!(
            open("at:space/did:web:other.example/blue.catbird.partridge.conversation/x").is_err()
        );
        let mut stale = queued.clone();
        stale.epoch += 1;
        assert!(build(&stale).is_err());
        stale.epoch = queued.epoch;
        stale.group_id_hex = hex::encode([0; 32]);
        assert!(build(&stale).is_err());
    }

    // 2. Archive a v6 MLS-bound message via `LabyrinthSession::archive_sent_mls_bound`.
    let (v6_frame, v6_nonce, v6_archived, _) =
        make_receipt_and_queued("msg-v6-direct", 2, 2, 1_791_400_002_000, 0x22, "v6 direct");
    let v6_binding = MlsTranscriptBinding {
        space_uri: expected_space_uri.clone(),
        mls_group_id: group_id.clone(),
        mls_epoch: 2,
        sender_did: alice.to_owned(),
        sender_leaf_ed25519: alice_signer.public_key(),
        sequencer_receipt_hash: sequencer_receipt_hash(&v6_archived.signed),
    };
    alice_s
        .archive_sent_mls_bound(
            conv_id,
            &members,
            "msg-v6-direct",
            1_791_400_002_000,
            &v6_nonce,
            &v6_frame,
            &v6_archived,
            &v6_binding,
        )
        .await
        .expect("archive_sent_mls_bound v6");

    // 3. Archive a v6 MLS-bound message via the native send queue (`archive_native_sender`).
    let (_, _, v6_q_archived, v6_queued) =
        make_receipt_and_queued("msg-v6-queue", 3, 2, 1_791_400_003_000, 0x33, "v6 queued");
    assert!(!alice_s
        .archive_native_sender(conv_id, &members, &[v6_queued])
        .await
        .expect("archive_native_sender v6")
        .expect("not denied"));

    // 4. Reject tampered bindings fail-closed on write (`mls_group_id`, `mls_epoch`, `sender_leaf`, `space_uri`).
    let (t_frame, t_nonce, t_archived, _) =
        make_receipt_and_queued("msg-tamper", 4, 2, 1_791_400_004_000, 0x44, "tampered");
    let good_t_binding = MlsTranscriptBinding {
        space_uri: expected_space_uri.clone(),
        mls_group_id: group_id.clone(),
        mls_epoch: 2,
        sender_did: alice.to_owned(),
        sender_leaf_ed25519: alice_signer.public_key(),
        sequencer_receipt_hash: sequencer_receipt_hash(&t_archived.signed),
    };
    for mut bad in [
        {
            let mut b = good_t_binding.clone();
            b.mls_group_id[0] ^= 0xff;
            b
        },
        {
            let mut b = good_t_binding.clone();
            b.mls_epoch = 99;
            b
        },
        {
            let mut b = good_t_binding.clone();
            b.sender_leaf_ed25519[0] ^= 0xff;
            b
        },
        {
            let mut b = good_t_binding.clone();
            b.space_uri = format!("at:space/{ds_did}/blue.catbird.partridge.conversation/other-0");
            b
        },
    ] {
        // Ensure every single field tamper fails closed.
        let _ = &mut bad;
        assert!(
            alice_s
                .archive_sent_mls_bound(
                    conv_id,
                    &members,
                    "msg-tamper",
                    1_791_400_004_000,
                    &t_nonce,
                    &t_frame,
                    &t_archived,
                    &bad,
                )
                .await
                .is_err(),
            "tampered MlsTranscriptBinding must fail closed: {bad:?}"
        );
    }

    // 5. Bob restores all three messages (v5 + 2× v6) cleanly and checks exact bindings.
    let hist = bob_s
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(hist.undecryptable, 0);
    assert_eq!(hist.messages.len(), 3);
    assert!(hist.missing_receipt_seqs.is_empty());

    let msg_v5 = hist
        .messages
        .iter()
        .find(|m| m.message_id == "msg-v5")
        .expect("v5 present");
    assert!(msg_v5.mls_binding.is_none());

    let msg_v6_direct = hist
        .messages
        .iter()
        .find(|m| m.message_id == "msg-v6-direct")
        .expect("v6 direct present");
    assert_eq!(msg_v6_direct.mls_binding.as_ref(), Some(&v6_binding));

    let msg_v6_queue = hist
        .messages
        .iter()
        .find(|m| m.message_id == "msg-v6-queue")
        .expect("v6 queue present");
    let expected_q_binding = MlsTranscriptBinding {
        space_uri: expected_space_uri.clone(),
        mls_group_id: group_id.clone(),
        mls_epoch: 2,
        sender_did: alice.to_owned(),
        sender_leaf_ed25519: alice_signer.public_key(),
        sequencer_receipt_hash: sequencer_receipt_hash(&v6_q_archived.signed),
    };
    assert_eq!(msg_v6_queue.mls_binding.as_ref(), Some(&expected_q_binding));

    // 6. Restore-side verifier rejects mismatched expected group_id, space_uri, or leaf Ed25519 key.
    assert!(crate::client::verify_loaded_message_mls_binding(
        msg_v6_direct,
        Some(&[0x99u8; 32]),
        Some(&expected_space_uri),
        Some(&[alice_signer.public_key()]),
    )
    .is_err());
    assert!(crate::client::verify_loaded_message_mls_binding(
        msg_v6_direct,
        Some(&group_id),
        Some("at:space/did:web:evil.example/blue.catbird.partridge.conversation/x-0"),
        Some(&[alice_signer.public_key()]),
    )
    .is_err());
    assert!(crate::client::verify_loaded_message_mls_binding(
        msg_v6_direct,
        Some(&group_id),
        Some(&expected_space_uri),
        Some(&[[0xeeu8; 32]]),
    )
    .is_err());
}

#[tokio::test]
async fn workstream_d_stale_mailbox_keys_rollback_refuses_mek_wrapping() {
    use crate::client::partridge_leaf_ext::{
        enforce_partridge_mailbox_key_floor_with_genesis, PartridgeEpochFloorExt,
    };

    let alice = "did:plc:wd1aalice0000000000000000";
    let bob = "did:plc:wd1abob000000000000000000";
    let ds_did = "did:web:mls.catbird.blue";
    let conv_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    // Bob enables Epoch 0 and rotates to Epoch 1.
    let bob_deps = build_deps(
        bob,
        "bob-dev-1",
        81,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut bob_s = bob_deps.clone().enable().await.expect("bob enable");
    let bob_epoch0_ds = ds_state.lock().unwrap().heads[bob].clone();
    let bob_genesis_id = bob_s
        .resolve_own_genesis_id()
        .await
        .expect("bob genesis_id");
    bob_s.rotate_epoch().await.expect("bob rotate to epoch 1");
    let bob_epoch1_ext = bob_s
        .own_partridge_epoch_floor_ext(bob_genesis_id)
        .expect("bob epoch 1 0xFF02 ext");
    assert_eq!(bob_epoch1_ext.epoch_floor, 1);

    // Authority on Alice's device holding Bob's MLS 0xFF02 leaf extension from the ratchet tree.
    struct FloorAuthority {
        peer_did: String,
        mls_floor: Mutex<Option<PartridgeEpochFloorExt>>,
        witness_floor: Mutex<Option<u64>>,
    }

    #[async_trait::async_trait]
    impl LocalConversationAuthority for FloorAuthority {
        async fn current_group_snapshot(
            &self,
            _: &str,
            _: Option<&str>,
        ) -> OrchResult<Option<LocalGroupSnapshot>> {
            Ok(None)
        }

        async fn verify_peer_mailbox_key_floor(
            &self,
            did: &str,
            fetched: &labyrinth::mailbox::EpochPublic,
            fetched_genesis_id: Option<[u8; 16]>,
        ) -> labyrinth::Result<()> {
            if did != self.peer_did {
                return Ok(());
            }
            let ext = *self.mls_floor.lock().unwrap();
            let witness = *self.witness_floor.lock().unwrap();
            enforce_partridge_mailbox_key_floor_with_genesis(
                did,
                fetched,
                fetched_genesis_id.as_ref(),
                ext.as_ref(),
                witness,
                None,
            )
            .map_err(|e| e.to_labyrinth_error())
        }
    }

    let authority = Arc::new(FloorAuthority {
        peer_did: bob.to_owned(),
        mls_floor: Mutex::new(Some(bob_epoch1_ext)),
        witness_floor: Mutex::new(None),
    });

    let alice_deps = build_deps(
        alice,
        "alice-dev-1",
        82,
        ds_state.clone(),
        &space_host,
        &pds_host,
        Some(authority.clone()),
    );
    let mut alice_s = alice_deps.clone().enable().await.expect("alice enable");
    let members = vec![alice.to_owned(), bob.to_owned()];

    // Attack 1: Malicious PDS + DS rolls Bob back to stale Epoch 0.
    let saved_epoch1_ds = ds_state.lock().unwrap().heads[bob].clone();
    let epoch0_pub = bob_epoch0_ds[0].to_public().expect("epoch0 pub");
    let epoch1_pub = saved_epoch1_ds
        .last()
        .expect("epoch1 def")
        .to_public()
        .expect("epoch1 pub");
    let epoch0_record = labyrinth::records::MailboxKeysRecord::from_public(
        &epoch0_pub,
        Some("space"),
        "2026-12-15T00:00:00.000Z".into(),
    );
    let epoch1_record = labyrinth::records::MailboxKeysRecord::from_public(
        &epoch1_pub,
        Some("space"),
        "2026-12-15T00:01:00.000Z".into(),
    );
    pds_host.force_overwrite(bob, "self", &epoch0_record);
    ds_state
        .lock()
        .unwrap()
        .heads
        .insert(bob.to_owned(), bob_epoch0_ds);

    let excluded = alice_s
        .archive_conversation(
            conv_id,
            &members,
            &[("secret-1".into(), 100, b"do-not-wrap-to-epoch0".to_vec())],
        )
        .await
        .expect("archive_conversation call")
        .expect("roster report");
    assert_eq!(
        excluded.len(),
        1,
        "Bob must be excluded on Epoch 0 rollback"
    );
    assert_eq!(excluded[0].did, bob);
    assert!(matches!(
        excluded[0].error,
        labyrinth::Error::EpochRollback {
            pinned: 1,
            offered: 0
        }
    ));
    // Verify Alice did NOT wrap a MEK for Bob's rolled-back Epoch 0.
    let bob_view = bob_s
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert!(
        bob_view.messages.is_empty(),
        "Bob must not have received a MEK wrapped to rolled-back Epoch 0"
    );

    // Attack 2: Malicious PDS/DS serves Epoch 1 with a substituted `epoch_pk_hash` at floor 1.
    ds_state
        .lock()
        .unwrap()
        .heads
        .insert(bob.to_owned(), saved_epoch1_ds);
    pds_host.force_overwrite(bob, "self", &epoch1_record);
    {
        let mut wrong_pk_ext = bob_epoch1_ext;
        wrong_pk_ext.epoch_pk_hash[0] ^= 0xff;
        *authority.mls_floor.lock().unwrap() = Some(wrong_pk_ext);
    }
    let excluded_pk = alice_s
        .archive_conversation(
            conv_id,
            &members,
            &[("secret-2".into(), 200, b"do-not-wrap-wrong-pk".to_vec())],
        )
        .await
        .expect("archive_conversation pk mismatch")
        .expect("roster report");
    assert_eq!(excluded_pk.len(), 1);
    assert!(matches!(
        excluded_pk[0].error,
        labyrinth::Error::EpochRollback {
            pinned: 1,
            offered: 1
        }
    ));

    // Honest case: MLS 0xFF02 matches Epoch 1 -> Alice wraps MEK and Bob decrypts cleanly!
    *authority.mls_floor.lock().unwrap() = Some(bob_epoch1_ext);
    let excluded_ok = alice_s
        .archive_conversation(
            conv_id,
            &members,
            &[("secret-ok".into(), 300, b"legit-epoch1-payload".to_vec())],
        )
        .await
        .expect("archive_conversation ok")
        .expect("roster report");
    assert!(excluded_ok.is_empty(), "honest Epoch 1 must be accepted");
    let bob_ok = bob_s
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history ok");
    assert_eq!(bob_ok.messages.len(), 1);
    assert_eq!(bob_ok.messages[0].message_id, "secret-ok");
    assert_eq!(bob_ok.messages[0].frame, b"legit-epoch1-payload");
}

#[tokio::test]
async fn workstream_d_explicit_hard_shred_compaction_cut_and_ggm_vault_key_table() {
    use labyrinth::store::MailboxStore as _;
    use labyrinth::vault_key_table::{GgmBucket, VaultKeyTable};

    let alice = "did:plc:wd2alice00000000000000000";
    let conv_id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState::default()));

    let alice_deps = build_deps(
        alice,
        "alice-dev-1",
        91,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut alice_s = alice_deps.clone().enable().await.expect("alice enable");
    let old_code = alice_s
        .create_recovery_code()
        .await
        .expect("create V3 recovery code");

    // Create a GGM bucket and archive two owner messages: slot 0 (survives) and slot 1 (shredded).
    let mut table = VaultKeyTable::new();
    table.insert_bucket(conv_id.to_owned(), 0, GgmBucket::new([0x5a; 32]));
    alice_s
        .archive_owner_ggm(
            conv_id,
            "keep-slot-0",
            1_791_500_001_000,
            b"keep-this-msg",
            0,
            0,
            &table,
        )
        .await
        .expect("archive keep-slot-0");
    alice_s
        .archive_owner_ggm(
            conv_id,
            "shred-slot-1",
            1_791_500_002_000,
            b"shred-this-secret",
            0,
            1,
            &table,
        )
        .await
        .expect("archive shred-slot-1");

    // Puncture slot 1 in the VaultKeyTable before executing the explicit user-triggered Hard Shred.
    assert!(
        super::session::LabyrinthSession::puncture_vault_message_key(&mut table, conv_id, 0, 1)
            .expect("puncture slot 1")
    );
    assert!(
        table.derive_slot_mek(conv_id, 0, 1).is_none(),
        "punctured slot 1 key must be uncomputable"
    );
    assert!(
        table.derive_slot_mek(conv_id, 0, 0).is_some(),
        "surviving slot 0 key must remain computable"
    );

    let expected_shred_epoch = alice_s.latest_epoch() + 1;
    let report = alice_s
        .hard_shred_partridge_vault(&table)
        .await
        .expect("explicit hard_shred_partridge_vault");
    assert_eq!(report.new_epoch, expected_shred_epoch);
    let new_code = report
        .rekeyed_recovery_code
        .clone()
        .expect("V3 recovery code re-targeted on Hard Shred");
    assert_ne!(new_code, old_code);

    // Inspect the Hard Shred epoch record in the personal Space: compaction_cut = true,
    // encrypted_prev_root = None.
    let space_mailbox = labyrinth::store::space::SpaceMailboxStore::new(
        space_host.client(alice),
        labyrinth::store::space::SpaceRef::mailbox(alice),
        alice.to_owned(),
    );
    let shred_ep = space_mailbox
        .get_epoch(report.new_epoch)
        .await
        .expect("get hard shred epoch")
        .expect("hard shred epoch exists")
        .value
        .to_record()
        .expect("decode hard shred epoch");
    assert!(
        shred_ep.compaction_cut,
        "hard shred epoch must be marked compaction_cut"
    );
    assert!(
        shred_ep.encrypted_prev_root.is_none(),
        "Hard Shred Compaction Cut MUST sever encrypted_prev_root"
    );
    assert!(
        shred_ep.compacted_key_table.is_some(),
        "hard shred epoch must carry sealed compactedKeyTable"
    );

    // Authenticate and reload VaultKeyTable via session.
    let reloaded_table = alice_s
        .load_vault_key_table()
        .await
        .expect("load_vault_key_table")
        .expect("table present");
    assert!(reloaded_table.derive_slot_mek(conv_id, 0, 0).is_some());
    assert!(reloaded_table.derive_slot_mek(conv_id, 0, 1).is_none());

    // Fresh device recovers via the re-targeted V3 recovery code into Epoch 1:
    // - Cannot recover Epoch 0 root (severed chain)
    // - Decrypts surviving slot 0 message via sealed VaultKeyTable
    // - Cannot decrypt punctured slot 1 message even though the hostile Space host kept its ciphertext!
    let fresh_deps = build_deps(
        alice,
        "alice-dev-2",
        92,
        ds_state,
        &space_host,
        &pds_host,
        None,
    );
    let mut fresh_s = fresh_deps
        .restore_with_recovery_code(&new_code)
        .await
        .expect("fresh device recovers into Epoch 1");
    assert!(!fresh_s.has_epoch_root(0));
    assert!(!fresh_s.has_epoch_root(expected_shred_epoch - 1));
    let loaded_on_fresh = fresh_s
        .load_vault_key_table()
        .await
        .expect("fresh load_vault_key_table")
        .expect("fresh has VaultKeyTable");
    assert!(loaded_on_fresh.derive_slot_mek(conv_id, 0, 0).is_some());
    assert!(loaded_on_fresh.derive_slot_mek(conv_id, 0, 1).is_none());

    let owner_history = fresh_s
        .load_owner_history_page(conv_id)
        .await
        .expect("fresh load_owner_history_page");
    assert_eq!(owner_history.messages.len(), 1);
    assert_eq!(owner_history.messages[0].message_id, "keep-slot-0");
    assert_eq!(owner_history.messages[0].frame, b"keep-this-msg");
    assert_eq!(owner_history.undecryptable, 0);
    assert_eq!(owner_history.not_recipient, 0);
    assert!(
        owner_history
            .shredded
            .iter()
            .any(|msg| msg.message_id == "shred-slot-1"),
        "punctured slot 1 ciphertext must remain permanently uncomputable (Shredded)"
    );
}

#[test]
fn pending_flush_disposition_isolates_forward_rotation_from_verification_failures() {
    use super::{
        classify_pending_flush_error, is_operational_failure, is_trust_failure,
        is_trust_failure_text, map_error, PendingFlushDisposition as D,
    };
    use labyrinth::Error as E;

    // Preserve existing trust handling for WrongEpoch and RosterMismatch elsewhere.
    for err in [E::WrongEpoch, E::RosterMismatch] {
        assert!(
            is_trust_failure(&err),
            "{err:?} must remain a trust failure outside forward-rotation flush"
        );
        assert!(
            !is_operational_failure(&err),
            "{err:?} must not be globally operational"
        );
        let crate::orchestrator::error::OrchestratorError::Api(rendered) = map_error(err.clone())
        else {
            panic!("expected Api error for {err:?}");
        };
        assert!(
            is_trust_failure_text(&rendered),
            "rendered text for {err:?} must remain a trust failure"
        );
        // Without an observed forward rotation, they are verification failures and discard pending.
        let disp_no_rot = classify_pending_flush_error(&err, false);
        assert_eq!(disp_no_rot, D::DiscardVerificationFailure);
        assert!(disp_no_rot.should_discard_pending());
        assert!(!disp_no_rot.is_retryable());
        // With an observed forward rotation, they isolate as RetryForwardRotation.
        let disp_rot = classify_pending_flush_error(&err, true);
        assert_eq!(disp_rot, D::RetryForwardRotation);
        assert!(!disp_rot.should_discard_pending());
        assert!(disp_rot.is_retryable());
    }

    // DirectoryIncomplete during chat-side rotation backfill is always RetryForwardRotation.
    let incomplete = E::DirectoryIncomplete {
        pds_present: false,
        ds_present: true,
    };
    assert_eq!(
        classify_pending_flush_error(&incomplete, false),
        D::RetryForwardRotation
    );
    assert!(!classify_pending_flush_error(&incomplete, false).should_discard_pending());

    // Genuine cryptographic/directory verification failures ALWAYS discard pending, even if
    // a forward rotation was also observed.
    for trust_err in [
        E::EpochRollback {
            pinned: 2,
            offered: 1,
        },
        E::DirectoryFork { pds: 2, ds: 3 },
        E::BadSignature,
        E::DeviceTampered,
        E::Unattested,
        E::MekMismatch,
        E::ReceiptCommitmentMismatch,
        E::Malformed("directory epoch gap too long"),
    ] {
        let disp = classify_pending_flush_error(&trust_err, true);
        assert_eq!(
            disp,
            D::DiscardVerificationFailure,
            "{trust_err:?} must stay DiscardVerificationFailure"
        );
        assert!(disp.should_discard_pending());
    }

    // Terminal conversation/Space errors discard pending.
    for terminal_err in [
        E::Forbidden,
        E::NotFound("space"),
        E::NotFound("conversation"),
    ] {
        let disp = classify_pending_flush_error(&terminal_err, false);
        assert_eq!(disp, D::DiscardTerminal);
        assert!(disp.should_discard_pending());
    }

    // Transient operational errors keep pending for retry.
    for op_err in [
        E::Backend("xrpc 503: unavailable".into()),
        E::Conflict,
        E::Rng,
        E::PendingWrites,
    ] {
        let disp = classify_pending_flush_error(&op_err, false);
        assert_eq!(disp, D::RetryOperational);
        assert!(!disp.should_discard_pending());
        assert!(disp.is_retryable());
    }
}

#[derive(Clone, Default)]
enum SpaceWriteFault {
    #[default]
    None,
    FailBeforeCommit,
    LostAckAfterCommit,
    HangAfterCommit(Arc<tokio::sync::Notify>),
}

struct CountingFlakySpaceRpc {
    inner: Arc<dyn labyrinth::store::space::SpaceRpc>,
    fault: Arc<Mutex<SpaceWriteFault>>,
    delivered_batch_items: Arc<std::sync::atomic::AtomicUsize>,
}

impl CountingFlakySpaceRpc {
    fn new(
        inner: Arc<dyn labyrinth::store::space::SpaceRpc>,
        fault: Arc<Mutex<SpaceWriteFault>>,
        delivered_batch_items: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            inner,
            fault,
            delivered_batch_items,
        }
    }
}

#[async_trait::async_trait]
impl labyrinth::store::space::SpaceRpc for CountingFlakySpaceRpc {
    async fn query(
        &self,
        nsid: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        self.inner.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> Result<(Vec<(String, String)>, Vec<u8>), labyrinth::store::space::SpaceError> {
        self.inner.query_with_headers(nsid, params, headers).await
    }

    async fn host_kem_did_key(
        &self,
        space: &str,
    ) -> Result<Option<String>, labyrinth::store::space::SpaceError> {
        self.inner.host_kem_did_key(space).await
    }

    fn authenticates_responses(&self) -> bool {
        self.inner.authenticates_responses()
    }

    async fn procedure(
        &self,
        nsid: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        use std::sync::atomic::Ordering;
        let batch_items_in_payload: usize = if nsid.ends_with("applyWrites") {
            serde_json::from_slice::<serde_json::Value>(payload)
                .ok()
                .map(|parsed| {
                    parsed["writes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|w| {
                            w["collection"]
                                .as_str()
                                .is_some_and(|c| c == labyrinth::records::nsid::BATCH)
                        })
                        .map(|w| w["value"]["items"].as_array().map_or(0, Vec::len))
                        .sum()
                })
                .unwrap_or(0)
        } else {
            0
        };
        let fault = self.fault.lock().unwrap().clone();
        if batch_items_in_payload > 0 && matches!(fault, SpaceWriteFault::FailBeforeCommit) {
            return Err(labyrinth::store::space::SpaceError::named(
                503,
                "ServiceUnavailable",
                "injected transient write outage",
            ));
        }
        let out = self.inner.procedure(nsid, payload).await?;
        if batch_items_in_payload > 0 {
            self.delivered_batch_items
                .fetch_add(batch_items_in_payload, Ordering::SeqCst);
            match fault {
                SpaceWriteFault::LostAckAfterCommit => {
                    return Err(labyrinth::store::space::SpaceError::named(
                        503,
                        "ServiceUnavailable",
                        "injected lost acknowledgement after commit",
                    ));
                }
                SpaceWriteFault::HangAfterCommit(committed) => {
                    committed.notify_one();
                    std::future::pending::<()>().await;
                }
                SpaceWriteFault::None | SpaceWriteFault::FailBeforeCommit => {}
            }
        }
        Ok(out)
    }
}

#[tokio::test]
async fn flush_queue_retries_across_forward_rotation_and_delivers_each_item_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicerotretry00000000000";
    let bob = "did:plc:bobrotretry0000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0001";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let fault = Arc::new(Mutex::new(SpaceWriteFault::None));
    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        41,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        42,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");
    let recovery_code = alice_s1
        .create_recovery_code()
        .await
        .expect("alice recovery code");
    let alice_d2 = build_deps(
        alice,
        "dev-a2",
        43,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut alice_s2 = alice_d2
        .restore_with_recovery_code(&recovery_code)
        .await
        .expect("alice sibling restore");

    let queue = MemoryQueueStore::default();
    for (id, ts, body) in [
        (
            "msg-rot-1",
            1_700_000_201_000u64,
            b"first queued message".as_slice(),
        ),
        (
            "msg-rot-2",
            1_700_000_202_000u64,
            b"second queued message".as_slice(),
        ),
    ] {
        let row = PendingArchive::new(alice, conv_id, id, ts, body).with_mls_snapshot(
            "aa22",
            1,
            vec![alice.to_owned(), bob.to_owned()],
        );
        assert!(enqueue(&queue, &row).expect("enqueue"));
    }

    // Attempt 1: transient 503 during flush keeps durable in-flight rows and cleans up temporary staging.
    *fault.lock().unwrap() = SpaceWriteFault::FailBeforeCommit;
    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(first.quarantined, 0);
    let queued_after_first = queue.list(alice).unwrap();
    assert_eq!(queued_after_first.len(), 2);
    assert!(
        queued_after_first.iter().all(|r| r.inflight),
        "durable rows must remain inflight for per-item has_archived check on retry"
    );
    assert!(
        queued_after_first.iter().all(|r| r.failures == 0),
        "transient outage must not increment failure counter: {queued_after_first:?}"
    );
    assert_eq!(
        alice_s1.pending_count(conv_id),
        0,
        "durable queue must clean up its owned temporary staging on exit"
    );
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 0);

    // Forward rotation between queue/attempt 1 and retry: both Alice's sibling device and Bob
    // rotate their epochs forward.
    alice_s2
        .rotate_epoch()
        .await
        .expect("alice sibling forward rotation");
    bob_s1.rotate_epoch().await.expect("bob forward rotation");

    // Attempt 2: outage clears; retry syncs across the forward rotation and delivers each item ONCE.
    *fault.lock().unwrap() = SpaceWriteFault::None;
    let retry = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("retry flush_queue");
    assert_eq!(retry.archived, 2);
    assert_eq!(retry.failed_conversations, 0);
    assert_eq!(retry.quarantined, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(
        delivered_batch_items.load(Ordering::SeqCst),
        2,
        "each queued item must be delivered to the Space exactly once on retry"
    );

    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 2);
    assert_eq!(bob_hist.messages[0].message_id, "msg-rot-1");
    assert_eq!(bob_hist.messages[0].frame, b"first queued message");
    assert_eq!(bob_hist.messages[1].message_id, "msg-rot-2");
    assert_eq!(bob_hist.messages[1].frame, b"second queued message");
}

#[tokio::test]
async fn archive_conversation_discards_pending_on_terminal_error() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicetermdisc00000000000";
    let bob = "did:plc:bobtermdisc0000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0002";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        44,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        Arc::new(Mutex::new(SpaceWriteFault::None)),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        45,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let _bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let convo_space =
        labyrinth::store::space::SpaceRef::conversation(ds_did, &format!("{conv_id}-0"));
    space_host.revoke_space_member(&convo_space, alice);

    let res = alice_s1
        .archive_conversation(
            conv_id,
            &[alice.to_owned(), bob.to_owned()],
            &[
                (
                    "msg-term-1".into(),
                    1_700_000_301_000,
                    b"discard me 1".to_vec(),
                ),
                (
                    "msg-term-2".into(),
                    1_700_000_302_000,
                    b"discard me 2".to_vec(),
                ),
            ],
        )
        .await
        .expect("try_finish");
    assert!(
        matches!(res, Err(labyrinth::Error::Forbidden)),
        "expected Forbidden, got {res:?}"
    );
    assert_eq!(
        alice_s1.pending_count(conv_id),
        0,
        "terminal Forbidden error must discard buffered pending items"
    );
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 0);

    // Restoring access and archiving 1 new item delivers only that 1 item.
    space_host.grant_space_member(&convo_space, alice);
    let ok = alice_s1
        .archive_conversation(
            conv_id,
            &[alice.to_owned(), bob.to_owned()],
            &[(
                "msg-term-3".into(),
                1_700_000_303_000,
                b"deliver only me".to_vec(),
            )],
        )
        .await
        .expect("try_finish after grant");
    assert!(ok.is_ok());
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn flush_queue_discards_pending_and_writes_nothing_on_verification_failure() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:aliceverfail000000000000";
    let bob = "did:plc:bobverfail00000000000000";
    let intruder = "did:plc:intruderverfail000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0003";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let fault = Arc::new(Mutex::new(SpaceWriteFault::None));
    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        46,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        47,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let _bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let queue = MemoryQueueStore::default();
    let row = PendingArchive::new(
        alice,
        conv_id,
        "msg-verify-fail-1",
        1_700_000_401_000,
        b"never write on verification failure",
    )
    .with_mls_snapshot("aa33", 1, vec![alice.to_owned(), bob.to_owned()]);
    assert!(enqueue(&queue, &row).expect("enqueue"));

    // First flush hits a transient 503; owned staging is cleaned up and durable row stays inflight.
    *fault.lock().unwrap() = SpaceWriteFault::FailBeforeCommit;
    let transient = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("transient flush_queue");
    assert_eq!(transient.failed_conversations, 1);
    assert_eq!(alice_s1.pending_count(conv_id), 0);

    // Clear the 503 and tamper the DS conversation roster with an unauthorized non-MLS participant
    // so the next flush hits a verification/trust failure (`ds roster contains non-mls participant`).
    *fault.lock().unwrap() = SpaceWriteFault::None;
    ds_state.lock().unwrap().conversations.insert(
        conv_id.to_owned(),
        (
            ds_did.to_owned(),
            vec![alice.to_owned(), bob.to_owned(), intruder.to_owned()],
        ),
    );

    let failed = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("verification failure flush_queue");
    assert_eq!(failed.archived, 0);
    assert_eq!(failed.failed_conversations, 1);
    assert_eq!(
        alice_s1.pending_count(conv_id),
        0,
        "verification failure must leave zero pending items"
    );
    assert_eq!(
        delivered_batch_items.load(Ordering::SeqCst),
        0,
        "verification failure must write zero ciphertext to the Space"
    );
    let remaining = queue.list(alice).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[0].failures, 1,
        "verification failure must increment the failure count"
    );
    assert!(
        remaining[0]
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("ds roster contains non-mls participant")),
        "last_error should record the verification failure: {:?}",
        remaining[0].last_error
    );
}

#[tokio::test]
async fn flush_queue_reconciles_lost_acknowledgement_and_later_archive_many_does_not_duplicate() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicelostack000000000000";
    let bob = "did:plc:boblostack00000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0004";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let fault = Arc::new(Mutex::new(SpaceWriteFault::LostAckAfterCommit));
    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        48,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        49,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let queue = MemoryQueueStore::default();
    let row = PendingArchive::new(
        alice,
        conv_id,
        "msg-lost-ack-1",
        1_700_000_501_000,
        b"committed before lost ack",
    )
    .with_mls_snapshot("aa44", 1, vec![alice.to_owned(), bob.to_owned()]);
    assert!(enqueue(&queue, &row).expect("enqueue"));

    // Attempt 1: server commits the batch, then the client observes a transient 503.
    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 1);
    assert_eq!(
        alice_s1.pending_count(conv_id),
        0,
        "owned temporary staging must be cleaned up after lost acknowledgement"
    );
    let queued = queue.list(alice).unwrap();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].inflight);
    assert_eq!(queued[0].failures, 0);

    // Attempt 2: retry confirms the row via `has_archived`, removes it, and writes nothing new.
    *fault.lock().unwrap() = SpaceWriteFault::None;
    let retry = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("retry flush_queue");
    assert_eq!(retry.archived, 1);
    assert_eq!(retry.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(
        delivered_batch_items.load(Ordering::SeqCst),
        1,
        "confirmed row must not be re-written on retry"
    );

    // A subsequent unrelated `archive_many` must flush only the new item, not any stale buffer.
    alice_s1
        .archive_many(&[(
            conv_id.to_owned(),
            vec![alice.to_owned(), bob.to_owned()],
            vec![(
                "msg-later-2".to_owned(),
                1_700_000_502_000,
                b"unrelated later message".to_vec(),
            )],
        )])
        .await
        .expect("later archive_many");
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(
        delivered_batch_items.load(Ordering::SeqCst),
        2,
        "later archive_many must deliver only its own item"
    );

    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 2);
    assert_eq!(bob_hist.messages[0].message_id, "msg-lost-ack-1");
    assert_eq!(bob_hist.messages[0].frame, b"committed before lost ack");
    assert_eq!(bob_hist.messages[1].message_id, "msg-later-2");
    assert_eq!(bob_hist.messages[1].frame, b"unrelated later message");
}

#[tokio::test]
async fn flush_queue_cleans_up_owned_staging_on_cancellation_after_commit() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicecancelafter00000000";
    let bob = "did:plc:bobcancelafter0000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0005";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let committed = Arc::new(tokio::sync::Notify::new());
    let fault = Arc::new(Mutex::new(SpaceWriteFault::HangAfterCommit(
        committed.clone(),
    )));
    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        50,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        51,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let queue = MemoryQueueStore::default();
    let row = PendingArchive::new(
        alice,
        conv_id,
        "msg-cancel-1",
        1_700_000_601_000,
        b"committed before cancellation",
    )
    .with_mls_snapshot("aa55", 1, vec![alice.to_owned(), bob.to_owned()]);
    assert!(enqueue(&queue, &row).expect("enqueue"));

    // Cancel (drop) `flush_queue` immediately after the Space commits the batch.
    {
        let flush_fut = flush_queue(&mut alice_s1, &alice_d1, &queue);
        tokio::pin!(flush_fut);
        tokio::select! {
            biased;
            _ = &mut flush_fut => panic!("flush_queue should hang after commit until cancelled"),
            _ = committed.notified() => {}
        }
    }

    // Drop guard must have cleaned up temporary staging while durable in-flight row remains.
    assert_eq!(
        alice_s1.pending_count(conv_id),
        0,
        "cancellation after commit must clean up owned temporary staging"
    );
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 1);
    let queued = queue.list(alice).unwrap();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].inflight);

    // Retry reconciles the committed row via `has_archived` without re-writing it.
    *fault.lock().unwrap() = SpaceWriteFault::None;
    let retry = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("retry flush_queue");
    assert_eq!(retry.archived, 1);
    assert_eq!(retry.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 1);

    // A later unrelated `archive_many` delivers only its own item.
    alice_s1
        .archive_many(&[(
            conv_id.to_owned(),
            vec![alice.to_owned(), bob.to_owned()],
            vec![(
                "msg-cancel-later-2".to_owned(),
                1_700_000_602_000,
                b"after cancellation recovery".to_vec(),
            )],
        )])
        .await
        .expect("later archive_many");
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 2);

    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 2);
    assert_eq!(bob_hist.messages[0].message_id, "msg-cancel-1");
    assert_eq!(bob_hist.messages[1].message_id, "msg-cancel-later-2");
}

#[tokio::test]
async fn flush_queue_reconciles_mixed_confirmed_and_unconfirmed_rows() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicemixedrows0000000000";
    let bob = "did:plc:bobmixedrows000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0006";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let fault = Arc::new(Mutex::new(SpaceWriteFault::LostAckAfterCommit));
    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        52,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        53,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let queue = MemoryQueueStore::default();
    let confirmed_row = PendingArchive::new(
        alice,
        conv_id,
        "msg-mixed-confirmed",
        1_700_000_701_000,
        b"already committed on space",
    )
    .with_mls_snapshot("aa66", 1, vec![alice.to_owned(), bob.to_owned()]);
    assert!(enqueue(&queue, &confirmed_row).expect("enqueue confirmed"));

    // First flush commits `msg-mixed-confirmed` on the Space, then loses the ack.
    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue");
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 1);

    // Enqueue a second, unconfirmed row for the same conversation (and mark it inflight too,
    // simulating a mixed in-flight batch where only the first item committed).
    let mut unconfirmed_row = PendingArchive::new(
        alice,
        conv_id,
        "msg-mixed-unconfirmed",
        1_700_000_702_000,
        b"needs fresh write on retry",
    )
    .with_mls_snapshot("aa66", 1, vec![alice.to_owned(), bob.to_owned()]);
    unconfirmed_row.inflight = true;
    assert!(enqueue(&queue, &unconfirmed_row).expect("enqueue unconfirmed"));

    // Retry: `msg-mixed-confirmed` is reconciled via `has_archived == true`, while
    // `msg-mixed-unconfirmed` is freshly staged and written.
    *fault.lock().unwrap() = SpaceWriteFault::None;
    let retry = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("retry flush_queue");
    assert_eq!(retry.archived, 2);
    assert_eq!(retry.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(
        delivered_batch_items.load(Ordering::SeqCst),
        2,
        "confirmed row must not be re-written; unconfirmed row must be written once"
    );

    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 2);
    assert_eq!(bob_hist.messages[0].message_id, "msg-mixed-confirmed");
    assert_eq!(bob_hist.messages[1].message_id, "msg-mixed-unconfirmed");
}

#[tokio::test]
async fn flush_queue_preserves_unrelated_staged_sender_and_owner_work_and_resumes_after_writer_finishes(
) {
    let alice = "did:plc:alicebusydefer0000000000";
    let bob = "did:plc:bobbusydefer000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_busy = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0007";
    let conv_other = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0008";
    let roster = vec![alice.to_owned(), bob.to_owned()];

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([
            (conv_busy.to_owned(), (ds_did.to_owned(), roster.clone())),
            (conv_other.to_owned(), (ds_did.to_owned(), roster.clone())),
        ]),
        ..Default::default()
    }));

    let alice_d1 = build_deps(
        alice,
        "dev-a1",
        54,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        55,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");
    let queue = MemoryQueueStore::default();

    // --- Phase 1: unrelated staged SENDER work on `conv_busy` ---
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_busy,
            "msg-queued-busy-1",
            1_700_000_801_000,
            b"queued while sender busy",
        )
        .with_mls_snapshot("aa77", 1, roster.clone()),
    )
    .expect("enqueue busy 1"));
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_other,
            "msg-queued-other-1",
            1_700_000_802_000,
            b"drains while conv_busy is deferred",
        )
        .with_mls_snapshot("aa88", 1, roster.clone()),
    )
    .expect("enqueue other 1"));

    alice_s1
        .stage_sender_for_test(
            conv_busy,
            &roster,
            "msg-staged-sender-1",
            1_700_000_800_000,
            b"unrelated staged sender work",
        )
        .await
        .expect("stage sender");
    assert_eq!(alice_s1.pending_count(conv_busy), 1);

    // `conv_busy` is deferred (preserving its unrelated staged sender item); `conv_other` drains.
    let report1 = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("flush_queue with busy sender");
    assert_eq!(report1.archived, 1);
    assert_eq!(report1.failed_conversations, 0);
    assert_eq!(
        alice_s1.pending_count(conv_busy),
        1,
        "unrelated staged sender work must be preserved"
    );
    let remaining1 = queue.list(alice).unwrap();
    assert_eq!(remaining1.len(), 1);
    assert_eq!(remaining1[0].message_id, "msg-queued-busy-1");
    assert!(!remaining1[0].inflight);
    assert_eq!(remaining1[0].failures, 0);

    // Original sender writer finishes its staged work.
    alice_s1
        .flush_staged_for_test(conv_busy)
        .await
        .expect("original sender writer finishes");
    assert_eq!(alice_s1.pending_count(conv_busy), 0);

    // Deferred conversation resumes and drains.
    let resume1 = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("resume flush_queue after sender finishes");
    assert_eq!(resume1.archived, 1);
    assert_eq!(resume1.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(alice_s1.pending_count(conv_busy), 0);

    let bob_other = bob_s1
        .load_history(conv_other, TimeRange::ALL)
        .await
        .expect("bob load conv_other");
    assert_eq!(bob_other.messages.len(), 1);
    assert_eq!(bob_other.messages[0].message_id, "msg-queued-other-1");

    let bob_busy = bob_s1
        .load_history(conv_busy, TimeRange::ALL)
        .await
        .expect("bob load conv_busy");
    assert_eq!(bob_busy.messages.len(), 2);
    assert_eq!(bob_busy.messages[0].message_id, "msg-staged-sender-1");
    assert_eq!(bob_busy.messages[1].message_id, "msg-queued-busy-1");

    // --- Phase 2: unrelated staged OWNER work on `conv_busy` ---
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_busy,
            "msg-queued-busy-2",
            1_700_000_811_000,
            b"queued while owner busy",
        )
        .with_mls_snapshot("aa77", 1, roster.clone()),
    )
    .expect("enqueue busy 2"));
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_other,
            "msg-queued-other-2",
            1_700_000_812_000,
            b"drains while owner work staged",
        )
        .with_mls_snapshot("aa88", 1, roster.clone()),
    )
    .expect("enqueue other 2"));

    alice_s1
        .stage_owner_for_test(
            conv_busy,
            "msg-staged-owner-1",
            1_700_000_810_000,
            alice,
            b"unrelated staged owner work",
        )
        .await
        .expect("stage owner");
    assert_eq!(alice_s1.pending_count(conv_busy), 1);

    // `conv_busy` is deferred (preserving its unrelated staged owner item); `conv_other` drains.
    let report2 = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("flush_queue with busy owner");
    assert_eq!(report2.archived, 1);
    assert_eq!(report2.failed_conversations, 0);
    assert_eq!(
        alice_s1.pending_count(conv_busy),
        1,
        "unrelated staged owner work must be preserved"
    );
    let remaining2 = queue.list(alice).unwrap();
    assert_eq!(remaining2.len(), 1);
    assert_eq!(remaining2[0].message_id, "msg-queued-busy-2");
    assert!(!remaining2[0].inflight);
    assert_eq!(remaining2[0].failures, 0);

    // Original owner writer finishes its staged work.
    alice_s1
        .flush_staged_for_test(conv_busy)
        .await
        .expect("original owner writer finishes");
    assert_eq!(alice_s1.pending_count(conv_busy), 0);

    // Deferred conversation resumes and drains.
    let resume2 = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("resume flush_queue after owner finishes");
    assert_eq!(resume2.archived, 1);
    assert_eq!(resume2.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(alice_s1.pending_count(conv_busy), 0);

    let bob_busy = bob_s1
        .load_history(conv_busy, TimeRange::ALL)
        .await
        .expect("bob load conv_busy after phase 2");
    let sender_ids: Vec<&str> = bob_busy
        .messages
        .iter()
        .map(|m| m.message_id.as_str())
        .collect();
    assert_eq!(
        sender_ids,
        vec![
            "msg-staged-sender-1",
            "msg-queued-busy-1",
            "msg-queued-busy-2",
        ]
    );

    let alice_owner = alice_s1
        .load_owner_thread_for_reconcile(conv_busy)
        .await
        .expect("alice load owner thread for conv_busy")
        .expect("owner history for conv_busy");
    let owner_ids: Vec<&str> = alice_owner
        .messages
        .iter()
        .map(|m| m.message_id.as_str())
        .collect();
    assert_eq!(owner_ids, vec!["msg-staged-owner-1"]);
    assert_eq!(
        alice_owner.messages[0].frame,
        b"unrelated staged owner work"
    );
}

#[cfg(not(target_arch = "wasm32"))]
struct SqliteStateVault {
    db: Arc<crate::storage::MlsAccountDb>,
    namespace: &'static str,
}

#[cfg(not(target_arch = "wasm32"))]
impl super::StateVault for SqliteStateVault {
    fn load(&self, did: &str) -> Result<Option<Vec<u8>>, crate::MLSError> {
        self.db
            .read_tx(|tx| tx.get_labyrinth_state(&format!("{}:{did}", self.namespace)))
    }

    fn compare_exchange(
        &self,
        did: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, crate::MLSError> {
        self.db.write_tx(|tx| {
            let key = format!("{}:{did}", self.namespace);
            let current = tx.get_labyrinth_state(&key)?;
            if current.as_deref() != expected {
                return Ok(false);
            }
            tx.put_labyrinth_state(&key, next, 0)?;
            Ok(true)
        })
    }

    fn delete(&self, did: &str) -> Result<(), crate::MLSError> {
        self.db.write_tx(|tx| {
            tx.conn()
                .execute(
                    "DELETE FROM labyrinth_state WHERE state_key = ?1",
                    [format!("{}:{did}", self.namespace)],
                )
                .map_err(|e| crate::MLSError::Internal(format!("delete state: {e}")))?;
            Ok(())
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct SqliteArchiveQueue {
    db: Arc<crate::storage::MlsAccountDb>,
}

#[cfg(not(target_arch = "wasm32"))]
impl SqliteArchiveQueue {
    fn row_key(did: &str, message_id: &str) -> String {
        format!("{}:{did}|{message_id}", super::queue::QUEUE_NAMESPACE)
    }

    fn status_key(did: &str) -> String {
        format!("{}:{did}", super::status::STATUS_NAMESPACE)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl ArchiveQueueStore for SqliteArchiveQueue {
    fn put(&self, row: &PendingArchive) -> crate::orchestrator::error::Result<()> {
        let key = Self::row_key(&row.did, &row.message_id);
        let bytes = serde_json::to_vec(row)
            .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string()))?;
        self.db
            .write_tx(|tx| tx.put_labyrinth_state(&key, &bytes, 0))
            .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string()))
    }

    fn list(&self, did: &str) -> crate::orchestrator::error::Result<Vec<PendingArchive>> {
        let prefix = format!("{}:{did}|%", super::queue::QUEUE_NAMESPACE);
        let raw_rows = self
            .db
            .read_tx(|tx| {
                let mut stmt = tx
                    .conn()
                    .prepare("SELECT value_bytes FROM labyrinth_state WHERE state_key LIKE ?1")
                    .map_err(|e| crate::MLSError::Internal(e.to_string()))?;
                let vals = stmt
                    .query_map([&prefix], |r| r.get::<_, Vec<u8>>(0))
                    .map_err(|e| crate::MLSError::Internal(e.to_string()))?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| crate::MLSError::Internal(e.to_string()))?;
                Ok(vals)
            })
            .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string()))?;
        let mut rows: Vec<PendingArchive> = raw_rows
            .into_iter()
            .filter_map(|v| serde_json::from_slice::<PendingArchive>(&v).ok())
            .filter(|r| r.did == did)
            .collect();
        rows.sort_by_key(|r| r.timestamp_ms);
        Ok(rows)
    }

    fn remove(&self, did: &str, message_id: &str) -> crate::orchestrator::error::Result<()> {
        let key = Self::row_key(did, message_id);
        self.db
            .write_tx(|tx| {
                tx.conn()
                    .execute("DELETE FROM labyrinth_state WHERE state_key = ?1", [&key])
                    .map_err(|e| crate::MLSError::Internal(e.to_string()))?;
                Ok(())
            })
            .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string()))
    }

    fn load_status(&self, did: &str) -> crate::orchestrator::error::Result<ArchiveStatus> {
        let key = Self::status_key(did);
        match self
            .db
            .read_tx(|tx| tx.get_labyrinth_state(&key))
            .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string()))?
        {
            Some(v) => serde_json::from_slice(&v)
                .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string())),
            None => Ok(ArchiveStatus::default()),
        }
    }

    fn save_status(
        &self,
        did: &str,
        status: &ArchiveStatus,
    ) -> crate::orchestrator::error::Result<()> {
        let key = Self::status_key(did);
        let bytes = serde_json::to_vec(status)
            .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string()))?;
        self.db
            .write_tx(|tx| tx.put_labyrinth_state(&key, &bytes, 0))
            .map_err(|e| crate::orchestrator::error::OrchestratorError::Storage(e.to_string()))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn flush_queue_real_sqlite_account_db_reconciles_lost_ack_and_mixed_rows_across_reopen() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::storage::{MlsAccountDb, OpenMode};

    let alice = "did:plc:alicerealsql000000000000";
    let bob = "did:plc:bobrealsql00000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0009";
    let roster = vec![alice.to_owned(), bob.to_owned()];

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("alice_labyrinth.db");
    let db_key = [0x42u8; 32];
    let db =
        Arc::new(MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("open_native"));
    let queue = SqliteArchiveQueue { db: db.clone() };

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(conv_id.to_owned(), (ds_did.to_owned(), roster.clone()))]),
        ..Default::default()
    }));

    let fault = Arc::new(Mutex::new(SpaceWriteFault::LostAckAfterCommit));
    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        56,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.vault = Arc::new(SqliteStateVault {
        db: db.clone(),
        namespace: super::STATE_NAMESPACE,
    });
    alice_d1.placements = Arc::new(SqliteStateVault {
        db: db.clone(),
        namespace: super::PLACEMENT_NAMESPACE,
    });
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        57,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_id,
            "msg-sql-1",
            1_700_000_901_000,
            b"persisted in sqlcipher before lost ack",
        )
        .with_mls_snapshot("aa99", 1, roster.clone()),
    )
    .expect("enqueue sql 1"));

    // Flush hits lost acknowledgement after Space commit; durable `inflight = true` row persists on disk.
    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue on SQLite");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 1);

    let persisted = queue.list(alice).expect("SQLite list");
    assert_eq!(persisted.len(), 1);
    assert!(persisted[0].inflight);
    assert_eq!(persisted[0].failures, 0);

    // Enqueue a second unconfirmed message, close DB/session, and reopen from disk.
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_id,
            "msg-sql-2",
            1_700_000_902_000,
            b"persisted in sqlcipher for retry after reopen",
        )
        .with_mls_snapshot("aa99", 1, roster.clone()),
    )
    .expect("enqueue sql 2"));
    drop(alice_s1);
    drop(queue);
    drop(alice_d1);
    drop(db);

    let reopened_db = Arc::new(
        MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("reopen_native"),
    );
    let reopened_queue = SqliteArchiveQueue {
        db: reopened_db.clone(),
    };
    let mut alice_d_reopened = build_deps(
        alice,
        "dev-a1",
        56,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d_reopened.vault = Arc::new(SqliteStateVault {
        db: reopened_db.clone(),
        namespace: super::STATE_NAMESPACE,
    });
    alice_d_reopened.placements = Arc::new(SqliteStateVault {
        db: reopened_db.clone(),
        namespace: super::PLACEMENT_NAMESPACE,
    });
    alice_d_reopened.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));

    *fault.lock().unwrap() = SpaceWriteFault::None;
    let mut alice_reopened = alice_d_reopened
        .clone()
        .open()
        .await
        .expect("reopen from SQLite StateVault")
        .expect("persisted session exists");
    let retry = flush_queue(&mut alice_reopened, &alice_d_reopened, &reopened_queue)
        .await
        .expect("retry flush_queue on reopened session");
    assert_eq!(retry.archived, 2);
    assert_eq!(retry.failed_conversations, 0);
    assert!(reopened_queue
        .list(alice)
        .expect("list after retry")
        .is_empty());
    assert_eq!(alice_reopened.pending_count(conv_id), 0);
    assert_eq!(
        delivered_batch_items.load(Ordering::SeqCst),
        2,
        "confirmed SQLite row must not be re-written; unconfirmed row must be written once"
    );

    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 2);
    assert_eq!(bob_hist.messages[0].message_id, "msg-sql-1");
    assert_eq!(bob_hist.messages[1].message_id, "msg-sql-2");
}

#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
struct SharedTestKeychain(Arc<Mutex<HashMap<String, Vec<u8>>>>);

#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
#[async_trait::async_trait]
impl crate::KeychainAccess for SharedTestKeychain {
    async fn read(&self, key: String) -> Result<Option<Vec<u8>>, crate::MLSError> {
        Ok(self.0.lock().unwrap().get(&key).cloned())
    }
    async fn write(&self, key: String, value: Vec<u8>) -> Result<(), crate::MLSError> {
        self.0.lock().unwrap().insert(key, value);
        Ok(())
    }
    async fn delete(&self, key: String) -> Result<(), crate::MLSError> {
        self.0.lock().unwrap().remove(&key);
        Ok(())
    }
}

#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
#[tokio::test]
async fn flush_queue_real_mls_archive_queue_reconciles_lost_ack_and_mixed_rows_across_reopen() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicerealsql000000000000";
    let bob = "did:plc:bobrealsql00000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0010";
    let roster = vec![alice.to_owned(), bob.to_owned()];

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("alice.db").to_str().unwrap().to_owned();
    let keychain_store = Arc::new(Mutex::new(HashMap::new()));
    let ctx = crate::MLSContext::new(
        db_path.clone(),
        "test-labyrinth-persistence-key-0123456789".to_owned(),
        Box::new(SharedTestKeychain(keychain_store.clone())),
    )
    .expect("MLSContext::new");
    let queue = super::MlsArchiveQueue(ctx.clone());

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(conv_id.to_owned(), (ds_did.to_owned(), roster.clone()))]),
        ..Default::default()
    }));

    let fault = Arc::new(Mutex::new(SpaceWriteFault::LostAckAfterCommit));
    let delivered_batch_items = Arc::new(AtomicUsize::new(0));
    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        58,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.vault = Arc::new(super::MlsStateVault(ctx.clone()));
    alice_d1.placements = Arc::new(super::MlsPlacementVault(ctx.clone()));
    alice_d1.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        59,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_id,
            "msg-mlsq-1",
            1_700_000_911_000,
            b"persisted in MlsArchiveQueue before lost ack",
        )
        .with_mls_snapshot("aaaa", 1, roster.clone()),
    )
    .expect("enqueue mlsq 1"));

    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue on MlsArchiveQueue");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 1);

    let persisted = queue.list(alice).expect("MlsArchiveQueue::list");
    assert_eq!(persisted.len(), 1);
    assert!(persisted[0].inflight);
    assert_eq!(persisted[0].failures, 0);

    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_id,
            "msg-mlsq-2",
            1_700_000_912_000,
            b"persisted in MlsArchiveQueue for retry after reopen",
        )
        .with_mls_snapshot("aaaa", 1, roster.clone()),
    )
    .expect("enqueue mlsq 2"));
    // Drop session, queue, deps, and MLSContext completely, then reopen from disk.
    drop(alice_s1);
    drop(queue);
    drop(alice_d1);
    drop(ctx);

    let reopened_ctx = crate::MLSContext::new(
        db_path,
        "test-labyrinth-persistence-key-0123456789".to_owned(),
        Box::new(SharedTestKeychain(keychain_store)),
    )
    .expect("reopen MLSContext::new");
    let reopened_queue = super::MlsArchiveQueue(reopened_ctx.clone());
    let mut alice_d_reopened = build_deps(
        alice,
        "dev-a1",
        58,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d_reopened.vault = Arc::new(super::MlsStateVault(reopened_ctx.clone()));
    alice_d_reopened.placements = Arc::new(super::MlsPlacementVault(reopened_ctx.clone()));
    alice_d_reopened.space = Some(Arc::new(CountingFlakySpaceRpc::new(
        Arc::new(space_host.client(alice)),
        fault.clone(),
        delivered_batch_items.clone(),
    )));

    *fault.lock().unwrap() = SpaceWriteFault::None;
    let mut alice_reopened = alice_d_reopened
        .clone()
        .open()
        .await
        .expect("reopen from MlsStateVault")
        .expect("persisted session exists");
    let retry = flush_queue(&mut alice_reopened, &alice_d_reopened, &reopened_queue)
        .await
        .expect("retry flush_queue on reopened session");
    assert_eq!(retry.archived, 2);
    assert_eq!(retry.failed_conversations, 0);
    assert!(reopened_queue
        .list(alice)
        .expect("list after retry")
        .is_empty());
    assert_eq!(alice_reopened.pending_count(conv_id), 0);
    assert_eq!(delivered_batch_items.load(Ordering::SeqCst), 2);

    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 2);
    assert_eq!(bob_hist.messages[0].message_id, "msg-mlsq-1");
    assert_eq!(bob_hist.messages[1].message_id, "msg-mlsq-2");
}

#[derive(Clone, Default)]
struct OwnerFallbackFaultConfig {
    /// Return `SpaceNotFound` for conversation Space queries/writes.
    missing_conversation_space: bool,
    /// Allow conversation Space reads while returning `Forbidden` on conversation Space writes
    /// (exercises readable-Space + mid-write owner fallback).
    forbid_conversation_space_writes: bool,
    /// Commit `BATCH` (sender) writes to the conversation Space, then return transient 503 (lost ack).
    lost_ack_after_sender_commit: bool,
    /// Commit `OWNER_BATCH` writes to the mailbox, then return transient 503 (lost ack).
    lost_ack_after_owner_commit: bool,
    /// Fail `OWNER_BATCH` reads (`listRecords`) with transient 503.
    fail_owner_reads_503: bool,
    /// Fail `OWNER_BATCH` reads (`listRecords`) with `403 Forbidden`.
    forbid_owner_reads: bool,
}

struct OwnerFallbackTestSpaceRpc {
    inner: Arc<dyn labyrinth::store::space::SpaceRpc>,
    config: Arc<Mutex<OwnerFallbackFaultConfig>>,
    delivered_sender_items: Arc<std::sync::atomic::AtomicUsize>,
    delivered_sender_appends: Arc<std::sync::atomic::AtomicUsize>,
    delivered_owner_items: Arc<std::sync::atomic::AtomicUsize>,
    delivered_owner_appends: Arc<std::sync::atomic::AtomicUsize>,
}

impl OwnerFallbackTestSpaceRpc {
    fn new(
        inner: Arc<dyn labyrinth::store::space::SpaceRpc>,
        config: Arc<Mutex<OwnerFallbackFaultConfig>>,
        delivered_sender_items: Arc<std::sync::atomic::AtomicUsize>,
        delivered_owner_items: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            inner,
            config,
            delivered_sender_items,
            delivered_sender_appends: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            delivered_owner_items,
            delivered_owner_appends: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn with_sender_appends(
        mut self,
        delivered_sender_appends: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        self.delivered_sender_appends = delivered_sender_appends;
        self
    }

    fn with_owner_appends(
        mut self,
        delivered_owner_appends: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        self.delivered_owner_appends = delivered_owner_appends;
        self
    }

    fn is_conversation_space(space_uri: Option<&str>) -> bool {
        space_uri.is_some_and(|s| !s.contains(labyrinth::store::space::MAILBOX_SKEY))
    }
}

#[async_trait::async_trait]
impl labyrinth::store::space::SpaceRpc for OwnerFallbackTestSpaceRpc {
    async fn query(
        &self,
        nsid: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        let cfg = self.config.lock().unwrap().clone();
        let space = params
            .iter()
            .find(|(k, _)| *k == "space")
            .map(|(_, v)| v.as_str());
        let collection = params
            .iter()
            .find(|(k, _)| *k == "collection")
            .map(|(_, v)| v.as_str());
        if cfg.missing_conversation_space && Self::is_conversation_space(space) {
            return Err(labyrinth::store::space::SpaceError::named(
                400,
                "SpaceNotFound",
                "conversation Space is missing",
            ));
        }
        if cfg.forbid_owner_reads && collection == Some(labyrinth::records::nsid::OWNER_BATCH) {
            return Err(labyrinth::store::space::SpaceError::named(
                403,
                "Forbidden",
                "injected owner mailbox read forbidden",
            ));
        }
        if cfg.fail_owner_reads_503 && collection == Some(labyrinth::records::nsid::OWNER_BATCH) {
            return Err(labyrinth::store::space::SpaceError::named(
                503,
                "ServiceUnavailable",
                "injected owner mailbox read outage",
            ));
        }
        self.inner.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> Result<(Vec<(String, String)>, Vec<u8>), labyrinth::store::space::SpaceError> {
        let cfg = self.config.lock().unwrap().clone();
        let space = params
            .iter()
            .find(|(k, _)| *k == "space")
            .map(|(_, v)| v.as_str());
        let collection = params
            .iter()
            .find(|(k, _)| *k == "collection")
            .map(|(_, v)| v.as_str());
        if cfg.missing_conversation_space && Self::is_conversation_space(space) {
            return Err(labyrinth::store::space::SpaceError::named(
                400,
                "SpaceNotFound",
                "conversation Space is missing",
            ));
        }
        if cfg.forbid_owner_reads && collection == Some(labyrinth::records::nsid::OWNER_BATCH) {
            return Err(labyrinth::store::space::SpaceError::named(
                403,
                "Forbidden",
                "injected owner mailbox read forbidden",
            ));
        }
        if cfg.fail_owner_reads_503 && collection == Some(labyrinth::records::nsid::OWNER_BATCH) {
            return Err(labyrinth::store::space::SpaceError::named(
                503,
                "ServiceUnavailable",
                "injected owner mailbox read outage",
            ));
        }
        self.inner.query_with_headers(nsid, params, headers).await
    }

    async fn host_kem_did_key(
        &self,
        space: &str,
    ) -> Result<Option<String>, labyrinth::store::space::SpaceError> {
        self.inner.host_kem_did_key(space).await
    }

    fn authenticates_responses(&self) -> bool {
        self.inner.authenticates_responses()
    }

    async fn procedure(
        &self,
        nsid: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        use std::sync::atomic::Ordering;

        let cfg = self.config.lock().unwrap().clone();
        let parsed = serde_json::from_slice::<serde_json::Value>(payload).ok();
        let space = parsed.as_ref().and_then(|v| v["space"].as_str());
        if cfg.missing_conversation_space && Self::is_conversation_space(space) {
            return Err(labyrinth::store::space::SpaceError::named(
                400,
                "SpaceNotFound",
                "conversation Space is missing",
            ));
        }
        if cfg.forbid_conversation_space_writes && Self::is_conversation_space(space) {
            return Err(labyrinth::store::space::SpaceError::named(
                403,
                "Forbidden",
                "conversation Space write forbidden (mid-write fallback)",
            ));
        }
        let mut sender_items = 0usize;
        let mut owner_items = 0usize;
        if nsid.ends_with("applyWrites") {
            if let Some(writes) = parsed.as_ref().and_then(|v| v["writes"].as_array()) {
                for w in writes {
                    let count = w["value"]["items"].as_array().map_or(0, Vec::len);
                    match w["collection"].as_str() {
                        Some(c) if c == labyrinth::records::nsid::BATCH => sender_items += count,
                        Some(c) if c == labyrinth::records::nsid::OWNER_BATCH => {
                            owner_items += count;
                        }
                        _ => {}
                    }
                }
            }
        }
        let out = self.inner.procedure(nsid, payload).await?;
        if sender_items > 0 {
            self.delivered_sender_appends.fetch_add(1, Ordering::SeqCst);
            self.delivered_sender_items
                .fetch_add(sender_items, Ordering::SeqCst);
            if cfg.lost_ack_after_sender_commit {
                return Err(labyrinth::store::space::SpaceError::named(
                    503,
                    "ServiceUnavailable",
                    "injected lost acknowledgement after sender commit",
                ));
            }
        }
        if owner_items > 0 {
            self.delivered_owner_appends.fetch_add(1, Ordering::SeqCst);
            self.delivered_owner_items
                .fetch_add(owner_items, Ordering::SeqCst);
            if cfg.lost_ack_after_owner_commit {
                return Err(labyrinth::store::space::SpaceError::named(
                    503,
                    "ServiceUnavailable",
                    "injected lost acknowledgement after owner fallback commit",
                ));
            }
        }
        Ok(out)
    }
}

#[tokio::test]
async fn flush_queue_owner_fallback_reconciles_lost_ack_when_space_is_missing() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:aliceownerlostack0000000";
    let bob = "did:plc:bobownerlostack000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0101";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig {
        missing_conversation_space: true,
        lost_ack_after_owner_commit: true,
        ..Default::default()
    }));
    let delivered_sender = Arc::new(AtomicUsize::new(0));
    let delivered_owner = Arc::new(AtomicUsize::new(0));
    let delivered_owner_appends = Arc::new(AtomicUsize::new(0));

    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        60,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(
        OwnerFallbackTestSpaceRpc::new(
            Arc::new(space_host.client(alice)),
            cfg.clone(),
            delivered_sender.clone(),
            delivered_owner.clone(),
        )
        .with_owner_appends(delivered_owner_appends.clone()),
    ));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        61,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let _bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let queue = MemoryQueueStore::default();
    let row = PendingArchive::new(
        alice,
        conv_id,
        "msg-owner-lost-ack-1",
        1_700_001_001_000,
        b"owner fallback committed before lost ack",
    )
    .with_mls_snapshot("bb11", 1, vec![alice.to_owned(), bob.to_owned()]);
    assert!(enqueue(&queue, &row).expect("enqueue"));

    // Attempt 1: conversation Space is missing (`SpaceNotFound`), so flush falls back
    // to owner archival; the personal mailbox commits the owner batch, then returns 503.
    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(delivered_sender.load(Ordering::SeqCst), 0);
    assert_eq!(delivered_owner.load(Ordering::SeqCst), 1);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 1);
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    let queued = queue.list(alice).unwrap();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].inflight);
    assert_eq!(queued[0].failures, 0);

    // Attempt 2: conversation Space is still missing (so regular `has_archived` misses
    // the owner copy), but owner-fallback reconciliation finds the committed owner copy
    // and removes the row without repeating the owner write.
    cfg.lock().unwrap().lost_ack_after_owner_commit = false;
    let retry = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("retry flush_queue");
    assert_eq!(retry.archived, 1);
    assert_eq!(retry.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(alice_s1.pending_count(conv_id), 0);
    assert_eq!(
        delivered_owner.load(Ordering::SeqCst),
        1,
        "confirmed owner-fallback item must not be written a second time"
    );
    assert_eq!(
        delivered_owner_appends.load(Ordering::SeqCst),
        1,
        "confirmed owner-fallback item must not trigger a second mailbox append"
    );

    let owner_page = alice_s1
        .load_owner_history_page(conv_id)
        .await
        .expect("load_owner_history_page");
    assert_eq!(owner_page.messages.len(), 1);
    assert_eq!(owner_page.messages[0].message_id, "msg-owner-lost-ack-1");
    assert_eq!(
        owner_page.messages[0].frame,
        b"owner fallback committed before lost ack"
    );
}

#[tokio::test]
async fn flush_queue_owner_fallback_match_checks_sender_payload_and_deletion_rules() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:aliceownermatch00000000";
    let bob = "did:plc:bobownermatch0000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0102";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    // Alice is not in the DS roster, so flush routes directly to owner fallback.
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig {
        missing_conversation_space: true,
        ..Default::default()
    }));
    let delivered_sender = Arc::new(AtomicUsize::new(0));
    let delivered_owner = Arc::new(AtomicUsize::new(0));
    let delivered_owner_appends = Arc::new(AtomicUsize::new(0));

    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        62,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(
        OwnerFallbackTestSpaceRpc::new(
            Arc::new(space_host.client(alice)),
            cfg.clone(),
            delivered_sender.clone(),
            delivered_owner.clone(),
        )
        .with_owner_appends(delivered_owner_appends.clone()),
    ));

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");

    // Seed owner-archive entries in Alice's mailbox:
    // 1) wrong sender (`bob`), same payload/ts -> AMBIGUOUS (preserve & report, do not append)
    // 2) right sender (`alice`), different payload -> AMBIGUOUS (preserve & report, do not append)
    // 3) right sender (`alice`), different timestamp -> AMBIGUOUS (preserve & report, do not append)
    // 4) conflicted message_id (Alice's exact copy + a differing copy => `m.conflict == true`)
    //    -> AMBIGUOUS (preserve & report, do not append)
    // 5) right sender (`alice`), same payload, then deleted-for-me -> CONFIRMED under deletion rules
    // 6) right sender (`alice`), exact id/sender/ts/payload -> CONFIRMED
    alice_s1
        .archive_owner_fallback(
            conv_id,
            &[
                (
                    "msg-wrong-sender".to_owned(),
                    1_700_001_101_000,
                    bob.to_owned(),
                    b"same payload".to_vec(),
                ),
                (
                    "msg-wrong-payload".to_owned(),
                    1_700_001_102_000,
                    alice.to_owned(),
                    b"stale different payload".to_vec(),
                ),
                (
                    "msg-wrong-timestamp".to_owned(),
                    1_700_001_103_000,
                    alice.to_owned(),
                    b"same payload wrong ts".to_vec(),
                ),
                (
                    "msg-conflicted".to_owned(),
                    1_700_001_104_000,
                    alice.to_owned(),
                    b"conflicted payload".to_vec(),
                ),
                (
                    "msg-deleted-for-me".to_owned(),
                    1_700_001_105_000,
                    alice.to_owned(),
                    b"deleted payload".to_vec(),
                ),
                (
                    "msg-exact-match".to_owned(),
                    1_700_001_106_000,
                    alice.to_owned(),
                    b"exact payload".to_vec(),
                ),
            ],
        )
        .await
        .expect("seed owner fallback outer")
        .expect("seed owner fallback inner");
    // Write a conflicting copy for `msg-conflicted` so `load_owner_thread` flags `m.conflict == true`.
    alice_s1
        .archive_owner_fallback(
            conv_id,
            &[(
                "msg-conflicted".to_owned(),
                1_700_001_104_000,
                bob.to_owned(),
                b"other conflicting payload".to_vec(),
            )],
        )
        .await
        .expect("seed conflicting owner fallback outer")
        .expect("seed conflicting owner fallback inner");
    alice_s1
        .delete_native_message_for_me(
            conv_id,
            "msg-deleted-for-me",
            1_700_001_105_000,
            Some(alice),
        )
        .await
        .expect("delete_for_me outer")
        .expect("delete_for_me inner");

    let roster = vec![alice.to_owned(), bob.to_owned()];

    // Each ambiguous case must be preserved in the queue and reported as a conversation
    // failure WITHOUT blindly appending another copy to the owner mailbox.
    for (id, ts, payload, expected_err_substr) in [
        (
            "msg-wrong-sender",
            1_700_001_101_000,
            b"same payload".as_slice(),
            "sender mismatch",
        ),
        (
            "msg-wrong-payload",
            1_700_001_102_000,
            b"expected payload".as_slice(),
            "payload mismatch",
        ),
        (
            "msg-wrong-timestamp",
            1_700_001_103_999,
            b"same payload wrong ts".as_slice(),
            "timestamp mismatch",
        ),
        (
            "msg-conflicted",
            1_700_001_104_000,
            b"conflicted payload".as_slice(),
            "conflicting copies",
        ),
    ] {
        let appends_before = delivered_owner_appends.load(Ordering::SeqCst);
        let items_before = delivered_owner.load(Ordering::SeqCst);
        let queue = MemoryQueueStore::default();
        let mut row = PendingArchive::new(alice, conv_id, id, ts, payload).with_mls_snapshot(
            "bb22",
            1,
            roster.clone(),
        );
        row.inflight = true;
        queue.put(&row).expect("put inflight row");

        let report = flush_queue(&mut alice_s1, &alice_d1, &queue)
            .await
            .expect("flush_queue");
        assert_eq!(
            report.archived, 0,
            "ambiguous row {id} must not be archived"
        );
        assert_eq!(
            report.failed_conversations, 1,
            "ambiguous row {id} must report a conversation failure"
        );
        assert_eq!(
            delivered_owner_appends.load(Ordering::SeqCst) - appends_before,
            0,
            "ambiguous row {id} must not blindly append again"
        );
        assert_eq!(
            delivered_owner.load(Ordering::SeqCst) - items_before,
            0,
            "ambiguous row {id} must not write any owner item"
        );
        let retained = queue.list(alice).unwrap();
        assert_eq!(retained.len(), 1, "ambiguous row {id} must be preserved");
        assert_eq!(retained[0].message_id, id);
        assert!(retained[0].inflight);
        assert_eq!(retained[0].failures, 1);
        assert!(
            retained[0]
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains(expected_err_substr)),
            "expected error containing {expected_err_substr:?}, got {:?}",
            retained[0].last_error
        );
    }

    // Confirmed exact match + deleted-for-me tombstone reconcile without appending;
    // a genuinely absent previously-inflight row appends exactly once.
    let appends_before = delivered_owner_appends.load(Ordering::SeqCst);
    let items_before = delivered_owner.load(Ordering::SeqCst);
    let queue = MemoryQueueStore::default();
    for (id, ts, payload) in [
        (
            "msg-deleted-for-me",
            1_700_001_105_000,
            b"deleted payload".as_slice(),
        ),
        (
            "msg-exact-match",
            1_700_001_106_000,
            b"exact payload".as_slice(),
        ),
        (
            "msg-genuinely-absent",
            1_700_001_107_000,
            b"absent payload".as_slice(),
        ),
    ] {
        let mut row = PendingArchive::new(alice, conv_id, id, ts, payload).with_mls_snapshot(
            "bb22",
            1,
            roster.clone(),
        );
        row.inflight = true;
        queue.put(&row).expect("put inflight row");
    }
    let report = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("flush_queue confirmed+absent");
    assert_eq!(report.archived, 3);
    assert_eq!(report.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_owner_appends.load(Ordering::SeqCst) - appends_before,
        1,
        "only the genuinely absent row should trigger one owner append"
    );
    assert_eq!(
        delivered_owner.load(Ordering::SeqCst) - items_before,
        1,
        "exact match and deleted-for-me must not be replayed"
    );
}

#[tokio::test]
async fn flush_queue_mailbox_copy_never_substitutes_for_normal_sender_write() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicemailboxnosub000000";
    let bob = "did:plc:bobmailboxnosub00000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0103";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(
            conv_id.to_owned(),
            (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
        )]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig::default()));
    let delivered_sender = Arc::new(AtomicUsize::new(0));
    let delivered_owner = Arc::new(AtomicUsize::new(0));

    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        64,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(OwnerFallbackTestSpaceRpc::new(
        Arc::new(space_host.client(alice)),
        cfg.clone(),
        delivered_sender.clone(),
        delivered_owner.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        65,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    // Seed an exact matching personal mailbox (`Owner`) copy before flushing.
    alice_s1
        .archive_owner_fallback(
            conv_id,
            &[(
                "msg-mailbox-copy".to_owned(),
                1_700_001_201_000,
                alice.to_owned(),
                b"must still write sender copy".to_vec(),
            )],
        )
        .await
        .expect("seed owner copy outer")
        .expect("seed owner copy inner");
    assert_eq!(delivered_sender.load(Ordering::SeqCst), 0);

    // Queue the same message as previously in-flight on a healthy conversation Space.
    let queue = MemoryQueueStore::default();
    let mut row = PendingArchive::new(
        alice,
        conv_id,
        "msg-mailbox-copy",
        1_700_001_201_000,
        b"must still write sender copy",
    )
    .with_mls_snapshot("bb33", 1, vec![alice.to_owned(), bob.to_owned()]);
    row.inflight = true;
    queue.put(&row).expect("put inflight row");

    let report = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("flush_queue");
    assert_eq!(report.archived, 1);
    assert_eq!(report.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_sender.load(Ordering::SeqCst),
        1,
        "personal mailbox copy must never substitute for a normal sender write"
    );

    let bob_hist = bob_s1
        .load_history(conv_id, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 1);
    assert_eq!(bob_hist.messages[0].message_id, "msg-mailbox-copy");
    assert_eq!(bob_hist.messages[0].frame, b"must still write sender copy");
}

#[tokio::test]
async fn flush_queue_owner_reconcile_read_failure_defers_conversation_without_replay_or_session_reset(
) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:aliceownerreadfail00000";
    let bob = "did:plc:bobownerreadfail0000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_a = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0104";
    let conv_b = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0105";

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    // Alice is removed from conv_a (owner fallback), still a member of conv_b (normal sender).
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([
            (conv_a.to_owned(), (ds_did.to_owned(), vec![bob.to_owned()])),
            (
                conv_b.to_owned(),
                (ds_did.to_owned(), vec![alice.to_owned(), bob.to_owned()]),
            ),
        ]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig {
        lost_ack_after_owner_commit: true,
        ..Default::default()
    }));
    let delivered_sender = Arc::new(AtomicUsize::new(0));
    let delivered_owner = Arc::new(AtomicUsize::new(0));

    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        66,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(OwnerFallbackTestSpaceRpc::new(
        Arc::new(space_host.client(alice)),
        cfg.clone(),
        delivered_sender.clone(),
        delivered_owner.clone(),
    )));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        67,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let _bob_s1 = bob_d1.clone().enable().await.expect("bob enable");
    let slot: crate::labyrinth::LabyrinthSlot = Arc::new(tokio::sync::Mutex::new(Some(alice_s1)));

    let queue = Arc::new(MemoryQueueStore::default());
    let roster = vec![alice.to_owned(), bob.to_owned()];
    assert!(enqueue(
        queue.as_ref(),
        &PendingArchive::new(
            alice,
            conv_a,
            "msg-owner-read-fail-1",
            1_700_001_301_000,
            b"already committed to owner mailbox",
        )
        .with_mls_snapshot("bb44", 1, roster.clone()),
    )
    .expect("enqueue conv_a"));

    // Attempt 1: owner fallback commits then loses acknowledgement.
    let first =
        crate::labyrinth::queue::flush_in_slot(slot.clone(), alice_d1.clone(), queue.clone())
            .await
            .expect("first flush_in_slot");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(delivered_owner.load(Ordering::SeqCst), 1);
    assert!(
        slot.lock().await.is_some(),
        "session must stay intact after transient owner fallback failure"
    );

    // Enqueue an unrelated normal conversation (conv_b) and inject owner-history read 503.
    assert!(enqueue(
        queue.as_ref(),
        &PendingArchive::new(
            alice,
            conv_b,
            "msg-conv-b-1",
            1_700_001_302_000,
            b"healthy sibling conversation",
        )
        .with_mls_snapshot("bb55", 1, roster),
    )
    .expect("enqueue conv_b"));
    {
        let mut c = cfg.lock().unwrap();
        c.lost_ack_after_owner_commit = false;
        c.fail_owner_reads_503 = true;
    }

    // Attempt 2: owner history read fails with 503. conv_a must defer through existing
    // failure reporting without replaying blindly or resetting the whole session, while
    // conv_b drains normally.
    let second =
        crate::labyrinth::queue::flush_in_slot(slot.clone(), alice_d1.clone(), queue.clone())
            .await
            .expect("second flush_in_slot must return Ok(report), not reset session");
    assert_eq!(second.failed_conversations, 1);
    assert_eq!(second.archived, 1);
    assert_eq!(delivered_sender.load(Ordering::SeqCst), 1);
    assert_eq!(
        delivered_owner.load(Ordering::SeqCst),
        1,
        "owner read failure must not replay the owner fallback blindly"
    );
    assert!(
        slot.lock().await.is_some(),
        "owner read failure must not reset the whole session in LabyrinthSlot"
    );
    let remaining = queue.list(alice).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].message_id, "msg-owner-read-fail-1");
    assert!(remaining[0].inflight);
    assert_eq!(remaining[0].failures, 0);
    assert!(remaining[0].last_error.is_some());

    // Attempt 3: owner mailbox recovers; conv_a reconciles without re-writing.
    cfg.lock().unwrap().fail_owner_reads_503 = false;
    let third =
        crate::labyrinth::queue::flush_in_slot(slot.clone(), alice_d1.clone(), queue.clone())
            .await
            .expect("third flush_in_slot");
    assert_eq!(third.archived, 1);
    assert_eq!(third.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_owner.load(Ordering::SeqCst),
        1,
        "recovered owner reconcile must not duplicate the committed owner copy"
    );
}

#[tokio::test]
async fn flush_queue_owner_fallback_mid_write_and_readable_space_tombstones_do_not_duplicate() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicemidwrite0000000000";
    let bob = "did:plc:bobmidwrite000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0106";
    let roster = vec![alice.to_owned(), bob.to_owned()];

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    // Alice is in the DS roster, so flush attempts a normal Space write first, then hits
    // mid-write `Forbidden` (`flush.rs:310`) while Space reads remain readable.
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([(conv_id.to_owned(), (ds_did.to_owned(), roster.clone()))]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig {
        forbid_conversation_space_writes: true,
        lost_ack_after_owner_commit: true,
        ..Default::default()
    }));
    let delivered_sender = Arc::new(AtomicUsize::new(0));
    let delivered_owner = Arc::new(AtomicUsize::new(0));
    let delivered_owner_appends = Arc::new(AtomicUsize::new(0));

    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        68,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(
        OwnerFallbackTestSpaceRpc::new(
            Arc::new(space_host.client(alice)),
            cfg.clone(),
            delivered_sender.clone(),
            delivered_owner.clone(),
        )
        .with_owner_appends(delivered_owner_appends.clone()),
    ));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        69,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let _bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let queue = MemoryQueueStore::default();
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_id,
            "msg-midwrite-1",
            1_700_001_401_000,
            b"mid-write fallback committed before lost ack",
        )
        .with_mls_snapshot("bb66", 1, roster.clone()),
    )
    .expect("enqueue msg 1"));

    // Attempt 1: readable Space rejects write (`Forbidden`) -> mid-write fallback commits
    // to personal mailbox, then loses ack (503).
    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(delivered_sender.load(Ordering::SeqCst), 0);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 1);
    assert_eq!(delivered_owner.load(Ordering::SeqCst), 1);

    // Clear the lost-ack fault before writing the owner delete-for-me tombstone so the
    // readable Space + mailbox now exposes only an owner tombstone (no live sender or
    // owner payload).
    cfg.lock().unwrap().lost_ack_after_owner_commit = false;
    alice_s1
        .delete_native_message_for_me(conv_id, "msg-midwrite-1", 1_700_001_401_000, Some(alice))
        .await
        .expect("delete_for_me outer")
        .expect("delete_for_me inner");
    let appends_after_tombstone = delivered_owner_appends.load(Ordering::SeqCst);
    let items_after_tombstone = delivered_owner.load(Ordering::SeqCst);

    // Enqueue a second unconfirmed row in the same conversation to verify partial reconciliation
    // alongside the confirmed tombstoned row.
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_id,
            "msg-midwrite-2",
            1_700_001_402_000,
            b"new unconfirmed row in same mid-write fallback",
        )
        .with_mls_snapshot("bb66", 1, roster),
    )
    .expect("enqueue msg 2"));

    // Attempt 2: readable Space still forbids writes -> regular `has_archived` returns Ok(false)
    // (exposing only the owner tombstone), mid-write fallback reconciles `msg-midwrite-1` via
    // verified owner history and writes ONLY `msg-midwrite-2` in a single mailbox append.
    let retry = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("retry flush_queue");
    assert_eq!(retry.archived, 2);
    assert_eq!(retry.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_owner_appends.load(Ordering::SeqCst) - appends_after_tombstone,
        1,
        "only the new unconfirmed row should trigger one mailbox append"
    );
    assert_eq!(
        delivered_owner.load(Ordering::SeqCst) - items_after_tombstone,
        1,
        "confirmed tombstoned owner row must not be written a second time"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn flush_queue_real_sqlite_account_db_owner_fallback_lost_ack_across_reopen() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::storage::{MlsAccountDb, OpenMode};

    let alice = "did:plc:aliceownersql0000000000";
    let bob = "did:plc:bobownersql000000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_missing = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0107";
    let conv_midwrite = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0108";
    let roster = vec![alice.to_owned(), bob.to_owned()];

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("alice_owner_fallback.db");
    let db_key = [0x43u8; 32];
    let db =
        Arc::new(MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("open_native"));
    let queue = SqliteArchiveQueue { db: db.clone() };

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([
            (conv_missing.to_owned(), (ds_did.to_owned(), roster.clone())),
            (
                conv_midwrite.to_owned(),
                (ds_did.to_owned(), roster.clone()),
            ),
        ]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig {
        missing_conversation_space: true,
        lost_ack_after_owner_commit: true,
        ..Default::default()
    }));
    let delivered_sender = Arc::new(AtomicUsize::new(0));
    let delivered_owner = Arc::new(AtomicUsize::new(0));
    let delivered_owner_appends = Arc::new(AtomicUsize::new(0));

    let make_deps = |db: &Arc<MlsAccountDb>| {
        let mut d = build_deps(
            alice,
            "dev-a1",
            70,
            ds_state.clone(),
            &space_host,
            &pds_host,
            None,
        );
        d.vault = Arc::new(SqliteStateVault {
            db: db.clone(),
            namespace: super::STATE_NAMESPACE,
        });
        d.placements = Arc::new(SqliteStateVault {
            db: db.clone(),
            namespace: super::PLACEMENT_NAMESPACE,
        });
        d.space = Some(Arc::new(
            OwnerFallbackTestSpaceRpc::new(
                Arc::new(space_host.client(alice)),
                cfg.clone(),
                delivered_sender.clone(),
                delivered_owner.clone(),
            )
            .with_owner_appends(delivered_owner_appends.clone()),
        ));
        d
    };

    let alice_d1 = make_deps(&db);
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        71,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    // Phase 1: Missing Space + committed owner append with lost reply across DB reopen.
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_missing,
            "msg-sql-owner-missing-1",
            1_700_001_501_000,
            b"owner fallback persisted on missing space",
        )
        .with_mls_snapshot("cc11", 1, roster.clone()),
    )
    .expect("enqueue missing-space owner row"));

    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("phase 1 flush");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 1);
    assert_eq!(delivered_owner.load(Ordering::SeqCst), 1);

    drop(alice_s1);
    drop(queue);
    drop(alice_d1);
    drop(db);

    let db2 = Arc::new(
        MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("reopen_native phase 1"),
    );
    let queue2 = SqliteArchiveQueue { db: db2.clone() };
    let alice_d2 = make_deps(&db2);
    cfg.lock().unwrap().lost_ack_after_owner_commit = false;
    let mut alice_s2 = alice_d2
        .clone()
        .open()
        .await
        .expect("reopen phase 1")
        .expect("session exists");
    let retry1 = flush_queue(&mut alice_s2, &alice_d2, &queue2)
        .await
        .expect("phase 1 retry");
    assert_eq!(retry1.archived, 1);
    assert_eq!(retry1.failed_conversations, 0);
    assert!(queue2.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_owner_appends.load(Ordering::SeqCst),
        1,
        "missing-space owner retry after DB reopen must not duplicate mailbox append"
    );

    // Phase 2: Readable Space + mid-write fallback (`Forbidden` on write) + lost reply across DB reopen.
    {
        let mut c = cfg.lock().unwrap();
        c.missing_conversation_space = false;
        c.forbid_conversation_space_writes = true;
        c.lost_ack_after_owner_commit = true;
    }
    assert!(enqueue(
        &queue2,
        &PendingArchive::new(
            alice,
            conv_midwrite,
            "msg-sql-owner-midwrite-1",
            1_700_001_502_000,
            b"owner fallback persisted on readable space mid-write",
        )
        .with_mls_snapshot("cc22", 1, roster.clone()),
    )
    .expect("enqueue mid-write owner row"));

    let second = flush_queue(&mut alice_s2, &alice_d2, &queue2)
        .await
        .expect("phase 2 flush");
    assert_eq!(second.archived, 0);
    assert_eq!(second.failed_conversations, 1);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 2);
    assert_eq!(delivered_owner.load(Ordering::SeqCst), 2);

    drop(alice_s2);
    drop(queue2);
    drop(alice_d2);
    drop(db2);

    let db3 = Arc::new(
        MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("reopen_native phase 2"),
    );
    let queue3 = SqliteArchiveQueue { db: db3.clone() };
    let alice_d3 = make_deps(&db3);
    cfg.lock().unwrap().lost_ack_after_owner_commit = false;
    let mut alice_s3 = alice_d3
        .clone()
        .open()
        .await
        .expect("reopen phase 2")
        .expect("session exists");
    let retry2 = flush_queue(&mut alice_s3, &alice_d3, &queue3)
        .await
        .expect("phase 2 retry");
    assert_eq!(retry2.archived, 1);
    assert_eq!(retry2.failed_conversations, 0);
    assert!(queue3.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_owner_appends.load(Ordering::SeqCst),
        2,
        "mid-write owner retry after DB reopen must not duplicate mailbox append"
    );

    // Phase 3: Access returns -> normal sender write still delivers to conversation Space.
    cfg.lock().unwrap().forbid_conversation_space_writes = false;
    assert!(enqueue(
        &queue3,
        &PendingArchive::new(
            alice,
            conv_midwrite,
            "msg-sql-sender-after-return",
            1_700_001_503_000,
            b"normal sender delivery after access returns",
        )
        .with_mls_snapshot("cc22", 1, roster),
    )
    .expect("enqueue sender row"));
    let third = flush_queue(&mut alice_s3, &alice_d3, &queue3)
        .await
        .expect("phase 3 flush");
    assert_eq!(third.archived, 1);
    assert_eq!(third.failed_conversations, 0);
    assert_eq!(delivered_sender.load(Ordering::SeqCst), 1);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 2);
    let bob_hist = bob_s1
        .load_history(conv_midwrite, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 1);
    assert_eq!(
        bob_hist.messages[0].message_id,
        "msg-sql-sender-after-return"
    );
}

#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
#[tokio::test]
async fn flush_queue_real_mls_archive_queue_owner_fallback_lost_ack_across_reopen() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:aliceownermlsq000000000";
    let bob = "did:plc:bobownermlsq00000000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_missing = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0109";
    let conv_midwrite = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0110";
    let roster = vec![alice.to_owned(), bob.to_owned()];

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir
        .path()
        .join("alice_legacy_owner.db")
        .to_str()
        .unwrap()
        .to_owned();
    let keychain_store = Arc::new(Mutex::new(HashMap::new()));

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([
            (conv_missing.to_owned(), (ds_did.to_owned(), roster.clone())),
            (
                conv_midwrite.to_owned(),
                (ds_did.to_owned(), roster.clone()),
            ),
        ]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig {
        missing_conversation_space: true,
        lost_ack_after_owner_commit: true,
        ..Default::default()
    }));
    let delivered_sender = Arc::new(AtomicUsize::new(0));
    let delivered_owner = Arc::new(AtomicUsize::new(0));
    let delivered_owner_appends = Arc::new(AtomicUsize::new(0));

    let open_handles = || {
        let ctx = crate::MLSContext::new(
            db_path.clone(),
            "test-labyrinth-owner-persistence-key-0123456789".to_owned(),
            Box::new(SharedTestKeychain(keychain_store.clone())),
        )
        .expect("MLSContext::new");
        let queue = super::MlsArchiveQueue(ctx.clone());
        let mut deps = build_deps(
            alice,
            "dev-a1",
            72,
            ds_state.clone(),
            &space_host,
            &pds_host,
            None,
        );
        deps.vault = Arc::new(super::MlsStateVault(ctx.clone()));
        deps.placements = Arc::new(super::MlsPlacementVault(ctx.clone()));
        deps.space = Some(Arc::new(
            OwnerFallbackTestSpaceRpc::new(
                Arc::new(space_host.client(alice)),
                cfg.clone(),
                delivered_sender.clone(),
                delivered_owner.clone(),
            )
            .with_owner_appends(delivered_owner_appends.clone()),
        ));
        (ctx, queue, deps)
    };

    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        73,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    // Phase 1: Missing Space + committed owner append with lost reply, then recreate MLSContext/queue.
    let (ctx1, queue1, deps1) = open_handles();
    let mut alice_s1 = deps1.clone().enable().await.expect("alice enable");
    assert!(enqueue(
        &queue1,
        &PendingArchive::new(
            alice,
            conv_missing,
            "msg-mlsq-owner-missing-1",
            1_700_001_601_000,
            b"legacy owner fallback on missing space",
        )
        .with_mls_snapshot("dd11", 1, roster.clone()),
    )
    .expect("enqueue missing-space row"));
    let first = flush_queue(&mut alice_s1, &deps1, &queue1)
        .await
        .expect("phase 1 flush");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 1);
    drop(alice_s1);
    drop(queue1);
    drop(deps1);
    drop(ctx1);

    cfg.lock().unwrap().lost_ack_after_owner_commit = false;
    let (ctx2, queue2, deps2) = open_handles();
    let mut alice_s2 = deps2
        .clone()
        .open()
        .await
        .expect("reopen legacy phase 1")
        .expect("persisted session exists");
    let retry1 = flush_queue(&mut alice_s2, &deps2, &queue2)
        .await
        .expect("phase 1 retry");
    assert_eq!(retry1.archived, 1);
    assert_eq!(retry1.failed_conversations, 0);
    assert!(queue2.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_owner_appends.load(Ordering::SeqCst),
        1,
        "legacy missing-space owner retry after MLSContext reopen must not duplicate mailbox append"
    );

    // Phase 2: Readable Space + mid-write fallback + lost reply, then recreate MLSContext/queue.
    {
        let mut c = cfg.lock().unwrap();
        c.missing_conversation_space = false;
        c.forbid_conversation_space_writes = true;
        c.lost_ack_after_owner_commit = true;
    }
    assert!(enqueue(
        &queue2,
        &PendingArchive::new(
            alice,
            conv_midwrite,
            "msg-mlsq-owner-midwrite-1",
            1_700_001_602_000,
            b"legacy owner fallback on readable space mid-write",
        )
        .with_mls_snapshot("dd22", 1, roster.clone()),
    )
    .expect("enqueue mid-write row"));
    let second = flush_queue(&mut alice_s2, &deps2, &queue2)
        .await
        .expect("phase 2 flush");
    assert_eq!(second.archived, 0);
    assert_eq!(second.failed_conversations, 1);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 2);
    drop(alice_s2);
    drop(queue2);
    drop(deps2);
    drop(ctx2);

    cfg.lock().unwrap().lost_ack_after_owner_commit = false;
    let (_ctx3, queue3, deps3) = open_handles();
    let mut alice_s3 = deps3
        .clone()
        .open()
        .await
        .expect("reopen legacy phase 2")
        .expect("persisted session exists");
    let retry2 = flush_queue(&mut alice_s3, &deps3, &queue3)
        .await
        .expect("phase 2 retry");
    assert_eq!(retry2.archived, 1);
    assert_eq!(retry2.failed_conversations, 0);
    assert!(queue3.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_owner_appends.load(Ordering::SeqCst),
        2,
        "legacy mid-write owner retry after MLSContext reopen must not duplicate mailbox append"
    );

    // Phase 3: Access returns -> normal sender write delivers once.
    cfg.lock().unwrap().forbid_conversation_space_writes = false;
    assert!(enqueue(
        &queue3,
        &PendingArchive::new(
            alice,
            conv_midwrite,
            "msg-mlsq-sender-after-return",
            1_700_001_603_000,
            b"legacy normal sender delivery after access returns",
        )
        .with_mls_snapshot("dd22", 1, roster),
    )
    .expect("enqueue sender row"));
    let third = flush_queue(&mut alice_s3, &deps3, &queue3)
        .await
        .expect("phase 3 flush");
    assert_eq!(third.archived, 1);
    assert_eq!(third.failed_conversations, 0);
    assert_eq!(delivered_sender.load(Ordering::SeqCst), 1);
    assert_eq!(delivered_owner_appends.load(Ordering::SeqCst), 2);
    let bob_hist = bob_s1
        .load_history(conv_midwrite, TimeRange::ALL)
        .await
        .expect("bob load_history");
    assert_eq!(bob_hist.messages.len(), 1);
    assert_eq!(
        bob_hist.messages[0].message_id,
        "msg-mlsq-sender-after-return"
    );
}

#[tokio::test]
async fn flush_queue_denied_mailbox_read_during_has_archived_does_not_duplicate_sender_append() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = "did:plc:alicemailboxforbid00000";
    let bob = "did:plc:bobmailboxforbid0000000";
    let ds_did = "did:web:ds.catbird.test";
    let conv_a = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0111";
    let conv_b = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0112";
    let roster = vec![alice.to_owned(), bob.to_owned()];

    let space_host = MemorySpaceHost::default();
    let pds_host = MemoryPublicRepoHost::default();
    let ds_state = Arc::new(Mutex::new(MockDsState {
        conversations: HashMap::from([
            (conv_a.to_owned(), (ds_did.to_owned(), roster.clone())),
            (conv_b.to_owned(), (ds_did.to_owned(), roster.clone())),
        ]),
        ..Default::default()
    }));

    let cfg = Arc::new(Mutex::new(OwnerFallbackFaultConfig {
        lost_ack_after_sender_commit: true,
        ..Default::default()
    }));
    let delivered_sender_items = Arc::new(AtomicUsize::new(0));
    let delivered_sender_appends = Arc::new(AtomicUsize::new(0));
    let delivered_owner_items = Arc::new(AtomicUsize::new(0));

    let mut alice_d1 = build_deps(
        alice,
        "dev-a1",
        74,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );
    alice_d1.space = Some(Arc::new(
        OwnerFallbackTestSpaceRpc::new(
            Arc::new(space_host.client(alice)),
            cfg.clone(),
            delivered_sender_items.clone(),
            delivered_owner_items.clone(),
        )
        .with_sender_appends(delivered_sender_appends.clone()),
    ));
    let bob_d1 = build_deps(
        bob,
        "dev-b1",
        75,
        ds_state.clone(),
        &space_host,
        &pds_host,
        None,
    );

    let mut alice_s1 = alice_d1.clone().enable().await.expect("alice enable");
    let mut bob_s1 = bob_d1.clone().enable().await.expect("bob enable");

    let queue = MemoryQueueStore::default();
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_a,
            "msg-sender-forbid-1",
            1_700_001_701_000,
            b"committed sender copy before lost ack",
        )
        .with_mls_snapshot("ee11", 1, roster.clone()),
    )
    .expect("enqueue conv_a"));

    // Attempt 1: normal sender append commits to conv_a's Space, then its reply is lost (503).
    let first = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("first flush_queue");
    assert_eq!(first.archived, 0);
    assert_eq!(first.failed_conversations, 1);
    assert_eq!(delivered_sender_appends.load(Ordering::SeqCst), 1);
    assert_eq!(delivered_sender_items.load(Ordering::SeqCst), 1);
    let queued = queue.list(alice).unwrap();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].inflight);

    // Attempt 2: conversation Space read succeeds, but the subsequent mailbox read inside
    // `has_archived` (`load_message`) returns `Forbidden`, while unrelated conv_b is queued.
    // conv_a must fail via `failed_outcome` (1 committed sender append, 1 retained row,
    // 1 reported failure) without triggering a second sender append, while conv_b drains.
    {
        let mut c = cfg.lock().unwrap();
        c.lost_ack_after_sender_commit = false;
        c.forbid_owner_reads = true;
    }
    assert!(enqueue(
        &queue,
        &PendingArchive::new(
            alice,
            conv_b,
            "msg-conv-b-drain-1",
            1_700_001_702_000,
            b"unrelated conversation drains normally",
        )
        .with_mls_snapshot("ee22", 1, roster),
    )
    .expect("enqueue conv_b"));

    let second = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("second flush_queue");
    assert_eq!(
        second.failed_conversations, 1,
        "denied mailbox read during has_archived must report a failure for conv_a"
    );
    assert_eq!(
        second.archived, 1,
        "unrelated conv_b must drain while conv_a is deferred"
    );
    // 1 sender append from Attempt 1 (conv_a) + 1 sender append from Attempt 2 (conv_b) = 2 total.
    assert_eq!(
        delivered_sender_appends.load(Ordering::SeqCst),
        2,
        "conv_a must not receive a second sender append when mailbox read is Forbidden"
    );
    assert_eq!(delivered_sender_items.load(Ordering::SeqCst), 2);
    let retained = queue.list(alice).unwrap();
    assert_eq!(retained.len(), 1, "conv_a row must be retained");
    assert_eq!(retained[0].conversation_id, conv_a);
    assert_eq!(retained[0].message_id, "msg-sender-forbid-1");
    assert!(retained[0].inflight);
    assert_eq!(retained[0].failures, 1);
    assert!(retained[0].last_error.is_some());

    let bob_b = bob_s1
        .load_history(conv_b, TimeRange::ALL)
        .await
        .expect("bob load conv_b");
    assert_eq!(bob_b.messages.len(), 1);
    assert_eq!(bob_b.messages[0].message_id, "msg-conv-b-drain-1");

    // Attempt 3: mailbox access returns -> next flush removes conv_a's row without another append.
    cfg.lock().unwrap().forbid_owner_reads = false;
    let third = flush_queue(&mut alice_s1, &alice_d1, &queue)
        .await
        .expect("third flush_queue");
    assert_eq!(third.archived, 1);
    assert_eq!(third.failed_conversations, 0);
    assert!(queue.list(alice).unwrap().is_empty());
    assert_eq!(
        delivered_sender_appends.load(Ordering::SeqCst),
        2,
        "recovering mailbox access must reconcile conv_a without another sender append"
    );
    assert_eq!(delivered_sender_items.load(Ordering::SeqCst), 2);

    let bob_a = bob_s1
        .load_history(conv_a, TimeRange::ALL)
        .await
        .expect("bob load conv_a");
    assert_eq!(bob_a.messages.len(), 1);
    assert_eq!(bob_a.messages[0].message_id, "msg-sender-forbid-1");
    assert_eq!(
        bob_a.messages[0].frame,
        b"committed sender copy before lost ack"
    );
}

#[path = "stuck_revocation_tests.rs"]
mod stuck_revocation;

#[tokio::test]
async fn mailbox_epoch_range_reads_each_page_once_even_when_epochs_are_unordered() {
    use labyrinth::records::{nsid, Bytes, EpochMember};
    use labyrinth::store::space::{SpaceError, SpaceMailboxStore, SpaceRef, SpaceRpc};
    use labyrinth::store::MailboxStore as _;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Pages(AtomicUsize);

    fn member(epoch: u64, key: u8) -> serde_json::Value {
        let record = EpochMember {
            type_: nsid::EPOCH_MEMBER.to_owned(),
            epoch_number: epoch,
            device_key_pubkey: Bytes::from_slice(&[key; 32]),
            device_mac: Bytes::from_slice(&[key; 32]),
            encrypted_entropy: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        };
        json!({"rkey": record.rkey(), "value": record})
    }

    #[async_trait::async_trait]
    impl SpaceRpc for Pages {
        async fn query(
            &self,
            method: &str,
            params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
            assert_eq!(method, "com.atproto.space.listRecords");
            assert!(params
                .iter()
                .any(|(k, v)| *k == "collection" && v == nsid::EPOCH_MEMBER));
            self.0.fetch_add(1, Ordering::Relaxed);
            let cursor = params
                .iter()
                .find(|(k, _)| *k == "cursor")
                .map(|(_, v)| v.as_str());
            let page = match cursor {
                None => json!({"records": [member(6, 60), member(1, 10)], "cursor": "next"}),
                Some("next") => json!({"records": [member(2, 20), member(7, 70), member(6, 61)]}),
                _ => panic!("unexpected cursor"),
            };
            Ok(serde_json::to_vec(&page).unwrap())
        }

        async fn procedure(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, SpaceError> {
            panic!("range reads must not write to the mailbox")
        }
    }

    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    let pages = Arc::new(Pages(AtomicUsize::new(0)));
    let rpc: Arc<dyn SpaceRpc> = pages.clone();
    let store = SpaceMailboxStore::new(rpc, SpaceRef::mailbox(did), did);
    let mailbox = super::SpaceMailbox::new(store, None);
    assert!(mailbox
        .list_epoch_members_in_range(6, 2)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(pages.0.load(Ordering::Relaxed), 0);
    let range = mailbox.list_epoch_members_in_range(2, 6).await.unwrap();
    assert_eq!(range.keys().copied().collect::<Vec<_>>(), vec![2, 6]);
    assert_eq!(range[&2].len(), 1);
    assert_eq!(range[&2][0].device_key_pubkey.0, [20; 32]);
    assert_eq!(range[&6].len(), 2);
    assert_eq!(range[&6][0].device_key_pubkey.0, [60; 32]);
    assert_eq!(range[&6][1].device_key_pubkey.0, [61; 32]);
    assert_eq!(pages.0.load(Ordering::Relaxed), 2);
}
