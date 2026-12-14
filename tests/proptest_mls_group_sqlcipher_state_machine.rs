//! Stateful property-based tests for real OpenMLS 0.10.0-rc.1 (`0x0010`
//! `CLEAN_CHAT_CIPHERSUITE`) `MlsGroup` lifecycles backed by encrypted
//! `MlsAccountDb::open_native` SQLCipher databases (`OpenMode::App` and
//! `OpenMode::PushExtension`) and `chat_wire` burst `joinAdd` coordinate checks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::client::chat_wire::{
    authorized_recovery_reservation, compute_group_context_hash_and_tag,
    own_recovery_welcome_conflicts, recovery_coordinate_admissible, RecoveryCoordinate,
    RecoveryKind,
};
use catbird_mls::storage::{ConversationRow, MessageRow, MlsAccountDb, OpenMode};
use catbird_mls::{MLSError, CLEAN_CHAT_CIPHERSUITE};
use openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use proptest::prelude::*;
use serde_json::{json, Value};
use tempfile::TempDir;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

const POOL_SIZE: usize = 6;
const BASE_TIME_MS: i64 = 1_792_000_000_000;

struct SharedSqlCipherPool {
    _dir: TempDir,
    paths: Vec<PathBuf>,
    dbs: Vec<Option<MlsAccountDb>>,
}

fn shared_sqlcipher_pool() -> &'static Mutex<SharedSqlCipherPool> {
    static SHARED: OnceLock<Mutex<SharedSqlCipherPool>> = OnceLock::new();
    SHARED.get_or_init(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let pool = member_pool();
        let mut paths = Vec::with_capacity(POOL_SIZE);
        let mut dbs = Vec::with_capacity(POOL_SIZE);
        for (i, member) in pool.iter().enumerate() {
            let path = dir.path().join(format!("pool_member_{i}.db"));
            let mode = if i % 2 == 1 {
                OpenMode::PushExtension
            } else {
                OpenMode::App
            };
            let db = MlsAccountDb::open_native(&path, &member.db_key_32, mode)
                .expect("open shared SQLCipher pool db");
            db.write_tx(|tx| {
                let provider = tx.openmls_provider();
                member
                    .signer
                    .store(provider.storage())
                    .map_err(|e| MLSError::Internal(format!("store pool signer {i}: {e:?}")))?;
                Ok(())
            })
            .expect("store pool signer once");
            paths.push(path);
            dbs.push(Some(db));
        }
        Mutex::new(SharedSqlCipherPool {
            _dir: dir,
            paths,
            dbs,
        })
    })
}

fn next_case_id() -> u64 {
    static NEXT_CASE: AtomicU64 = AtomicU64::new(1);
    NEXT_CASE.fetch_add(1, Ordering::Relaxed)
}

struct PoolMember {
    did: String,
    device_id: String,
    signer: SignatureKeyPair,
    db_key_32: [u8; 32],
}

impl PoolMember {
    fn credential_bytes(&self) -> Vec<u8> {
        format!("{}#{}", self.did, self.device_id).into_bytes()
    }

    fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.credential_bytes()).into(),
            signature_key: self.signer.public().into(),
        }
    }
}

fn member_pool() -> &'static [PoolMember] {
    static POOL: OnceLock<Vec<PoolMember>> = OnceLock::new();
    POOL.get_or_init(|| {
        (0..POOL_SIZE)
            .map(|i| {
                let signer = SignatureKeyPair::new(SignatureScheme::from(CLEAN_CHAT_CIPHERSUITE))
                    .expect("0x0010 Ed25519 keygen");
                PoolMember {
                    did: format!("did:plc:poolmember000000000000000{i}"),
                    device_id: format!("dev-pool-{i}"),
                    signer,
                    db_key_32: [0x30u8.wrapping_add(i as u8); 32],
                }
            })
            .collect()
    })
}

fn default_capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CLEAN_CHAT_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(16)
        .build()
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .ciphersuite(CLEAN_CHAT_CIPHERSUITE)
        .capabilities(default_capabilities())
        .use_ratchet_tree_extension(true)
        .max_past_epochs(16)
        .build()
}

#[allow(clippy::too_many_arguments)]
fn coord_json(
    cid: &str,
    generation: i64,
    state_version: i64,
    epoch: i64,
    group_id: &[u8],
    gch: &[u8],
    ctag: &[u8],
    lifecycle: &str,
) -> Value {
    json!({
        "conversationId": cid,
        "generation": generation,
        "stateVersion": state_version,
        "groupId": { "$bytes": STANDARD.encode(group_id) },
        "epoch": epoch,
        "groupContextHash": { "$bytes": STANDARD.encode(gch) },
        "confirmationTag": { "$bytes": STANDARD.encode(ctag) },
        "lifecycle": lifecycle,
    })
}

fn live_group_coord_components(
    db: &MlsAccountDb,
    gid: &GroupId,
) -> (Vec<u8>, [u8; 32], Vec<u8>, u64) {
    db.write_tx(|tx| {
        let provider = tx.openmls_provider();
        let group = MlsGroup::load(provider.storage(), gid)
            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            .ok_or_else(|| MLSError::Internal("missing group".into()))?;
        let epoch = group.epoch().as_u64();
        let (gch, ctag) = compute_group_context_hash_and_tag(&group, &provider)?;
        Ok((gid.as_slice().to_vec(), gch, ctag, epoch))
    })
    .expect("live_group_coord_components")
}

// ---------------------------------------------------------------------------
// Reference Model & Runtime Harness
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RefGroupModel {
    epoch: u64,
    generation: i64,
    state_version: i64,
    active_members: BTreeSet<usize>,
    transcript_messages: Vec<(usize, u64, String, String)>,
}

struct PendingWelcome {
    member_idx: usize,
    welcome_bytes: Vec<u8>,
    welcome_epoch: u64,
    req_epoch: u64,
    req_sv: i64,
    req_gch: [u8; 32],
    req_ctag: Vec<u8>,
    prior_epoch: u64,
    prior_sv: i64,
    prior_gch: [u8; 32],
    prior_ctag: Vec<u8>,
    kp_bytes: Vec<u8>,
    kp_ref: Vec<u8>,
    req_id: String,
    own_record: Value,
    authorization: Value,
    request_view: Value,
}

struct MemberSlot {
    local_epoch: Option<u64>,
    seen_message_ids: Vec<String>,
}

struct GroupTestEnv {
    convo_id: String,
    gid_bytes: [u8; 32],
    gid: GroupId,
    slots: Vec<MemberSlot>,
    commit_log: BTreeMap<u64, Vec<u8>>,
    pending_welcomes: Vec<PendingWelcome>,
    model: RefGroupModel,
    next_seq: i64,
    next_req_num: u64,
    pool_guard: std::sync::MutexGuard<'static, SharedSqlCipherPool>,
}

impl GroupTestEnv {
    fn new() -> Self {
        let case_id = next_case_id();
        let convo_id = format!("convo-pt-{case_id:08x}");
        let mut gid_bytes = [0x42u8; 32];
        gid_bytes[..8].copy_from_slice(&case_id.to_be_bytes());
        let gid = GroupId::from_slice(&gid_bytes);
        let pool = member_pool();
        let mut guard = shared_sqlcipher_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let mut slots: Vec<MemberSlot> = (0..POOL_SIZE)
            .map(|_| MemberSlot {
                local_epoch: None,
                seen_message_ids: Vec::new(),
            })
            .collect();

        // Ensure Member 0's encrypted SQLCipher DB is open and create a fresh 0x0010 MlsGroup for this case.
        if guard.dbs[0].is_none() {
            let db = MlsAccountDb::open_native(&guard.paths[0], &pool[0].db_key_32, OpenMode::App)
                .expect("reopen member 0 SQLCipher db");
            guard.dbs[0] = Some(db);
        }
        let db0 = guard.dbs[0].as_ref().unwrap();
        db0.write_tx(|tx| {
            let provider = tx.openmls_provider();
            let group = MlsGroup::new_with_group_id(
                &provider,
                &pool[0].signer,
                &create_config(),
                gid.clone(),
                pool[0].credential_with_key(),
            )
            .map_err(|e| MLSError::Internal(format!("create 0x0010 group: {e:?}")))?;
            assert_eq!(group.ciphersuite(), CLEAN_CHAT_CIPHERSUITE);
            assert_eq!(group.epoch().as_u64(), 0);
            tx.upsert_conversation(&ConversationRow {
                conversation_id: convo_id.clone(),
                group_id: gid.as_slice().to_vec(),
                generation: 1,
                epoch: 0,
                last_seq: 0,
                sequencer_did: "did:web:ds.proptest.example".to_owned(),
                space_uri: None,
                title: Some("Proptest 0x0010 Group".to_owned()),
                unread_count: 0,
                updated_at_ms: BASE_TIME_MS,
            })?;
            Ok(())
        })
        .expect("create initial group");

        slots[0].local_epoch = Some(0);

        let mut active_members = BTreeSet::new();
        active_members.insert(0);

        Self {
            convo_id,
            gid_bytes,
            gid,
            slots,
            commit_log: BTreeMap::new(),
            pending_welcomes: Vec::new(),
            model: RefGroupModel {
                epoch: 0,
                generation: 1,
                state_version: 1,
                active_members,
                transcript_messages: Vec::new(),
            },
            next_seq: 1,
            next_req_num: 1,
            pool_guard: guard,
        }
    }

    fn ensure_db_open(&mut self, idx: usize, mode: OpenMode) {
        if self.pool_guard.dbs[idx].is_none() {
            let pool = member_pool();
            let db =
                MlsAccountDb::open_native(&self.pool_guard.paths[idx], &pool[idx].db_key_32, mode)
                    .expect("open member SQLCipher db");
            self.pool_guard.dbs[idx] = Some(db);
        }
    }

    fn db(&self, idx: usize) -> &MlsAccountDb {
        self.pool_guard.dbs[idx].as_ref().expect("member db open")
    }

    fn catch_up_member(&mut self, idx: usize) {
        let Some(mut cur_ep) = self.slots[idx].local_epoch else {
            return;
        };
        if cur_ep >= self.model.epoch {
            return;
        }
        let pool = member_pool();
        let gid = self.gid.clone();
        let target_epoch = self.model.epoch;
        let commits: Vec<(u64, Vec<u8>)> = ((cur_ep + 1)..=target_epoch)
            .map(|ep| {
                (
                    ep,
                    self.commit_log
                        .get(&ep)
                        .expect("commit_log missing epoch")
                        .clone(),
                )
            })
            .collect();

        let db = self.db(idx);
        let is_still_active = db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| MLSError::Internal(format!("load group for catchup: {e:?}")))?
                    .ok_or_else(|| MLSError::Internal("missing group on catchup".into()))?;
                for (ep, commit_bytes) in &commits {
                    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes.as_slice())
                        .map_err(|e| {
                            MLSError::Internal(format!("tls deserialize commit: {e:?}"))
                        })?;
                    let proto = ProtocolMessage::try_from(msg_in)
                        .map_err(|e| MLSError::Internal(format!("protocol msg: {e:?}")))?;
                    let processed = group
                        .process_message(&provider, proto)
                        .map_err(|e| MLSError::Internal(format!("process commit {ep}: {e:?}")))?;
                    match processed.into_content() {
                        ProcessedMessageContent::StagedCommitMessage(staged) => {
                            group.merge_staged_commit(&provider, *staged).map_err(|e| {
                                MLSError::Internal(format!("merge staged {ep}: {e:?}"))
                            })?;
                        }
                        other => {
                            return Err(MLSError::Internal(format!(
                                "expected StagedCommitMessage, got {other:?}"
                            )));
                        }
                    }
                    cur_ep = group.epoch().as_u64();
                    assert_eq!(cur_ep, *ep);
                    if !group.is_active() {
                        break;
                    }
                }
                let active = group.is_active();
                if !active {
                    group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete inactive group: {e:?}")))?;
                }
                Ok(active)
            })
            .expect("catch_up_member write_tx");

        if is_still_active {
            self.slots[idx].local_epoch = Some(target_epoch);
            assert!(
                self.model.active_members.contains(&idx),
                "active group must be in model.active_members"
            );
        } else {
            self.slots[idx].local_epoch = None;
            assert!(
                !self.model.active_members.contains(&idx),
                "removed member must not be in model.active_members"
            );
        }
        let _ = pool;
    }

    fn catch_up_all_joined(&mut self) {
        let joined: Vec<usize> = (0..POOL_SIZE)
            .filter(|&i| self.slots[i].local_epoch.is_some())
            .collect();
        for i in joined {
            self.catch_up_member(i);
        }
    }

    fn caught_up_active_members(&self) -> Vec<usize> {
        self.model
            .active_members
            .iter()
            .copied()
            .filter(|&i| self.slots[i].local_epoch == Some(self.model.epoch))
            .collect()
    }

    fn deliver_welcome(&mut self, pending_pos: usize) {
        let pw = self.pending_welcomes.remove(pending_pos);

        // Verify `chat_wire` coordinate admission, conflict check, and reservation authorization!
        let req_view = RecoveryCoordinate {
            conversation_id: &self.convo_id,
            generation: self.model.generation,
            state_version: pw.req_sv,
            epoch: pw.req_epoch as i64,
            group_id: &self.gid_bytes,
            group_context_hash: &pw.req_gch,
            confirmation_tag: &pw.req_ctag,
            lifecycle: "active",
        };
        let prior_view = RecoveryCoordinate {
            conversation_id: &self.convo_id,
            generation: self.model.generation,
            state_version: pw.prior_sv,
            epoch: pw.prior_epoch as i64,
            group_id: &self.gid_bytes,
            group_context_hash: &pw.prior_gch,
            confirmation_tag: &pw.prior_ctag,
            lifecycle: "active",
        };
        assert!(
            recovery_coordinate_admissible(RecoveryKind::JoinAdd, &req_view, &prior_view),
            "burst joinAdd welcome at prior_epoch={} >= req_epoch={} must be admissible",
            pw.prior_epoch,
            pw.req_epoch
        );

        let prior_coord_json = coord_json(
            &self.convo_id,
            self.model.generation,
            pw.prior_sv,
            pw.prior_epoch as i64,
            &self.gid_bytes,
            &pw.prior_gch,
            &pw.prior_ctag,
            "active",
        );
        let body = json!({ "recoveryRequestId": pw.req_id });
        assert!(
            !own_recovery_welcome_conflicts(&pw.own_record, &body, &prior_coord_json, &pw.kp_ref),
            "valid joinAdd welcome must not conflict with own request"
        );

        let (res_kp_bytes, res_kp_ref) = authorized_recovery_reservation(
            &pw.authorization,
            &pw.request_view,
            &prior_coord_json,
            &prior_coord_json,
            &self.convo_id,
        )
        .expect("authorized_recovery_reservation must succeed for valid joinAdd");
        assert_eq!(res_kp_bytes, pw.kp_bytes);
        assert_eq!(res_kp_ref, pw.kp_ref);

        // Process Welcome in member's encrypted SQLCipher DB.
        let mode = if pw.member_idx % 2 == 1 {
            OpenMode::PushExtension
        } else {
            OpenMode::App
        };
        self.ensure_db_open(pw.member_idx, mode);
        let convo_id = self.convo_id.clone();
        let gid = self.gid.clone();
        let welcome_epoch = pw.welcome_epoch;
        let gen = self.model.generation;
        let db = self.db(pw.member_idx);
        db.write_tx(|tx| {
            let provider = tx.openmls_provider();
            let msg_in = MlsMessageIn::tls_deserialize_exact(pw.welcome_bytes.as_slice())
                .map_err(|e| MLSError::Internal(format!("deserialize welcome: {e:?}")))?;
            let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
                return Err(MLSError::Internal("expected Welcome".into()));
            };
            let staged = StagedWelcome::new_from_welcome(&provider, &join_config(), welcome, None)
                .map_err(|e| MLSError::Internal(format!("StagedWelcome: {e:?}")))?;
            let group = staged
                .into_group(&provider)
                .map_err(|e| MLSError::Internal(format!("into_group: {e:?}")))?;
            assert_eq!(group.ciphersuite(), CLEAN_CHAT_CIPHERSUITE);
            assert_eq!(group.epoch().as_u64(), welcome_epoch);
            tx.upsert_conversation(&ConversationRow {
                conversation_id: convo_id,
                group_id: gid.as_slice().to_vec(),
                generation: gen,
                epoch: welcome_epoch as i64,
                last_seq: 0,
                sequencer_did: "did:web:ds.proptest.example".to_owned(),
                space_uri: None,
                title: Some("Proptest 0x0010 Group".to_owned()),
                unread_count: 0,
                updated_at_ms: BASE_TIME_MS + welcome_epoch as i64,
            })?;
            Ok(())
        })
        .expect("process welcome in SQLCipher");

        self.slots[pw.member_idx].local_epoch = Some(welcome_epoch);
        // Replay any subsequent commits created while this welcome was buffered!
        self.catch_up_member(pw.member_idx);
    }

    fn verify_all_caught_up_invariants(&mut self) {
        self.catch_up_all_joined();
        let pool = member_pool();
        let gid = self.gid.clone();
        let expected_auth = {
            let db0 = self.db(0);
            db0.write_tx(|tx| {
                let provider = tx.openmls_provider();
                let g = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| MLSError::Internal(format!("load g0: {e:?}")))?
                    .unwrap();
                assert_eq!(g.epoch().as_u64(), self.model.epoch);
                let creds: BTreeSet<Vec<u8>> = g
                    .members()
                    .map(|m| m.credential.serialized_content().to_vec())
                    .collect();
                let expected_creds: BTreeSet<Vec<u8>> = self
                    .model
                    .active_members
                    .iter()
                    .map(|&i| pool[i].credential_bytes())
                    .collect();
                assert_eq!(creds, expected_creds, "active members mismatch");
                Ok(g.epoch_authenticator().as_slice().to_vec())
            })
            .expect("verify member 0 group")
        };

        for idx in self.caught_up_active_members() {
            let db = self.db(idx);
            db.write_tx(|tx| {
                let provider = tx.openmls_provider();
                let g = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| MLSError::Internal(format!("load g{idx}: {e:?}")))?
                    .unwrap();
                assert_eq!(g.epoch().as_u64(), self.model.epoch);
                assert_eq!(
                    g.epoch_authenticator().as_slice(),
                    expected_auth.as_slice(),
                    "epoch_authenticator divergence on member {idx}"
                );
                Ok(())
            })
            .expect("verify member epoch authenticator");

            let stored_msgs = db
                .read_tx(|rx| rx.list_messages(&self.convo_id, None, 200))
                .expect("list_messages");
            let stored_ids: BTreeSet<String> =
                stored_msgs.into_iter().map(|r| r.message_id).collect();
            let expected_ids: BTreeSet<String> =
                self.slots[idx].seen_message_ids.iter().cloned().collect();
            assert_eq!(
                stored_ids, expected_ids,
                "transcript mismatch on member {idx}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Proptest Operations
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum MlsOp {
    AddMember {
        target_pick: usize,
        actor_pick: usize,
        deliver_immediately: bool,
    },
    DeliverPendingWelcome {
        pick: usize,
    },
    RemoveMember {
        target_pick: usize,
        actor_pick: usize,
    },
    SelfUpdate {
        actor_pick: usize,
        via_push_extension: bool,
    },
    SendAndDecryptMessage {
        sender_pick: usize,
        payload_seed: u32,
    },
    DbCloseAndReopen {
        member_pick: usize,
        push_extension_mode: bool,
    },
    PrepareForBackgroundAndResume {
        member_pick: usize,
    },
    JoinAddWireRoundtrip {
        epoch_delta: i64,
        sv_delta: i64,
        gen_delta: i64,
        swap_group_id: bool,
        swap_lifecycle: bool,
        corrupt_kp_ref: bool,
        malformed_coord: bool,
    },
}

fn mls_op_strategy() -> impl Strategy<Value = MlsOp> {
    prop_oneof![
        3 => (0..POOL_SIZE, 0..POOL_SIZE, any::<bool>()).prop_map(
            |(target_pick, actor_pick, deliver_immediately)| MlsOp::AddMember {
                target_pick,
                actor_pick,
                deliver_immediately,
            }
        ),
        2 => (0..POOL_SIZE).prop_map(|pick| MlsOp::DeliverPendingWelcome { pick }),
        2 => (0..POOL_SIZE, 0..POOL_SIZE).prop_map(|(target_pick, actor_pick)| {
            MlsOp::RemoveMember {
                target_pick,
                actor_pick,
            }
        }),
        2 => (0..POOL_SIZE, any::<bool>()).prop_map(|(actor_pick, via_push_extension)| {
            MlsOp::SelfUpdate {
                actor_pick,
                via_push_extension,
            }
        }),
        4 => (0..POOL_SIZE, any::<u32>()).prop_map(|(sender_pick, payload_seed)| {
            MlsOp::SendAndDecryptMessage {
                sender_pick,
                payload_seed,
            }
        }),
        1 => (0..POOL_SIZE, any::<bool>()).prop_map(|(member_pick, push_extension_mode)| {
            MlsOp::DbCloseAndReopen {
                member_pick,
                push_extension_mode,
            }
        }),
        1 => (0..POOL_SIZE).prop_map(|member_pick| MlsOp::PrepareForBackgroundAndResume {
            member_pick,
        }),
        2 => (
            -2i64..=4i64,
            -2i64..=4i64,
            -1i64..=1i64,
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
        )
            .prop_map(
                |(
                    epoch_delta,
                    sv_delta,
                    gen_delta,
                    swap_group_id,
                    swap_lifecycle,
                    corrupt_kp_ref,
                    malformed_coord,
                )| {
                    MlsOp::JoinAddWireRoundtrip {
                        epoch_delta,
                        sv_delta,
                        gen_delta,
                        swap_group_id,
                        swap_lifecycle,
                        corrupt_kp_ref,
                        malformed_coord,
                    }
                },
            ),
    ]
}

fn run_mls_ops(ops: &[MlsOp]) {
    let mut env = GroupTestEnv::new();
    let pool = member_pool();

    for op in ops {
        match *op {
            MlsOp::AddMember {
                target_pick,
                actor_pick,
                deliver_immediately,
            } => {
                // Find an inactive member who does not already have a pending welcome.
                let pending_set: BTreeSet<usize> =
                    env.pending_welcomes.iter().map(|p| p.member_idx).collect();
                let candidates: Vec<usize> = (0..POOL_SIZE)
                    .filter(|i| !env.model.active_members.contains(i) && !pending_set.contains(i))
                    .collect();
                if candidates.is_empty() {
                    continue;
                }
                let target = candidates[target_pick % candidates.len()];
                env.catch_up_all_joined();
                let actors = env.caught_up_active_members();
                let actor = actors[actor_pick % actors.len()];

                // Build joiner's 0x0010 KeyPackage in joiner's encrypted SQLCipher DB.
                let mode = if target % 2 == 1 {
                    OpenMode::PushExtension
                } else {
                    OpenMode::App
                };
                env.ensure_db_open(target, mode);
                let (kp, kp_bytes, kp_ref) = {
                    let target_db = env.db(target);
                    target_db
                        .write_tx(|tx| {
                            let provider = tx.openmls_provider();
                            let bundle = KeyPackage::builder()
                                .leaf_node_capabilities(default_capabilities())
                                .build(
                                    CLEAN_CHAT_CIPHERSUITE,
                                    &provider,
                                    &pool[target].signer,
                                    pool[target].credential_with_key(),
                                )
                                .map_err(|e| MLSError::Internal(format!("build kp: {e:?}")))?;
                            let kp = bundle.key_package().clone();
                            let kp_bytes = kp
                                .tls_serialize_detached()
                                .map_err(|e| MLSError::Internal(format!("ser kp: {e:?}")))?;
                            let kp_ref = kp
                                .hash_ref(provider.crypto())
                                .map_err(|e| MLSError::Internal(format!("kp ref: {e:?}")))?
                                .as_slice()
                                .to_vec();
                            Ok((kp, kp_bytes, kp_ref))
                        })
                        .expect("build joiner KeyPackage")
                };

                // Record pre-commit coordinate for `prior` / `req_coord`.
                let (gid_bytes, prior_gch, prior_ctag, prior_epoch) =
                    live_group_coord_components(env.db(actor), &env.gid);
                let prior_sv = env.model.state_version;
                let req_epoch = prior_epoch;
                let req_sv = prior_sv;

                let req_id = format!("req-{}", env.next_req_num);
                env.next_req_num += 1;

                let req_coord_json = coord_json(
                    &env.convo_id,
                    env.model.generation,
                    req_sv,
                    req_epoch as i64,
                    &gid_bytes,
                    &prior_gch,
                    &prior_ctag,
                    "active",
                );
                let own_record = json!({
                    "recoveryRequestId": req_id,
                    "recoveryKind": "joinAdd",
                    "boundCoordinate": req_coord_json,
                    "boundGeneration": env.model.generation,
                    "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                });
                let authorization = json!({
                    "recoveryRequestId": req_id,
                    "requesterDid": pool[target].did,
                    "requesterDeviceId": pool[target].device_id,
                    "keyId": "k-pool",
                    "authGeneration": 1,
                    "recoveryKind": "joinAdd",
                    "boundGeneration": env.model.generation,
                    "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                });
                let request_view = json!({
                    "recoveryRequestId": req_id,
                    "conversationId": &env.convo_id,
                    "requesterDid": pool[target].did,
                    "requesterDeviceId": pool[target].device_id,
                    "recoveryKind": "joinAdd",
                    "status": "open",
                    "boundCoordinate": req_coord_json,
                    "boundGeneration": env.model.generation,
                    "reservation": {
                        "recoveryRequestId": req_id,
                        "conversationId": &env.convo_id,
                        "requesterDid": pool[target].did,
                        "requesterDeviceId": pool[target].device_id,
                        "requesterKeyId": "k-pool",
                        "requesterAuthGeneration": 1,
                        "boundCoordinate": req_coord_json,
                        "keyPackage": { "bytes": { "$bytes": STANDARD.encode(&kp_bytes) } },
                        "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                    }
                });

                // Actor commits `add_members` in actor's SQLCipher DB.
                let gid = env.gid.clone();
                let gen = env.model.generation;
                let convo_id = env.convo_id.clone();
                let (commit_bytes, welcome_bytes, new_epoch) = env
                    .db(actor)
                    .write_tx(|tx| {
                        let provider = tx.openmls_provider();
                        let mut group = MlsGroup::load(provider.storage(), &gid)
                            .map_err(|e| MLSError::Internal(format!("load actor group: {e:?}")))?
                            .unwrap();
                        let (commit_out, welcome_out, _gi) = group
                            .add_members(&provider, &pool[actor].signer, &[kp])
                            .map_err(|e| MLSError::Internal(format!("add_members: {e:?}")))?;
                        group.merge_pending_commit(&provider).map_err(|e| {
                            MLSError::Internal(format!("merge_pending_commit: {e:?}"))
                        })?;
                        let ep = group.epoch().as_u64();
                        tx.upsert_conversation(&ConversationRow {
                            conversation_id: convo_id,
                            group_id: gid.as_slice().to_vec(),
                            generation: gen,
                            epoch: ep as i64,
                            last_seq: 0,
                            sequencer_did: "did:web:ds.proptest.example".to_owned(),
                            space_uri: None,
                            title: Some("Proptest 0x0010 Group".to_owned()),
                            unread_count: 0,
                            updated_at_ms: BASE_TIME_MS + ep as i64,
                        })?;
                        let c_bytes = commit_out
                            .tls_serialize_detached()
                            .map_err(|e| MLSError::Internal(format!("ser commit: {e:?}")))?;
                        let w_bytes = welcome_out
                            .tls_serialize_detached()
                            .map_err(|e| MLSError::Internal(format!("ser welcome: {e:?}")))?;
                        Ok((c_bytes, w_bytes, ep))
                    })
                    .expect("actor add_members write_tx");

                env.model.epoch = new_epoch;
                env.model.state_version += 1;
                env.model.active_members.insert(target);
                env.slots[actor].local_epoch = Some(new_epoch);
                env.commit_log.insert(new_epoch, commit_bytes);
                env.catch_up_all_joined();

                env.pending_welcomes.push(PendingWelcome {
                    member_idx: target,
                    welcome_bytes,
                    welcome_epoch: new_epoch,
                    req_epoch,
                    req_sv,
                    req_gch: prior_gch,
                    req_ctag: prior_ctag.clone(),
                    prior_epoch,
                    prior_sv,
                    prior_gch,
                    prior_ctag,
                    kp_bytes,
                    kp_ref,
                    req_id,
                    own_record,
                    authorization,
                    request_view,
                });

                if deliver_immediately {
                    let pos = env.pending_welcomes.len() - 1;
                    env.deliver_welcome(pos);
                }
            }
            MlsOp::DeliverPendingWelcome { pick } => {
                if env.pending_welcomes.is_empty() {
                    continue;
                }
                let pos = pick % env.pending_welcomes.len();
                env.deliver_welcome(pos);
            }
            MlsOp::RemoveMember {
                target_pick,
                actor_pick,
            } => {
                env.catch_up_all_joined();
                let caught_up = env.caught_up_active_members();
                // Keep member 0 in the group so there is always an anchor; remove any other caught-up active member.
                let removable: Vec<usize> = caught_up.iter().copied().filter(|&i| i != 0).collect();
                if removable.is_empty() {
                    continue;
                }
                let target = removable[target_pick % removable.len()];
                let actors: Vec<usize> = caught_up.into_iter().filter(|&i| i != target).collect();
                let actor = actors[actor_pick % actors.len()];
                let target_cred = pool[target].credential_bytes();
                let gid = env.gid.clone();

                let (commit_bytes, new_epoch) = env
                    .db(actor)
                    .write_tx(|tx| {
                        let provider = tx.openmls_provider();
                        let mut group = MlsGroup::load(provider.storage(), &gid)
                            .map_err(|e| MLSError::Internal(format!("load actor group: {e:?}")))?
                            .unwrap();
                        let leaf_idx = group
                            .members()
                            .find(|m| m.credential.serialized_content() == target_cred.as_slice())
                            .map(|m| m.index)
                            .ok_or_else(|| MLSError::Internal("target not in group".into()))?;
                        let (commit_out, _, _) = group
                            .remove_members(&provider, &pool[actor].signer, &[leaf_idx])
                            .map_err(|e| MLSError::Internal(format!("remove_members: {e:?}")))?;
                        group
                            .merge_pending_commit(&provider)
                            .map_err(|e| MLSError::Internal(format!("merge remove: {e:?}")))?;
                        let ep = group.epoch().as_u64();
                        let c_bytes = commit_out
                            .tls_serialize_detached()
                            .map_err(|e| MLSError::Internal(format!("ser remove commit: {e:?}")))?;
                        Ok((c_bytes, ep))
                    })
                    .expect("actor remove_members write_tx");

                env.model.epoch = new_epoch;
                env.model.state_version += 1;
                env.model.active_members.remove(&target);
                env.slots[actor].local_epoch = Some(new_epoch);
                env.commit_log.insert(new_epoch, commit_bytes);
                env.catch_up_all_joined();
            }
            MlsOp::SelfUpdate {
                actor_pick,
                via_push_extension,
            } => {
                env.catch_up_all_joined();
                let actors = env.caught_up_active_members();
                let actor = actors[actor_pick % actors.len()];
                let gid = env.gid.clone();

                if via_push_extension {
                    // Exercise I7 cross-handle PushExtension write + data_version eviction hook on primary handle!
                    let evictions = Arc::new(AtomicUsize::new(0));
                    let ev_ref = Arc::clone(&evictions);
                    env.db(actor)
                        .register_cache_eviction_hook(Arc::new(move || {
                            ev_ref.fetch_add(1, Ordering::SeqCst);
                        }));
                    let ev_before = evictions.load(Ordering::SeqCst);

                    let push_db = MlsAccountDb::open_native(
                        &env.pool_guard.paths[actor],
                        &pool[actor].db_key_32,
                        OpenMode::PushExtension,
                    )
                    .expect("open PushExtension handle");
                    let (commit_bytes, new_epoch) = push_db
                        .write_tx(|tx| {
                            let provider = tx.openmls_provider();
                            let mut group = MlsGroup::load(provider.storage(), &gid)
                                .map_err(|e| MLSError::Internal(format!("load push group: {e:?}")))?
                                .unwrap();
                            let commit_bundle = group
                                .self_update(
                                    &provider,
                                    &pool[actor].signer,
                                    LeafNodeParameters::default(),
                                )
                                .map_err(|e| {
                                    MLSError::Internal(format!("push self_update: {e:?}"))
                                })?;
                            group.merge_pending_commit(&provider).map_err(|e| {
                                MLSError::Internal(format!("push merge self_update: {e:?}"))
                            })?;
                            let ep = group.epoch().as_u64();
                            let c_bytes = commit_bundle
                                .into_commit()
                                .tls_serialize_detached()
                                .map_err(|e| {
                                    MLSError::Internal(format!("ser self_update: {e:?}"))
                                })?;
                            Ok((c_bytes, ep))
                        })
                        .expect("push self_update");
                    drop(push_db);

                    // Primary handle must observe changed data_version on its next write_tx (I7).
                    env.db(actor)
                        .write_tx(|_tx| Ok(()))
                        .expect("primary reconcile write_tx");
                    assert!(
                        evictions.load(Ordering::SeqCst) > ev_before,
                        "I7 violation: primary handle failed to fire eviction hook after PushExtension commit"
                    );

                    env.model.epoch = new_epoch;
                    env.model.state_version += 1;
                    env.slots[actor].local_epoch = Some(new_epoch);
                    env.commit_log.insert(new_epoch, commit_bytes);
                } else {
                    let (commit_bytes, new_epoch) = env
                        .db(actor)
                        .write_tx(|tx| {
                            let provider = tx.openmls_provider();
                            let mut group = MlsGroup::load(provider.storage(), &gid)
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                                .unwrap();
                            let commit_bundle = group
                                .self_update(
                                    &provider,
                                    &pool[actor].signer,
                                    LeafNodeParameters::default(),
                                )
                                .map_err(|e| MLSError::Internal(format!("self_update: {e:?}")))?;
                            group.merge_pending_commit(&provider).map_err(|e| {
                                MLSError::Internal(format!("merge self_update: {e:?}"))
                            })?;
                            let ep = group.epoch().as_u64();
                            let c_bytes = commit_bundle
                                .into_commit()
                                .tls_serialize_detached()
                                .map_err(|e| {
                                    MLSError::Internal(format!("ser self_update: {e:?}"))
                                })?;
                            Ok((c_bytes, ep))
                        })
                        .expect("self_update");

                    env.model.epoch = new_epoch;
                    env.model.state_version += 1;
                    env.slots[actor].local_epoch = Some(new_epoch);
                    env.commit_log.insert(new_epoch, commit_bytes);
                }
                env.catch_up_all_joined();
            }
            MlsOp::SendAndDecryptMessage {
                sender_pick,
                payload_seed,
            } => {
                env.catch_up_all_joined();
                let actors = env.caught_up_active_members();
                let sender = actors[sender_pick % actors.len()];
                let seq = env.next_seq;
                env.next_seq += 1;
                let msg_id = format!("msg-{}-{seq}", env.convo_id);
                let payload = format!("0x0010-msg-{seq}-{payload_seed}");
                let gid = env.gid.clone();
                let convo_id = env.convo_id.clone();
                let epoch = env.model.epoch;

                let ct_bytes = env
                    .db(sender)
                    .write_tx(|tx| {
                        let provider = tx.openmls_provider();
                        let mut group = MlsGroup::load(provider.storage(), &gid)
                            .map_err(|e| MLSError::Internal(format!("load sender group: {e:?}")))?
                            .unwrap();
                        let ct = group
                            .create_message(&provider, &pool[sender].signer, payload.as_bytes())
                            .map_err(|e| MLSError::Internal(format!("create_message: {e:?}")))?
                            .tls_serialize_detached()
                            .map_err(|e| MLSError::Internal(format!("ser app msg: {e:?}")))?;
                        tx.insert_message(&MessageRow {
                            message_id: msg_id.clone(),
                            conversation_id: convo_id.clone(),
                            group_id: gid.as_slice().to_vec(),
                            epoch: epoch as i64,
                            seq,
                            sender_did: pool[sender].did.clone(),
                            sender_device_id: pool[sender].device_id.clone(),
                            plaintext_json: payload.clone(),
                            created_at_ms: BASE_TIME_MS + seq,
                            is_own: true,
                        })?;
                        Ok(ct)
                    })
                    .expect("sender create_message");
                env.slots[sender].seen_message_ids.push(msg_id.clone());

                for &recv in &actors {
                    if recv == sender {
                        continue;
                    }
                    let convo_id_recv = env.convo_id.clone();
                    let decrypted = env
                        .db(recv)
                        .write_tx(|tx| {
                            let provider = tx.openmls_provider();
                            let mut group = MlsGroup::load(provider.storage(), &gid)
                                .map_err(|e| MLSError::Internal(format!("load recv group: {e:?}")))?
                                .unwrap();
                            let msg_in = MlsMessageIn::tls_deserialize_exact(ct_bytes.as_slice())
                                .map_err(|e| {
                                MLSError::Internal(format!("deser app msg: {e:?}"))
                            })?;
                            let proto = ProtocolMessage::try_from(msg_in)
                                .map_err(|e| MLSError::Internal(format!("proto app msg: {e:?}")))?;
                            let pm = group.process_message(&provider, proto).map_err(|e| {
                                MLSError::Internal(format!("decrypt app msg: {e:?}"))
                            })?;
                            let app_bytes = match pm.into_content() {
                                ProcessedMessageContent::ApplicationMessage(app) => {
                                    app.into_bytes()
                                }
                                other => {
                                    return Err(MLSError::Internal(format!(
                                        "expected ApplicationMessage, got {other:?}"
                                    )));
                                }
                            };
                            let text = String::from_utf8(app_bytes)
                                .map_err(|e| MLSError::Internal(format!("utf8: {e}")))?;
                            tx.insert_message(&MessageRow {
                                message_id: msg_id.clone(),
                                conversation_id: convo_id_recv,
                                group_id: gid.as_slice().to_vec(),
                                epoch: epoch as i64,
                                seq,
                                sender_did: pool[sender].did.clone(),
                                sender_device_id: pool[sender].device_id.clone(),
                                plaintext_json: text.clone(),
                                created_at_ms: BASE_TIME_MS + seq,
                                is_own: false,
                            })?;
                            Ok(text)
                        })
                        .expect("receiver decrypt_message");
                    assert_eq!(decrypted, payload);
                    env.slots[recv].seen_message_ids.push(msg_id.clone());
                }
                env.model
                    .transcript_messages
                    .push((sender, epoch, msg_id, payload));
            }
            MlsOp::DbCloseAndReopen {
                member_pick,
                push_extension_mode,
            } => {
                let open_members: Vec<usize> = (0..POOL_SIZE)
                    .filter(|&i| env.pool_guard.dbs[i].is_some())
                    .collect();
                if open_members.is_empty() {
                    continue;
                }
                let m = open_members[member_pick % open_members.len()];
                drop(env.pool_guard.dbs[m].take());
                let mode = if push_extension_mode {
                    OpenMode::PushExtension
                } else {
                    OpenMode::App
                };
                let reopened =
                    MlsAccountDb::open_native(&env.pool_guard.paths[m], &pool[m].db_key_32, mode)
                        .expect("cold reopen SQLCipher db");
                assert_eq!(reopened.mode(), mode);
                if let Some(expected_ep) = env.slots[m].local_epoch {
                    let gid = env.gid.clone();
                    reopened
                        .write_tx(|tx| {
                            let provider = tx.openmls_provider();
                            let g = MlsGroup::load(provider.storage(), &gid)
                                .map_err(|e| {
                                    MLSError::Internal(format!("load after reopen: {e:?}"))
                                })?
                                .unwrap();
                            assert_eq!(g.epoch().as_u64(), expected_ep);
                            Ok(())
                        })
                        .expect("verify group after reopen");
                }
                env.pool_guard.dbs[m] = Some(reopened);
            }
            MlsOp::PrepareForBackgroundAndResume { member_pick } => {
                let open_members: Vec<usize> = (0..POOL_SIZE)
                    .filter(|&i| env.pool_guard.dbs[i].is_some())
                    .collect();
                if open_members.is_empty() {
                    continue;
                }
                let m = open_members[member_pick % open_members.len()];
                let db = env.db(m);
                let report = db
                    .prepare_for_background()
                    .expect("prepare_for_background (I9)");
                assert!(report.handle_closed);
                assert!(!db.is_open());
                assert!(
                    db.write_tx(|_tx| Ok(())).is_err(),
                    "write_tx while suspended must fail closed"
                );
                db.resume_from_background().expect("resume_from_background");
                assert!(db.is_open());
                if let Some(expected_ep) = env.slots[m].local_epoch {
                    let gid = env.gid.clone();
                    db.write_tx(|tx| {
                        let provider = tx.openmls_provider();
                        let g = MlsGroup::load(provider.storage(), &gid)
                            .map_err(|e| MLSError::Internal(format!("load after resume: {e:?}")))?
                            .unwrap();
                        assert_eq!(g.epoch().as_u64(), expected_ep);
                        Ok(())
                    })
                    .expect("verify group after resume");
                }
            }
            MlsOp::JoinAddWireRoundtrip {
                epoch_delta,
                sv_delta,
                gen_delta,
                swap_group_id,
                swap_lifecycle,
                corrupt_kp_ref,
                malformed_coord,
            } => {
                let (gid_bytes, gch, ctag, cur_epoch) =
                    live_group_coord_components(env.db(0), &env.gid);
                let bound_epoch = cur_epoch as i64;
                let bound_sv = env.model.state_version;
                let bound_gen = env.model.generation;
                let kp_ref = [0xAAu8; 32];
                let kp_bytes = vec![0xBBu8; 64];

                let bound_json = coord_json(
                    &env.convo_id,
                    bound_gen,
                    bound_sv,
                    bound_epoch,
                    &gid_bytes,
                    &gch,
                    &ctag,
                    "active",
                );
                let cand_gid: Vec<u8> = if swap_group_id {
                    vec![0xFFu8; 32]
                } else {
                    gid_bytes.clone()
                };
                let cand_lifecycle = if swap_lifecycle {
                    "superseded"
                } else {
                    "active"
                };
                let cand_gen = bound_gen + gen_delta;
                let cand_sv = bound_sv + sv_delta;
                let cand_epoch = bound_epoch + epoch_delta;
                let cand_json = if malformed_coord {
                    json!({
                        "conversationId": &env.convo_id,
                        "generation": cand_gen,
                        "stateVersion": cand_sv,
                        "groupId": "not-a-bytes-object",
                        "epoch": cand_epoch,
                        "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                        "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
                        "lifecycle": cand_lifecycle,
                    })
                } else {
                    coord_json(
                        &env.convo_id,
                        cand_gen,
                        cand_sv,
                        cand_epoch,
                        &cand_gid,
                        &gch,
                        &ctag,
                        cand_lifecycle,
                    )
                };

                let expected_valid = !malformed_coord
                    && gen_delta == 0
                    && sv_delta >= 0
                    && epoch_delta >= 0
                    && !swap_group_id
                    && !swap_lifecycle;

                if !malformed_coord {
                    let bound_view = RecoveryCoordinate {
                        conversation_id: &env.convo_id,
                        generation: bound_gen,
                        state_version: bound_sv,
                        epoch: bound_epoch,
                        group_id: &gid_bytes,
                        group_context_hash: &gch,
                        confirmation_tag: &ctag,
                        lifecycle: "active",
                    };
                    let cand_view = RecoveryCoordinate {
                        conversation_id: &env.convo_id,
                        generation: cand_gen,
                        state_version: cand_sv,
                        epoch: cand_epoch,
                        group_id: &cand_gid,
                        group_context_hash: &gch,
                        confirmation_tag: &ctag,
                        lifecycle: cand_lifecycle,
                    };
                    assert_eq!(
                        recovery_coordinate_admissible(
                            RecoveryKind::JoinAdd,
                            &bound_view,
                            &cand_view,
                        ),
                        expected_valid,
                        "recovery_coordinate_admissible(JoinAdd)"
                    );
                    let exact_same = gen_delta == 0
                        && sv_delta == 0
                        && epoch_delta == 0
                        && !swap_group_id
                        && !swap_lifecycle;
                    assert_eq!(
                        recovery_coordinate_admissible(RecoveryKind::Add, &bound_view, &cand_view),
                        exact_same,
                        "recovery_coordinate_admissible(Add)"
                    );
                    assert_eq!(
                        recovery_coordinate_admissible(
                            RecoveryKind::Replace,
                            &bound_view,
                            &cand_view,
                        ),
                        exact_same,
                        "recovery_coordinate_admissible(Replace)"
                    );
                }

                let own = json!({
                    "recoveryRequestId": "req-wire",
                    "recoveryKind": "joinAdd",
                    "boundCoordinate": bound_json,
                    "boundGeneration": bound_gen,
                    "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
                });
                let body = json!({ "recoveryRequestId": "req-wire" });
                let recip_ref = if corrupt_kp_ref { [0xCCu8; 32] } else { kp_ref };
                let conflicts = own_recovery_welcome_conflicts(&own, &body, &cand_json, &recip_ref);
                assert_eq!(
                    conflicts,
                    !(expected_valid && !corrupt_kp_ref),
                    "own_recovery_welcome_conflicts must fail closed on any mismatch/malformed coord"
                );

                // Also test `authorized_recovery_reservation` with `bound_json` as request coord
                // and `cand_json` as current group coordinate.
                let auth_kp_ref = if corrupt_kp_ref { [0xDDu8; 32] } else { kp_ref };
                let authorization = json!({
                    "recoveryRequestId": "req-wire",
                    "requesterDid": pool[1].did,
                    "requesterDeviceId": pool[1].device_id,
                    "keyId": "k-wire",
                    "authGeneration": 1,
                    "recoveryKind": "joinAdd",
                    "boundGeneration": cand_gen,
                    "keyPackageRef": { "$bytes": STANDARD.encode(auth_kp_ref) },
                });
                let request_view = json!({
                    "recoveryRequestId": "req-wire",
                    "conversationId": &env.convo_id,
                    "requesterDid": pool[1].did,
                    "requesterDeviceId": pool[1].device_id,
                    "recoveryKind": "joinAdd",
                    "status": "open",
                    "boundCoordinate": bound_json,
                    "boundGeneration": cand_gen,
                    "reservation": {
                        "recoveryRequestId": "req-wire",
                        "conversationId": &env.convo_id,
                        "requesterDid": pool[1].did,
                        "requesterDeviceId": pool[1].device_id,
                        "requesterKeyId": "k-wire",
                        "requesterAuthGeneration": 1,
                        "boundCoordinate": bound_json,
                        "keyPackage": { "bytes": { "$bytes": STANDARD.encode(&kp_bytes) } },
                        "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
                    }
                });
                let res = authorized_recovery_reservation(
                    &authorization,
                    &request_view,
                    &cand_json,
                    &cand_json,
                    &env.convo_id,
                );
                assert_eq!(
                    res.is_ok(),
                    expected_valid && !corrupt_kp_ref,
                    "authorized_recovery_reservation result mismatch: {res:?}"
                );
            }
        }
    }

    // Drain any remaining buffered welcomes (including delayed/out-of-order burst welcomes)
    // and assert full convergence across all active members and SQLCipher databases.
    while !env.pending_welcomes.is_empty() {
        env.deliver_welcome(0);
    }
    env.verify_all_caught_up_invariants();
}

fn mls_proptest_config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(32);
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(mls_proptest_config())]
    #[test]
    fn mls_group_0x0010_sqlcipher_state_machine(
        ops in proptest::collection::vec(mls_op_strategy(), 4..=7)
    ) {
        run_mls_ops(&ops);
    }
}
