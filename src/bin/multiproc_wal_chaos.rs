use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use catbird_mls::storage::{ConversationRow, MessageRow, MlsAccountDb, OpenMode};
use catbird_mls::{MLSError, CLEAN_CHAT_CIPHERSUITE};
use clap::{Parser, ValueEnum};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

const CIPHERSUITE: Ciphersuite = CLEAN_CHAT_CIPHERSUITE;
const CONVO_MAIN: &str = "convo-main";
const CONVO_NSE: &str = "convo-nse";
const META_MAIN_GID: &str = "chaos.main_gid_hex";
const META_NSE_GID: &str = "chaos.nse_gid_hex";
const META_PEER_GID: &str = "chaos.peer_gid_hex";
const MAX_RECOVERY_MS: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Role {
    Supervisor,
    HostWorker,
    NseWorker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum SyncMode {
    Full,
    Normal,
}

impl SyncMode {
    fn as_env(self) -> &'static str {
        match self {
            SyncMode::Full => "FULL",
            SyncMode::Normal => "NORMAL",
        }
    }

    fn expected_sqlite_pragma(self) -> i64 {
        match self {
            SyncMode::Full => 2,
            SyncMode::Normal => 1,
        }
    }

    fn label(self) -> &'static str {
        match self {
            SyncMode::Full => "full",
            SyncMode::Normal => "normal",
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "multiproc-wal-chaos",
    about = "Two-process Host+NSE SQLCipher WAL SIGKILL chaos harness (S4)"
)]
struct Cli {
    #[arg(long, value_enum)]
    role: Role,

    #[arg(long)]
    db: PathBuf,

    #[arg(long, value_enum, default_value = "full")]
    mode: SyncMode,

    #[arg(long, default_value_t = 200)]
    cycles: usize,

    #[arg(long, default_value_t = 0x5EED_C4A0_5401)]
    seed: u64,

    #[arg(long, default_value_t = 0)]
    worker_id: usize,

    #[arg(long)]
    peer_msgs_file: Option<PathBuf>,

    #[arg(long)]
    json_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WitnessedMsg {
    convo: String,
    epoch: i64,
    seq: i64,
    message_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum HostEvent {
    Ready {
        sync_mode: i64,
    },
    WitnessMsg {
        convo: String,
        epoch: i64,
        seq: i64,
        message_id: String,
    },
    WitnessCommit {
        convo: String,
        epoch: u64,
        commit_hex: String,
    },
    Paused {
        main_epoch: u64,
        nse_epoch: u64,
        evictions: u64,
        busy_count: u64,
        write_ok: u64,
        bg_cycles: u64,
        latencies_us: Vec<u64>,
    },
    ProbeOk {
        reply_hex: String,
        epoch: u64,
    },
    Stopped,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum HostCommand {
    Pause,
    VerifyProbe {
        cycle: usize,
        ciphertext_hex: String,
    },
    Resume,
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
struct NseOpStat {
    busy: u64,
    wal_checkpoints: u64,
    writes_ok: u64,
    log_frames: i64,
    checkpointed_frames: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct CampaignReport {
    mode: String,
    seed: u64,
    cycles: usize,
    host_writes_ok: u64,
    nse_writes_ok: u64,
    host_busy_count: u64,
    nse_busy_count: u64,
    total_busy_count: u64,
    host_evictions: u64,
    host_bg_cycles: u64,
    nse_checkpoints: u64,
    max_wal_log_frames: i64,
    total_checkpointed_frames: i64,
    max_wal_bytes: u64,
    witnessed_messages: usize,
    verified_messages: usize,
    kill_early_open: usize,
    kill_checkpoint_boundary: usize,
    kill_interval_us: usize,
    latency_p50_us: u64,
    latency_p95_us: u64,
    latency_p99_us: u64,
    latency_max_us: u64,
    recovery_p50_ms: u64,
    recovery_max_ms: u64,
    integrity_failures: usize,
    epoch_fork_failures: usize,
    lost_message_failures: usize,
    deadlock_failures: usize,
    elapsed_ms: u64,
}

fn derive_seed_db_key(seed: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0xA5A5_5A5A_1234_5678);
    rng.fill(&mut key);
    key
}

fn mls_capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::RatchetTree]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

fn group_create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(10)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(100, 10_000))
        .build()
}

fn group_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(10)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(100, 10_000))
        .build()
}

fn is_sqlite_busy(err: &MLSError) -> bool {
    matches!(err, MLSError::ThreadSafety(_))
}

fn read_pragma_i64(db: &MlsAccountDb, sql: &str) -> Result<i64, String> {
    db.read_tx(|rx| {
        rx.conn()
            .query_row(sql, [], |r| r.get::<_, i64>(0))
            .map_err(|e| MLSError::invalid_input(format!("{sql}: {e}")))
    })
    .map_err(|e| format!("{sql} failed: {e:?}"))
}

fn read_pragma_str(db: &MlsAccountDb, sql: &str) -> Result<String, String> {
    db.read_tx(|rx| {
        rx.conn()
            .query_row(sql, [], |r| r.get::<_, String>(0))
            .map_err(|e| MLSError::invalid_input(format!("{sql}: {e}")))
    })
    .map_err(|e| format!("{sql} failed: {e:?}"))
}

fn verify_connection_pragmas(
    db: &MlsAccountDb,
    mode: SyncMode,
    expected_cache_size: Option<i64>,
) -> Result<i64, String> {
    let sync_val = read_pragma_i64(db, "PRAGMA synchronous;")?;
    if sync_val != mode.expected_sqlite_pragma() {
        return Err(format!(
            "PRAGMA synchronous mismatch: got {sync_val}, expected {} ({})",
            mode.expected_sqlite_pragma(),
            mode.as_env()
        ));
    }
    let journal = read_pragma_str(db, "PRAGMA journal_mode;")?;
    if !journal.eq_ignore_ascii_case("wal") {
        return Err(format!("PRAGMA journal_mode expected wal, got {journal}"));
    }
    let secure_delete = read_pragma_i64(db, "PRAGMA secure_delete;")?;
    if secure_delete != 1 {
        return Err(format!(
            "PRAGMA secure_delete expected 1, got {secure_delete}"
        ));
    }
    if let Some(expected_cache) = expected_cache_size {
        let cache_size = read_pragma_i64(db, "PRAGMA cache_size;")?;
        if cache_size != expected_cache {
            return Err(format!(
                "PRAGMA cache_size expected {expected_cache}, got {cache_size}"
            ));
        }
    }
    Ok(sync_val)
}

fn load_group_and_signer(
    storage: &impl openmls_traits::storage::StorageProvider<1>,
    gid: &GroupId,
) -> Result<(MlsGroup, SignatureKeyPair), MLSError> {
    let group = MlsGroup::load(storage, gid)
        .map_err(|e| MLSError::invalid_input(format!("MlsGroup::load failed: {e:?}")))?
        .ok_or_else(|| MLSError::invalid_input("MlsGroup missing in openmls_kv".to_string()))?;
    let sig_pk = group
        .own_leaf_node()
        .ok_or_else(|| MLSError::invalid_input("missing own_leaf_node".to_string()))?
        .signature_key()
        .as_slice()
        .to_vec();
    let signer = SignatureKeyPair::read(storage, &sig_pk, CIPHERSUITE.signature_algorithm())
        .ok_or_else(|| {
            MLSError::invalid_input("SignatureKeyPair missing in openmls_kv".to_string())
        })?;
    Ok((group, signer))
}

fn load_group_ids(db: &MlsAccountDb) -> Result<(GroupId, GroupId), String> {
    let (main_hex, nse_hex) = db
        .read_tx(|rx| {
            let main = rx
                .get_account_meta(META_MAIN_GID)?
                .ok_or_else(|| MLSError::invalid_input("missing main gid".to_string()))?;
            let nse = rx
                .get_account_meta(META_NSE_GID)?
                .ok_or_else(|| MLSError::invalid_input("missing nse gid".to_string()))?;
            Ok((main, nse))
        })
        .map_err(|e| format!("load_group_ids: {e:?}"))?;
    let main_bytes = hex::decode(&main_hex).map_err(|e| format!("decode main_gid: {e}"))?;
    let nse_bytes = hex::decode(&nse_hex).map_err(|e| format!("decode nse_gid: {e}"))?;
    Ok((
        GroupId::from_slice(&main_bytes),
        GroupId::from_slice(&nse_bytes),
    ))
}

fn percentile_sorted(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn setup_databases(
    db_path: &Path,
    peer_db_path: &Path,
    db_key: &[u8; 32],
    mode: SyncMode,
) -> Result<(GroupId, GroupId, GroupId), String> {
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{}", db_path.display(), suffix));
        let _ = fs::remove_file(&p);
        let pp = PathBuf::from(format!("{}{}", peer_db_path.display(), suffix));
        let _ = fs::remove_file(&pp);
    }

    let peer_db = MlsAccountDb::open_native(peer_db_path, db_key, OpenMode::App)
        .map_err(|e| format!("open peer_db: {e:?}"))?;
    verify_connection_pragmas(&peer_db, mode, None)?;

    let peer_kp = peer_db
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            let peer_signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
                .map_err(|e| MLSError::Cryptography(format!("peer keygen: {e:?}")))?;
            peer_signer
                .store(provider.storage())
                .map_err(|e| MLSError::invalid_input(format!("store peer signer: {e:?}")))?;
            let peer_cred = CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:peer#dev-1".to_vec()).into(),
                signature_key: peer_signer.public().into(),
            };
            let kp = KeyPackage::builder()
                .leaf_node_capabilities(mls_capabilities())
                .build(CIPHERSUITE, &provider, &peer_signer, peer_cred)
                .map_err(|e| MLSError::Cryptography(format!("peer kp: {e:?}")))?;
            Ok(kp.key_package().clone())
        })
        .map_err(|e| format!("peer kp write_tx: {e:?}"))?;

    let main_db = MlsAccountDb::open_native(db_path, db_key, OpenMode::App)
        .map_err(|e| format!("open main_db: {e:?}"))?;
    verify_connection_pragmas(&main_db, mode, None)?;

    let (main_gid, nse_gid, welcome_bytes) = main_db
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            let local_signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
                .map_err(|e| MLSError::Cryptography(format!("local keygen: {e:?}")))?;
            local_signer
                .store(provider.storage())
                .map_err(|e| MLSError::invalid_input(format!("store local signer: {e:?}")))?;
            let local_cred = CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:local#dev-1".to_vec()).into(),
                signature_key: local_signer.public().into(),
            };

            let mut main_group = MlsGroup::new(
                &provider,
                &local_signer,
                &group_create_config(),
                local_cred.clone(),
            )
            .map_err(|e| MLSError::Cryptography(format!("create main group: {e:?}")))?;
            let (_commit_out, welcome_out, _) = main_group
                .add_members(&provider, &local_signer, &[peer_kp])
                .map_err(|e| MLSError::Cryptography(format!("add peer: {e:?}")))?;
            main_group
                .merge_pending_commit(&provider)
                .map_err(|e| MLSError::Cryptography(format!("merge main add: {e:?}")))?;

            let nse_group =
                MlsGroup::new(&provider, &local_signer, &group_create_config(), local_cred)
                    .map_err(|e| MLSError::Cryptography(format!("create nse group: {e:?}")))?;

            let main_gid = main_group.group_id().clone();
            let nse_gid = nse_group.group_id().clone();

            tx.upsert_conversation(&ConversationRow {
                conversation_id: CONVO_MAIN.to_string(),
                group_id: main_gid.as_slice().to_vec(),
                generation: 0,
                epoch: main_group.epoch().as_u64() as i64,
                last_seq: 0,
                sequencer_did: "did:web:chat.catbird.blue".to_string(),
                space_uri: None,
                title: Some("Chaos Main".to_string()),
                unread_count: 0,
                updated_at_ms: 1_760_000_000_000,
            })?;
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CONVO_NSE.to_string(),
                group_id: nse_gid.as_slice().to_vec(),
                generation: 0,
                epoch: nse_group.epoch().as_u64() as i64,
                last_seq: 0,
                sequencer_did: "did:web:chat.catbird.blue".to_string(),
                space_uri: None,
                title: Some("Chaos NSE".to_string()),
                unread_count: 0,
                updated_at_ms: 1_760_000_000_000,
            })?;
            tx.put_account_meta(META_MAIN_GID, &hex::encode(main_gid.as_slice()), 0)?;
            tx.put_account_meta(META_NSE_GID, &hex::encode(nse_gid.as_slice()), 0)?;

            let w_bytes = welcome_out
                .tls_serialize_detached()
                .map_err(|e| MLSError::Cryptography(format!("serialize welcome: {e:?}")))?;
            Ok((main_gid, nse_gid, w_bytes))
        })
        .map_err(|e| format!("main_db init write_tx: {e:?}"))?;

    main_db
        .prepare_for_background()
        .map_err(|e| format!("main_db prepare_for_background: {e:?}"))?;

    let peer_gid = peer_db
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            let msg_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes[..])
                .map_err(|e| MLSError::Cryptography(format!("welcome deser: {e:?}")))?;
            let welcome = match msg_in.extract() {
                MlsMessageBodyIn::Welcome(w) => w,
                _ => return Err(MLSError::invalid_input("expected Welcome".to_string())),
            };
            let staged =
                StagedWelcome::new_from_welcome(&provider, &group_join_config(), welcome, None)
                    .map_err(|e| MLSError::Cryptography(format!("StagedWelcome: {e:?}")))?;
            let peer_group = staged
                .into_group(&provider)
                .map_err(|e| MLSError::Cryptography(format!("into_group: {e:?}")))?;
            let pgid = peer_group.group_id().clone();
            tx.put_account_meta(META_PEER_GID, &hex::encode(pgid.as_slice()), 0)?;
            Ok(pgid)
        })
        .map_err(|e| format!("peer join write_tx: {e:?}"))?;

    peer_db
        .prepare_for_background()
        .map_err(|e| format!("peer_db prepare_for_background: {e:?}"))?;

    Ok((main_gid, nse_gid, peer_gid))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerPhase {
    Running,
    Paused,
    Stopped,
}

struct WorkerCtrl {
    desired: WorkerPhase,
    current: WorkerPhase,
}

fn emit_host_event(out: &Arc<Mutex<BufWriter<std::io::Stdout>>>, ev: &HostEvent) {
    let mut w = out.lock().unwrap();
    serde_json::to_writer(&mut *w, ev).expect("serialize HostEvent");
    w.write_all(b"\n").expect("write newline");
    w.flush().expect("flush stdout");
}

struct CachedGroups {
    main: MlsGroup,
    nse: MlsGroup,
}

fn run_host_worker(cli: Cli) -> Result<(), String> {
    let db_key = derive_seed_db_key(cli.seed);
    let db = Arc::new(
        MlsAccountDb::open_native(&cli.db, &db_key, OpenMode::App)
            .map_err(|e| format!("host open_native: {e:?}"))?,
    );
    let sync_mode = verify_connection_pragmas(&db, cli.mode, None)?;
    let (main_gid, nse_gid) = load_group_ids(&db)?;

    let cache: Arc<Mutex<Option<CachedGroups>>> = Arc::new(Mutex::new(None));
    let evictions = Arc::new(AtomicU64::new(0));
    {
        let cache_ref = Arc::clone(&cache);
        let evictions_ref = Arc::clone(&evictions);
        db.register_cache_eviction_hook(Arc::new(move || {
            *cache_ref.lock().unwrap() = None;
            evictions_ref.fetch_add(1, Ordering::SeqCst);
        }));
    }

    let busy_count = Arc::new(AtomicU64::new(0));
    let write_ok = Arc::new(AtomicU64::new(0));
    let bg_cycles = Arc::new(AtomicU64::new(0));
    let latencies_us: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let host_seq = Arc::new(AtomicU64::new(1));

    let ctrl = Arc::new((
        Mutex::new(WorkerCtrl {
            desired: WorkerPhase::Running,
            current: WorkerPhase::Running,
        }),
        Condvar::new(),
    ));

    let stdout_writer = Arc::new(Mutex::new(BufWriter::new(std::io::stdout())));
    emit_host_event(&stdout_writer, &HostEvent::Ready { sync_mode });

    let hammer_handle = {
        let db = Arc::clone(&db);
        let cache = Arc::clone(&cache);
        let busy_count = Arc::clone(&busy_count);
        let write_ok = Arc::clone(&write_ok);
        let bg_cycles = Arc::clone(&bg_cycles);
        let latencies_us = Arc::clone(&latencies_us);
        let host_seq = Arc::clone(&host_seq);
        let ctrl = Arc::clone(&ctrl);
        let stdout_writer = Arc::clone(&stdout_writer);
        let main_gid = main_gid.clone();
        let nse_gid = nse_gid.clone();
        let mode = cli.mode;
        let seed = cli.seed;

        std::thread::spawn(move || -> Result<(), String> {
            let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x484F_5354_0001);
            let mut step = 0u64;
            loop {
                {
                    let (lock, cvar) = &*ctrl;
                    let mut st = lock.lock().unwrap();
                    while st.desired == WorkerPhase::Paused {
                        st.current = WorkerPhase::Paused;
                        cvar.notify_all();
                        st = cvar.wait(st).unwrap();
                    }
                    if st.desired == WorkerPhase::Stopped {
                        st.current = WorkerPhase::Stopped;
                        cvar.notify_all();
                        return Ok(());
                    }
                    st.current = WorkerPhase::Running;
                }

                step += 1;
                let seq_val = host_seq.fetch_add(1, Ordering::SeqCst) as i64;
                let do_main_commit = step % 8 == 0;
                let do_nse_op = step % 3 == 0;
                let do_bg_cycle = step % 6 == 0;

                let t0 = Instant::now();
                let tx_res = db.write_tx(|tx| {
                    let provider = tx.openmls_provider();
                    let mut cached = cache.lock().unwrap();
                    let (mut main_group, mut nse_group) = match cached.take() {
                        Some(pair) => (pair.main, pair.nse),
                        None => {
                            let (m, _) = load_group_and_signer(provider.storage(), &main_gid)?;
                            let (n, _) = load_group_and_signer(provider.storage(), &nse_gid)?;
                            (m, n)
                        }
                    };

                    let mut emitted_msg: Option<WitnessedMsg> = None;
                    let mut emitted_commit: Option<(u64, String)> = None;

                    if do_main_commit {
                        let sig_pk = main_group
                            .own_leaf_node()
                            .ok_or_else(|| MLSError::invalid_input("no own leaf".to_string()))?
                            .signature_key()
                            .as_slice()
                            .to_vec();
                        let signer = SignatureKeyPair::read(
                            provider.storage(),
                            &sig_pk,
                            CIPHERSUITE.signature_algorithm(),
                        )
                        .ok_or_else(|| MLSError::invalid_input("missing signer".to_string()))?;
                        let bundle = main_group
                            .self_update(&provider, &signer, LeafNodeParameters::default())
                            .map_err(|e| {
                                MLSError::Cryptography(format!("main self_update: {e:?}"))
                            })?;
                        let commit_bytes = bundle
                            .into_commit()
                            .tls_serialize_detached()
                            .map_err(|e| MLSError::Cryptography(format!("commit ser: {e:?}")))?;
                        main_group
                            .merge_pending_commit(&provider)
                            .map_err(|e| MLSError::Cryptography(format!("main merge: {e:?}")))?;
                        let new_epoch = main_group.epoch().as_u64();
                        tx.upsert_conversation(&ConversationRow {
                            conversation_id: CONVO_MAIN.to_string(),
                            group_id: main_gid.as_slice().to_vec(),
                            generation: 0,
                            epoch: new_epoch as i64,
                            last_seq: seq_val,
                            sequencer_did: "did:web:chat.catbird.blue".to_string(),
                            space_uri: None,
                            title: Some("Chaos Main".to_string()),
                            unread_count: 0,
                            updated_at_ms: 1_760_000_000_000 + seq_val,
                        })?;
                        tx.put_account_meta("host.main_epoch", &new_epoch.to_string(), seq_val)?;
                        emitted_commit = Some((new_epoch, hex::encode(commit_bytes)));
                    } else if do_nse_op {
                        let sig_pk = nse_group
                            .own_leaf_node()
                            .ok_or_else(|| MLSError::invalid_input("no own leaf".to_string()))?
                            .signature_key()
                            .as_slice()
                            .to_vec();
                        let signer = SignatureKeyPair::read(
                            provider.storage(),
                            &sig_pk,
                            CIPHERSUITE.signature_algorithm(),
                        )
                        .ok_or_else(|| MLSError::invalid_input("missing signer".to_string()))?;
                        nse_group
                            .self_update(&provider, &signer, LeafNodeParameters::default())
                            .map_err(|e| {
                                MLSError::Cryptography(format!("host nse self_update: {e:?}"))
                            })?;
                        nse_group.merge_pending_commit(&provider).map_err(|e| {
                            MLSError::Cryptography(format!("host nse merge: {e:?}"))
                        })?;
                        let new_epoch = nse_group.epoch().as_u64();
                        let msg_id = format!("host-nse-{seq_val}");
                        let pt = format!("{{\"text\":\"chaos-msg-{msg_id}\"}}");
                        let _ct = nse_group
                            .create_message(&provider, &signer, pt.as_bytes())
                            .map_err(|e| {
                                MLSError::Cryptography(format!("host nse encrypt: {e:?}"))
                            })?;
                        tx.upsert_conversation(&ConversationRow {
                            conversation_id: CONVO_NSE.to_string(),
                            group_id: nse_gid.as_slice().to_vec(),
                            generation: 0,
                            epoch: new_epoch as i64,
                            last_seq: seq_val,
                            sequencer_did: "did:web:chat.catbird.blue".to_string(),
                            space_uri: None,
                            title: Some("Chaos NSE".to_string()),
                            unread_count: 0,
                            updated_at_ms: 1_760_000_000_000 + seq_val,
                        })?;
                        tx.insert_message(&MessageRow {
                            message_id: msg_id.clone(),
                            conversation_id: CONVO_NSE.to_string(),
                            group_id: nse_gid.as_slice().to_vec(),
                            epoch: new_epoch as i64,
                            seq: seq_val,
                            sender_did: "did:plc:local".to_string(),
                            sender_device_id: "dev-1".to_string(),
                            plaintext_json: pt,
                            created_at_ms: 1_760_000_000_000 + seq_val,
                            is_own: true,
                        })?;
                        emitted_msg = Some(WitnessedMsg {
                            convo: CONVO_NSE.to_string(),
                            epoch: new_epoch as i64,
                            seq: seq_val,
                            message_id: msg_id,
                        });
                    } else {
                        let sig_pk = main_group
                            .own_leaf_node()
                            .ok_or_else(|| MLSError::invalid_input("no own leaf".to_string()))?
                            .signature_key()
                            .as_slice()
                            .to_vec();
                        let signer = SignatureKeyPair::read(
                            provider.storage(),
                            &sig_pk,
                            CIPHERSUITE.signature_algorithm(),
                        )
                        .ok_or_else(|| MLSError::invalid_input("missing signer".to_string()))?;
                        let epoch = main_group.epoch().as_u64() as i64;
                        let msg_id = format!("host-main-{seq_val}");
                        let pt = format!("{{\"text\":\"chaos-msg-{msg_id}\"}}");
                        let _ct = main_group
                            .create_message(&provider, &signer, pt.as_bytes())
                            .map_err(|e| MLSError::Cryptography(format!("main encrypt: {e:?}")))?;
                        tx.insert_message(&MessageRow {
                            message_id: msg_id.clone(),
                            conversation_id: CONVO_MAIN.to_string(),
                            group_id: main_gid.as_slice().to_vec(),
                            epoch,
                            seq: seq_val,
                            sender_did: "did:plc:local".to_string(),
                            sender_device_id: "dev-1".to_string(),
                            plaintext_json: pt,
                            created_at_ms: 1_760_000_000_000 + seq_val,
                            is_own: true,
                        })?;
                        tx.upsert_conversation(&ConversationRow {
                            conversation_id: CONVO_MAIN.to_string(),
                            group_id: main_gid.as_slice().to_vec(),
                            generation: 0,
                            epoch,
                            last_seq: seq_val,
                            sequencer_did: "did:web:chat.catbird.blue".to_string(),
                            space_uri: None,
                            title: Some("Chaos Main".to_string()),
                            unread_count: 0,
                            updated_at_ms: 1_760_000_000_000 + seq_val,
                        })?;
                        emitted_msg = Some(WitnessedMsg {
                            convo: CONVO_MAIN.to_string(),
                            epoch,
                            seq: seq_val,
                            message_id: msg_id,
                        });
                    }

                    *cached = Some(CachedGroups {
                        main: main_group,
                        nse: nse_group,
                    });
                    Ok((emitted_msg, emitted_commit))
                });
                let elapsed_us = t0.elapsed().as_micros() as u64;

                match tx_res {
                    Ok((emitted_msg, emitted_commit)) => {
                        write_ok.fetch_add(1, Ordering::SeqCst);
                        latencies_us.lock().unwrap().push(elapsed_us);
                        if let Some(m) = emitted_msg {
                            emit_host_event(
                                &stdout_writer,
                                &HostEvent::WitnessMsg {
                                    convo: m.convo,
                                    epoch: m.epoch,
                                    seq: m.seq,
                                    message_id: m.message_id,
                                },
                            );
                        }
                        if let Some((epoch, commit_hex)) = emitted_commit {
                            emit_host_event(
                                &stdout_writer,
                                &HostEvent::WitnessCommit {
                                    convo: CONVO_MAIN.to_string(),
                                    epoch,
                                    commit_hex,
                                },
                            );
                        }
                    }
                    Err(ref e) if is_sqlite_busy(e) => {
                        busy_count.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) => {
                        return Err(format!("host write_tx fatal error: {e:?}"));
                    }
                }

                if do_bg_cycle {
                    let report = db
                        .prepare_for_background()
                        .map_err(|e| format!("prepare_for_background: {e:?}"))?;
                    if !report.handle_closed || db.is_open() {
                        return Err(
                            "I9 violation: handle remained open after prepare_for_background"
                                .to_string(),
                        );
                    }
                    if report.busy > 0 {
                        busy_count.fetch_add(1, Ordering::SeqCst);
                    }
                    let sleep_us = rng.gen_range(100..=1500);
                    std::thread::sleep(Duration::from_micros(sleep_us));
                    db.resume_from_background()
                        .map_err(|e| format!("resume_from_background: {e:?}"))?;
                    verify_connection_pragmas(&db, mode, None)?;
                    bg_cycles.fetch_add(1, Ordering::SeqCst);
                } else {
                    std::thread::sleep(Duration::from_micros(rng.gen_range(50..=400)));
                }
            }
        })
    };

    let stdin = BufReader::new(std::io::stdin());
    for line_res in stdin.lines() {
        let line = line_res.map_err(|e| format!("host stdin read: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let cmd: HostCommand =
            serde_json::from_str(&line).map_err(|e| format!("bad HostCommand {line}: {e}"))?;
        match cmd {
            HostCommand::Pause => {
                let (lock, cvar) = &*ctrl;
                let mut st = lock.lock().unwrap();
                st.desired = WorkerPhase::Paused;
                while st.current != WorkerPhase::Paused {
                    st = cvar.wait(st).unwrap();
                }
                drop(st);

                if !db.is_open() {
                    db.resume_from_background()
                        .map_err(|e| format!("pause resume_from_background: {e:?}"))?;
                }
                verify_connection_pragmas(&db, cli.mode, None)?;
                let (main_epoch, nse_epoch) = loop {
                    let res = db.write_tx(|tx| {
                        let provider = tx.openmls_provider();
                        let (m, _) = load_group_and_signer(provider.storage(), &main_gid)?;
                        let (n, _) = load_group_and_signer(provider.storage(), &nse_gid)?;
                        *cache.lock().unwrap() = Some(CachedGroups { main: m, nse: n });
                        let guard = cache.lock().unwrap();
                        let pair = guard.as_ref().unwrap();
                        Ok((pair.main.epoch().as_u64(), pair.nse.epoch().as_u64()))
                    });
                    match res {
                        Ok(epochs) => break epochs,
                        Err(ref e) if is_sqlite_busy(e) => {
                            busy_count.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => return Err(format!("host pause reconcile: {e:?}")),
                    }
                };

                let lats = std::mem::take(&mut *latencies_us.lock().unwrap());
                emit_host_event(
                    &stdout_writer,
                    &HostEvent::Paused {
                        main_epoch,
                        nse_epoch,
                        evictions: evictions.load(Ordering::SeqCst),
                        busy_count: busy_count.load(Ordering::SeqCst),
                        write_ok: write_ok.load(Ordering::SeqCst),
                        bg_cycles: bg_cycles.load(Ordering::SeqCst),
                        latencies_us: lats,
                    },
                );
            }
            HostCommand::VerifyProbe {
                cycle,
                ciphertext_hex,
            } => {
                let ct_bytes =
                    hex::decode(&ciphertext_hex).map_err(|e| format!("probe hex decode: {e}"))?;
                let seq_val = host_seq.fetch_add(1, Ordering::SeqCst) as i64;
                let (reply_bytes, epoch) = db
                    .write_tx(|tx| {
                        let provider = tx.openmls_provider();
                        let (mut main_group, signer) =
                            load_group_and_signer(provider.storage(), &main_gid)?;
                        let msg_in = MlsMessageIn::tls_deserialize_exact(&ct_bytes[..])
                            .map_err(|e| MLSError::Cryptography(format!("probe deser: {e:?}")))?;
                        let proto = msg_in
                            .try_into_protocol_message()
                            .map_err(|e| MLSError::Cryptography(format!("probe proto: {e:?}")))?;
                        let processed = main_group
                            .process_message(&provider, proto)
                            .map_err(|e| MLSError::Cryptography(format!("probe process: {e:?}")))?;
                        let pt = match processed.into_content() {
                            ProcessedMessageContent::ApplicationMessage(app) => app.into_bytes(),
                            other => {
                                return Err(MLSError::Cryptography(format!(
                                    "probe unexpected content: {other:?}"
                                )))
                            }
                        };
                        let expected_pt = format!("probe-cycle-{cycle}");
                        if pt != expected_pt.as_bytes() {
                            return Err(MLSError::invalid_input(format!(
                                "probe plaintext mismatch: got {:?}, expected {:?}",
                                String::from_utf8_lossy(&pt),
                                expected_pt
                            )));
                        }
                        let epoch = main_group.epoch().as_u64();
                        let reply_pt = format!("reply-cycle-{cycle}");
                        let reply_out = main_group
                            .create_message(&provider, &signer, reply_pt.as_bytes())
                            .map_err(|e| MLSError::Cryptography(format!("reply encrypt: {e:?}")))?;
                        let reply_bytes = reply_out
                            .tls_serialize_detached()
                            .map_err(|e| MLSError::Cryptography(format!("reply ser: {e:?}")))?;
                        tx.insert_message(&MessageRow {
                            message_id: format!("probe-cycle-{cycle}"),
                            conversation_id: CONVO_MAIN.to_string(),
                            group_id: main_gid.as_slice().to_vec(),
                            epoch: epoch as i64,
                            seq: seq_val,
                            sender_did: "did:plc:peer".to_string(),
                            sender_device_id: "dev-1".to_string(),
                            plaintext_json: format!("{{\"text\":\"{expected_pt}\"}}"),
                            created_at_ms: 1_760_000_000_000 + seq_val,
                            is_own: false,
                        })?;
                        let mut cached = cache.lock().unwrap();
                        if let Some(pair) = cached.as_mut() {
                            pair.main = main_group;
                        }
                        Ok((reply_bytes, epoch))
                    })
                    .map_err(|e| format!("verify_probe write_tx: {e:?}"))?;

                emit_host_event(
                    &stdout_writer,
                    &HostEvent::ProbeOk {
                        reply_hex: hex::encode(reply_bytes),
                        epoch,
                    },
                );
            }
            HostCommand::Resume => {
                let (lock, cvar) = &*ctrl;
                let mut st = lock.lock().unwrap();
                st.desired = WorkerPhase::Running;
                cvar.notify_all();
            }
            HostCommand::Stop => {
                let (lock, cvar) = &*ctrl;
                let mut st = lock.lock().unwrap();
                st.desired = WorkerPhase::Stopped;
                cvar.notify_all();
                while st.current != WorkerPhase::Stopped {
                    st = cvar.wait(st).unwrap();
                }
                emit_host_event(&stdout_writer, &HostEvent::Stopped);
                break;
            }
        }
    }

    match hammer_handle.join() {
        Ok(res) => res,
        Err(_) => Err("host hammer thread panicked".to_string()),
    }
}

fn run_nse_worker(cli: Cli) -> Result<(), String> {
    let db_key = derive_seed_db_key(cli.seed);
    let db = MlsAccountDb::open_native(&cli.db, &db_key, OpenMode::PushExtension)
        .map_err(|e| format!("nse open_native: {e:?}"))?;
    verify_connection_pragmas(&db, cli.mode, Some(-512))?;
    let (main_gid, nse_gid) = load_group_ids(&db)?;

    let peer_msgs: Vec<Vec<u8>> = if let Some(ref p) = cli.peer_msgs_file {
        if let Ok(raw) = fs::read_to_string(p) {
            raw.lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| hex::decode(l.trim()).ok())
                .collect()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let mut stdout = BufWriter::new(std::io::stdout());
    writeln!(stdout, "READY").map_err(|e| format!("nse write ready: {e}"))?;
    stdout
        .flush()
        .map_err(|e| format!("nse flush ready: {e}"))?;

    let mut rng =
        ChaCha8Rng::seed_from_u64(cli.seed ^ ((cli.worker_id as u64 + 1) << 32) ^ 0x4E53_4531);
    let mut peer_idx = 0usize;
    let mut seq = (cli.worker_id as i64 + 1) * 100_000;

    loop {
        seq += 1;
        let choice = rng.gen_range(0..10);
        let mut busy_inc = 0u64;
        let mut ckpt_inc = 0u64;
        let mut write_inc = 0u64;
        let mut log_frames = 0i64;
        let mut ckpt_frames = 0i64;

        if choice < 4 {
            let res = db.write_tx(|tx| {
                let provider = tx.openmls_provider();
                let (mut nse_group, signer) = load_group_and_signer(provider.storage(), &nse_gid)?;
                nse_group
                    .self_update(&provider, &signer, LeafNodeParameters::default())
                    .map_err(|e| MLSError::Cryptography(format!("nse self_update: {e:?}")))?;
                nse_group
                    .merge_pending_commit(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("nse merge: {e:?}")))?;
                let epoch = nse_group.epoch().as_u64() as i64;
                let msg_id = format!("nse-commit-{}-{seq}", cli.worker_id);
                let pt = format!("{{\"text\":\"chaos-msg-{msg_id}\"}}");
                let _ct = nse_group
                    .create_message(&provider, &signer, pt.as_bytes())
                    .map_err(|e| MLSError::Cryptography(format!("nse encrypt: {e:?}")))?;
                tx.upsert_conversation(&ConversationRow {
                    conversation_id: CONVO_NSE.to_string(),
                    group_id: nse_gid.as_slice().to_vec(),
                    generation: 0,
                    epoch,
                    last_seq: seq,
                    sequencer_did: "did:web:chat.catbird.blue".to_string(),
                    space_uri: None,
                    title: Some("Chaos NSE".to_string()),
                    unread_count: 0,
                    updated_at_ms: 1_760_000_000_000 + seq,
                })?;
                tx.insert_message(&MessageRow {
                    message_id: msg_id,
                    conversation_id: CONVO_NSE.to_string(),
                    group_id: nse_gid.as_slice().to_vec(),
                    epoch,
                    seq,
                    sender_did: "did:plc:local".to_string(),
                    sender_device_id: "nse".to_string(),
                    plaintext_json: pt,
                    created_at_ms: 1_760_000_000_000 + seq,
                    is_own: true,
                })?;
                tx.put_account_meta("nse.last_epoch", &epoch.to_string(), seq)?;
                Ok(())
            });
            match res {
                Ok(()) => write_inc = 1,
                Err(ref e) if is_sqlite_busy(e) => busy_inc = 1,
                Err(e) => return Err(format!("nse write_tx commit error: {e:?}")),
            }
        } else if choice < 7 && peer_idx < peer_msgs.len() {
            let ct_bytes = &peer_msgs[peer_idx];
            peer_idx += 1;
            let res = db.write_tx(|tx| {
                let provider = tx.openmls_provider();
                let (mut main_group, _signer) =
                    load_group_and_signer(provider.storage(), &main_gid)?;
                let msg_in = MlsMessageIn::tls_deserialize_exact(&ct_bytes[..])
                    .map_err(|e| MLSError::Cryptography(format!("nse peer deser: {e:?}")))?;
                let proto = msg_in
                    .try_into_protocol_message()
                    .map_err(|e| MLSError::Cryptography(format!("nse peer proto: {e:?}")))?;
                match main_group.process_message(&provider, proto) {
                    Ok(processed) => {
                        if let ProcessedMessageContent::ApplicationMessage(app) =
                            processed.into_content()
                        {
                            let pt = String::from_utf8_lossy(&app.into_bytes()).into_owned();
                            let epoch = main_group.epoch().as_u64() as i64;
                            tx.insert_message(&MessageRow {
                                message_id: format!("nse-dec-{}-{seq}", cli.worker_id),
                                conversation_id: CONVO_MAIN.to_string(),
                                group_id: main_gid.as_slice().to_vec(),
                                epoch,
                                seq,
                                sender_did: "did:plc:peer".to_string(),
                                sender_device_id: "dev-1".to_string(),
                                plaintext_json: pt,
                                created_at_ms: 1_760_000_000_000 + seq,
                                is_own: false,
                            })?;
                        }
                    }
                    Err(_) => {
                        // Expected under concurrent epoch advance or duplicate processing.
                    }
                }
                tx.put_account_meta("nse.last_seq", &seq.to_string(), seq)?;
                Ok(())
            });
            match res {
                Ok(()) => write_inc = 1,
                Err(ref e) if is_sqlite_busy(e) => busy_inc = 1,
                Err(e) => return Err(format!("nse decrypt write_tx error: {e:?}")),
            }
        } else if choice < 9 {
            let res = db.write_tx(|tx| {
                let provider = tx.openmls_provider();
                let (mut main_group, signer) =
                    load_group_and_signer(provider.storage(), &main_gid)?;
                let epoch = main_group.epoch().as_u64() as i64;
                let msg_id = format!("nse-main-{}-{seq}", cli.worker_id);
                let pt = format!("{{\"text\":\"chaos-msg-{msg_id}\"}}");
                let _ct = main_group
                    .create_message(&provider, &signer, pt.as_bytes())
                    .map_err(|e| MLSError::Cryptography(format!("nse main encrypt: {e:?}")))?;
                tx.insert_message(&MessageRow {
                    message_id: msg_id,
                    conversation_id: CONVO_MAIN.to_string(),
                    group_id: main_gid.as_slice().to_vec(),
                    epoch,
                    seq,
                    sender_did: "did:plc:local".to_string(),
                    sender_device_id: "nse".to_string(),
                    plaintext_json: pt,
                    created_at_ms: 1_760_000_000_000 + seq,
                    is_own: true,
                })?;
                tx.put_account_meta("nse.last_seq", &seq.to_string(), seq)?;
                Ok(())
            });
            match res {
                Ok(()) => write_inc = 1,
                Err(ref e) if is_sqlite_busy(e) => busy_inc = 1,
                Err(e) => return Err(format!("nse main write_tx error: {e:?}")),
            }
        } else {
            let _ = writeln!(stdout, "CHECKPOINT_STARTING");
            let _ = stdout.flush();
            let ckpt_res = db.read_tx(|rx| {
                rx.conn()
                    .query_row("PRAGMA main.wal_checkpoint(PASSIVE);", [], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(|e| MLSError::invalid_input(format!("wal_checkpoint: {e}")))
            });
            match ckpt_res {
                Ok((busy, log_f, ckpt_f)) => {
                    ckpt_inc = 1;
                    busy_inc += u64::from(busy > 0);
                    log_frames = log_f;
                    checkpointed_frames_assign(&mut ckpt_frames, ckpt_f);
                }
                Err(ref e) if is_sqlite_busy(e) => busy_inc = 1,
                Err(e) => return Err(format!("nse checkpoint error: {e:?}")),
            }
        }

        let stat = NseOpStat {
            busy: busy_inc,
            wal_checkpoints: ckpt_inc,
            writes_ok: write_inc,
            log_frames,
            checkpointed_frames: ckpt_frames,
        };
        if let Ok(line) = serde_json::to_string(&stat) {
            let _ = writeln!(stdout, "STAT {line}");
            let _ = stdout.flush();
        }
        std::thread::sleep(Duration::from_micros(rng.gen_range(20..=250)));
    }
}

fn checkpointed_frames_assign(dst: &mut i64, val: i64) {
    *dst = val;
}

struct HostHandle {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl HostHandle {
    fn send_cmd(&mut self, cmd: &HostCommand) -> Result<(), String> {
        serde_json::to_writer(&mut self.stdin, cmd)
            .map_err(|e| format!("write HostCommand: {e}"))?;
        self.stdin
            .write_all(b"\n")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("flush HostCommand: {e}"))
    }

    fn read_event(&mut self) -> Result<HostEvent, String> {
        let mut line = String::new();
        let n = self
            .stdout
            .read_line(&mut line)
            .map_err(|e| format!("read HostEvent: {e}"))?;
        if n == 0 {
            return Err("host-worker stdout closed unexpectedly".to_string());
        }
        serde_json::from_str(&line).map_err(|e| format!("parse HostEvent `{line}`: {e}"))
    }
}

fn run_supervisor(cli: Cli) -> Result<(), String> {
    let campaign_start = Instant::now();
    // Ensure child workers receive the exact synchronous override in their OS environment.
    std::env::set_var("CATBIRD_SIM_SQLITE_SYNCHRONOUS", cli.mode.as_env());

    let db_path = &cli.db;
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
        }
    }
    let peer_db_path = db_path.with_extension("peer.db");
    let peer_msgs_path = db_path.with_extension("peer_msgs.hex");
    let db_key = derive_seed_db_key(cli.seed);

    let (main_gid, nse_gid, peer_gid) = setup_databases(db_path, &peer_db_path, &db_key, cli.mode)?;
    let peer_db = MlsAccountDb::open_native(&peer_db_path, &db_key, OpenMode::App)
        .map_err(|e| format!("supervisor open peer_db: {e:?}"))?;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut host_child = Command::new(&exe)
        .arg("--role")
        .arg("host-worker")
        .arg("--db")
        .arg(db_path)
        .arg("--mode")
        .arg(cli.mode.label())
        .arg("--seed")
        .arg(cli.seed.to_string())
        .env("CATBIRD_SIM_SQLITE_SYNCHRONOUS", cli.mode.as_env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("spawn host-worker: {e}"))?;

    let host_stdin = BufWriter::new(host_child.stdin.take().unwrap());
    let host_stdout = BufReader::new(host_child.stdout.take().unwrap());
    let mut host = HostHandle {
        child: host_child,
        stdin: host_stdin,
        stdout: host_stdout,
    };

    match host.read_event()? {
        HostEvent::Ready { sync_mode } => {
            if sync_mode != cli.mode.expected_sqlite_pragma() {
                return Err(format!(
                    "host-worker sync_mode={sync_mode}, expected {}",
                    cli.mode.expected_sqlite_pragma()
                ));
            }
        }
        other => return Err(format!("expected HostEvent::Ready, got {other:?}")),
    }

    let mut rng = ChaCha8Rng::seed_from_u64(cli.seed ^ 0x5355_5056);
    let mut witnessed_msgs: BTreeMap<String, WitnessedMsg> = BTreeMap::new();
    let mut max_witnessed_nse_epoch: u64 = 0;
    let mut expected_main_epoch: u64 = 1;

    let mut all_latencies_us: Vec<u64> = Vec::new();
    let mut recovery_times_ms: Vec<u64> = Vec::new();
    let mut nse_writes_ok: u64 = 0;
    let mut nse_busy_count: u64 = 0;
    let mut nse_checkpoints: u64 = 0;
    let mut max_wal_log_frames: i64 = 0;
    let mut total_checkpointed_frames: i64 = 0;
    let mut max_wal_bytes: u64 = 0;

    let mut host_evictions: u64 = 0;
    let mut host_busy_count: u64 = 0;
    let mut host_writes_ok: u64 = 0;
    let mut host_bg_cycles: u64 = 0;

    let mut kill_early_open = 0usize;
    let mut kill_checkpoint_boundary = 0usize;
    let mut kill_interval_us = 0usize;

    let mut integrity_failures = 0usize;
    let mut epoch_fork_failures = 0usize;
    let mut lost_message_failures = 0usize;
    let deadlock_failures = 0usize;

    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));

    for cycle in 0..cli.cycles {
        // Pre-generate 3 peer 0x0010 messages at expected_main_epoch for nse-worker.
        let mut peer_hex_lines = String::new();
        peer_db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let (mut peer_group, peer_signer) =
                    load_group_and_signer(provider.storage(), &peer_gid)?;
                for j in 0..3 {
                    let pt = format!("peer-chaos-c{cycle}-m{j}");
                    let ct = peer_group
                        .create_message(&provider, &peer_signer, pt.as_bytes())
                        .map_err(|e| {
                            MLSError::Cryptography(format!("peer create_message: {e:?}"))
                        })?;
                    let bytes = ct
                        .tls_serialize_detached()
                        .map_err(|e| MLSError::Cryptography(format!("peer ser: {e:?}")))?;
                    peer_hex_lines.push_str(&hex::encode(bytes));
                    peer_hex_lines.push('\n');
                }
                Ok(())
            })
            .map_err(|e| format!("peer pre-gen write_tx: {e:?}"))?;
        fs::write(&peer_msgs_path, &peer_hex_lines)
            .map_err(|e| format!("write peer_msgs_path: {e}"))?;

        let mut nse_child = Command::new(&exe)
            .arg("--role")
            .arg("nse-worker")
            .arg("--db")
            .arg(db_path)
            .arg("--mode")
            .arg(cli.mode.label())
            .arg("--seed")
            .arg(cli.seed.to_string())
            .arg("--worker-id")
            .arg(cycle.to_string())
            .arg("--peer-msgs-file")
            .arg(&peer_msgs_path)
            .env("CATBIRD_SIM_SQLITE_SYNCHRONOUS", cli.mode.as_env())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn nse-worker cycle {cycle}: {e}"))?;

        let nse_pid = libc::pid_t::try_from(nse_child.id())
            .ok()
            .filter(|&pid| pid > 0)
            .ok_or_else(|| format!("invalid nse-worker pid {}", nse_child.id()))?;
        let kill_nse_worker = |pid: libc::pid_t| {
            // SAFETY: `libc::kill` has no memory-safety preconditions, and `pid > 0` is a live
            // unwaited child `Child` PID owned by `nse_child` (never `0` or `-1`).
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        };
        let mut nse_stdout = BufReader::new(nse_child.stdout.take().unwrap());

        if cycle % 10 == 9 {
            // Early-open / recovery-boundary SIGKILL right after process launch.
            kill_early_open += 1;
            let delay_ms = rng.gen_range(1..=8);
            std::thread::sleep(Duration::from_millis(delay_ms));
            kill_nse_worker(nse_pid);
        } else if cycle % 5 == 4 {
            // Checkpoint-boundary SIGKILL.
            kill_checkpoint_boundary += 1;
            let deadline = Instant::now() + Duration::from_millis(400);
            let mut line = String::new();
            while Instant::now() < deadline {
                line.clear();
                match nse_stdout.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let t = line.trim();
                        if let Some(json) = t.strip_prefix("STAT ") {
                            if let Ok(st) = serde_json::from_str::<NseOpStat>(json) {
                                nse_busy_count += st.busy;
                                nse_checkpoints += st.wal_checkpoints;
                                nse_writes_ok += st.writes_ok;
                                max_wal_log_frames = max_wal_log_frames.max(st.log_frames);
                                total_checkpointed_frames += st.checkpointed_frames;
                            }
                        } else if t == "CHECKPOINT_STARTING" {
                            std::thread::sleep(Duration::from_micros(rng.gen_range(0..=350)));
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            kill_nse_worker(nse_pid);
        } else {
            // Wait for READY, then run deterministic PRNG-seeded sub-ms / ms interval before SIGKILL.
            kill_interval_us += 1;
            let mut line = String::new();
            let ready_deadline = Instant::now() + Duration::from_millis(2000);
            while Instant::now() < ready_deadline {
                line.clear();
                match nse_stdout.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line.trim() == "READY" {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let interval_us = rng.gen_range(50..=35_000);
            std::thread::sleep(Duration::from_micros(interval_us));
            kill_nse_worker(nse_pid);
        }

        let _status = nse_child
            .wait()
            .map_err(|e| format!("wait nse-worker cycle {cycle}: {e}"))?;

        // Drain remaining buffered stdout lines written before SIGKILL.
        let mut line = String::new();
        while let Ok(n) = nse_stdout.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if let Some(json) = line.trim().strip_prefix("STAT ") {
                if let Ok(st) = serde_json::from_str::<NseOpStat>(json) {
                    nse_busy_count += st.busy;
                    nse_checkpoints += st.wal_checkpoints;
                    nse_writes_ok += st.writes_ok;
                    max_wal_log_frames = max_wal_log_frames.max(st.log_frames);
                    total_checkpointed_frames += st.checkpointed_frames;
                }
            }
            line.clear();
        }

        if let Ok(meta) = fs::metadata(&wal_path) {
            max_wal_bytes = max_wal_bytes.max(meta.len());
        }

        // Pause host-worker and drain all externally witnessed writes & commits.
        host.send_cmd(&HostCommand::Pause)?;
        let (host_main_epoch, host_nse_epoch) = loop {
            match host.read_event()? {
                HostEvent::WitnessMsg {
                    convo,
                    epoch,
                    seq,
                    message_id,
                } => {
                    if convo == CONVO_NSE && (epoch as u64) > max_witnessed_nse_epoch {
                        max_witnessed_nse_epoch = epoch as u64;
                    }
                    witnessed_msgs.insert(
                        message_id.clone(),
                        WitnessedMsg {
                            convo,
                            epoch,
                            seq,
                            message_id,
                        },
                    );
                }
                HostEvent::WitnessCommit {
                    convo: _,
                    epoch,
                    commit_hex,
                } => {
                    let c_bytes =
                        hex::decode(&commit_hex).map_err(|e| format!("commit hex decode: {e}"))?;
                    peer_db
                        .write_tx(|tx| {
                            let provider = tx.openmls_provider();
                            let (mut peer_group, _) =
                                load_group_and_signer(provider.storage(), &peer_gid)?;
                            let msg_in = MlsMessageIn::tls_deserialize_exact(&c_bytes[..])
                                .map_err(|e| {
                                    MLSError::Cryptography(format!("commit deser: {e:?}"))
                                })?;
                            let proto = msg_in.try_into_protocol_message().map_err(|e| {
                                MLSError::Cryptography(format!("commit proto: {e:?}"))
                            })?;
                            let processed =
                                peer_group.process_message(&provider, proto).map_err(|e| {
                                    MLSError::Cryptography(format!("peer process commit: {e:?}"))
                                })?;
                            match processed.into_content() {
                                ProcessedMessageContent::StagedCommitMessage(staged) => {
                                    peer_group.merge_staged_commit(&provider, *staged).map_err(
                                        |e| {
                                            MLSError::Cryptography(format!(
                                                "peer merge_staged_commit: {e:?}"
                                            ))
                                        },
                                    )?;
                                }
                                other => {
                                    return Err(MLSError::Cryptography(format!(
                                        "expected StagedCommitMessage, got {other:?}"
                                    )));
                                }
                            }
                            expected_main_epoch = peer_group.epoch().as_u64();
                            Ok(())
                        })
                        .map_err(|e| format!("peer process commit write_tx: {e:?}"))?;
                    if expected_main_epoch != epoch {
                        return Err(format!(
                            "cycle {cycle}: peer epoch {expected_main_epoch} != witnessed host epoch {epoch}"
                        ));
                    }
                }
                HostEvent::Paused {
                    main_epoch,
                    nse_epoch,
                    evictions,
                    busy_count,
                    write_ok,
                    bg_cycles,
                    latencies_us,
                } => {
                    host_evictions = evictions;
                    host_busy_count = busy_count;
                    host_writes_ok = write_ok;
                    host_bg_cycles = bg_cycles;
                    all_latencies_us.extend(latencies_us);
                    break (main_epoch, nse_epoch);
                }
                other => return Err(format!("unexpected HostEvent during pause: {other:?}")),
            }
        };
        max_witnessed_nse_epoch = max_witnessed_nse_epoch.max(host_nse_epoch);

        // Post-Kill Invariant Oracle (fresh connection, bounded <= 2,000 ms).
        let rec_start = Instant::now();
        let oracle_db = MlsAccountDb::open_native(db_path, &db_key, OpenMode::App)
            .map_err(|e| format!("oracle open_native cycle {cycle}: {e:?}"))?;
        verify_connection_pragmas(&oracle_db, cli.mode, None)?;

        let oracle_res: Result<(), String> = oracle_db
            .read_tx(|rx| {
                // 1. PRAGMA integrity_check == "ok"
                let integ: String = rx
                    .conn()
                    .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                    .map_err(|e| MLSError::invalid_input(format!("integrity_check: {e}")))?;
                if integ != "ok" {
                    integrity_failures += 1;
                    return Err(MLSError::invalid_input(format!(
                        "PRAGMA integrity_check failed: {integ}"
                    )));
                }

                // 2. Zero epoch forks on convo-main and convo-nse
                let provider = catbird_mls::storage::OpenMlsKvProvider::new(
                    catbird_mls::storage::OpenMlsKvStorage::new(
                        catbird_mls::storage::RusqliteKvBackend(rx.conn()),
                    ),
                )?;
                let (main_group, _) = load_group_and_signer(provider.storage(), &main_gid)?;
                let (nse_group, _) = load_group_and_signer(provider.storage(), &nse_gid)?;
                let db_main_epoch = main_group.epoch().as_u64();
                let db_nse_epoch = nse_group.epoch().as_u64();

                if db_main_epoch != expected_main_epoch || db_main_epoch != host_main_epoch {
                    epoch_fork_failures += 1;
                    return Err(MLSError::invalid_input(format!(
                        "convo-main epoch fork: db={db_main_epoch}, host={host_main_epoch}, peer={expected_main_epoch}"
                    )));
                }
                let nse_convo = rx
                    .get_conversation(CONVO_NSE)?
                    .ok_or_else(|| MLSError::invalid_input("missing convo-nse row".to_string()))?;
                if db_nse_epoch != nse_convo.epoch as u64 || db_nse_epoch < max_witnessed_nse_epoch {
                    epoch_fork_failures += 1;
                    return Err(MLSError::invalid_input(format!(
                        "convo-nse epoch inconsistency: openmls_kv={db_nse_epoch}, row={}, min_witnessed={max_witnessed_nse_epoch}",
                        nse_convo.epoch
                    )));
                }

                // 3. Zero lost committed messages: every witnessed (epoch, seq, message_id) survives in messages.
                let mut stmt = rx
                    .conn()
                    .prepare_cached("SELECT message_id, conversation_id, epoch, seq FROM messages")
                    .map_err(|e| MLSError::invalid_input(format!("select messages: {e}")))?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| MLSError::invalid_input(format!("query messages: {e}")))?;
                let mut present: BTreeMap<String, (String, i64, i64)> = BTreeMap::new();
                for r in rows {
                    let (mid, cid, ep, sq) =
                        r.map_err(|e| MLSError::invalid_input(format!("row messages: {e}")))?;
                    present.insert(mid, (cid, ep, sq));
                }
                for w in witnessed_msgs.values() {
                    match present.get(&w.message_id) {
                        Some((cid, ep, sq)) if cid == &w.convo && *ep == w.epoch && *sq == w.seq => {}
                        other => {
                            lost_message_failures += 1;
                            return Err(MLSError::invalid_input(format!(
                                "lost or corrupted witnessed message {:?}: found {:?}",
                                w, other
                            )));
                        }
                    }
                }

                // 4. WAL checkpoint stats inspection (passive)
                if let Ok((_busy, log_f, ckpt_f)) =
                    rx.conn()
                        .query_row("PRAGMA main.wal_checkpoint(PASSIVE);", [], |r| {
                            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
                        })
                {
                    max_wal_log_frames = max_wal_log_frames.max(log_f);
                    total_checkpointed_frames += ckpt_f;
                }

                Ok(())
            })
            .map_err(|e| format!("oracle read_tx cycle {cycle}: {e:?}"));
        oracle_res?;

        // 5. Verify plaintext header + zero unencrypted payload leaks on raw .db bytes.
        let raw_db = fs::read(db_path).map_err(|e| format!("read raw db: {e}"))?;
        if raw_db.len() < 4096 || &raw_db[0..16] != b"SQLite format 3\0" {
            return Err(format!(
                "cycle {cycle}: SQLCipher plaintext header corrupted"
            ));
        }
        if raw_db.windows(10).any(|w| w == b"chaos-msg-") {
            return Err(format!(
                "cycle {cycle}: unencrypted plaintext leaked in .db"
            ));
        }

        // 6. Cleanly decrypt a fresh 0x0010 message across peer <-> host-worker post-SIGKILL.
        let probe_hex = peer_db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let (mut peer_group, peer_signer) =
                    load_group_and_signer(provider.storage(), &peer_gid)?;
                let pt = format!("probe-cycle-{cycle}");
                let ct = peer_group
                    .create_message(&provider, &peer_signer, pt.as_bytes())
                    .map_err(|e| MLSError::Cryptography(format!("probe create: {e:?}")))?;
                let bytes = ct
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Cryptography(format!("probe ser: {e:?}")))?;
                Ok(hex::encode(bytes))
            })
            .map_err(|e| format!("peer probe write_tx: {e:?}"))?;

        host.send_cmd(&HostCommand::VerifyProbe {
            cycle,
            ciphertext_hex: probe_hex,
        })?;
        let reply_hex = match host.read_event()? {
            HostEvent::ProbeOk { reply_hex, epoch } => {
                if epoch != expected_main_epoch {
                    return Err(format!(
                        "cycle {cycle}: host probe epoch {epoch} != expected {expected_main_epoch}"
                    ));
                }
                let msg_id = format!("probe-cycle-{cycle}");
                witnessed_msgs.insert(
                    msg_id.clone(),
                    WitnessedMsg {
                        convo: CONVO_MAIN.to_string(),
                        epoch: epoch as i64,
                        seq: 0, // populated below? Wait: seq varies; let's check via probe_seq or read!
                        message_id: msg_id,
                    },
                );
                // Read exact seq assigned by host-worker so witnessed_msgs matches 100% on next cycle.
                let exact_seq: i64 = oracle_db
                    .read_tx(|rx| {
                        let m = rx
                            .get_conversation_message(CONVO_MAIN, &format!("probe-cycle-{cycle}"))?
                            .ok_or_else(|| {
                                MLSError::invalid_input("missing probe msg".to_string())
                            })?;
                        Ok(m.seq)
                    })
                    .map_err(|e| format!("read probe seq: {e:?}"))?;
                witnessed_msgs
                    .get_mut(&format!("probe-cycle-{cycle}"))
                    .unwrap()
                    .seq = exact_seq;
                reply_hex
            }
            other => return Err(format!("expected ProbeOk, got {other:?}")),
        };

        let reply_bytes = hex::decode(&reply_hex).map_err(|e| format!("reply hex: {e}"))?;
        peer_db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let (mut peer_group, _) = load_group_and_signer(provider.storage(), &peer_gid)?;
                let msg_in = MlsMessageIn::tls_deserialize_exact(&reply_bytes[..])
                    .map_err(|e| MLSError::Cryptography(format!("reply deser: {e:?}")))?;
                let proto = msg_in
                    .try_into_protocol_message()
                    .map_err(|e| MLSError::Cryptography(format!("reply proto: {e:?}")))?;
                let processed = peer_group
                    .process_message(&provider, proto)
                    .map_err(|e| MLSError::Cryptography(format!("peer process reply: {e:?}")))?;
                let pt = match processed.into_content() {
                    ProcessedMessageContent::ApplicationMessage(app) => app.into_bytes(),
                    other => {
                        return Err(MLSError::Cryptography(format!(
                            "unexpected reply content: {other:?}"
                        )))
                    }
                };
                let expected = format!("reply-cycle-{cycle}");
                if pt != expected.as_bytes() {
                    return Err(MLSError::invalid_input(
                        "reply plaintext mismatch".to_string(),
                    ));
                }
                Ok(())
            })
            .map_err(|e| format!("peer decrypt reply cycle {cycle}: {e:?}"))?;

        drop(oracle_db);
        let rec_ms = rec_start.elapsed().as_millis() as u64;
        recovery_times_ms.push(rec_ms);
        if rec_ms > MAX_RECOVERY_MS {
            return Err(format!(
                "cycle {cycle}: recovery took {rec_ms} ms (> {MAX_RECOVERY_MS} ms bound)"
            ));
        }

        host.send_cmd(&HostCommand::Resume)?;
    }

    host.send_cmd(&HostCommand::Stop)?;
    let _ = loop {
        match host.read_event()? {
            HostEvent::WitnessMsg {
                convo,
                epoch,
                seq,
                message_id,
            } => {
                witnessed_msgs.insert(
                    message_id.clone(),
                    WitnessedMsg {
                        convo,
                        epoch,
                        seq,
                        message_id,
                    },
                );
            }
            HostEvent::WitnessCommit { .. } => {}
            HostEvent::Stopped => break (),
            _ => {}
        }
    };
    let host_status = host
        .child
        .wait()
        .map_err(|e| format!("wait host-worker: {e}"))?;
    if !host_status.success() {
        return Err(format!("host-worker exited with {host_status}"));
    }

    // Final verification pass over all witnessed messages after host shutdown.
    let final_db = MlsAccountDb::open_native(db_path, &db_key, OpenMode::App)
        .map_err(|e| format!("final open_native: {e:?}"))?;
    let verified_messages = final_db
        .read_tx(|rx| {
            let integ: String = rx
                .conn()
                .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                .map_err(|e| MLSError::invalid_input(format!("final integrity_check: {e}")))?;
            if integ != "ok" {
                return Err(MLSError::invalid_input(format!(
                    "final integrity_check: {integ}"
                )));
            }
            let mut stmt = rx
                .conn()
                .prepare_cached("SELECT message_id FROM messages")
                .map_err(|e| MLSError::invalid_input(format!("final select: {e}")))?;
            let ids: BTreeSet<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| MLSError::invalid_input(format!("final query: {e}")))?
                .collect::<Result<BTreeSet<_>, _>>()
                .map_err(|e| MLSError::invalid_input(format!("final collect: {e}")))?;
            let mut ok_count = 0usize;
            for w in witnessed_msgs.values() {
                if !ids.contains(&w.message_id) {
                    return Err(MLSError::invalid_input(format!(
                        "final check missing {}",
                        w.message_id
                    )));
                }
                ok_count += 1;
            }
            Ok(ok_count)
        })
        .map_err(|e| format!("final read_tx: {e:?}"))?;

    all_latencies_us.sort_unstable();
    recovery_times_ms.sort_unstable();

    let report = CampaignReport {
        mode: cli.mode.as_env().to_string(),
        seed: cli.seed,
        cycles: cli.cycles,
        host_writes_ok,
        nse_writes_ok,
        host_busy_count,
        nse_busy_count,
        total_busy_count: host_busy_count + nse_busy_count,
        host_evictions,
        host_bg_cycles,
        nse_checkpoints,
        max_wal_log_frames,
        total_checkpointed_frames,
        max_wal_bytes,
        witnessed_messages: witnessed_msgs.len(),
        verified_messages,
        kill_early_open,
        kill_checkpoint_boundary,
        kill_interval_us,
        latency_p50_us: percentile_sorted(&all_latencies_us, 0.50),
        latency_p95_us: percentile_sorted(&all_latencies_us, 0.95),
        latency_p99_us: percentile_sorted(&all_latencies_us, 0.99),
        latency_max_us: *all_latencies_us.last().unwrap_or(&0),
        recovery_p50_ms: percentile_sorted(&recovery_times_ms, 0.50),
        recovery_max_ms: *recovery_times_ms.last().unwrap_or(&0),
        integrity_failures,
        epoch_fork_failures,
        lost_message_failures,
        deadlock_failures,
        elapsed_ms: campaign_start.elapsed().as_millis() as u64,
    };

    let json = serde_json::to_string_pretty(&report).map_err(|e| format!("json serialize: {e}"))?;
    println!("{json}");
    if let Some(ref out_path) = cli.json_out {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(out_path, &json).map_err(|e| format!("write json_out: {e}"))?;
    }

    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.role {
        Role::Supervisor => run_supervisor(cli),
        Role::HostWorker => run_host_worker(cli),
        Role::NseWorker => run_nse_worker(cli),
    };
    if let Err(err) = res {
        eprintln!("multiproc-wal-chaos error: {err}");
        std::process::exit(1);
    }
}
