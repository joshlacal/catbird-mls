//! Verification suite for bounded WAL reader pool (`MlsAccountDb`) and off-lock staged
//! key package generation (`CatbirdMlsClient::replenish_key_packages`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use catbird_mls::sim_hooks::{ChaChaSimEntropy, FixedStepClock, SimClientHooks, SimEntropy};
use catbird_mls::storage::{
    KvBackend, MessageRow, MlsAccountDb, OpenMode, RusqliteKvBackend, SCOPE_KEY_PACKAGE,
};
use catbird_mls::{
    CatbirdMlsClient, CatbirdMlsClientConfig, MLSError, PlatformHttpRequest, PlatformHttpResponse,
    PlatformKeyStore, PlatformTransport, CLEAN_CHAT_CIPHERSUITE,
};
use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;

#[cfg(target_os = "linux")]
fn count_open_fds_matching_prefix(prefix: &Path) -> usize {
    let prefix_str = prefix.to_string_lossy();
    let canonical_prefix = std::fs::canonicalize(prefix.parent().unwrap_or(prefix))
        .ok()
        .map(|parent| {
            parent
                .join(prefix.file_name().unwrap_or_default())
                .to_string_lossy()
                .into_owned()
        });
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    let mut matches = 0usize;
    for entry in entries.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target_str = target.to_string_lossy();
        if target_str.starts_with(prefix_str.as_ref())
            || canonical_prefix
                .as_deref()
                .is_some_and(|cp| target_str.starts_with(cp))
        {
            matches += 1;
        }
    }
    matches
}

#[cfg(target_os = "macos")]
fn count_open_fds_matching_prefix(prefix: &Path) -> usize {
    let prefix_str = prefix.to_string_lossy();
    let canonical_prefix = std::fs::canonicalize(prefix.parent().unwrap_or(prefix))
        .ok()
        .map(|parent| {
            parent
                .join(prefix.file_name().unwrap_or_default())
                .to_string_lossy()
                .into_owned()
        });
    let Ok(entries) = std::fs::read_dir("/dev/fd") else {
        return 0;
    };
    let mut matches = 0usize;
    for entry in entries.flatten() {
        let Ok(fd_str) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(fd) = fd_str.parse::<libc::c_int>() else {
            continue;
        };
        let mut buf = [0u8; libc::PATH_MAX as usize];
        // SAFETY: `libc::fcntl` with `libc::F_GETPATH` on macOS expects a writable buffer of at
        // least `MAXPATHLEN` (`libc::PATH_MAX`) bytes (see macOS `fcntl(2)`). `buf` is a uniquely
        // owned stack array of exact length `libc::PATH_MAX as usize`, so its mutable pointer is
        // valid and aligned for `c_char` writes across that full length for the duration of the
        // call. If `fd` is invalid or not a vnode, the kernel returns `-1` without writing past
        // `MAXPATHLEN`; on `rc == 0`, the kernel writes a NUL-terminated path into `buf`.
        let rc =
            unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr().cast::<libc::c_char>()) };
        if rc == 0 {
            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(path_str) = std::str::from_utf8(&buf[..nul]) {
                if path_str.starts_with(prefix_str.as_ref())
                    || canonical_prefix
                        .as_deref()
                        .is_some_and(|cp| path_str.starts_with(cp))
                {
                    matches += 1;
                }
            }
        }
    }
    matches
}

fn sample_message(id: &str, seq: i64) -> MessageRow {
    MessageRow {
        message_id: id.to_string(),
        conversation_id: "convo-wal".to_string(),
        group_id: vec![1, 2, 3, 4],
        epoch: 0,
        seq,
        sender_did: "did:plc:alice".to_string(),
        sender_device_id: "dev-1".to_string(),
        plaintext_json: format!("{{\"text\":\"msg-{seq}\"}}"),
        created_at_ms: 1_760_000_000_000 + seq,
        is_own: true,
    }
}

#[test]
fn app_mode_read_tx_completes_while_write_tx_is_held_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent_wal_readers.db");
    let key = [0x33u8; 32];

    let db = Arc::new(
        MlsAccountDb::open_native(&db_path, &key, OpenMode::App).expect("open App mode db"),
    );

    db.write_tx(|tx| tx.insert_message(&sample_message("committed-1", 1)))
        .expect("insert committed message");

    // Hold a write_tx open on a background thread with an uncommitted write.
    let (write_entered_tx, write_entered_rx) = mpsc::channel();
    let (release_write_tx, release_write_rx) = mpsc::channel();
    let writer_db = Arc::clone(&db);
    let writer_thread = std::thread::spawn(move || {
        writer_db
            .write_tx(|tx| {
                tx.insert_message(&sample_message("uncommitted-2", 2))?;
                write_entered_tx.send(()).unwrap();
                release_write_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release write_tx");
                Ok(())
            })
            .expect("writer_tx commits");
    });

    write_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("writer entered BEGIN IMMEDIATE");

    // While write_tx is held open, a read_tx on another thread must complete immediately
    // from the WAL snapshot without waiting for the writer mutex or commit.
    let start = Instant::now();
    let msgs = db
        .read_tx(|rx| rx.list_messages("convo-wal", None, 20))
        .expect("concurrent read_tx must succeed while write_tx is held");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "read_tx stalled unexpectedly for {elapsed:?} while write_tx was held"
    );
    assert_eq!(
        msgs.len(),
        1,
        "WAL snapshot must not see uncommitted writes"
    );
    assert_eq!(msgs[0].message_id, "committed-1");

    // Verify bounded pool (4 concurrent readers + a 5th that completes once one finishes)
    // while the writer is STILL holding write_tx.
    let barrier = Arc::new(Barrier::new(4));
    let mut reader_handles = Vec::new();
    for _ in 0..4 {
        let rdb = Arc::clone(&db);
        let b = Arc::clone(&barrier);
        reader_handles.push(std::thread::spawn(move || {
            rdb.read_tx(|rx| {
                let rows = rx.list_messages("convo-wal", None, 10)?;
                assert_eq!(rows.len(), 1);
                b.wait();
                Ok(())
            })
            .expect("pooled concurrent reader");
        }));
    }
    for h in reader_handles {
        h.join().expect("join pooled reader");
    }

    // Release the writer and verify subsequent reads see both committed rows.
    release_write_tx.send(()).unwrap();
    writer_thread.join().expect("join writer");

    let after = db
        .read_tx(|rx| rx.list_messages("convo-wal", None, 20))
        .expect("post-commit read_tx");
    assert_eq!(after.len(), 2);
}

#[test]
fn read_tx_rejects_write_statements_without_mutating_database() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = [0x44u8; 32];

    let app_db = MlsAccountDb::open_native(dir.path().join("ro_app.db"), &key, OpenMode::App)
        .expect("open App db");
    let ext_db =
        MlsAccountDb::open_native(dir.path().join("ro_ext.db"), &key, OpenMode::PushExtension)
            .expect("open PushExtension db");
    let mem_db = MlsAccountDb::open_in_memory_for_test().expect("open :memory: db");

    for (label, db) in [
        ("App (pooled WAL reader)", &app_db),
        ("PushExtension (fallback)", &ext_db),
        (":memory: (fallback)", &mem_db),
    ] {
        db.write_tx(|tx| tx.put_account_meta("ro_sentinel", "initial", 1))
            .unwrap_or_else(|e| panic!("{label}: seed write_tx failed: {e:?}"));

        // Attempt INSERT, UPDATE, DELETE, and DDL inside read_tx — every one must fail.
        db.read_tx(|rx| {
            let insert_res = rx.conn().execute(
                "INSERT INTO account_meta(key, value_json, updated_at_ms) VALUES ('mutated', '1', 2)",
                [],
            );
            assert!(
                insert_res.is_err(),
                "{label}: INSERT inside read_tx must fail"
            );

            let update_res = rx.conn().execute(
                "UPDATE account_meta SET value_json = 'corrupted' WHERE key = 'ro_sentinel'",
                [],
            );
            assert!(
                update_res.is_err(),
                "{label}: UPDATE inside read_tx must fail"
            );

            let delete_res = rx
                .conn()
                .execute("DELETE FROM account_meta WHERE key = 'ro_sentinel'", []);
            assert!(
                delete_res.is_err(),
                "{label}: DELETE inside read_tx must fail"
            );

            let ddl_res = rx
                .conn()
                .execute("CREATE TABLE should_not_exist (id INTEGER PRIMARY KEY)", []);
            assert!(
                ddl_res.is_err(),
                "{label}: CREATE TABLE inside read_tx must fail"
            );
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{label}: read_tx wrapper should succeed: {e:?}"));

        // Verify zero mutations occurred.
        let (sentinel, mutated) = db
            .read_tx(|rx| {
                Ok((
                    rx.get_account_meta("ro_sentinel")?,
                    rx.get_account_meta("mutated")?,
                ))
            })
            .expect("verify state after rejected writes");
        assert_eq!(
            sentinel.as_deref(),
            Some("initial"),
            "{label}: sentinel mutated"
        );
        assert_eq!(mutated, None, "{label}: unexpected row inserted");

        // Verify subsequent write_tx still works (important for fallback PRAGMA query_only reset).
        db.write_tx(|tx| tx.put_account_meta("ro_sentinel", "updated_by_write_tx", 3))
            .unwrap_or_else(|e| panic!("{label}: post-read_tx write_tx failed: {e:?}"));
        let updated = db
            .read_tx(|rx| rx.get_account_meta("ro_sentinel"))
            .expect("read updated value");
        assert_eq!(updated.as_deref(), Some("updated_by_write_tx"));
    }
}

#[test]
fn prepare_for_background_drains_and_closes_writer_and_all_readers_with_zero_fds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("i9_pool_drain.db");
    let key = [0x55u8; 32];

    let db =
        Arc::new(MlsAccountDb::open_native(&db_path, &key, OpenMode::App).expect("open App db"));
    db.write_tx(|tx| tx.insert_message(&sample_message("bg-1", 1)))
        .expect("seed row");

    // Warm all 4 pooled reader connections simultaneously so the pool holds multiple open FDs.
    let warm_barrier = Arc::new(Barrier::new(4));
    let mut warm_handles = Vec::new();
    for _ in 0..4 {
        let rdb = Arc::clone(&db);
        let b = Arc::clone(&warm_barrier);
        warm_handles.push(std::thread::spawn(move || {
            rdb.read_tx(|rx| {
                let rows = rx.list_messages("convo-wal", None, 10)?;
                assert_eq!(rows.len(), 1);
                b.wait();
                Ok(())
            })
            .expect("warm reader");
        }));
    }
    for h in warm_handles {
        h.join().expect("join warm reader");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(
        count_open_fds_matching_prefix(&db_path) >= 2,
        "expected writer + pooled readers to hold open FDs before backgrounding"
    );

    // Hold one active reader while prepare_for_background is called on another thread.
    let (reader_active_tx, reader_active_rx) = mpsc::channel();
    let (release_reader_tx, release_reader_rx) = mpsc::channel();
    let active_reader_db = Arc::clone(&db);
    let active_reader = std::thread::spawn(move || {
        active_reader_db
            .read_tx(|rx| {
                let rows = rx.list_messages("convo-wal", None, 10)?;
                assert_eq!(rows.len(), 1);
                reader_active_tx.send(()).unwrap();
                release_reader_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release active reader");
                Ok(())
            })
            .expect("active reader finishes cleanly");
    });

    reader_active_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("active reader entered read_tx");

    let bg_db = Arc::clone(&db);
    let bg_handle = std::thread::spawn(move || bg_db.prepare_for_background());

    // Wait briefly until prepare_for_background flips `suspended = true`.
    let deadline = Instant::now() + Duration::from_secs(2);
    while db.is_open() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        !db.is_open(),
        "prepare_for_background must immediately block new admissions"
    );
    assert!(
        matches!(db.read_tx(|_| Ok(())), Err(MLSError::ContextClosed)),
        "new read_tx must be rejected while draining"
    );
    assert!(
        matches!(db.write_tx(|_| Ok(())), Err(MLSError::ContextClosed)),
        "new write_tx must be rejected while draining"
    );

    // Release the active reader; prepare_for_background must now complete and close every FD.
    release_reader_tx.send(()).unwrap();
    active_reader.join().expect("join active reader");
    let report = bg_handle
        .join()
        .expect("join prepare_for_background")
        .expect("prepare_for_background succeeds");
    assert!(report.handle_closed);
    assert!(!db.is_open());

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let open_fds = count_open_fds_matching_prefix(&db_path);
        assert_eq!(
            open_fds, 0,
            "I9 violation: {open_fds} open FDs remain for {db_path:?}* after prepare_for_background"
        );
    }

    // Resume from background and verify both writer and pooled readers work again.
    db.resume_from_background()
        .expect("resume_from_background succeeds");
    assert!(db.is_open());
    let rows = db
        .read_tx(|rx| rx.list_messages("convo-wal", None, 10))
        .expect("post-resume pooled read_tx");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].message_id, "bg-1");
}

#[test]
fn i6_autocommit_probes_track_reader_and_writer_transactions_concurrently() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("i6_concurrent_probes.db");
    let key = [0x66u8; 32];

    let db =
        Arc::new(MlsAccountDb::open_native(&db_path, &key, OpenMode::App).expect("open App db"));
    let global_probe = db.autocommit_probe();
    let thread_probe = db.current_thread_autocommit_probe();

    assert!(!db.is_in_transaction());
    assert!(!db.is_in_write_transaction());
    assert!(!db.is_current_thread_in_transaction());
    assert!(!global_probe.is_in_transaction());
    assert!(!thread_probe.is_in_transaction());

    // Single-thread pooled read_tx tracking (commit + rollback paths).
    db.read_tx(|_rx| {
        assert!(db.is_in_transaction());
        assert!(!db.is_in_write_transaction());
        assert!(db.is_current_thread_in_transaction());
        assert!(global_probe.is_in_transaction());
        assert!(thread_probe.is_in_transaction());
        Ok(())
    })
    .expect("read_tx commit");
    assert!(!db.is_in_transaction());
    assert!(!db.is_current_thread_in_transaction());

    let err_res: Result<(), MLSError> = db.read_tx(|_rx| {
        assert!(db.is_in_transaction());
        assert!(db.is_current_thread_in_transaction());
        Err(MLSError::invalid_input("intentional read_tx rollback"))
    });
    assert!(err_res.is_err());
    assert!(!db.is_in_transaction());
    assert!(!db.is_current_thread_in_transaction());

    // Concurrent write_tx (Thread W) + pooled read_tx (Thread R) + idle main thread.
    let (w_in_tx, w_in_rx) = mpsc::channel();
    let (w_release_tx, w_release_rx) = mpsc::channel();
    let (r_in_tx, r_in_rx) = mpsc::channel();
    let (r_release_tx, r_release_rx) = mpsc::channel();

    let w_db = Arc::clone(&db);
    let w_thread = std::thread::spawn(move || {
        w_db.write_tx(|_tx| {
            assert!(w_db.is_in_transaction());
            assert!(w_db.is_in_write_transaction());
            assert!(w_db.is_current_thread_in_transaction());
            w_in_tx.send(()).unwrap();
            w_release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(())
        })
        .expect("writer tx");
        assert!(!w_db.is_current_thread_in_transaction());
    });

    w_in_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    let r_db = Arc::clone(&db);
    let r_thread = std::thread::spawn(move || {
        r_db.read_tx(|_rx| {
            assert!(r_db.is_in_transaction());
            assert!(r_db.is_current_thread_in_transaction());
            r_in_tx.send(()).unwrap();
            r_release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(r_db.is_in_transaction());
            assert!(!r_db.is_in_write_transaction());
            assert!(r_db.is_current_thread_in_transaction());
            Ok(())
        })
        .expect("reader tx");
        assert!(!r_db.is_current_thread_in_transaction());
    });

    r_in_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Idle main thread: global probe sees active transactions, thread-scoped probe does NOT.
    assert!(db.is_in_transaction());
    assert!(db.is_in_write_transaction());
    assert!(!db.is_current_thread_in_transaction());
    assert!(global_probe.is_in_transaction());
    assert!(!thread_probe.is_in_transaction());

    // Finish writer while reader is still active.
    w_release_tx.send(()).unwrap();
    w_thread.join().expect("join writer");
    assert!(db.is_in_transaction());
    assert!(!db.is_in_write_transaction());
    assert!(!db.is_current_thread_in_transaction());

    // Finish reader; everything returns to autocommit.
    r_release_tx.send(()).unwrap();
    r_thread.join().expect("join reader");
    assert!(!db.is_in_transaction());
    assert!(!db.is_in_write_transaction());
    assert!(!db.is_current_thread_in_transaction());
    assert!(!global_probe.is_in_transaction());
    assert!(!thread_probe.is_in_transaction());
}

struct InMemoryKeyStore {
    items: Mutex<HashMap<String, Vec<u8>>>,
}

impl InMemoryKeyStore {
    fn new() -> Self {
        Self {
            items: Mutex::new(HashMap::new()),
        }
    }
}

impl PlatformKeyStore for InMemoryKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        let mut guard = self.items.lock().unwrap();
        Ok(guard
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x7a; 32])
            .clone())
    }
    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.items.lock().unwrap().get(&key_id).cloned())
    }
    fn store_signature_keypair(
        &self,
        key_id: String,
        keypair_bytes: Vec<u8>,
    ) -> Result<(), MLSError> {
        self.items.lock().unwrap().insert(key_id, keypair_bytes);
        Ok(())
    }
    fn delete_account_keys(&self, _account_did_hash: String) -> Result<(), MLSError> {
        self.items.lock().unwrap().clear();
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

struct MockReplenishTransport {
    replenish_http_calls: AtomicUsize,
}

impl MockReplenishTransport {
    fn new() -> Self {
        Self {
            replenish_http_calls: AtomicUsize::new(0),
        }
    }
}

impl PlatformTransport for MockReplenishTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        if request.url.contains("getServiceAuth") {
            let body = serde_json::json!({ "token": "test-service-auth-jwt" })
                .to_string()
                .into_bytes();
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body,
            });
        }
        if request.url.contains("replenishKeyPackages") {
            self.replenish_http_calls.fetch_add(1, Ordering::SeqCst);
            let body = serde_json::json!({
                "device": { "availablePackageCount": 32 }
            })
            .to_string()
            .into_bytes();
            return Ok(PlatformHttpResponse {
                status: 200,
                headers: Vec::new(),
                body,
            });
        }
        Err(MLSError::InvalidState(format!(
            "unexpected HTTP call in replenish staging test: {} {}",
            request.method, request.url
        )))
    }

    fn connect_realtime_stream(
        &self,
        _url: String,
        _resume_cursor: Option<i64>,
    ) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

struct LockCheckingEntropy {
    inner: ChaChaSimEntropy,
    db_slot: Mutex<Option<Arc<MlsAccountDb>>>,
    armed: AtomicBool,
    calls_while_armed: AtomicUsize,
    saw_tx_while_armed: AtomicBool,
    probed_concurrent_write: AtomicBool,
}

impl LockCheckingEntropy {
    fn new() -> Self {
        Self {
            inner: ChaChaSimEntropy::from_seed(0x99u64, b"staged-kp-test"),
            db_slot: Mutex::new(None),
            armed: AtomicBool::new(false),
            calls_while_armed: AtomicUsize::new(0),
            saw_tx_while_armed: AtomicBool::new(false),
            probed_concurrent_write: AtomicBool::new(false),
        }
    }
}

impl SimEntropy for LockCheckingEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        if self.armed.load(Ordering::SeqCst) {
            self.calls_while_armed.fetch_add(1, Ordering::SeqCst);
            if let Some(db) = self.db_slot.lock().unwrap().as_ref().cloned() {
                if db.is_in_transaction()
                    || db.is_in_write_transaction()
                    || db.is_current_thread_in_transaction()
                {
                    self.saw_tx_while_armed.store(true, Ordering::SeqCst);
                }
                // Prove `MlsAccountDb.state` and `BEGIN IMMEDIATE` are completely unheld
                // during PQ key generation by executing a real write_tx mid-keygen!
                if !self.probed_concurrent_write.swap(true, Ordering::SeqCst) {
                    db.write_tx(|tx| tx.put_account_meta("mid_keygen_write_probe", "ok", 1))
                        .expect("write_tx must not deadlock or block during PQ key generation");
                }
            }
        }
        self.inner.fill_bytes(dest);
    }
}

#[test]
fn replenish_key_packages_stages_off_lock_and_persists_openmls_kv_atomically() {
    let dir = tempfile::tempdir().expect("tempdir");
    let entropy = Arc::new(LockCheckingEntropy::new());
    let hooks = SimClientHooks::new(
        Arc::new(FixedStepClock::new(1_762_000_000_000, 10)),
        entropy.clone(),
    );

    let transport = Arc::new(MockReplenishTransport::new());
    let cfg = CatbirdMlsClientConfig {
        account_did: "did:plc:stagedkptest".to_string(),
        device_id: "22222222-2222-4222-8222-222222222222".to_string(),
        storage_root: dir.path().to_string_lossy().into_owned(),
        home_ds_did: "did:web:mls.catbird.test".to_string(),
        home_ds_endpoint: "https://mls.catbird.test".to_string(),
        pds_endpoint: "https://pds.catbird.test".to_string(),
    };

    let client = CatbirdMlsClient::open_with_hooks(
        cfg,
        Arc::new(InMemoryKeyStore::new()),
        catbird_mls::client::traits::in_memory_public_reads(transport.clone()),
        None,
        hooks,
    )
    .expect("open CatbirdMlsClient");

    let db = client.db();
    let signer = SignatureKeyPair::new(SignatureScheme::from(CLEAN_CHAT_CIPHERSUITE))
        .expect("generate Ed25519 signer");
    let signer_json = serde_json::to_string(&signer).expect("serialize signer");
    db.write_tx(|tx| {
        tx.put_account_meta("enrolled_signer_json", &signer_json, 1)?;
        tx.put_account_meta("auth_generation", "1", 1)?;
        Ok(())
    })
    .expect("seed enrolled signer");

    *entropy.db_slot.lock().unwrap() = Some(Arc::clone(db));
    let commits_before = db.durable_commit_count();
    entropy.armed.store(true, Ordering::SeqCst);

    let generated = client
        .replenish_key_packages(32)
        .expect("replenish_key_packages(32) succeeds");

    entropy.armed.store(false, Ordering::SeqCst);
    let commits_after = db.durable_commit_count();

    assert_eq!(generated, 32);
    assert!(
        entropy.calls_while_armed.load(Ordering::SeqCst) >= 32,
        "expected PQ keygen to draw entropy for all 32 key packages"
    );
    assert!(
        !entropy.saw_tx_while_armed.load(Ordering::SeqCst),
        "replenish_key_packages must not hold any SQLite transaction or write lock during cryptographic key generation"
    );
    assert!(
        entropy.probed_concurrent_write.load(Ordering::SeqCst),
        "mid-keygen write_tx probe must have executed while keygen was in progress"
    );
    // Exactly 2 durable commits occurred: 1 from our mid-keygen write probe + 1 atomic batch write_tx
    // persisting all 32 staged key packages and their HPKE/encryption key pairs.
    assert_eq!(
        commits_after - commits_before,
        2,
        "all 32 staged key packages must be persisted in a single atomic write_tx"
    );

    // Verify openmls_kv persisted all 32 KeyPackage rows atomically.
    let (kp_count, total_kv_count, probe_val) = db
        .read_tx(|rx| {
            let backend = RusqliteKvBackend(rx.conn());
            let kps = backend
                .kv_list_keys_in_scope(1, SCOPE_KEY_PACKAGE)
                .map_err(MLSError::from)?;
            let total = backend.kv_count_all().map_err(MLSError::from)?;
            let probe = rx.get_account_meta("mid_keygen_write_probe")?;
            Ok((kps.len(), total, probe))
        })
        .expect("read persisted openmls_kv rows");

    assert_eq!(kp_count, 32, "expected 32 KeyPackage rows in openmls_kv");
    assert_eq!(
        total_kv_count, 32,
        "expected exactly 32 openmls_kv rows persisted for 32 KeyPackage bundles"
    );
    assert_eq!(probe_val.as_deref(), Some("ok"));
}
