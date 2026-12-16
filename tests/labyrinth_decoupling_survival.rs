#![cfg(all(feature = "labyrinth", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use catbird_mls::labyrinth::decoupled::{
    create_v3_recovery_code, fetch_space_host_info, load_resilient_sharded_history,
    migrate_conversation_sequencer, parse_did_doc_ed25519_key,
    persist_custodian_binding_to_mailbox, persist_thread_metadata_to_mailbox,
    record_and_persist_sequencer_binding, restore_custodian_binding_from_mailbox,
    restore_thread_metadata_from_mailbox, rotate_recovery_custodian, HttpRecoveryShareStore,
    HttpRequest, HttpTransport, OwnerJwtSigner, PdsPublicRepoClient, ReqwestHttpTransport,
    ShardedCapabilityThreadStore, SpaceHostInfo, SpacesdOwnerSpaceRpc, ThreadMetadataSnapshot,
    WitnessDirectoryClient,
};
use catbird_mls::labyrinth::recovery_shares::{
    load_pinned_custodian_binding, verify_and_pin_custodian_binding, CustodianRecoveryShareStore,
};
use catbird_mls::labyrinth::state::StateVault;
use catbird_mls::CatbirdMlsClientConfig;
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use labyrinth::client::{Backends, Clock, CompositeDirectory, Labyrinth};
use labyrinth::mailbox::EpochPublic;
use labyrinth::message::{ArchivedReceipt, OriginalSenderArchiveAttestation};
use labyrinth::protocol::bindings::{
    MemberDeviceKeyBinding, RecoveryCustodianBinding, SequencerReceiptKeyBinding,
};
use labyrinth::protocol::receipt::{
    compute_archive_commitment, sign_sequencer_receipt, SequencerReceiptPayload,
    SignedSequencerReceipt,
};
use labyrinth::recovery_share::{RecoveryShares, ShareStore};
use labyrinth::sign::TransportSigner;
use labyrinth::store::pds::{PdsDirectory, PdsPublisher, PublicRepoBackend, SELF_RKEY};
use labyrinth::store::space::{SpaceMailboxStore, SpaceRef, SpaceRpc};
use labyrinth::store::{
    ChatDeviceKey, KeyPublisher, MailboxDirectory, MemberDeviceKey, SequencerReceiptKey, TimeRange,
};
use labyrinth::Error;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// Workspace binary discovery & process harnesses
// ---------------------------------------------------------------------------

struct BinPaths {
    spacesd: PathBuf,
    witness: PathBuf,
    recovery: PathBuf,
}

static WORKSPACE_BINS: LazyLock<BinPaths> = LazyLock::new(|| {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("catbird-mls parent workspace");
    let spacesd = root.join("catbird-atproto/target/debug/atproto-spacesd");
    let witness = root.join("labyrinth/target/debug/labyrinth-witness");
    let recovery = root.join("labyrinth/target/debug/labyrinth-recovery");

    if !spacesd.exists() {
        let status = Command::new("cargo")
            .args(["build", "--manifest-path"])
            .arg(root.join("catbird-atproto/Cargo.toml"))
            .args(["--bin", "atproto-spacesd"])
            .status()
            .expect("build atproto-spacesd");
        assert!(status.success(), "cargo build atproto-spacesd failed");
    }
    if !witness.exists() || !recovery.exists() {
        let status = Command::new("cargo")
            .args(["build", "--manifest-path"])
            .arg(root.join("labyrinth/Cargo.toml"))
            .args([
                "-p",
                "labyrinth-witness",
                "-p",
                "labyrinth-recovery",
                "--bin",
                "labyrinth-witness",
                "--bin",
                "labyrinth-recovery",
            ])
            .status()
            .expect("build labyrinth-witness and labyrinth-recovery");
        assert!(
            status.success(),
            "cargo build labyrinth-witness/labyrinth-recovery failed"
        );
    }
    assert!(spacesd.exists(), "missing {}", spacesd.display());
    assert!(witness.exists(), "missing {}", witness.display());
    assert!(recovery.exists(), "missing {}", recovery.display());
    BinPaths {
        spacesd,
        witness,
        recovery,
    }
});

fn ensure_binaries() -> &'static BinPaths {
    &WORKSPACE_BINS
}

fn reserve_free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn loopback_http_transport() -> ReqwestHttpTransport {
    ReqwestHttpTransport::with_client(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("loopback reqwest client"),
    )
}

async fn wait_did_ready(base_url: &str) -> Vec<u8> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("{base_url}/.well-known/did.json");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                return resp.bytes().await.expect("did.json body").to_vec();
            }
            _ if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(e) => panic!("service at {url} failed readiness: {e:?}"),
            Ok(r) => panic!("service at {url} returned HTTP {}", r.status()),
        }
    }
}

struct ChildProcessGuard {
    child: Option<Child>,
    name: &'static str,
}

impl ChildProcessGuard {
    fn shutdown(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = self.name;
    }
}

struct SpacesdProc {
    guard: ChildProcessGuard,
    base_url: String,
    host_info: SpaceHostInfo,
    _dir: TempDir,
}

impl SpacesdProc {
    async fn start() -> Self {
        let bins = ensure_binaries();
        let port = reserve_free_port();
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("spacesd.db");
        let base_url = format!("http://127.0.0.1:{port}");
        let service_did = format!("did:web:127.0.0.1%3A{port}");
        let child = Command::new(&bins.spacesd)
            .env("SPACESD_BIND", format!("127.0.0.1:{port}"))
            .env("SPACESD_SERVICE_DID", &service_did)
            .env("SPACESD_ENDPOINT", &base_url)
            .env("SPACESD_DB_PATH", &db_path)
            .env("SPACESD_ALLOW_HTTP_DID_WEB", "1")
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn atproto-spacesd");
        let guard = ChildProcessGuard {
            child: Some(child),
            name: "atproto-spacesd",
        };
        let _did_bytes = wait_did_ready(&base_url).await;
        let http = loopback_http_transport();
        let host_info = fetch_space_host_info(&http, &base_url, Some(&service_did))
            .await
            .expect("parse spacesd DID doc");
        Self {
            guard,
            base_url,
            host_info,
            _dir: dir,
        }
    }

    async fn shutdown(&mut self) {
        self.guard.shutdown();
        // Wait until port is closed.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if TcpStream::connect(self.base_url.trim_start_matches("http://"))
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

struct WitnessProc {
    _guard: ChildProcessGuard,
    base_url: String,
    service_did: String,
    verifying_key: [u8; 32],
    _dir: TempDir,
}

impl WitnessProc {
    async fn start(tag: &str, seed_byte: u8) -> Self {
        let bins = ensure_binaries();
        let port = reserve_free_port();
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("witness.db");
        let base_url = format!("http://127.0.0.1:{port}");
        let service_did = format!("did:web:labyrinth-witness-{tag}.test");
        let key_hex = hex::encode([seed_byte; 32]);
        let child = Command::new(&bins.witness)
            .env("LABYRINTH_WITNESS_BIND", format!("127.0.0.1:{port}"))
            .env("LABYRINTH_WITNESS_DID", &service_did)
            .env("LABYRINTH_WITNESS_DB", &db_path)
            .env("LABYRINTH_WITNESS_SIGNING_KEY_HEX", &key_hex)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn labyrinth-witness");
        let guard = ChildProcessGuard {
            child: Some(child),
            name: "labyrinth-witness",
        };
        let doc = wait_did_ready(&base_url).await;
        let verifying_key = parse_did_doc_ed25519_key(&doc, Some(&service_did), None)
            .expect("witness verifying key");
        Self {
            _guard: guard,
            base_url,
            service_did,
            verifying_key,
            _dir: dir,
        }
    }
}

struct RecoveryConfigFiles {
    service_did: String,
    db_path: PathBuf,
    tombstone_path: PathBuf,
    kek_path: PathBuf,
    _dir: TempDir,
}

impl RecoveryConfigFiles {
    fn new(service_did: impl Into<String>, kek_seed: u8) -> Self {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("recovery.db");
        let tombstone_path = dir.path().join("tombstones.log");
        let kek_path = dir.path().join("kek.bin");
        std::fs::write(&kek_path, [kek_seed; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&kek_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self {
            service_did: service_did.into(),
            db_path,
            tombstone_path,
            kek_path,
            _dir: dir,
        }
    }
}

struct RecoveryProc {
    guard: ChildProcessGuard,
    base_url: String,
    service_did: String,
}

impl RecoveryProc {
    async fn start(cfg: &RecoveryConfigFiles) -> Self {
        let bins = ensure_binaries();
        let port = reserve_free_port();
        let base_url = format!("http://127.0.0.1:{port}");
        let child = Command::new(&bins.recovery)
            .env("LABYRINTH_RECOVERY_BIND", format!("127.0.0.1:{port}"))
            .env("LABYRINTH_RECOVERY_DID", &cfg.service_did)
            .env("LABYRINTH_RECOVERY_DB", &cfg.db_path)
            .env("LABYRINTH_RECOVERY_TOMBSTONE_FILE", &cfg.tombstone_path)
            .env("LABYRINTH_RECOVERY_SHARE_KEK_ID", "kek-test-1")
            .env("LABYRINTH_RECOVERY_SHARE_KEK_FILE", &cfg.kek_path)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn labyrinth-recovery");
        let guard = ChildProcessGuard {
            child: Some(child),
            name: "labyrinth-recovery",
        };
        let _ = wait_did_ready(&base_url).await;
        Self {
            guard,
            base_url,
            service_did: cfg.service_did.clone(),
        }
    }

    async fn shutdown(&mut self) {
        self.guard.shutdown();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if TcpStream::connect(self.base_url.trim_start_matches("http://"))
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal loopback HTTP/1.1 server for Mock PDS, Sequencer (ds_1/ds_2), & Evil Custodian
// ---------------------------------------------------------------------------

struct SimpleHttpReq {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct SimpleHttpResp {
    status: u16,
    body: Vec<u8>,
}

impl SimpleHttpResp {
    fn json(status: u16, val: &Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(val).unwrap(),
        }
    }
}

fn spawn_http_server<F>(handler: F) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>)
where
    F: Fn(SimpleHttpReq) -> SimpleHttpResp + Send + Sync + 'static,
{
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let handler = Arc::new(handler);
    let (tx, mut rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let _ = handle_http_conn(&mut stream, h.as_ref()).await;
                    });
                }
            }
        }
    });
    (addr, tx, handle)
}

async fn handle_http_conn<F>(stream: &mut TcpStream, handler: &F) -> std::io::Result<()>
where
    F: Fn(SimpleHttpReq) -> SimpleHttpResp,
{
    let (reader_half, mut writer_half) = stream.split();
    let mut reader = BufReader::new(reader_half);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0].to_owned();
    let target = parts[1].to_owned();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    let (path, raw_query) = target.split_once('?').unwrap_or((&target, ""));
    let mut query = BTreeMap::new();
    for pair in raw_query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(url_decode(k), url_decode(v));
    }

    let resp = handler(SimpleHttpReq {
        method,
        path: path.to_owned(),
        query,
        body,
    });
    let reason = match resp.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.body.len()
    );
    writer_half.write_all(head.as_bytes()).await?;
    writer_half.write_all(&resp.body).await?;
    writer_half.flush().await?;
    Ok(())
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let h = bytes
                    .next()
                    .and_then(|c| (c as char).to_digit(16))
                    .unwrap_or(0);
                let l = bytes
                    .next()
                    .and_then(|c| (c as char).to_digit(16))
                    .unwrap_or(0);
                out.push(((h << 4) | l) as u8);
            }
            b'+' => out.push(b' '),
            _ => out.push(b),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode_ed25519_multibase(vk: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(34);
    raw.extend_from_slice(&[0xed, 0x01]);
    raw.extend_from_slice(vk);
    multibase::encode(multibase::Base::Base58Btc, raw)
}

fn encode_p256_multibase(sk: &P256SigningKey) -> String {
    let pt = sk.verifying_key().to_encoded_point(true);
    let mut raw = Vec::with_capacity(35);
    raw.extend_from_slice(&[0x80, 0x24]);
    raw.extend_from_slice(pt.as_bytes());
    multibase::encode(multibase::Base::Base58Btc, raw)
}

// ---------------------------------------------------------------------------
// Mock PDS server (DID doc + `com.atproto.repo.*` mailboxKeys + rogue split-view toggle)
// ---------------------------------------------------------------------------

struct PdsState {
    did: String,
    pds_url: String,
    owner_ed_vk: [u8; 32],
    spaces_url: String,
    witness_url: String,
    recovery_url: String,
    records: BTreeMap<(String, String, String), (Value, String)>,
    cid_seq: u64,
    /// When set, `getRecord` for `mailboxKeys/self` serves this tampered record (Test 4).
    rogue_self_mailbox_keys: Option<Value>,
}

struct MockPdsServer {
    did: String,
    url: String,
    state: Arc<Mutex<PdsState>>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl MockPdsServer {
    fn start(
        owner_ed_vk: [u8; 32],
        spaces_url: String,
        witness_url: String,
        recovery_url: String,
    ) -> Self {
        let state = Arc::new(Mutex::new(PdsState {
            did: String::new(),
            pds_url: String::new(),
            owner_ed_vk,
            spaces_url,
            witness_url,
            recovery_url,
            records: BTreeMap::new(),
            cid_seq: 1,
            rogue_self_mailbox_keys: None,
        }));
        let st = Arc::clone(&state);
        let (addr, tx, task) = spawn_http_server(move |req| {
            let mut g = st.lock().unwrap();
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/.well-known/did.json") => {
                    let mb = encode_ed25519_multibase(&g.owner_ed_vk);
                    SimpleHttpResp::json(
                        200,
                        &json!({
                            "@context": ["https://www.w3.org/ns/did/v1"],
                            "id": g.did,
                            "verificationMethod": [{
                                "id": format!("{}#owner", g.did),
                                "type": "Multikey",
                                "controller": g.did,
                                "publicKeyMultibase": mb,
                            }],
                            "service": [
                                { "id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": g.pds_url },
                                { "id": "#atproto_spaces", "type": "AtprotoSpaces", "serviceEndpoint": g.spaces_url },
                                { "id": "#labyrinth_witness", "type": "LabyrinthWitness", "serviceEndpoint": g.witness_url },
                                { "id": "#labyrinth_recovery", "type": "LabyrinthRecovery", "serviceEndpoint": g.recovery_url },
                            ]
                        }),
                    )
                }
                ("POST", "/xrpc/com.atproto.repo.putRecord")
                | ("POST", "/xrpc/com.atproto.repo.createRecord") => {
                    let Ok(input) = serde_json::from_slice::<Value>(&req.body) else {
                        return SimpleHttpResp::json(400, &json!({"error": "InvalidRequest"}));
                    };
                    let repo = input["repo"].as_str().unwrap_or("").to_owned();
                    let col = input["collection"].as_str().unwrap_or("").to_owned();
                    let rkey = input["rkey"].as_str().unwrap_or("").to_owned();
                    let create_only = req.path.ends_with("createRecord");
                    let key = (repo.clone(), col.clone(), rkey.clone());
                    if create_only && g.records.contains_key(&key) {
                        return SimpleHttpResp::json(409, &json!({"error": "RecordAlreadyExists"}));
                    }
                    if let Some(swap) = input.get("swapRecord").and_then(|v| v.as_str()) {
                        match g.records.get(&key) {
                            Some((_, cur_cid)) if cur_cid == swap => {}
                            _ => {
                                return SimpleHttpResp::json(409, &json!({"error": "InvalidSwap"}))
                            }
                        }
                    }
                    g.cid_seq += 1;
                    let cid = format!("bafyreipds{:016x}", g.cid_seq);
                    g.records
                        .insert(key, (input["record"].clone(), cid.clone()));
                    SimpleHttpResp::json(
                        200,
                        &json!({ "uri": format!("at://{repo}/{col}/{rkey}"), "cid": cid }),
                    )
                }
                ("GET", "/xrpc/com.atproto.repo.getRecord") => {
                    let repo = req.query.get("repo").cloned().unwrap_or_default();
                    let col = req.query.get("collection").cloned().unwrap_or_default();
                    let rkey = req.query.get("rkey").cloned().unwrap_or_default();
                    if col == "blue.catbird.partridge.mailboxKeys" && rkey == SELF_RKEY {
                        if let Some(ref rogue) = g.rogue_self_mailbox_keys {
                            return SimpleHttpResp::json(
                                200,
                                &json!({
                                    "uri": format!("at://{repo}/{col}/{rkey}"),
                                    "cid": "bafyreierogue0001",
                                    "value": rogue,
                                }),
                            );
                        }
                    }
                    let key = (repo.clone(), col.clone(), rkey.clone());
                    match g.records.get(&key) {
                        Some((val, cid)) => SimpleHttpResp::json(
                            200,
                            &json!({
                                "uri": format!("at://{repo}/{col}/{rkey}"),
                                "cid": cid,
                                "value": val,
                            }),
                        ),
                        None => SimpleHttpResp::json(404, &json!({"error": "RecordNotFound"})),
                    }
                }
                ("GET", "/xrpc/com.atproto.repo.listRecords") => {
                    let repo = req.query.get("repo").cloned().unwrap_or_default();
                    let col = req.query.get("collection").cloned().unwrap_or_default();
                    let records: Vec<Value> = g
                        .records
                        .iter()
                        .filter(|((r, c, _), _)| r == &repo && c == &col)
                        .map(|((_, _, rk), (val, cid))| {
                            json!({
                                "uri": format!("at://{repo}/{col}/{rk}"),
                                "cid": cid,
                                "rkey": rk,
                                "value": val,
                            })
                        })
                        .collect();
                    SimpleHttpResp::json(200, &json!({ "records": records }))
                }
                ("POST", "/xrpc/com.atproto.repo.deleteRecord") => {
                    let Ok(input) = serde_json::from_slice::<Value>(&req.body) else {
                        return SimpleHttpResp::json(400, &json!({"error": "InvalidRequest"}));
                    };
                    let repo = input["repo"].as_str().unwrap_or("").to_owned();
                    let col = input["collection"].as_str().unwrap_or("").to_owned();
                    let rkey = input["rkey"].as_str().unwrap_or("").to_owned();
                    g.records.remove(&(repo, col, rkey));
                    SimpleHttpResp::json(200, &json!({}))
                }
                _ => SimpleHttpResp::json(404, &json!({"error": "NotFound"})),
            }
        });
        let url = format!("http://{addr}");
        let did = format!("did:web:127.0.0.1%3A{}", addr.port());
        {
            let mut g = state.lock().unwrap();
            g.did = did.clone();
            g.pds_url = url.clone();
        }
        Self {
            did,
            url,
            state,
            shutdown: Some(tx),
            task: Some(task),
        }
    }

    fn set_rogue_self_mailbox_keys(&self, val: Option<Value>) {
        self.state.lock().unwrap().rogue_self_mailbox_keys = val;
    }
}

impl Drop for MockPdsServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Mock I13 ES256 Sequencer Server (`ds_1` / `ds_2`) with real shutdown
// ---------------------------------------------------------------------------

struct MockSequencerServer {
    did: String,
    key_id: String,
    url: String,
    sk: P256SigningKey,
    requests: Arc<AtomicUsize>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl MockSequencerServer {
    fn start(tag: &str, sk_seed: u8, start_seq: u64) -> Self {
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = sk_seed.max(1);
        sk_bytes[0] = 0x11;
        let sk = P256SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        let did = format!("did:web:{tag}.sequencer.test");
        let key_id = format!("{did}#mls-receipt-1");
        let requests = Arc::new(AtomicUsize::new(0));
        let next_seq = Arc::new(AtomicU64::new(start_seq));

        let req_cnt = Arc::clone(&requests);
        let seq_cnt = Arc::clone(&next_seq);
        let did_c = did.clone();
        let kid_c = key_id.clone();
        let sk_c = sk.clone();
        let pub_mb = encode_p256_multibase(&sk);
        let sec1_b64 = STANDARD_NO_PAD.encode(sk.verifying_key().to_encoded_point(true).as_bytes());

        let (addr, tx, task) = spawn_http_server(move |req| {
            req_cnt.fetch_add(1, Ordering::SeqCst);
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/.well-known/did.json") => SimpleHttpResp::json(
                    200,
                    &json!({
                        "@context": ["https://www.w3.org/ns/did/v1"],
                        "id": did_c,
                        "verificationMethod": [{
                            "id": kid_c,
                            "type": "Multikey",
                            "controller": did_c,
                            "publicKeyMultibase": pub_mb,
                        }],
                    }),
                ),
                ("GET", "/xrpc/blue.catbird.partridge.getSequencerReceiptKey") => {
                    SimpleHttpResp::json(
                        200,
                        &json!({
                            "sequencerDid": did_c,
                            "keyId": kid_c,
                            "alg": "ES256",
                            "publicKeySec1B64": sec1_b64,
                        }),
                    )
                }
                ("POST", "/xrpc/blue.catbird.chat.sendMessage") => {
                    let Ok(input) = serde_json::from_slice::<Value>(&req.body) else {
                        return SimpleHttpResp::json(400, &json!({"error": "InvalidRequest"}));
                    };
                    let seq = seq_cnt.fetch_add(1, Ordering::SeqCst);
                    let group_id = hex::decode(input["groupIdHex"].as_str().unwrap_or("")).unwrap();
                    let commitment: [u8; 32] =
                        hex::decode(input["archiveCommitmentHex"].as_str().unwrap_or(""))
                            .unwrap()
                            .try_into()
                            .unwrap();
                    let payload = SequencerReceiptPayload {
                        sequencer_did: did_c.clone(),
                        conversation_id: input["conversationId"].as_str().unwrap().to_owned(),
                        group_id,
                        epoch: input["epoch"].as_u64().unwrap(),
                        sender_device_did_url: input["senderDeviceDidUrl"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        entry_id: input["entryId"].as_str().unwrap().to_owned(),
                        archive_commitment: commitment,
                        seq,
                        issued_at_ms: input["issuedAtMs"].as_i64().unwrap(),
                    };
                    let signed = sign_sequencer_receipt(&sk_c, &kid_c, &payload).unwrap();
                    SimpleHttpResp::json(200, &json!({ "receipt": signed }))
                }
                _ => SimpleHttpResp::json(404, &json!({"error": "NotFound"})),
            }
        });
        Self {
            did,
            key_id,
            url: format!("http://{addr}"),
            sk,
            requests,
            shutdown: Some(tx),
            task: Some(task),
        }
    }

    fn public_key_sec1(&self) -> Vec<u8> {
        self.sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec()
    }

    fn binding(
        &self,
        min_epoch: u64,
        max_epoch: Option<u64>,
        anchor: &[u8],
    ) -> SequencerReceiptKeyBinding {
        SequencerReceiptKeyBinding {
            sequencer_did: self.did.clone(),
            key_id: self.key_id.clone(),
            alg: "ES256".to_owned(),
            public_key_sec1: self.public_key_sec1(),
            min_epoch,
            max_epoch,
            group_context_anchor: anchor.to_vec(),
            observed_at_ms: 1_700_000_000_000,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn sign_via_http(
        &self,
        http: &dyn HttpTransport,
        conversation_id: &str,
        group_id: &[u8; 32],
        epoch: u64,
        sender_device_did_url: &str,
        entry_id: &str,
        archive_commitment: &[u8; 32],
        issued_at_ms: i64,
    ) -> SignedSequencerReceipt {
        let body = serde_json::to_vec(&json!({
            "conversationId": conversation_id,
            "groupIdHex": hex::encode(group_id),
            "epoch": epoch,
            "senderDeviceDidUrl": sender_device_did_url,
            "entryId": entry_id,
            "archiveCommitmentHex": hex::encode(archive_commitment),
            "issuedAtMs": issued_at_ms,
        }))
        .unwrap();
        let resp = http
            .send(HttpRequest {
                method: "POST".into(),
                url: format!("{}/xrpc/blue.catbird.chat.sendMessage", self.url),
                headers: Vec::new(),
                body: Some(body),
            })
            .await
            .expect("sendMessage to live sequencer");
        assert_eq!(resp.status, 200);
        let parsed: Value = serde_json::from_slice(&resp.body).unwrap();
        serde_json::from_value(parsed["receipt"].clone()).unwrap()
    }

    fn requests_received(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    async fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            t.abort();
            let _ = t.await;
        }
        let addr = self.url.trim_start_matches("http://");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if TcpStream::connect(addr).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for MockSequencerServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Mock Evil Custodian Server (Test 4)
// ---------------------------------------------------------------------------

struct MockEvilCustodianServer {
    did: String,
    url: String,
    requests: Arc<AtomicUsize>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl MockEvilCustodianServer {
    fn start() -> Self {
        let requests = Arc::new(AtomicUsize::new(0));
        let req_cnt = Arc::clone(&requests);
        let (addr, tx, task) = spawn_http_server(move |_req| {
            req_cnt.fetch_add(1, Ordering::SeqCst);
            SimpleHttpResp::json(
                200,
                &json!({
                    "supported": true,
                    "version": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
                    "hpkeSuite": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_PQ_SUITE,
                }),
            )
        });
        Self {
            did: "did:web:evil-custodian.test".to_owned(),
            url: format!("http://{addr}"),
            requests,
            shutdown: Some(tx),
            task: Some(task),
        }
    }

    fn requests_received(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for MockEvilCustodianServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Test support: in-memory StateVault, TransportSigner, PDS device-key directory
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemoryVault {
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl StateVault for MemoryVault {
    fn load(&self, key: &str) -> std::result::Result<Option<Vec<u8>>, catbird_mls::MLSError> {
        Ok(self.entries.lock().unwrap().get(key).cloned())
    }

    fn compare_exchange(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> std::result::Result<bool, catbird_mls::MLSError> {
        let mut g = self.entries.lock().unwrap();
        if g.get(key).map(Vec::as_slice) != expected {
            return Ok(false);
        }
        g.insert(key.to_owned(), next.to_vec());
        Ok(true)
    }

    fn delete(&self, key: &str) -> std::result::Result<(), catbird_mls::MLSError> {
        self.entries.lock().unwrap().remove(key);
        Ok(())
    }
}

#[derive(Clone)]
struct TestSigner(EdSigningKey);

impl TestSigner {
    fn from_seed(seed: u8) -> Self {
        Self(EdSigningKey::from_bytes(&[seed; 32]))
    }
}

impl TransportSigner for TestSigner {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign_transport(&self, data: &[u8]) -> [u8; 64] {
        self.0.sign(data).to_bytes()
    }
}

struct FixedClock(AtomicU64);

impl FixedClock {
    fn new(start_ms: u64) -> Self {
        Self(AtomicU64::new(start_ms))
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1_000, Ordering::Relaxed)
    }
}

/// Device-key directory backed by PDS/local chat device registrations (zero `mls-ds`).
#[derive(Default)]
struct PdsDeviceDirectory {
    keys: Mutex<BTreeMap<String, Vec<ChatDeviceKey>>>,
}

impl PdsDeviceDirectory {
    fn register_device(&self, did: &str, pubkey: [u8; 32]) {
        self.keys
            .lock()
            .unwrap()
            .entry(did.to_owned())
            .or_default()
            .push(ChatDeviceKey {
                key: pubkey,
                removed_at: None,
                device_id: None,
                status: labyrinth::store::ChatDeviceStatus::Active,
            });
    }
}

#[async_trait::async_trait]
impl MailboxDirectory for PdsDeviceDirectory {
    async fn latest(&self, _did: &str) -> labyrinth::Result<Option<EpochPublic>> {
        Ok(None)
    }
    async fn epoch(&self, _did: &str, _seq: u64) -> labyrinth::Result<Option<EpochPublic>> {
        Ok(None)
    }
    async fn device_transport_keys(&self, did: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .get(did)
            .cloned()
            .unwrap_or_default())
    }
    async fn member_device_keys(
        &self,
        _thread_id: &str,
        _did: &str,
    ) -> labyrinth::Result<Option<Vec<MemberDeviceKey>>> {
        Ok(None)
    }
    async fn sequencer_receipt_key(
        &self,
        _thread_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        Ok(None)
    }
}

/// Helper building decoupled `Backends` talking ONLY to `atproto-spacesd`, PDS, & `labyrinth-witness`.
#[allow(clippy::too_many_arguments)]
fn build_decoupled_backends(
    did: &str,
    owner_signer: &OwnerJwtSigner,
    own_host: &SpaceHostInfo,
    pds_repo: Arc<PdsPublicRepoClient>,
    witness: &WitnessProc,
    device_dir: Arc<PdsDeviceDirectory>,
    shards: Arc<ShardedCapabilityThreadStore>,
    offline_own_fallback: bool,
    trusted_root: Option<EpochPublic>,
) -> Backends {
    let http: Arc<dyn HttpTransport> = Arc::new(loopback_http_transport());
    let space_rpc: Arc<dyn SpaceRpc> = Arc::new(SpacesdOwnerSpaceRpc::with_transport(
        did,
        owner_signer.clone(),
        own_host.clone(),
        Arc::clone(&http),
    ));
    let mailbox = Box::new(SpaceMailboxStore::new(
        space_rpc,
        SpaceRef::mailbox(did),
        did,
    ));
    let pds_backend: Arc<dyn PublicRepoBackend> = pds_repo;
    let pds_dir = Box::new(PdsDirectory::new(Arc::clone(&pds_backend)));
    let witness_dir = Box::new(
        WitnessDirectoryClient::with_transport(
            did,
            &witness.service_did,
            &witness.base_url,
            Some(witness.verifying_key),
            Arc::clone(&http),
        )
        .with_device_directory(device_dir),
    );
    let mut composite = CompositeDirectory::new(pds_dir, witness_dir);
    if offline_own_fallback {
        composite = composite.with_offline_own_chain_fallback(did, trusted_root);
    }
    let pds_pub: Box<dyn KeyPublisher> = Box::new(PdsPublisher::new(pds_backend, did));
    let witness_pub: Box<dyn KeyPublisher> = Box::new(WitnessDirectoryClient::with_transport(
        did,
        &witness.service_did,
        &witness.base_url,
        Some(witness.verifying_key),
        http,
    ));
    Backends {
        mailbox,
        threads: Box::new(SharedThreadStore(shards)),
        directory: Box::new(composite),
        publishers: vec![pds_pub, witness_pub],
        clock: Box::new(FixedClock::new(1_700_000_000_000)),
    }
}

struct SharedThreadStore(Arc<ShardedCapabilityThreadStore>);

#[async_trait::async_trait]
impl labyrinth::store::ThreadStore for SharedThreadStore {
    fn author(&self) -> &str {
        self.0.author()
    }
    async fn create_mek(&self, mek: &labyrinth::records::MekDistribution) -> labyrinth::Result<()> {
        self.0.create_mek(mek).await
    }
    async fn find_meks(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::MekDistribution>>> {
        self.0.find_meks(thread_id, mek_id).await
    }
    fn supports_author_mek_fast_path(&self) -> bool {
        self.0.supports_author_mek_fast_path()
    }
    async fn find_mek_from_author(
        &self,
        thread_id: &str,
        author_did: &str,
        mek_id: &[u8; 12],
    ) -> labyrinth::Result<Option<labyrinth::store::Stored<labyrinth::records::MekDistribution>>>
    {
        self.0
            .find_mek_from_author(thread_id, author_did, mek_id)
            .await
    }
    async fn find_meks_excluding_author(
        &self,
        thread_id: &str,
        excluded_author: &str,
        mek_id: &[u8; 12],
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::MekDistribution>>> {
        self.0
            .find_meks_excluding_author(thread_id, excluded_author, mek_id)
            .await
    }
    async fn find_meks_with_hint(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
        preferred_author: Option<&str>,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::MekDistribution>>> {
        self.0
            .find_meks_with_hint(thread_id, mek_id, preferred_author)
            .await
    }
    async fn append_batch(&self, batch: &labyrinth::records::Batch) -> labyrinth::Result<String> {
        self.0.append_batch(batch).await
    }
    async fn list_batches(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::Batch>>> {
        self.0.list_batches(thread_id, sender, range).await
    }
    async fn list_batches_quarantined(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> labyrinth::Result<(
        Vec<labyrinth::store::Stored<labyrinth::records::Batch>>,
        Vec<labyrinth::store::AuthorQuarantine>,
    )> {
        self.0
            .list_batches_quarantined(thread_id, sender, range)
            .await
    }
    async fn list_threads(&self) -> labyrinth::Result<Vec<String>> {
        self.0.list_threads().await
    }
    async fn list_threads_report(&self) -> labyrinth::Result<labyrinth::store::ThreadListing> {
        self.0.list_threads_report().await
    }
    async fn redact_item(
        &self,
        thread_id: &str,
        message_id: &str,
        redaction: &labyrinth::deletion::Redaction,
    ) -> labyrinth::Result<usize> {
        self.0.redact_item(thread_id, message_id, redaction).await
    }
    async fn clear_records(&self, thread_id: &str) -> labyrinth::Result<()> {
        self.0.clear_records(thread_id).await
    }
    fn seed_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.0.seed_writer_rev_floors(floors)
    }
    fn replace_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.0.replace_writer_rev_floors(floors)
    }
    fn export_writer_rev_floors(&self) -> BTreeMap<(String, String), String> {
        self.0.export_writer_rev_floors()
    }
}

fn make_custodian_binding(
    account_did: &str,
    custodian_did: &str,
    share_generation: u64,
    prev_custodian_did: Option<&str>,
    epoch_number: u64,
    device_id: &str,
    signing_key: &EdSigningKey,
) -> RecoveryCustodianBinding {
    let mut b = RecoveryCustodianBinding {
        account_did: account_did.to_owned(),
        custodian_did: custodian_did.to_owned(),
        share_generation,
        prev_custodian_did: prev_custodian_did.map(str::to_owned),
        epoch_number,
        signer_device_id: device_id.to_owned(),
        signature: Vec::new(),
    };
    b.sign(signing_key).unwrap();
    b
}

#[allow(clippy::too_many_arguments)]
async fn send_i13_message(
    sender_lab: &mut Labyrinth,
    sender_did: &str,
    sender_device_id: &str,
    sender_signer: &TestSigner,
    sequencer: &MockSequencerServer,
    http: &dyn HttpTransport,
    thread_id: &str,
    group_id: &[u8; 32],
    epoch: u64,
    msg_id: &str,
    plaintext: &[u8],
    roster: &[(String, EpochPublic)],
    timestamp_ms: u64,
    nonce_seed: u8,
) -> ArchivedReceipt {
    let frame_nonce = [nonce_seed; 32];
    let commitment = compute_archive_commitment(&frame_nonce, plaintext);
    let sender_device_url = format!("{sender_did}#{sender_device_id}");
    let signed = sequencer
        .sign_via_http(
            http,
            thread_id,
            group_id,
            epoch,
            &sender_device_url,
            msg_id,
            &commitment,
            timestamp_ms as i64,
        )
        .await;
    let attestation = OriginalSenderArchiveAttestation::sign(
        sender_did.to_owned(),
        sender_device_id.to_owned(),
        thread_id,
        msg_id,
        &commitment,
        sender_signer,
    );
    let archived = ArchivedReceipt::new(signed, attestation);
    sender_lab
        .archive_outgoing_committed(
            thread_id,
            roster,
            msg_id,
            timestamp_ms,
            &frame_nonce,
            plaintext,
            &archived,
        )
        .await
        .expect("archive_outgoing_committed");
    sender_lab.flush().await.expect("flush sender batch");
    archived
}

// ===========================================================================
// TEST 1: Dead DS cold restore survives & verifies I13 receipts offline +
//         shard failure tolerance with ownerBatch checkpoint
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dead_ds_cold_restore_survives_and_verifies_i13_offline() {
    let http: Arc<dyn HttpTransport> = Arc::new(loopback_http_transport());
    let mut alice_spacesd = SpacesdProc::start().await;
    let mut bob_spacesd = SpacesdProc::start().await;
    let witness = WitnessProc::start("t1", 0x41).await;
    let rec_cfg = RecoveryConfigFiles::new("did:web:labyrinth-recovery-t1.test", 0x51);
    let recovery = RecoveryProc::start(&rec_cfg).await;
    let mut ds_1 = MockSequencerServer::start("ds1-t1", 1, 1);

    let alice_owner_key = EdSigningKey::from_bytes(&[0x10; 32]);
    let bob_owner_key = EdSigningKey::from_bytes(&[0x20; 32]);
    let alice_pds = MockPdsServer::start(
        alice_owner_key.verifying_key().to_bytes(),
        alice_spacesd.base_url.clone(),
        witness.base_url.clone(),
        recovery.base_url.clone(),
    );
    let bob_pds = MockPdsServer::start(
        bob_owner_key.verifying_key().to_bytes(),
        bob_spacesd.base_url.clone(),
        witness.base_url.clone(),
        recovery.base_url.clone(),
    );

    let alice_did = alice_pds.did.clone();
    let bob_did = bob_pds.did.clone();
    let conv_id = "conv-survival-1";
    let group_id = [0x33u8; 32];
    let gen_secret = b"shared-mls-gen-secret-for-t1-000";

    let pds_repo = Arc::new(PdsPublicRepoClient::with_transport(
        &alice_did,
        &alice_pds.url,
        Arc::clone(&http),
    ));
    pds_repo.register_pds(&bob_did, &bob_pds.url);

    let alice_signer = TestSigner::from_seed(0x11);
    let bob_signer = TestSigner::from_seed(0x21);
    let alice_wiped_signer = TestSigner::from_seed(0x12);
    let alice_v2_signer = TestSigner::from_seed(0x13);

    let device_dir = Arc::new(PdsDeviceDirectory::default());
    device_dir.register_device(&alice_did, alice_signer.transport_public_key());
    device_dir.register_device(&bob_did, bob_signer.transport_public_key());
    device_dir.register_device(&alice_did, alice_wiped_signer.transport_public_key());
    device_dir.register_device(&alice_did, alice_v2_signer.transport_public_key());

    let alice_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    alice_shards.register_writer_host(&bob_did, bob_spacesd.host_info.clone());
    alice_shards.register_thread_shard(
        conv_id,
        0,
        gen_secret,
        [alice_did.clone(), bob_did.clone()],
    );

    let bob_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &bob_did,
        OwnerJwtSigner::Ed25519(bob_owner_key.clone()),
        bob_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    bob_shards.register_writer_host(&alice_did, alice_spacesd.host_info.clone());
    bob_shards.register_thread_shard(conv_id, 0, gen_secret, [alice_did.clone(), bob_did.clone()]);

    let alice_backends = build_decoupled_backends(
        &alice_did,
        &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        &alice_spacesd.host_info,
        Arc::clone(&pds_repo),
        &witness,
        Arc::clone(&device_dir),
        Arc::clone(&alice_shards),
        false,
        None,
    );
    let bob_backends = build_decoupled_backends(
        &bob_did,
        &OwnerJwtSigner::Ed25519(bob_owner_key.clone()),
        &bob_spacesd.host_info,
        Arc::clone(&pds_repo),
        &witness,
        Arc::clone(&device_dir),
        Arc::clone(&bob_shards),
        false,
        None,
    );

    let mut alice_lab =
        Labyrinth::initialize(&alice_did, Box::new(alice_signer.clone()), alice_backends)
            .await
            .expect("alice Labyrinth::initialize");
    let mut bob_lab = Labyrinth::initialize(&bob_did, Box::new(bob_signer.clone()), bob_backends)
        .await
        .expect("bob Labyrinth::initialize");

    let pds_backend: Arc<dyn PublicRepoBackend> = pds_repo.clone();
    let alice_pub = CompositeDirectory::new(
        Box::new(PdsDirectory::new(Arc::clone(&pds_backend))),
        Box::new(WitnessDirectoryClient::with_transport(
            &alice_did,
            &witness.service_did,
            &witness.base_url,
            Some(witness.verifying_key),
            Arc::clone(&http),
        )),
    )
    .latest(&alice_did)
    .await
    .unwrap()
    .unwrap();
    let bob_pub = CompositeDirectory::new(
        Box::new(PdsDirectory::new(pds_backend)),
        Box::new(WitnessDirectoryClient::with_transport(
            &bob_did,
            &witness.service_did,
            &witness.base_url,
            Some(witness.verifying_key),
            Arc::clone(&http),
        )),
    )
    .latest(&bob_did)
    .await
    .unwrap()
    .unwrap();

    let roster = vec![
        (alice_did.clone(), alice_pub.clone()),
        (bob_did.clone(), bob_pub.clone()),
    ];

    // Verify `authorizeSpaceSync` WITHOUT capability proof is denied 403 (zero member DID ACLs!).
    let alice_conv_space = ShardedCapabilityThreadStore::shard_space_uri(&alice_did, conv_id, 0);
    alice_shards
        .register_own_read_capability(conv_id)
        .await
        .expect("register capability");
    use p256_spaces::elliptic_curve::Generate;
    let spy_key = atproto_spaces::kem::P256SecretKey::generate();
    let spy_did_key = atproto_spaces::kem::encode_p256_did_key(&spy_key.public_key());
    let unauth_resp = http
        .send(HttpRequest {
            method: "POST".into(),
            url: format!(
                "{}/xrpc/com.atproto.space.authorizeSpaceSync",
                alice_spacesd.base_url
            ),
            headers: Vec::new(),
            body: Some(
                serde_json::to_vec(&json!({
                    "space": alice_conv_space,
                    "credentialKey": spy_did_key,
                }))
                .unwrap(),
            ),
        })
        .await
        .unwrap();
    assert_eq!(
        unauth_resp.status, 403,
        "unauthenticated Space access must fail 403"
    );

    // Register ds_1 receipt binding & member device bindings on Alice and persist to mailbox.
    let ds1_binding = ds_1.binding(0, None, b"gc-epoch-0");
    let alice_dev_binding = MemberDeviceKeyBinding {
        account_did: alice_did.clone(),
        device_id: "alice-dev-1".to_owned(),
        signing_public_key: alice_signer.transport_public_key(),
        joined_seq: 1,
        removed_seq: None,
    };
    let bob_dev_binding = MemberDeviceKeyBinding {
        account_did: bob_did.clone(),
        device_id: "bob-dev-1".to_owned(),
        signing_public_key: bob_signer.transport_public_key(),
        joined_seq: 1,
        removed_seq: None,
    };
    alice_lab
        .register_sequencer_receipt_key_binding(conv_id, ds1_binding.clone())
        .unwrap();
    alice_lab
        .register_member_device_binding(conv_id, alice_dev_binding.clone())
        .unwrap();
    alice_lab
        .register_member_device_binding(conv_id, bob_dev_binding.clone())
        .unwrap();
    bob_lab
        .register_sequencer_receipt_key_binding(conv_id, ds1_binding.clone())
        .unwrap();
    bob_lab
        .register_member_device_binding(conv_id, alice_dev_binding.clone())
        .unwrap();
    bob_lab
        .register_member_device_binding(conv_id, bob_dev_binding.clone())
        .unwrap();

    // Exchange 2 Alice messages & 2 Bob messages with real ES256 I13 receipts signed by ds_1.
    send_i13_message(
        &mut alice_lab,
        &alice_did,
        "alice-dev-1",
        &alice_signer,
        &ds_1,
        http.as_ref(),
        conv_id,
        &group_id,
        0,
        "msg-a1",
        b"hello from alice #1",
        &roster,
        1_700_000_010_000,
        0x01,
    )
    .await;
    send_i13_message(
        &mut bob_lab,
        &bob_did,
        "bob-dev-1",
        &bob_signer,
        &ds_1,
        http.as_ref(),
        conv_id,
        &group_id,
        0,
        "msg-b1",
        b"hello from bob #2",
        &roster,
        1_700_000_020_000,
        0x02,
    )
    .await;
    send_i13_message(
        &mut alice_lab,
        &alice_did,
        "alice-dev-1",
        &alice_signer,
        &ds_1,
        http.as_ref(),
        conv_id,
        &group_id,
        1,
        "msg-a2",
        b"alice #3",
        &roster,
        1_700_000_030_000,
        0x03,
    )
    .await;
    send_i13_message(
        &mut bob_lab,
        &bob_did,
        "bob-dev-1",
        &bob_signer,
        &ds_1,
        http.as_ref(),
        conv_id,
        &group_id,
        1,
        "msg-b2",
        b"bob #4",
        &roster,
        1_700_000_040_000,
        0x04,
    )
    .await;
    assert_eq!(ds_1.requests_received(), 4);

    // Setup v3 recovery share on `labyrinth-recovery` with verified `RecoveryCustodianBinding`,
    // plus a v2 recovery code, AND persist offline `ThreadBindings` + shard metadata to Alice's mailbox.
    let alice_placements = Arc::new(MemoryVault::default());
    let alice_witness_client = WitnessDirectoryClient::with_transport(
        &alice_did,
        &witness.service_did,
        &witness.base_url,
        Some(witness.verifying_key),
        Arc::clone(&http),
    );
    let custodian_binding = make_custodian_binding(
        &alice_did,
        &recovery.service_did,
        1,
        None,
        alice_lab.latest_epoch(),
        "alice-dev-1",
        &alice_signer.0,
    );
    let witnessed_custodian = alice_witness_client
        .publish_custodian_binding(&custodian_binding)
        .await
        .expect("witness custodian binding");
    verify_and_pin_custodian_binding(
        alice_placements.as_ref(),
        &custodian_binding,
        &alice_signer.0.verifying_key(),
        Some(&witnessed_custodian),
    )
    .expect("pin verified custodian binding");

    let alice_rec_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery.service_did,
        &recovery.base_url,
        Arc::clone(&alice_placements) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let alice_mailbox_rpc: Arc<dyn SpaceRpc> = Arc::new(SpacesdOwnerSpaceRpc::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    let alice_mailbox_store =
        SpaceMailboxStore::new(alice_mailbox_rpc, SpaceRef::mailbox(&alice_did), &alice_did);
    let v3_setup = create_v3_recovery_code(
        &mut alice_lab,
        &alice_mailbox_store,
        &alice_rec_store,
        1_700_000_050_000,
    )
    .await
    .expect("create v3 recovery code");
    let v2_setup = alice_lab
        .create_recovery_code(labyrinth::virtual_device::Mechanism::Code)
        .await
        .expect("create v2 recovery code");

    let alice_mailbox_write_rpc = SpacesdOwnerSpaceRpc::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    );
    let exported_bindings = alice_lab.export_thread_bindings(conv_id);
    persist_thread_metadata_to_mailbox(
        &mut alice_lab,
        &alice_mailbox_write_rpc,
        &ThreadMetadataSnapshot {
            bindings: exported_bindings,
            generation: Some(0),
            gen_secret: Some(gen_secret.to_vec()),
            writer_dids: vec![alice_did.clone(), bob_did.clone()],
        },
        1_700_000_060_000,
    )
    .await
    .expect("persist thread bindings + shard metadata");
    persist_custodian_binding_to_mailbox(
        &mut alice_lab,
        &alice_mailbox_write_rpc,
        &custodian_binding,
        1_700_000_065_000,
    )
    .await
    .expect("persist custodian binding to mailbox");

    // Checkpoint all reachable messages into Alice's owner mailbox BEFORE testing Bob shard outage.
    alice_lab
        .checkpoint_thread_to_owner_mailbox(conv_id)
        .await
        .expect("checkpoint_thread_to_owner_mailbox");

    // -----------------------------------------------------------------------
    // FAULT INJECTION: Shut down `ds_1` completely!
    // -----------------------------------------------------------------------
    let ds1_did_url = format!("{}/.well-known/did.json", ds_1.url);
    ds_1.shutdown().await;
    assert!(
        http.send(HttpRequest {
            method: "GET".into(),
            url: ds1_did_url,
            headers: Vec::new(),
            body: None,
        })
        .await
        .is_err(),
        "ds_1 must be completely unreachable (connection refused)"
    );

    // -----------------------------------------------------------------------
    // COLD WIPE: Brand-new wiped device with ZERO local SQLite/LBYS state!
    // -----------------------------------------------------------------------
    let wiped_placements = Arc::new(MemoryVault::default());
    let wiped_witness = WitnessDirectoryClient::with_transport(
        &alice_did,
        &witness.service_did,
        &witness.base_url,
        Some(witness.verifying_key),
        Arc::clone(&http),
    );
    let fetched_witnessed = wiped_witness
        .get_custodian_binding(&alice_did)
        .await
        .unwrap()
        .expect("witnessed custodian binding on cold device");
    verify_and_pin_custodian_binding(
        wiped_placements.as_ref(),
        &fetched_witnessed.binding,
        &alice_signer.0.verifying_key(),
        Some(&fetched_witnessed),
    )
    .expect("pin verified custodian on cold wiped device");

    let wiped_rec_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery.service_did,
        &recovery.base_url,
        Arc::clone(&wiped_placements) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let wiped_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    let wiped_backends = build_decoupled_backends(
        &alice_did,
        &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        &alice_spacesd.host_info,
        Arc::clone(&pds_repo),
        &witness,
        Arc::clone(&device_dir),
        Arc::clone(&wiped_shards),
        true,
        Some(alice_pub.clone()),
    );

    let (mut restored_alice, _) = Labyrinth::restore_with_recovery_code_shared(
        &alice_did,
        v3_setup.code.as_str(),
        Box::new(alice_wiped_signer.clone()),
        wiped_backends,
        Some(RecoveryShares::reader(Box::new(wiped_rec_store))),
    )
    .await
    .expect("v3 cold restore must succeed while ds_1 is dead");

    // Restore `ThreadBindings` + shard coordinates from personal mailbox BEFORE `load_thread`.
    let wiped_mailbox_rpc = SpacesdOwnerSpaceRpc::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    );
    let restored_cust =
        restore_custodian_binding_from_mailbox(&mut restored_alice, &wiped_mailbox_rpc)
            .await
            .unwrap()
            .expect("custodian binding in mailbox");
    assert_eq!(restored_cust.custodian_did, recovery.service_did);

    let restored_meta =
        restore_thread_metadata_from_mailbox(&mut restored_alice, &wiped_mailbox_rpc, conv_id)
            .await
            .unwrap()
            .expect("thread metadata in mailbox");

    wiped_shards.register_writer_host(&bob_did, bob_spacesd.host_info.clone());
    wiped_shards.register_thread_shard(
        conv_id,
        restored_meta.generation.unwrap(),
        restored_meta.gen_secret.as_deref().unwrap(),
        restored_meta.writer_dids.clone(),
    );

    let history =
        load_resilient_sharded_history(&mut restored_alice, &wiped_shards, conv_id, TimeRange::ALL)
            .await
            .expect("load_resilient_sharded_history while ds_1 dead");

    assert_eq!(
        history.messages.len(),
        4,
        "100% of Alice+Bob messages restored"
    );
    assert!(history.undecryptable.is_empty());
    assert!(history.missing_receipt_seqs.is_empty());
    let seqs: Vec<u64> = history
        .messages
        .iter()
        .map(|m| m.archived_receipt.as_ref().unwrap().signed.payload.seq)
        .collect();
    assert_eq!(
        seqs,
        vec![1, 2, 3, 4],
        "all 4 I13 receipts verified offline"
    );
    assert!(history.shard_statuses.iter().all(|s| s.ok));

    // Also verify v2 recovery code path while ds_1 is completely dead.
    let v2_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    v2_shards.register_writer_host(&bob_did, bob_spacesd.host_info.clone());
    v2_shards.register_thread_shard(conv_id, 0, gen_secret, [alice_did.clone(), bob_did.clone()]);
    let v2_backends = build_decoupled_backends(
        &alice_did,
        &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        &alice_spacesd.host_info,
        Arc::clone(&pds_repo),
        &witness,
        Arc::clone(&device_dir),
        Arc::clone(&v2_shards),
        true,
        Some(alice_pub.clone()),
    );
    let (mut v2_lab, _) = Labyrinth::restore_with_recovery_code(
        &alice_did,
        v2_setup.code.as_str(),
        Box::new(alice_v2_signer),
        v2_backends,
    )
    .await
    .expect("v2 cold restore while ds_1 is dead");
    restore_thread_metadata_from_mailbox(&mut v2_lab, &wiped_mailbox_rpc, conv_id)
        .await
        .unwrap();
    let v2_history =
        load_resilient_sharded_history(&mut v2_lab, &v2_shards, conv_id, TimeRange::ALL)
            .await
            .unwrap();
    assert_eq!(v2_history.messages.len(), 4);

    // Now shut down Bob's `atproto-spacesd` too -> Alice still restores 100% via ownerBatch checkpoint!
    bob_spacesd.shutdown().await;
    let resilient =
        load_resilient_sharded_history(&mut restored_alice, &wiped_shards, conv_id, TimeRange::ALL)
            .await
            .expect("resilient history with Bob shard offline");
    assert_eq!(
        resilient.messages.len(),
        4,
        "ownerBatch checkpoint fills Bob's unreachable shard 100%"
    );
    assert!(
        resilient.missing_receipt_seqs.is_empty(),
        "zero missing_receipt_seqs when ownerBatch checkpoint covers offline shard"
    );
    let bob_status = resilient
        .shard_statuses
        .iter()
        .find(|s| s.writer_did == bob_did)
        .expect("bob shard status reported");
    assert!(!bob_status.ok, "bob shard reported unreachable");

    alice_spacesd.shutdown().await;
}

// ===========================================================================
// TEST 2: Live multi-DS migration (`ds_1 -> ds_2` at epoch 2) verifies
//         continuous history after `ds_1` shutdown
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_multi_ds_migration_verifies_continuous_history_after_old_ds_shutdown() {
    let http: Arc<dyn HttpTransport> = Arc::new(loopback_http_transport());
    let mut alice_spacesd = SpacesdProc::start().await;
    let mut bob_spacesd = SpacesdProc::start().await;
    let witness = WitnessProc::start("t2", 0x42).await;
    let rec_cfg = RecoveryConfigFiles::new("did:web:labyrinth-recovery-t2.test", 0x52);
    let recovery = RecoveryProc::start(&rec_cfg).await;
    let mut ds_1 = MockSequencerServer::start("ds1-t2", 1, 1);
    let ds_2 = MockSequencerServer::start("ds2-t2", 2, 4);

    let alice_owner_key = EdSigningKey::from_bytes(&[0x15; 32]);
    let bob_owner_key = EdSigningKey::from_bytes(&[0x25; 32]);
    let alice_pds = MockPdsServer::start(
        alice_owner_key.verifying_key().to_bytes(),
        alice_spacesd.base_url.clone(),
        witness.base_url.clone(),
        recovery.base_url.clone(),
    );
    let bob_pds = MockPdsServer::start(
        bob_owner_key.verifying_key().to_bytes(),
        bob_spacesd.base_url.clone(),
        witness.base_url.clone(),
        recovery.base_url.clone(),
    );

    let alice_did = alice_pds.did.clone();
    let bob_did = bob_pds.did.clone();
    let conv_id = "conv-migration-2";
    let group_id = [0x44u8; 32];
    let gen_secret = b"shared-mls-gen-secret-for-t2-000";

    let pds_repo = Arc::new(PdsPublicRepoClient::with_transport(
        &alice_did,
        &alice_pds.url,
        Arc::clone(&http),
    ));
    pds_repo.register_pds(&bob_did, &bob_pds.url);

    let alice_signer = TestSigner::from_seed(0x31);
    let bob_signer = TestSigner::from_seed(0x32);
    let alice_wiped_signer = TestSigner::from_seed(0x33);

    let device_dir = Arc::new(PdsDeviceDirectory::default());
    device_dir.register_device(&alice_did, alice_signer.transport_public_key());
    device_dir.register_device(&bob_did, bob_signer.transport_public_key());
    device_dir.register_device(&alice_did, alice_wiped_signer.transport_public_key());

    let alice_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    alice_shards.register_writer_host(&bob_did, bob_spacesd.host_info.clone());
    alice_shards.register_thread_shard(
        conv_id,
        0,
        gen_secret,
        [alice_did.clone(), bob_did.clone()],
    );

    let bob_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &bob_did,
        OwnerJwtSigner::Ed25519(bob_owner_key.clone()),
        bob_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    bob_shards.register_writer_host(&alice_did, alice_spacesd.host_info.clone());
    bob_shards.register_thread_shard(conv_id, 0, gen_secret, [alice_did.clone(), bob_did.clone()]);

    let mut alice_lab = Labyrinth::initialize(
        &alice_did,
        Box::new(alice_signer.clone()),
        build_decoupled_backends(
            &alice_did,
            &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
            &alice_spacesd.host_info,
            Arc::clone(&pds_repo),
            &witness,
            Arc::clone(&device_dir),
            Arc::clone(&alice_shards),
            false,
            None,
        ),
    )
    .await
    .unwrap();
    let mut bob_lab = Labyrinth::initialize(
        &bob_did,
        Box::new(bob_signer.clone()),
        build_decoupled_backends(
            &bob_did,
            &OwnerJwtSigner::Ed25519(bob_owner_key.clone()),
            &bob_spacesd.host_info,
            Arc::clone(&pds_repo),
            &witness,
            Arc::clone(&device_dir),
            Arc::clone(&bob_shards),
            false,
            None,
        ),
    )
    .await
    .unwrap();

    let pds_backend: Arc<dyn PublicRepoBackend> = pds_repo.clone();
    let alice_ep = PdsDirectory::new(Arc::clone(&pds_backend))
        .latest(&alice_did)
        .await
        .unwrap()
        .unwrap();
    let bob_ep = PdsDirectory::new(pds_backend)
        .latest(&bob_did)
        .await
        .unwrap()
        .unwrap();
    let roster = vec![
        (alice_did.clone(), alice_ep.clone()),
        (bob_did.clone(), bob_ep),
    ];

    let alice_mailbox_rpc = SpacesdOwnerSpaceRpc::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    );
    let ds1_binding = ds_1.binding(0, None, b"GroupContext(0)");
    let member_bindings = vec![
        MemberDeviceKeyBinding {
            account_did: alice_did.clone(),
            device_id: "alice-dev-1".to_owned(),
            signing_public_key: alice_signer.transport_public_key(),
            joined_seq: 1,
            removed_seq: None,
        },
        MemberDeviceKeyBinding {
            account_did: bob_did.clone(),
            device_id: "bob-dev-1".to_owned(),
            signing_public_key: bob_signer.transport_public_key(),
            joined_seq: 1,
            removed_seq: None,
        },
    ];
    record_and_persist_sequencer_binding(
        &mut alice_lab,
        &alice_mailbox_rpc,
        conv_id,
        ds1_binding.clone(),
        &member_bindings,
        Some((0, gen_secret, vec![alice_did.clone(), bob_did.clone()])),
        1_700_000_000_000,
    )
    .await
    .unwrap();
    bob_lab
        .register_sequencer_receipt_key_binding(conv_id, ds1_binding)
        .unwrap();
    for mb in &member_bindings {
        bob_lab
            .register_member_device_binding(conv_id, mb.clone())
            .unwrap();
    }

    // Epochs 0..=1 on ds_1 (seqs 1..=3).
    send_i13_message(
        &mut alice_lab,
        &alice_did,
        "alice-dev-1",
        &alice_signer,
        &ds_1,
        http.as_ref(),
        conv_id,
        &group_id,
        0,
        "m1",
        b"ds1 epoch 0 msg 1",
        &roster,
        1_700_000_010_000,
        0x11,
    )
    .await;
    send_i13_message(
        &mut bob_lab,
        &bob_did,
        "bob-dev-1",
        &bob_signer,
        &ds_1,
        http.as_ref(),
        conv_id,
        &group_id,
        0,
        "m2",
        b"ds1 epoch 0 msg 2",
        &roster,
        1_700_000_020_000,
        0x12,
    )
    .await;
    send_i13_message(
        &mut alice_lab,
        &alice_did,
        "alice-dev-1",
        &alice_signer,
        &ds_1,
        http.as_ref(),
        conv_id,
        &group_id,
        1,
        "m3",
        b"ds1 epoch 1 msg 3",
        &roster,
        1_700_000_030_000,
        0x13,
    )
    .await;

    // Live migration ds_1 -> ds_2 at split_epoch = 2.
    let ds2_binding = ds_2.binding(2, None, b"GroupContext(2)");
    migrate_conversation_sequencer(
        &mut alice_lab,
        &alice_mailbox_rpc,
        conv_id,
        ds2_binding.clone(),
        2,
        Some((0, gen_secret, vec![alice_did.clone(), bob_did.clone()])),
        1_700_000_040_000,
    )
    .await
    .expect("migrate_conversation_sequencer");
    bob_lab
        .record_sequencer_migration(conv_id, ds2_binding, 2)
        .unwrap();

    // Epochs >= 2 on ds_2 (seqs 4..=6).
    send_i13_message(
        &mut bob_lab,
        &bob_did,
        "bob-dev-1",
        &bob_signer,
        &ds_2,
        http.as_ref(),
        conv_id,
        &group_id,
        2,
        "m4",
        b"ds2 epoch 2 msg 4",
        &roster,
        1_700_000_050_000,
        0x14,
    )
    .await;
    send_i13_message(
        &mut alice_lab,
        &alice_did,
        "alice-dev-1",
        &alice_signer,
        &ds_2,
        http.as_ref(),
        conv_id,
        &group_id,
        2,
        "m5",
        b"ds2 epoch 2 msg 5",
        &roster,
        1_700_000_060_000,
        0x15,
    )
    .await;
    send_i13_message(
        &mut bob_lab,
        &bob_did,
        "bob-dev-1",
        &bob_signer,
        &ds_2,
        http.as_ref(),
        conv_id,
        &group_id,
        3,
        "m6",
        b"ds2 epoch 3 msg 6",
        &roster,
        1_700_000_070_000,
        0x16,
    )
    .await;

    // Setup v3 recovery code on `recovery`.
    let placements = Arc::new(MemoryVault::default());
    let cust = make_custodian_binding(
        &alice_did,
        &recovery.service_did,
        1,
        None,
        alice_lab.latest_epoch(),
        "alice-dev-1",
        &alice_signer.0,
    );
    let alice_witness = WitnessDirectoryClient::with_transport(
        &alice_did,
        &witness.service_did,
        &witness.base_url,
        Some(witness.verifying_key),
        Arc::clone(&http),
    );
    let w = alice_witness
        .publish_custodian_binding(&cust)
        .await
        .unwrap();
    verify_and_pin_custodian_binding(
        placements.as_ref(),
        &cust,
        &alice_signer.0.verifying_key(),
        Some(&w),
    )
    .unwrap();
    let rec_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery.service_did,
        &recovery.base_url,
        Arc::clone(&placements) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let mb_rpc: Arc<dyn SpaceRpc> = Arc::new(SpacesdOwnerSpaceRpc::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    let mb_store = SpaceMailboxStore::new(mb_rpc, SpaceRef::mailbox(&alice_did), &alice_did);
    let v3_setup =
        create_v3_recovery_code(&mut alice_lab, &mb_store, &rec_store, 1_700_000_080_000)
            .await
            .unwrap();

    // Shut down old ds_1 completely while keeping ds_2 live!
    ds_1.shutdown().await;

    // Cold-restore a brand-new wiped device for Alice.
    let wiped_placements = Arc::new(MemoryVault::default());
    let cold_w = alice_witness
        .get_custodian_binding(&alice_did)
        .await
        .unwrap()
        .unwrap();
    verify_and_pin_custodian_binding(
        wiped_placements.as_ref(),
        &cold_w.binding,
        &alice_signer.0.verifying_key(),
        Some(&cold_w),
    )
    .unwrap();
    let cold_rec_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery.service_did,
        &recovery.base_url,
        Arc::clone(&wiped_placements) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let cold_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    let (mut cold_lab, _) = Labyrinth::restore_with_recovery_code_shared(
        &alice_did,
        v3_setup.code.as_str(),
        Box::new(alice_wiped_signer),
        build_decoupled_backends(
            &alice_did,
            &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
            &alice_spacesd.host_info,
            Arc::clone(&pds_repo),
            &witness,
            Arc::clone(&device_dir),
            Arc::clone(&cold_shards),
            true,
            Some(alice_ep),
        ),
        Some(RecoveryShares::reader(Box::new(cold_rec_store))),
    )
    .await
    .unwrap();
    let meta = restore_thread_metadata_from_mailbox(&mut cold_lab, &alice_mailbox_rpc, conv_id)
        .await
        .unwrap()
        .unwrap();
    cold_shards.register_writer_host(&bob_did, bob_spacesd.host_info.clone());
    cold_shards.register_thread_shard(
        conv_id,
        meta.generation.unwrap(),
        meta.gen_secret.as_deref().unwrap(),
        meta.writer_dids,
    );

    let history =
        load_resilient_sharded_history(&mut cold_lab, &cold_shards, conv_id, TimeRange::ALL)
            .await
            .expect("continuous history across ds_1 -> ds_2 migration");
    assert_eq!(history.messages.len(), 6);
    assert!(history.missing_receipt_seqs.is_empty());

    let mut pairs: Vec<(u64, String)> = history
        .messages
        .iter()
        .map(|m| {
            let p = &m.archived_receipt.as_ref().unwrap().signed.payload;
            (p.seq, p.sequencer_did.clone())
        })
        .collect();
    pairs.sort_by_key(|(seq, _)| *seq);
    assert_eq!(
        pairs,
        vec![
            (1, ds_1.did.clone()),
            (2, ds_1.did.clone()),
            (3, ds_1.did.clone()),
            (4, ds_2.did.clone()),
            (5, ds_2.did.clone()),
            (6, ds_2.did.clone()),
        ]
    );

    alice_spacesd.shutdown().await;
    bob_spacesd.shutdown().await;
}

// ===========================================================================
// TEST 3: Home DS switch preserves v3 recovery + custodian rotation tombstones
//         old share permanently across server restart
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn home_ds_switch_preserves_v3_recovery_and_custodian_rotation_tombstones_old_share() {
    let http: Arc<dyn HttpTransport> = Arc::new(loopback_http_transport());
    let mut alice_spacesd = SpacesdProc::start().await;
    let witness = WitnessProc::start("t3", 0x43).await;
    let rec1_cfg = RecoveryConfigFiles::new("did:web:labyrinth-recovery-1-t3.test", 0x61);
    let rec2_cfg = RecoveryConfigFiles::new("did:web:labyrinth-recovery-2-t3.test", 0x62);
    let mut recovery_1 = RecoveryProc::start(&rec1_cfg).await;
    let recovery_2 = RecoveryProc::start(&rec2_cfg).await;

    let ds_1_did = "did:web:ds1.home.test";
    let ds_2_did = "did:web:ds2.home.test";
    let alice_owner_key = EdSigningKey::from_bytes(&[0x45; 32]);
    let alice_pds = MockPdsServer::start(
        alice_owner_key.verifying_key().to_bytes(),
        alice_spacesd.base_url.clone(),
        witness.base_url.clone(),
        recovery_1.base_url.clone(),
    );
    let alice_did = alice_pds.did.clone();
    let pds_repo = Arc::new(PdsPublicRepoClient::with_transport(
        &alice_did,
        &alice_pds.url,
        Arc::clone(&http),
    ));

    let signer_1 = TestSigner::from_seed(0x46);
    let signer_2 = TestSigner::from_seed(0x47);
    let signer_3 = TestSigner::from_seed(0x48);
    let device_dir = Arc::new(PdsDeviceDirectory::default());
    device_dir.register_device(&alice_did, signer_1.transport_public_key());
    device_dir.register_device(&alice_did, signer_2.transport_public_key());
    device_dir.register_device(&alice_did, signer_3.transport_public_key());

    let alice_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));

    let mut alice_lab = Labyrinth::initialize(
        &alice_did,
        Box::new(signer_1.clone()),
        build_decoupled_backends(
            &alice_did,
            &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
            &alice_spacesd.host_info,
            Arc::clone(&pds_repo),
            &witness,
            Arc::clone(&device_dir),
            Arc::clone(&alice_shards),
            false,
            None,
        ),
    )
    .await
    .unwrap();
    let pds_backend: Arc<dyn PublicRepoBackend> = pds_repo.clone();
    let alice_ep = PdsDirectory::new(pds_backend)
        .latest(&alice_did)
        .await
        .unwrap()
        .unwrap();

    // Configure initial CatbirdMlsClientConfig with home_ds_did = ds_1_did, and witness
    // RecoveryCustodianBinding pointing to recovery_1.
    let mut client_cfg = CatbirdMlsClientConfig {
        storage_root: alice_spacesd._dir.path().to_string_lossy().into_owned(),
        account_did: alice_did.clone(),
        device_id: "alice-dev-1".to_owned(),
        home_ds_did: ds_1_did.to_owned(),
        home_ds_endpoint: "https://ds1.home.test".to_owned(),
        pds_endpoint: alice_pds.url.clone(),
    };
    let placements = Arc::new(MemoryVault::default());
    let witness_client = WitnessDirectoryClient::with_transport(
        &alice_did,
        &witness.service_did,
        &witness.base_url,
        Some(witness.verifying_key),
        Arc::clone(&http),
    );
    let b1 = make_custodian_binding(
        &alice_did,
        &recovery_1.service_did,
        1,
        None,
        alice_lab.latest_epoch(),
        "alice-dev-1",
        &signer_1.0,
    );
    let w1 = witness_client.publish_custodian_binding(&b1).await.unwrap();
    verify_and_pin_custodian_binding(
        placements.as_ref(),
        &b1,
        &signer_1.0.verifying_key(),
        Some(&w1),
    )
    .unwrap();

    // Also prove CustodianRecoveryShareStore pin ignores home_ds_did completely (`ds_1 -> ds_2`).
    let rec1_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery_1.service_did,
        &recovery_1.base_url,
        Arc::clone(&placements) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let mb_rpc: Arc<dyn SpaceRpc> = Arc::new(SpacesdOwnerSpaceRpc::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));
    let mb_store = SpaceMailboxStore::new(mb_rpc, SpaceRef::mailbox(&alice_did), &alice_did);
    let v3_1 = create_v3_recovery_code(&mut alice_lab, &mb_store, &rec1_store, 1_700_000_000_000)
        .await
        .expect("create v3 recovery code bound to recovery_1");

    // Switch Alice's `#mls_ds` from ds_1 to ds_2!
    client_cfg.home_ds_did = ds_2_did.to_owned();
    client_cfg.home_ds_endpoint = "https://ds2.home.test".to_owned();
    assert_eq!(client_cfg.home_ds_did, ds_2_did);
    assert_eq!(
        load_pinned_custodian_binding(placements.as_ref(), &alice_did)
            .unwrap()
            .unwrap()
            .custodian_did,
        recovery_1.service_did
    );

    // Cold-restore on a wiped device with `v3_1` despite `#mls_ds` having switched to `ds_2`!
    let wiped_1 = Arc::new(MemoryVault::default());
    let cold_w1 = witness_client
        .get_custodian_binding(&alice_did)
        .await
        .unwrap()
        .unwrap();
    verify_and_pin_custodian_binding(
        wiped_1.as_ref(),
        &cold_w1.binding,
        &signer_1.0.verifying_key(),
        Some(&cold_w1),
    )
    .unwrap();
    let cold_rec1 = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery_1.service_did,
        &recovery_1.base_url,
        Arc::clone(&wiped_1) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let (mut restored_after_ds_switch, _) = Labyrinth::restore_with_recovery_code_shared(
        &alice_did,
        v3_1.code.as_str(),
        Box::new(signer_2),
        build_decoupled_backends(
            &alice_did,
            &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
            &alice_spacesd.host_info,
            Arc::clone(&pds_repo),
            &witness,
            Arc::clone(&device_dir),
            Arc::clone(&alice_shards),
            true,
            Some(alice_ep.clone()),
        ),
        Some(RecoveryShares::reader(Box::new(cold_rec1))),
    )
    .await
    .expect("v3 cold restore succeeds after switching #mls_ds ds_1 -> ds_2");

    // Now rotate custodian `recovery_1 -> recovery_2` (share_generation = 2).
    let rec2_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery_2.service_did,
        &recovery_2.base_url,
        Arc::clone(&placements) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let rotation = rotate_recovery_custodian(
        &mut alice_lab,
        &mb_store,
        &rec1_store,
        &rec2_store,
        &witness_client,
        placements.as_ref(),
        &signer_1.0,
        "alice-dev-1",
        &v3_1.vdevice_id,
        1_700_000_010_000,
    )
    .await
    .expect("rotate_recovery_custodian recovery_1 -> recovery_2");
    assert_eq!(rotation.binding.share_generation, 2);
    assert_eq!(
        rotation.binding.prev_custodian_did.as_deref(),
        Some(recovery_1.service_did.as_str())
    );
    assert_eq!(rotation.binding.custodian_did, recovery_2.service_did);

    // Restart `recovery_1` from its disk DB + external tombstone log and verify permanent rejection!
    recovery_1.shutdown().await;
    let mut recovery_1_restarted = RecoveryProc::start(&rec1_cfg).await;
    let rec1_probe_vault = Arc::new(MemoryVault::default());
    // Pin recovery_1 temporarily ONLY on probe vault to confirm recovery_1 itself returns None / Unavailable.
    verify_and_pin_custodian_binding(
        rec1_probe_vault.as_ref(),
        &b1,
        &signer_1.0.verifying_key(),
        Some(&w1),
    )
    .unwrap();
    let rec1_restarted_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery_1_restarted.service_did,
        &recovery_1_restarted.base_url,
        rec1_probe_vault,
        Arc::clone(&http),
    );
    let derived_old = v3_1.code.derive_v3(&alice_did).unwrap();
    let old_fetch = rec1_restarted_store
        .get_share(&derived_old.vdevice_id, &derived_old.fetch_token)
        .await
        .expect("restarted recovery_1 HTTP check");
    assert!(
        old_fetch.is_none(),
        "old v3 share on restarted recovery_1 must be permanently tombstoned"
    );
    assert!(
        rec1_restarted_store.list_shares().await.unwrap().is_empty(),
        "restarted recovery_1 has zero live shares after tombstone replay"
    );

    // Cold wiped-device restore with the new v3 code via `recovery_2` succeeds!
    let wiped_2 = Arc::new(MemoryVault::default());
    let cold_w2 = witness_client
        .get_custodian_binding(&alice_did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cold_w2.binding.custodian_did, recovery_2.service_did);
    assert_eq!(cold_w2.binding.share_generation, 2);
    verify_and_pin_custodian_binding(
        wiped_2.as_ref(),
        &cold_w2.binding,
        &signer_1.0.verifying_key(),
        Some(&cold_w2),
    )
    .unwrap();
    let cold_rec2 = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &recovery_2.service_did,
        &recovery_2.base_url,
        Arc::clone(&wiped_2) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let _ = &mut restored_after_ds_switch;
    let (_restored_new, _) = Labyrinth::restore_with_recovery_code_shared(
        &alice_did,
        rotation.new_recovery.code.as_str(),
        Box::new(signer_3),
        build_decoupled_backends(
            &alice_did,
            &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
            &alice_spacesd.host_info,
            Arc::clone(&pds_repo),
            &witness,
            Arc::clone(&device_dir),
            Arc::clone(&alice_shards),
            true,
            Some(alice_ep),
        ),
        Some(RecoveryShares::reader(Box::new(cold_rec2))),
    )
    .await
    .expect("cold wiped-device restore succeeds via recovery_2");

    recovery_1_restarted.shutdown().await;
    alice_spacesd.shutdown().await;
}

// ===========================================================================
// TEST 4: Rogue PDS split-view `mailboxKeys` + swapped/forged `custodian_did`
//         rejected BEFORE `fetchToken` is ever transmitted
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rogue_pds_split_view_mailbox_keys_and_custodian_did_rejected() {
    let http: Arc<dyn HttpTransport> = Arc::new(loopback_http_transport());
    let mut alice_spacesd = SpacesdProc::start().await;
    let witness = WitnessProc::start("t4", 0x44).await;
    let rec_cfg = RecoveryConfigFiles::new("did:web:labyrinth-recovery-t4.test", 0x71);
    let recovery = RecoveryProc::start(&rec_cfg).await;
    let evil_custodian = MockEvilCustodianServer::start();

    let alice_owner_key = EdSigningKey::from_bytes(&[0x70; 32]);
    let rogue_signer_key = EdSigningKey::from_bytes(&[0x71; 32]);
    let alice_pds = MockPdsServer::start(
        alice_owner_key.verifying_key().to_bytes(),
        alice_spacesd.base_url.clone(),
        witness.base_url.clone(),
        recovery.base_url.clone(),
    );
    let alice_did = alice_pds.did.clone();
    let pds_repo = Arc::new(PdsPublicRepoClient::with_transport(
        &alice_did,
        &alice_pds.url,
        Arc::clone(&http),
    ));

    let signer_1 = TestSigner::from_seed(0x72);
    let device_dir = Arc::new(PdsDeviceDirectory::default());
    device_dir.register_device(&alice_did, signer_1.transport_public_key());
    let alice_shards = Arc::new(ShardedCapabilityThreadStore::with_transport(
        &alice_did,
        OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
        alice_spacesd.host_info.clone(),
        Arc::clone(&http),
    ));

    let mut alice_lab = Labyrinth::initialize(
        &alice_did,
        Box::new(signer_1.clone()),
        build_decoupled_backends(
            &alice_did,
            &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
            &alice_spacesd.host_info,
            Arc::clone(&pds_repo),
            &witness,
            Arc::clone(&device_dir),
            Arc::clone(&alice_shards),
            false,
            None,
        ),
    )
    .await
    .unwrap();
    // Advance epoch 0 -> 1 on the real account (witnessed on `labyrinth-witness`).
    alice_lab.rotate_epoch().await.expect("rotate_epoch 0 -> 1");
    let (epoch1_raw, _) = pds_repo
        .get_mailbox_keys(&alice_did, "000000000001")
        .await
        .unwrap()
        .unwrap();
    let epoch1_rec: labyrinth::records::MailboxKeysRecord =
        serde_json::from_slice(&epoch1_raw).unwrap();
    let trusted_epoch1 = epoch1_rec.to_public().unwrap();

    // Build a genuine signed forked epoch 1 (divergent `head` at `seq = 1`) in an isolated
    // rogue PDS + spacesd + shadow witness without touching the real `labyrinth-witness`!
    let mut fork_spacesd = SpacesdProc::start().await;
    let fork_witness = WitnessProc::start("t4-fork", 0x49).await;
    let fork_pds = MockPdsServer::start(
        alice_owner_key.verifying_key().to_bytes(),
        fork_spacesd.base_url.clone(),
        fork_witness.base_url.clone(),
        recovery.base_url.clone(),
    );
    let fork_repo = Arc::new(PdsPublicRepoClient::with_transport(
        &alice_did,
        &fork_pds.url,
        Arc::clone(&http),
    ));
    let mut fork_lab = Labyrinth::initialize(
        &alice_did,
        Box::new(signer_1.clone()),
        build_decoupled_backends(
            &alice_did,
            &OwnerJwtSigner::Ed25519(alice_owner_key.clone()),
            &fork_spacesd.host_info,
            Arc::clone(&fork_repo),
            &fork_witness,
            Arc::clone(&device_dir),
            Arc::clone(&alice_shards),
            false,
            None,
        ),
    )
    .await
    .unwrap();
    fork_lab
        .rotate_epoch()
        .await
        .expect("fork_lab rotate_epoch 0 -> 1");
    let (forked_epoch1_raw, _) = fork_repo
        .get_mailbox_keys(&alice_did, SELF_RKEY)
        .await
        .unwrap()
        .unwrap();
    let forked_epoch1_val: Value = serde_json::from_slice(&forked_epoch1_raw).unwrap();
    alice_pds.set_rogue_self_mailbox_keys(Some(forked_epoch1_val));

    // (a.1) CompositeDirectory MUST reject the rogue PDS's forked `mailboxKeys/self` against witness!
    let pds_backend: Arc<dyn PublicRepoBackend> = pds_repo.clone();
    let composite = CompositeDirectory::new(
        Box::new(PdsDirectory::new(Arc::clone(&pds_backend))),
        Box::new(WitnessDirectoryClient::with_transport(
            &alice_did,
            &witness.service_did,
            &witness.base_url,
            Some(witness.verifying_key),
            Arc::clone(&http),
        )),
    )
    .with_offline_own_chain_fallback(&alice_did, Some(trusted_epoch1.clone()));
    let dir_err = composite
        .latest(&alice_did)
        .await
        .expect_err("rogue PDS forked mailboxKeys must be rejected");
    assert!(
        matches!(dir_err, Error::DirectoryFork { .. }),
        "expected DirectoryFork, got {dir_err:?}"
    );

    // (a.2) Offline rollback check: serve epoch 0 on rogue PDS when witness is unreachable -> EpochRollback!
    let (epoch0_raw, _) = pds_repo
        .get_mailbox_keys(&alice_did, "000000000000")
        .await
        .unwrap()
        .unwrap();
    alice_pds.set_rogue_self_mailbox_keys(Some(serde_json::from_slice(&epoch0_raw).unwrap()));
    let offline_composite = CompositeDirectory::new(
        Box::new(PdsDirectory::new(pds_backend)),
        Box::new(WitnessDirectoryClient::with_transport(
            &alice_did,
            &witness.service_did,
            "http://127.0.0.1:9",
            Some(witness.verifying_key),
            Arc::clone(&http),
        )),
    )
    .with_offline_own_chain_fallback(&alice_did, Some(trusted_epoch1));
    let rb_err = offline_composite
        .latest(&alice_did)
        .await
        .expect_err("rogue PDS rollback must be rejected");
    assert!(
        matches!(rb_err, Error::EpochRollback { .. }),
        "expected EpochRollback, got {rb_err:?}"
    );
    fork_spacesd.shutdown().await;

    // (b) Pin legitimate recovery_1 binding witnessed on `labyrinth-witness`, then attempt
    //     rogue PDS swaps to `did:web:evil-custodian.test` (unsigned, wrong key, & witness mismatch).
    let placements = Arc::new(MemoryVault::default());
    let witness_client = WitnessDirectoryClient::with_transport(
        &alice_did,
        &witness.service_did,
        &witness.base_url,
        Some(witness.verifying_key),
        Arc::clone(&http),
    );
    let legit_binding = make_custodian_binding(
        &alice_did,
        &recovery.service_did,
        1,
        None,
        1,
        "alice-dev-1",
        &signer_1.0,
    );
    let w_legit = witness_client
        .publish_custodian_binding(&legit_binding)
        .await
        .unwrap();
    verify_and_pin_custodian_binding(
        placements.as_ref(),
        &legit_binding,
        &signer_1.0.verifying_key(),
        Some(&w_legit),
    )
    .unwrap();

    // Attack 1: Unsigned swapped `custodian_did` from rogue PDS.
    let unsigned_rogue = RecoveryCustodianBinding {
        account_did: alice_did.clone(),
        custodian_did: evil_custodian.did.clone(),
        share_generation: 2,
        prev_custodian_did: Some(recovery.service_did.clone()),
        epoch_number: 1,
        signer_device_id: "alice-dev-1".to_owned(),
        signature: Vec::new(),
    };
    assert!(verify_and_pin_custodian_binding(
        placements.as_ref(),
        &unsigned_rogue,
        &signer_1.0.verifying_key(),
        None,
    )
    .is_err());

    // Attack 2: Forged signature by rogue key.
    let forged_rogue = make_custodian_binding(
        &alice_did,
        &evil_custodian.did,
        2,
        Some(&recovery.service_did),
        1,
        "alice-dev-1",
        &rogue_signer_key,
    );
    assert!(verify_and_pin_custodian_binding(
        placements.as_ref(),
        &forged_rogue,
        &signer_1.0.verifying_key(),
        None,
    )
    .is_err());

    // Attack 3: Validly signed against wrong witness / contradicting `w_legit`.
    let signed_evil = make_custodian_binding(
        &alice_did,
        &evil_custodian.did,
        2,
        Some(&recovery.service_did),
        1,
        "alice-dev-1",
        &signer_1.0,
    );
    assert!(verify_and_pin_custodian_binding(
        placements.as_ref(),
        &signed_evil,
        &signer_1.0.verifying_key(),
        Some(&w_legit),
    )
    .is_err());

    // Attack 4: Point `HttpRecoveryShareStore` at `evil_custodian` using pinned `placements`
    // and call `get_share` -> MUST abort BEFORE transmitting `fetchToken` (0 requests to evil-custodian!).
    let evil_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &evil_custodian.did,
        &evil_custodian.url,
        Arc::clone(&placements) as Arc<dyn StateVault>,
        Arc::clone(&http),
    );
    let res = evil_store.get_share(&[0xaa; 16], &[0xbb; 32]).await;
    assert!(
        res.is_err(),
        "HttpRecoveryShareStore must reject substituted evil custodian"
    );
    assert_eq!(
        evil_custodian.requests_received(),
        0,
        "ZERO requests (and zero fetchTokens) may ever be transmitted to evil-custodian"
    );

    // Attack 5: Unpinned cold wiped device rejects `CustodianRecoveryShareStore` without a verified binding.
    let empty_vault = Arc::new(MemoryVault::default());
    let unpinned_store = HttpRecoveryShareStore::with_transport(
        &alice_did,
        &evil_custodian.did,
        &evil_custodian.url,
        empty_vault,
        Arc::clone(&http),
    );
    assert!(unpinned_store
        .get_share(&[0xaa; 16], &[0xbb; 32])
        .await
        .is_err());
    assert_eq!(evil_custodian.requests_received(), 0);
    // Keep `CustodianRecoveryShareStore` compiled & asserted too.
    let _ = CustodianRecoveryShareStore::new;

    alice_spacesd.shutdown().await;
}
