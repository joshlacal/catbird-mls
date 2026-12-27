//! Starts the real Labyrinth services through `tests/support/labyrinth-services`, and signs test
//! accounts in to the PDS method it serves.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, LazyLock, Mutex};

use catbird_mls::client::traits::{PlatformHttpRequest, PlatformHttpResponse, PlatformTransport};
use catbird_mls::labyrinth::decoupled::{
    fetch_space_host_info, ReqwestHttpTransport, SpaceHostInfo,
};
use catbird_mls::labyrinth::service_auth::PdsServiceAuth;
use serde_json::{json, Value};
use tempfile::TempDir;

struct Harness {
    control_url: String,
    /// Exits when its stdin closes, at the latest when this test process ends.
    _child: Child,
}

static HARNESS: LazyLock<Harness> = LazyLock::new(|| {
    let manifest =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/labyrinth-services/Cargo.toml");
    let mut child = Command::new("cargo")
        .args(["run", "--quiet", "--manifest-path"])
        .arg(manifest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run labyrinth-services");
    let mut control_url = String::new();
    BufReader::new(child.stdout.take().expect("harness stdout"))
        .read_line(&mut control_url)
        .expect("read control URL");
    let control_url = control_url.trim().to_owned();
    assert!(!control_url.is_empty(), "labyrinth-services did not start");
    Harness {
        control_url,
        _child: child,
    }
});

fn harness_url() -> &'static str {
    tokio::task::block_in_place(|| HARNESS.control_url.as_str())
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("loopback reqwest client")
}

async fn control(path: &str, body: Value) -> String {
    let response = http_client()
        .post(format!("{}/{path}", harness_url()))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("harness request");
    assert!(response.status().is_success(), "harness {path} failed");
    response.text().await.expect("harness response")
}

fn base_url(output: &str) -> String {
    let output: Value = serde_json::from_str(output).expect("harness JSON");
    output["base_url"].as_str().expect("base_url").to_owned()
}

pub struct WitnessProc {
    pub base_url: String,
    pub service_did: String,
    pub verifying_key: [u8; 32],
    _dir: TempDir,
}

impl WitnessProc {
    pub async fn start(tag: &str, seed_byte: u8) -> Self {
        let dir = TempDir::new().unwrap();
        let service_did = format!("did:web:labyrinth-witness-{tag}.catbird.blue");
        let signing_key = [seed_byte; 32];
        let output = control(
            "start-witness",
            json!({
                "service_did": service_did,
                "db_path": dir.path().join("witness.db"),
                "signing_key": signing_key,
            }),
        )
        .await;
        Self {
            base_url: base_url(&output),
            service_did,
            verifying_key: ed25519_dalek::SigningKey::from_bytes(&signing_key)
                .verifying_key()
                .to_bytes(),
            _dir: dir,
        }
    }
}

pub struct RecoveryConfigFiles {
    service_did: String,
    db_path: PathBuf,
    tombstone_path: PathBuf,
    kek_bytes: [u8; 32],
    _dir: TempDir,
}

impl RecoveryConfigFiles {
    pub fn new(service_did: impl Into<String>, kek_seed: u8) -> Self {
        let dir = TempDir::new().unwrap();
        Self {
            service_did: service_did.into(),
            db_path: dir.path().join("recovery.db"),
            tombstone_path: dir.path().join("tombstones.log"),
            kek_bytes: [kek_seed; 32],
            _dir: dir,
        }
    }
}

pub struct RecoveryProc {
    pub base_url: String,
    pub service_did: String,
}

impl RecoveryProc {
    pub async fn start(cfg: &RecoveryConfigFiles) -> Self {
        let output = control(
            "start-recovery",
            json!({
                "service_did": cfg.service_did,
                "db_path": cfg.db_path,
                "tombstone_path": cfg.tombstone_path,
                "kek_bytes": cfg.kek_bytes,
            }),
        )
        .await;
        Self {
            base_url: base_url(&output),
            service_did: cfg.service_did.clone(),
        }
    }

    #[allow(dead_code)] // Not every test binary restarts a service.
    pub async fn shutdown(&mut self) {
        control("stop", json!({ "base_url": self.base_url })).await;
    }
}

/// The real `atproto-spacesd` sidecar.
#[allow(dead_code)] // Not every test binary stores Space records.
pub struct SpacesdProc {
    pub base_url: String,
    pub host_info: SpaceHostInfo,
    pub dir: TempDir,
}

#[allow(dead_code)]
impl SpacesdProc {
    pub async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let output = control(
            "start-spacesd",
            json!({ "db_path": dir.path().join("spacesd.db") }),
        )
        .await;
        let base_url = base_url(&output);
        let http = ReqwestHttpTransport::with_client(http_client());
        let host_info = fetch_space_host_info(&http, &base_url, None)
            .await
            .expect("parse spacesd DID doc");
        Self {
            base_url,
            host_info,
            dir,
        }
    }

    /// Tells the sidecar the owner key it would otherwise read from the PLC directory.
    pub async fn register_owner(&self, did: &str, key: &ed25519_dalek::VerifyingKey) {
        control(
            "register-space-owner",
            json!({ "base_url": self.base_url, "did": did, "key": key.to_bytes() }),
        )
        .await;
    }

    pub async fn shutdown(&mut self) {
        control("stop", json!({ "base_url": self.base_url })).await;
    }
}

/// A host transport signed in to the harness PDS as `did`. Like the shipped hosts, it adds the
/// session itself. It records the URL of every request.
pub struct SignedInTransport {
    did: String,
    pub requests: Mutex<Vec<String>>,
}

impl SignedInTransport {
    pub fn new(did: &str) -> Arc<Self> {
        Arc::new(Self {
            did: did.to_owned(),
            requests: Mutex::default(),
        })
    }
}

impl PlatformTransport for SignedInTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, catbird_mls::PlatformCallbackError> {
        assert_eq!(request.method, "GET");
        assert!(request.headers.is_empty(), "the host adds the session");
        self.requests.lock().unwrap().push(request.url.clone());
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let response = http_client()
                    .get(&request.url)
                    .bearer_auth(format!("session:{}", self.did))
                    .send()
                    .await
                    .expect("PDS request");
                Ok(PlatformHttpResponse {
                    status: response.status().as_u16(),
                    headers: Vec::new(),
                    body: response.bytes().await.expect("PDS response").to_vec(),
                })
            })
        })
    }

    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), catbird_mls::PlatformCallbackError> {
        unreachable!("no realtime stream in these tests")
    }

    fn disconnect_realtime_stream(&self) -> Result<(), catbird_mls::PlatformCallbackError> {
        unreachable!("no realtime stream in these tests")
    }
}

pub fn service_auth_over(transport: Arc<dyn PlatformTransport>) -> Arc<PdsServiceAuth> {
    Arc::new(PdsServiceAuth::new(transport, harness_url()))
}

/// Service tokens for the account `did`.
#[allow(dead_code)] // Not used by every test binary.
pub fn service_auth(did: &str) -> Arc<PdsServiceAuth> {
    service_auth_over(SignedInTransport::new(did))
}
