//! Runs the real `labyrinth-witness` and `labyrinth-recovery` servers for `catbird-mls` tests,
//! together with `atproto-spacesd` and the one PDS method their callers need.
//!
//! The shipped binaries look up account keys on the network and refuse loopback hosts, so they
//! cannot check test accounts. Here the servers get a resolver that knows the test accounts, whose
//! tokens come from the `test-support` feature of `labyrinth-service-auth`.
//!
//! Prints the control URL on stdout and exits when stdin closes.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use atproto_spacesd::SpacesdServer;
use axum::extract::{Query, State};
use axum::http::{header::AUTHORIZATION, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::VerifyingKey;
use labyrinth_recovery::{
    RecoveryConfig, RecoveryServer, RecoveryState, DEFAULT_LOCKOUT_SECS,
    DEFAULT_MAX_TOMBSTONES_PER_DID, DEFAULT_MAX_TOMBSTONES_TOTAL, DEFAULT_RATE_LIMITER_MAX_ENTRIES,
    MAX_BAD_ATTEMPTS,
};
use labyrinth_service_auth::test_support::TestCaller;
use labyrinth_service_auth::ServiceAuthKeyResolver;
use labyrinth_witness::{WitnessConfig, WitnessServer, WitnessState};
use petrel_crypto::rt::BoxFuture;
use petrel_crypto::{PublicKey, ServiceAuthError};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt as _;
use zeroize::Zeroizing;

/// Test accounts by DID, each created with its own signing key on first use.
#[derive(Default)]
struct Accounts(Mutex<HashMap<String, Arc<TestCaller>>>);

impl Accounts {
    fn get(&self, did: &str) -> Arc<TestCaller> {
        let mut accounts = self.0.lock().expect("accounts lock");
        let account = accounts
            .entry(did.to_owned())
            .or_insert_with(|| Arc::new(TestCaller::new(did)));
        Arc::clone(account)
    }
}

impl ServiceAuthKeyResolver for Accounts {
    fn signing_key<'a>(
        &'a self,
        did: &'a str,
        force_refresh: bool,
    ) -> BoxFuture<'a, Result<PublicKey, ServiceAuthError>> {
        let resolver = TestCaller::key_resolver(&[self.get(did).as_ref()]);
        Box::pin(async move { resolver.signing_key(did, force_refresh).await })
    }
}

enum Server {
    Witness(WitnessServer),
    Recovery(RecoveryServer),
    Spacesd(SpacesdServer),
}

#[derive(Default)]
struct Harness {
    accounts: Arc<Accounts>,
    servers: Mutex<HashMap<String, Server>>,
}

impl Harness {
    fn add(&self, base_url: String, server: Server) -> Json<Value> {
        let output = Json(json!({ "base_url": &base_url }));
        self.servers
            .lock()
            .expect("servers lock")
            .insert(base_url, server);
        output
    }
}

#[derive(Deserialize)]
struct ServiceAuthQuery {
    aud: String,
    lxm: String,
}

/// `com.atproto.server.getServiceAuth`. The session token `session:<did>` signs in as `<did>`.
async fn get_service_auth(
    State(harness): State<Arc<Harness>>,
    headers: HeaderMap,
    Query(query): Query<ServiceAuthQuery>,
) -> Result<Json<Value>, StatusCode> {
    let did = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer session:"))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let bearer = harness.accounts.get(did).bearer(&query.aud, &query.lxm);
    let token = bearer.strip_prefix("Bearer ").expect("bearer token");
    Ok(Json(json!({ "token": token })))
}

#[derive(Deserialize)]
struct StartWitness {
    service_did: String,
    db_path: PathBuf,
    signing_key: [u8; 32],
}

async fn start_witness(
    State(harness): State<Arc<Harness>>,
    Json(input): Json<StartWitness>,
) -> Json<Value> {
    let state = WitnessState::open(WitnessConfig {
        service_did: input.service_did,
        service_endpoint: None,
        db_path: Some(input.db_path),
        signing_seed: Zeroizing::new(input.signing_key),
        scrub_legacy_keys: false,
        key_resolver: harness.accounts.clone(),
    })
    .expect("open witness");
    let server = WitnessServer::serve_on("127.0.0.1:0", state)
        .await
        .expect("serve witness");
    harness.add(server.base_url().to_owned(), Server::Witness(server))
}

#[derive(Deserialize)]
struct StartRecovery {
    service_did: String,
    db_path: PathBuf,
    tombstone_path: PathBuf,
    kek_bytes: Vec<u8>,
}

fn derive_test_seed(kek: &[u8], tag: u8) -> Zeroizing<[u8; 32]> {
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        let base = kek.get(i).copied().unwrap_or(0);
        *byte = base.wrapping_add(i as u8).wrapping_add(1) ^ tag;
    }
    Zeroizing::new(seed)
}

async fn start_recovery(
    State(harness): State<Arc<Harness>>,
    Json(input): Json<StartRecovery>,
) -> Json<Value> {
    let ed_signing_seed = derive_test_seed(&input.kek_bytes, 0xA5);
    let kem_secret = derive_test_seed(&input.kek_bytes, 0x5A);
    let state = RecoveryState::open(RecoveryConfig {
        service_did: input.service_did,
        service_endpoint: None,
        db_path: Some(input.db_path),
        tombstone_path: input.tombstone_path,
        ed_signing_seed,
        kem_secret,
        scrub_legacy_keys: false,
        kek_id: "kek-test-1".to_owned(),
        kek_bytes: input.kek_bytes.into(),
        max_bad_attempts: MAX_BAD_ATTEMPTS,
        lockout_secs: DEFAULT_LOCKOUT_SECS,
        rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
        trusted_proxies: Vec::new(),
        max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
        max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
        key_resolver: harness.accounts.clone(),
    })
    .expect("open recovery");
    let server = RecoveryServer::serve_on("127.0.0.1:0", state)
        .await
        .expect("serve recovery");
    harness.add(server.base_url().to_owned(), Server::Recovery(server))
}

#[derive(Deserialize)]
struct StartSpacesd {
    db_path: String,
}

async fn start_spacesd(
    State(harness): State<Arc<Harness>>,
    Json(input): Json<StartSpacesd>,
) -> Json<Value> {
    let server = SpacesdServer::start_ephemeral("", input.db_path)
        .await
        .expect("serve spacesd");
    harness.add(server.base_url().to_owned(), Server::Spacesd(server))
}

#[derive(Deserialize)]
struct RegisterSpaceOwner {
    base_url: String,
    did: String,
    key: [u8; 32],
}

async fn register_space_owner(
    State(harness): State<Arc<Harness>>,
    Json(input): Json<RegisterSpaceOwner>,
) -> StatusCode {
    let key = VerifyingKey::from_bytes(&input.key).expect("owner key");
    let servers = harness.servers.lock().expect("servers lock");
    let Some(Server::Spacesd(server)) = servers.get(&input.base_url) else {
        return StatusCode::NOT_FOUND;
    };
    server.state().register_owner_ed25519_key(input.did, key);
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
struct Stop {
    base_url: String,
}

async fn stop(State(harness): State<Arc<Harness>>, Json(input): Json<Stop>) -> StatusCode {
    let server = harness
        .servers
        .lock()
        .expect("servers lock")
        .remove(&input.base_url);
    match server {
        Some(Server::Witness(server)) => server.shutdown().await,
        Some(Server::Recovery(server)) => server.shutdown().await,
        Some(Server::Spacesd(server)) => server.shutdown().await,
        None => return StatusCode::NOT_FOUND,
    }
    StatusCode::NO_CONTENT
}

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route(
            "/xrpc/com.atproto.server.getServiceAuth",
            get(get_service_auth),
        )
        .route("/start-witness", post(start_witness))
        .route("/start-recovery", post(start_recovery))
        .route("/start-spacesd", post(start_spacesd))
        .route("/register-space-owner", post(register_space_owner))
        .route("/stop", post(stop))
        .with_state(Arc::new(Harness::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind control server");
    println!("http://{}", listener.local_addr().expect("control address"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let _ = tokio::io::stdin().read_to_end(&mut Vec::new()).await;
}
