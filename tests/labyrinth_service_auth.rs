//! Every account-scoped call to the standalone Labyrinth services carries its own service token.
//!
//! Runs the shipped clients against the real `labyrinth-witness` and `labyrinth-recovery` servers.
#![cfg(all(feature = "labyrinth", not(target_arch = "wasm32")))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use catbird_mls::client::traits::{PlatformHttpRequest, PlatformHttpResponse, PlatformTransport};
use catbird_mls::labyrinth::decoupled::{
    HttpRecoveryShareStore, HttpRequest, HttpResponse, HttpTransport, ReqwestHttpTransport,
    WitnessDirectoryClient,
};
use catbird_mls::labyrinth::recovery_shares::{
    sign_custodian_binding, verify_and_pin_custodian_binding,
};
use catbird_mls::labyrinth::service_auth::PdsServiceAuth;
use catbird_mls::labyrinth::state::StateVault;
use catbird_mls::MLSError;
use ed25519_dalek::{Signer as _, SigningKey};
use labyrinth::client::{Backends, Labyrinth, SystemClock};
use labyrinth::protocol::bindings::RecoveryCustodianBinding;
use labyrinth::records::MailboxKeysRecord;
use labyrinth::recovery_share::{fetch_verifier, RecoveryShare, ShareStore as _};
use labyrinth::sign::TransportSigner;
use labyrinth::store::{KeyPublisher, MemoryBackend};
use labyrinth::virtual_device::Mechanism;

#[path = "support/labyrinth_services/mod.rs"]
mod labyrinth_services;
use labyrinth_services::{
    http_client, service_auth_over, RecoveryConfigFiles, RecoveryProc, SignedInTransport,
    WitnessProc,
};

const ALICE: &str = "did:plc:alicealicealicealicealic";
const MALLORY: &str = "did:plc:mallorymallorymallorymal";
const VDEVICE_ID: [u8; 16] = [7; 16];
const FETCH_TOKEN: [u8; 32] = [8; 32];

const ACCOUNT_METHODS: [&str; 7] = [
    "publishEpochHead",
    "publishCustodianBinding",
    "putRecoveryShare",
    "getRecoveryShare",
    "listRecoveryShares",
    "deleteRecoveryShare",
    "purgeMailbox",
];

fn is_account_method(method: &str) -> bool {
    ACCOUNT_METHODS.contains(&method)
}

/// One request as the server saw it, and the status of its answer.
struct Sent {
    method: String,
    headers: Vec<(String, String)>,
    status: u16,
}

/// Sends the clients' requests to the real servers. `replace_auth` swaps the `Authorization`
/// header for other headers and leaves the rest of the request as the client built it.
struct Wire {
    http: ReqwestHttpTransport,
    replace_auth: Option<Vec<(String, String)>>,
    sent: Mutex<Vec<Sent>>,
}

impl Wire {
    fn new(replace_auth: Option<Vec<(String, String)>>) -> Arc<Self> {
        Arc::new(Self {
            http: ReqwestHttpTransport::with_client(http_client()),
            replace_auth,
            sent: Mutex::default(),
        })
    }

    /// Method and status of each account-scoped request, in order.
    fn account_statuses(&self) -> Vec<(String, u16)> {
        let sent = self.sent.lock().unwrap();
        sent.iter()
            .filter(|sent| is_account_method(&sent.method))
            .map(|sent| (sent.method.clone(), sent.status))
            .collect()
    }

    fn assert_every_account_call_got(&self, status: u16) {
        let expected = ACCOUNT_METHODS.map(|method| (method.to_owned(), status));
        assert_eq!(self.account_statuses(), expected);
    }
}

#[async_trait::async_trait]
impl HttpTransport for Wire {
    async fn send(&self, mut request: HttpRequest) -> Result<HttpResponse, String> {
        let (_, route) = request
            .url
            .split_once("/xrpc/blue.catbird.partridge.")
            .expect("Partridge request");
        let method = route.split('?').next().unwrap_or(route).to_owned();
        if let Some(replacement) = &self.replace_auth {
            let before = request.headers.len();
            request.headers.retain(|(name, _)| name != "authorization");
            if request.headers.len() < before {
                request.headers.extend(replacement.iter().cloned());
            }
        }
        let headers = request.headers.clone();
        let response = self.http.send(request).await?;
        self.sent.lock().unwrap().push(Sent {
            method,
            headers,
            status: response.status,
        });
        Ok(response)
    }
}

#[derive(Default)]
struct MemoryVault(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateVault for MemoryVault {
    fn load(&self, key: &str) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }

    fn compare_exchange(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, MLSError> {
        let mut entries = self.0.lock().unwrap();
        if entries.get(key).map(Vec::as_slice) != expected {
            return Ok(false);
        }
        entries.insert(key.to_owned(), next.to_vec());
        Ok(true)
    }

    fn delete(&self, key: &str) -> Result<(), MLSError> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

struct DeviceSigner(SigningKey);

impl TransportSigner for DeviceSigner {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign_transport(&self, data: &[u8]) -> [u8; 64] {
        self.0.sign(data).to_bytes()
    }
}

/// Keeps the record `Labyrinth::initialize` publishes.
#[derive(Clone, Default)]
struct CapturedEpoch(Arc<Mutex<Option<MailboxKeysRecord>>>);

#[async_trait::async_trait]
impl KeyPublisher for CapturedEpoch {
    async fn publish(&self, record: &MailboxKeysRecord) -> labyrinth::Result<()> {
        *self.0.lock().unwrap() = Some(record.clone());
        Ok(())
    }
}

/// Alice's first mailbox epoch, signed by `device`.
async fn alice_epoch(device: &SigningKey) -> MailboxKeysRecord {
    let net = MemoryBackend::new();
    net.register_chat_device(ALICE, device.verifying_key().to_bytes());
    let captured = CapturedEpoch::default();
    Labyrinth::initialize(
        ALICE,
        Box::new(DeviceSigner(device.clone())),
        Backends {
            mailbox: Box::new(net.mailbox(ALICE)),
            threads: Box::new(net.threads(ALICE)),
            directory: Box::new(net.directory()),
            publishers: vec![Box::new(captured.clone())],
            clock: Box::new(SystemClock),
        },
    )
    .await
    .expect("initialize Alice");
    let record = captured.0.lock().unwrap().take();
    record.expect("published epoch")
}

struct Services {
    witness: WitnessProc,
    recovery: RecoveryProc,
    _recovery_files: RecoveryConfigFiles,
}

impl Services {
    async fn start(tag: &str) -> Self {
        let files = RecoveryConfigFiles::new(
            format!("did:web:labyrinth-recovery-{tag}.catbird.blue"),
            0x51,
        );
        Self {
            witness: WitnessProc::start(tag, 0x41).await,
            recovery: RecoveryProc::start(&files).await,
            _recovery_files: files,
        }
    }

    /// Makes every account-scoped call for Alice, in the order of `ACCOUNT_METHODS`.
    async fn call_all(
        &self,
        wire: &Arc<Wire>,
        auth: &Arc<PdsServiceAuth>,
    ) -> Vec<(&'static str, labyrinth::Result<()>)> {
        let device = SigningKey::from_bytes(&[0x11; 32]);
        let record = alice_epoch(&device).await;
        let epoch = record.current.to_public().unwrap().to_protocol_header();
        let mut binding = RecoveryCustodianBinding {
            account_did: ALICE.to_owned(),
            custodian_did: self.recovery.service_did.clone(),
            share_generation: 1,
            prev_custodian_did: None,
            epoch_number: epoch.seq,
            signer_device_id: "alice-dev-1".to_owned(),
            signature: Vec::new(),
        };
        sign_custodian_binding(&mut binding, &device).unwrap();
        let placements = Arc::new(MemoryVault::default());
        verify_and_pin_custodian_binding(
            placements.as_ref(),
            &binding,
            &device.verifying_key(),
            None,
        )
        .expect("pin custodian");

        let http: Arc<dyn HttpTransport> = wire.clone();
        let witness = WitnessDirectoryClient::with_transport(
            ALICE,
            &self.witness.service_did,
            &self.witness.base_url,
            self.witness.verifying_key,
            Arc::clone(&http),
            Arc::clone(auth),
        );
        let recovery = HttpRecoveryShareStore::with_transport(
            ALICE,
            &self.recovery.service_did,
            &self.recovery.base_url,
            placements,
            http,
            Arc::clone(auth),
        );
        let share = RecoveryShare::from_bytes([9; 32]);
        let verifier = fetch_verifier(ALICE, &VDEVICE_ID, &FETCH_TOKEN);

        let results = [
            witness.publish(&record).await,
            witness.publish_custodian_binding(&binding).await.map(drop),
            recovery
                .put_share(&VDEVICE_ID, &share, &verifier, Mechanism::Code)
                .await,
            recovery
                .get_share(&VDEVICE_ID, &FETCH_TOKEN)
                .await
                .map(|found| {
                    assert_eq!(found.expect("stored share").as_bytes(), share.as_bytes());
                }),
            recovery
                .list_shares()
                .await
                .map(|shares| assert_eq!(shares.len(), 1)),
            recovery.delete_share(&VDEVICE_ID).await,
            witness.retract().await,
        ];
        ACCOUNT_METHODS.into_iter().zip(results).collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_account_call_succeeds_with_its_own_token() {
    let services = Services::start("ok").await;
    let wire = Wire::new(None);
    let host = SignedInTransport::new(ALICE);
    let auth = service_auth_over(host.clone());
    for (method, result) in services.call_all(&wire, &auth).await {
        result.unwrap_or_else(|error| panic!("{method}: {error}"));
    }
    wire.assert_every_account_call_got(200);

    let requested: Vec<String> = host
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|url| {
            let (_, query) = url
                .split_once("/xrpc/com.atproto.server.getServiceAuth?")
                .expect("getServiceAuth request");
            query.to_owned()
        })
        .collect();
    let expected = ACCOUNT_METHODS.map(|method| {
        let audience = if method.contains("RecoveryShare") {
            &services.recovery.service_did
        } else {
            &services.witness.service_did
        };
        let audience = audience.replace(':', "%3A");
        format!("aud={audience}&lxm=blue.catbird.partridge.{method}")
    });
    assert_eq!(requested, expected);

    let mut tokens = BTreeSet::new();
    for sent in wire.sent.lock().unwrap().iter() {
        if !is_account_method(&sent.method) {
            assert!(sent.headers.is_empty(), "{} is public", sent.method);
            continue;
        }
        let [(name, value)] = sent.headers.as_slice() else {
            panic!("{} must send only its token", sent.method);
        };
        assert_eq!(name, "authorization");
        assert!(tokens.insert(value.clone()), "{}: reused", sent.method);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_calls_without_a_token_are_refused() {
    let services = Services::start("refused").await;
    let stated_did = vec![("x-catbird-did".to_owned(), ALICE.to_owned())];
    for replacement in [Vec::new(), stated_did] {
        let wire = Wire::new(Some(replacement));
        let auth = service_auth_over(SignedInTransport::new(ALICE));
        for (method, result) in services.call_all(&wire, &auth).await {
            assert!(result.is_err(), "{method} succeeded without a token");
        }
        wire.assert_every_account_call_got(401);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_for_another_account_is_refused() {
    let services = Services::start("other").await;
    let wire = Wire::new(None);
    let auth = service_auth_over(SignedInTransport::new(MALLORY));
    for (method, result) in services.call_all(&wire, &auth).await {
        assert!(result.is_err(), "{method} acted for another account");
    }
    wire.assert_every_account_call_got(403);
}

/// A PDS that answers every token request with the same status and body.
struct BrokenPds(u16, &'static str);

impl PlatformTransport for BrokenPds {
    fn execute_http(&self, _: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        Ok(PlatformHttpResponse {
            status: self.0,
            headers: Vec::new(),
            body: self.1.as_bytes().to_vec(),
        })
    }

    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
        unreachable!("no realtime stream in these tests")
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        unreachable!("no realtime stream in these tests")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_account_call_is_sent_when_the_pds_gives_no_token() {
    let services = Services::start("no-token").await;
    for (status, body) in [
        (
            401,
            r#"{"error":"ExpiredToken","message":"private detail"}"#,
        ),
        (200, r#"{"error":"private detail"}"#),
        (200, r#"{"token":"private detail"}"#),
        (200, r#"{"token":"a.b.c\r\nx-catbird-did: private detail"}"#),
    ] {
        let wire = Wire::new(None);
        let auth = service_auth_over(Arc::new(BrokenPds(status, body)));
        for (method, result) in services.call_all(&wire, &auth).await {
            let error = result.expect_err(method).to_string();
            assert!(error.contains("service token"), "{method}: {error}");
            assert!(!error.contains("private detail"), "{method}: {error}");
        }
        assert_eq!(wire.account_statuses(), []);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn witness_client_rejects_mismatched_key_forged_signatures_and_invalid_endpoints() {
    use catbird_mls::client::witness::validate_witness_endpoint;
    use catbird_mls::labyrinth::recovery_shares::{
        sign_custodian_binding, verify_witnessed_custodian_binding, WitnessedCustodianBinding,
    };
    use labyrinth::store::MailboxDirectory as _;

    let services = Services::start("sig-check").await;
    let wire = Wire::new(None);
    let auth = service_auth_over(SignedInTransport::new(ALICE));
    let device = SigningKey::from_bytes(&[0x19; 32]);
    let record = alice_epoch(&device).await;
    let epoch = record.current.to_public().unwrap().to_protocol_header();
    let mut binding = RecoveryCustodianBinding {
        account_did: ALICE.to_owned(),
        custodian_did: services.recovery.service_did.clone(),
        share_generation: 1,
        prev_custodian_did: None,
        epoch_number: epoch.seq,
        signer_device_id: "alice-dev-1".to_owned(),
        signature: Vec::new(),
    };
    sign_custodian_binding(&mut binding, &device).unwrap();

    // Publish valid epoch and custodian binding using the real witness verifying key.
    let http: Arc<dyn HttpTransport> = wire.clone();
    let valid_witness = WitnessDirectoryClient::with_transport(
        ALICE,
        &services.witness.service_did,
        &services.witness.base_url,
        services.witness.verifying_key,
        Arc::clone(&http),
        Arc::clone(&auth),
    );
    valid_witness.publish(&record).await.expect("publish epoch");
    let witnessed = valid_witness
        .publish_custodian_binding(&binding)
        .await
        .expect("publish custodian binding");
    verify_witnessed_custodian_binding(&binding, &witnessed).expect("valid witnessed binding");

    // A client configured with a different witness key must reject both epoch head and custodian
    // binding responses (no fail-open branch).
    let wrong_key = SigningKey::from_bytes(&[0x7A; 32])
        .verifying_key()
        .to_bytes();
    let wrong_key_witness = WitnessDirectoryClient::with_transport(
        ALICE,
        &services.witness.service_did,
        &services.witness.base_url,
        wrong_key,
        Arc::clone(&http),
        Arc::clone(&auth),
    );
    assert!(
        wrong_key_witness.latest(ALICE).await.is_err(),
        "verify_epoch_witness_sig must reject mismatched witness key"
    );
    assert!(
        wrong_key_witness
            .get_custodian_binding(ALICE)
            .await
            .is_err(),
        "parse_witnessed_custodian_response must reject mismatched witness key"
    );

    // Missing verifying key and forged/empty signatures must fail closed.
    let no_key = WitnessedCustodianBinding {
        witness_verifying_key: None,
        ..witnessed.clone()
    };
    assert!(verify_witnessed_custodian_binding(&binding, &no_key).is_err());
    let empty_sig = WitnessedCustodianBinding {
        witness_signature: Vec::new(),
        ..witnessed.clone()
    };
    assert!(verify_witnessed_custodian_binding(&binding, &empty_sig).is_err());

    // Invalid witness endpoints (non-HTTPS, loopback HTTP, IP-literal, single-label, local) are
    // rejected in non-test/non-fixture builds.
    for bad in [
        "http://witness.example.com",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "http://localhost:8080",
        "https://127.0.0.1",
        "https://singlelabel",
        "https://witness.local",
        "https://witness.internal",
    ] {
        assert!(
            validate_witness_endpoint(bad).is_err(),
            "expected invalid witness endpoint {bad} to be rejected"
        );
    }
    assert_eq!(
        validate_witness_endpoint("https://witness.catbird.blue/").unwrap(),
        "https://witness.catbird.blue"
    );
}
