//! The witness refuses a custodian binding signed for an epoch older than the newest
//! it has recorded (`StaleEpoch`). The client syncs, signs again and retries once.
//! The witness here is a fake: the pinned labyrinth does not return `StaleEpoch` yet.
#![cfg(all(feature = "labyrinth", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use catbird_mls::client::traits::{PlatformHttpRequest, PlatformHttpResponse, PlatformTransport};
use catbird_mls::labyrinth::decoupled::{
    is_stale_epoch, rotate_recovery_custodian, HttpRecoveryShareStore, HttpRequest, HttpResponse,
    HttpTransport, WitnessDirectoryClient,
};
use catbird_mls::labyrinth::recovery_shares::{
    load_pinned_custodian_binding, verify_and_pin_custodian_binding,
};
use catbird_mls::labyrinth::service_auth::PdsServiceAuth;
use catbird_mls::labyrinth::state::StateVault;
use ed25519_dalek::SigningKey as EdSigningKey;
use labyrinth::client::{Backends, Clock, Labyrinth};
use labyrinth::protocol::bindings::RecoveryCustodianBinding;
use labyrinth::sign::TransportSigner;
use labyrinth::store::memory::MemoryBackend;
use labyrinth::Error;
use serde_json::{json, Value};

const DID: &str = "did:plc:staleepochowner";
const WITNESS: &str = "did:web:witness.test";
const OLD_CUSTODIAN: &str = "did:web:old-custodian.test";
const NEW_CUSTODIAN: &str = "did:web:new-custodian.test";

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

/// Fake witness and custodians. Answers the first `stale_answers` publishes with
/// `StaleEpoch`, then witnesses whatever it is sent.
#[derive(Default)]
struct FakeServices {
    stale_answers: usize,
    published: Mutex<Vec<RecoveryCustodianBinding>>,
    calls: Mutex<Vec<String>>,
    /// Service tokens the fake PDS has handed out.
    minted: Mutex<usize>,
    /// The `authorization` header of each publish.
    publish_auth: Mutex<Vec<String>>,
}

impl PlatformTransport for FakeServices {
    fn execute_http(
        &self,
        _: PlatformHttpRequest,
    ) -> std::result::Result<PlatformHttpResponse, catbird_mls::MLSError> {
        let mut minted = self.minted.lock().unwrap();
        *minted += 1;
        Ok(PlatformHttpResponse {
            status: 200,
            headers: Vec::new(),
            body: format!(r#"{{"token":"header.claims.{minted}"}}"#).into_bytes(),
        })
    }

    fn connect_realtime_stream(
        &self,
        _: String,
        _: Option<i64>,
    ) -> std::result::Result<(), catbird_mls::MLSError> {
        unreachable!("no realtime stream in these tests")
    }

    fn disconnect_realtime_stream(&self) -> std::result::Result<(), catbird_mls::MLSError> {
        unreachable!("no realtime stream in these tests")
    }
}

impl FakeServices {
    fn new(stale_answers: usize) -> Arc<Self> {
        Arc::new(Self {
            stale_answers,
            ..Self::default()
        })
    }

    fn calls_to(&self, method: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|c| c.ends_with(method)).count()
    }
}

#[async_trait::async_trait]
impl HttpTransport for FakeServices {
    async fn send(&self, req: HttpRequest) -> std::result::Result<HttpResponse, String> {
        let method = req.url.rsplit('.').next().unwrap_or_default().to_owned();
        self.calls
            .lock()
            .unwrap()
            .push(req.url.split('?').next().unwrap_or_default().to_owned());
        let (status, body) = match method.split('?').next().unwrap_or_default() {
            "publishCustodianBinding" => {
                self.publish_auth.lock().unwrap().extend(
                    req.headers
                        .iter()
                        .filter(|(name, _)| name == "authorization")
                        .map(|(_, value)| value.clone()),
                );
                let sent: Value = serde_json::from_slice(&req.body.unwrap_or_default())
                    .map_err(|e| e.to_string())?;
                let mut published = self.published.lock().unwrap();
                published.push(
                    serde_json::from_value(sent["binding"].clone()).map_err(|e| e.to_string())?,
                );
                if published.len() <= self.stale_answers {
                    (
                        409,
                        json!({"error": "StaleEpoch", "message": "binding epoch is stale"}),
                    )
                } else {
                    (
                        200,
                        json!({"binding": sent["binding"], "witnessDid": WITNESS, "witnessSignature": ""}),
                    )
                }
            }
            "getRecoveryShareCapabilities" => (
                200,
                json!({
                    "supported": true,
                    "version": labyrinth::protocol::recovery_transit::RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
                    "hpkeSuite": labyrinth::protocol::recovery_transit::RECOVERY_SHARE_PQ_SUITE,
                    "keyId": "test-key",
                }),
            ),
            "putRecoveryShare" | "deleteRecoveryShare" => (200, json!({})),
            other => return Err(format!("unexpected request {other}")),
        };
        Ok(HttpResponse {
            status,
            headers: Vec::new(),
            body: serde_json::to_vec(&body).map_err(|e| e.to_string())?,
        })
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        1_800_000_000_000
    }
}

/// labyrinth takes its own ed25519-dalek version, so sign through the trait.
struct Signer(EdSigningKey);

impl TransportSigner for Signer {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        ed25519_dalek::Signer::sign(&self.0, msg).to_bytes()
    }
}

fn signer(seed: u8) -> Signer {
    Signer(EdSigningKey::from_bytes(&[seed; 32]))
}

fn backends(net: &MemoryBackend) -> Backends {
    Backends {
        mailbox: Box::new(net.mailbox(DID)),
        threads: Box::new(net.threads(DID)),
        directory: Box::new(net.directory()),
        publishers: Vec::new(),
        clock: Box::new(FixedClock),
    }
}

fn register(net: &MemoryBackend, seed: u8) {
    let public = signer(seed).0.verifying_key().to_bytes();
    net.register_chat_device(DID, public);
}

/// A second device enrols, which rotates the account to the next epoch while
/// `phone` still sees the old one.
async fn advance_epoch_elsewhere(net: &MemoryBackend, phone: &mut Labyrinth) {
    register(net, 2);
    let mut responder = phone.otc_offer().expect("offer");
    let typed = responder.code().as_str().to_owned();
    let (initiator, hello) = Labyrinth::otc_start(DID, &typed).expect("start");
    let reply = phone
        .otc_respond(&mut responder, &hello)
        .await
        .expect("respond");
    Labyrinth::enroll_via_otc(
        DID,
        initiator,
        &reply.message,
        &reply.sealed_payload,
        Box::new(signer(2)),
        backends(net),
    )
    .await
    .expect("enroll second device");
}

fn witness_client(services: &Arc<FakeServices>) -> WitnessDirectoryClient {
    WitnessDirectoryClient::with_transport(
        DID,
        WITNESS,
        "https://witness.test",
        None,
        services.clone(),
        Arc::new(PdsServiceAuth::new(services.clone(), "https://pds.test")),
    )
}

struct Rotation {
    net: MemoryBackend,
    phone: Labyrinth,
    services: Arc<FakeServices>,
    vault: Arc<MemoryVault>,
    device_key: EdSigningKey,
    pinned: RecoveryCustodianBinding,
}

impl Rotation {
    async fn new(stale_answers: usize) -> Self {
        let net = MemoryBackend::new();
        register(&net, 1);
        let phone = Labyrinth::initialize(DID, Box::new(signer(1)), backends(&net))
            .await
            .expect("initialize");
        let device_key = EdSigningKey::from_bytes(&[9; 32]);
        let mut pinned = RecoveryCustodianBinding {
            account_did: DID.to_owned(),
            custodian_did: OLD_CUSTODIAN.to_owned(),
            share_generation: 1,
            prev_custodian_did: None,
            epoch_number: phone.latest_epoch(),
            signer_device_id: "phone".to_owned(),
            signature: Vec::new(),
        };
        pinned.sign(&device_key).expect("sign initial binding");
        let vault = Arc::new(MemoryVault::default());
        verify_and_pin_custodian_binding(&*vault, &pinned, &device_key.verifying_key(), None)
            .expect("pin initial binding");
        Self {
            net,
            phone,
            services: FakeServices::new(stale_answers),
            vault,
            device_key,
            pinned,
        }
    }

    async fn run(&mut self) -> labyrinth::Result<()> {
        let store = |custodian: &str| {
            HttpRecoveryShareStore::with_transport(
                DID,
                custodian,
                "https://custodian.test",
                self.vault.clone(),
                self.services.clone(),
                Arc::new(PdsServiceAuth::new(
                    self.services.clone(),
                    "https://pds.test",
                )),
            )
        };
        let (old_store, new_store) = (store(OLD_CUSTODIAN), store(NEW_CUSTODIAN));
        let mailbox = self.net.mailbox(DID);
        rotate_recovery_custodian(
            &mut self.phone,
            &mailbox,
            &old_store,
            &new_store,
            &witness_client(&self.services),
            &*self.vault,
            &self.device_key,
            "phone",
            &[7; 16],
            FixedClock.now_ms(),
        )
        .await
        .map(|_| ())
    }

    fn assert_nothing_changed(&self) {
        let pinned = load_pinned_custodian_binding(&*self.vault, DID).expect("load pin");
        assert_eq!(pinned.as_ref(), Some(&self.pinned));
        assert_eq!(self.services.calls_to("putRecoveryShare"), 0);
        assert_eq!(self.services.calls_to("deleteRecoveryShare"), 0);
    }
}

#[tokio::test]
async fn stale_epoch_is_told_apart_from_other_conflicts() {
    let services = FakeServices::new(1);
    let binding = Rotation::new(0).await.pinned;

    let err = witness_client(&services)
        .publish_custodian_binding(&binding)
        .await
        .expect_err("stale binding must be refused");

    assert!(is_stale_epoch(&err), "got {err:?}");
    assert!(!is_stale_epoch(&Error::Conflict));
}

#[tokio::test]
async fn rotation_signs_again_with_the_synced_epoch() {
    let mut rotation = Rotation::new(1).await;
    advance_epoch_elsewhere(&rotation.net, &mut rotation.phone).await;
    let stale_epoch = rotation.phone.latest_epoch();

    rotation.run().await.expect("rotation succeeds on retry");

    let published = rotation.services.published.lock().unwrap().clone();
    assert_eq!(published.len(), 2);
    assert_eq!(published[0].epoch_number, stale_epoch);
    assert!(published[1].epoch_number > stale_epoch);
    published[1]
        .verify(&rotation.device_key.verifying_key())
        .expect("second binding is signed over the newer epoch");
    let pinned = load_pinned_custodian_binding(&*rotation.vault, DID).expect("load pin");
    assert_eq!(pinned.as_ref(), Some(&published[1]));
    assert_eq!(rotation.services.calls_to("putRecoveryShare"), 1);
    assert_eq!(rotation.services.calls_to("deleteRecoveryShare"), 1);
    // The witness accepts each service token once, so the retry needs its own.
    let auth = rotation.services.publish_auth.lock().unwrap();
    assert_eq!(auth.len(), 2);
    assert_ne!(auth[0], auth[1]);
}

#[tokio::test]
async fn rotation_gives_up_when_the_epoch_does_not_advance() {
    let mut rotation = Rotation::new(1).await;

    let err = rotation.run().await.expect_err("nothing newer to sign for");

    assert!(is_stale_epoch(&err), "got {err:?}");
    assert_eq!(rotation.services.published.lock().unwrap().len(), 1);
    rotation.assert_nothing_changed();
}

#[tokio::test]
async fn rotation_retries_only_once() {
    let mut rotation = Rotation::new(2).await;
    advance_epoch_elsewhere(&rotation.net, &mut rotation.phone).await;

    let err = rotation.run().await.expect_err("second refusal is final");

    assert!(is_stale_epoch(&err), "got {err:?}");
    assert_eq!(rotation.services.published.lock().unwrap().len(), 2);
    rotation.assert_nothing_changed();
}
