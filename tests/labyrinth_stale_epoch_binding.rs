//! The witness refuses a custodian binding signed for an epoch older than the newest
//! it has recorded (`StaleEpoch`), and it checks the signature against the key of the
//! device that attested the named epoch. So before publishing, the client syncs and,
//! if another device attested the newest epoch, rotates so that this device attests
//! one. A `StaleEpoch` refusal repeats that once. The witness here is a fake.
#![cfg(all(feature = "labyrinth", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use catbird_mls::client::traits::{PlatformHttpRequest, PlatformHttpResponse, PlatformTransport};
use catbird_mls::labyrinth::decoupled::{
    is_stale_epoch, rotate_recovery_custodian, HttpRecoveryShareStore, HttpRequest, HttpResponse,
    HttpTransport, WitnessDirectoryClient,
};
use catbird_mls::labyrinth::recovery_shares::{
    load_pinned_custodian_binding, verify_and_pin_custodian_binding,
    witness_custodian_signing_bytes,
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
    /// Another device of the account that rotates while a publish is in flight.
    rival: tokio::sync::Mutex<Option<Labyrinth>>,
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
                // The rival gets in ahead of each publish the witness will refuse.
                let refusing = self.published.lock().unwrap().len() < self.stale_answers;
                if let (true, Some(rival)) = (refusing, self.rival.lock().await.as_mut()) {
                    rival.rotate_epoch().await.map_err(|e| e.to_string())?;
                }
                self.publish_auth.lock().unwrap().extend(
                    req.headers
                        .iter()
                        .filter(|(name, _)| name == "authorization")
                        .map(|(_, value)| value.clone()),
                );
                let sent: Value = serde_json::from_slice(&req.body.unwrap_or_default())
                    .map_err(|e| e.to_string())?;
                let binding: RecoveryCustodianBinding =
                    serde_json::from_value(sent["binding"].clone()).map_err(|e| e.to_string())?;
                let mut published = self.published.lock().unwrap();
                published.push(binding.clone());
                if published.len() <= self.stale_answers {
                    (
                        409,
                        json!({"error": "StaleEpoch", "message": "binding epoch is stale"}),
                    )
                } else {
                    let witness_sk = witness_signing_key();
                    let msg = witness_custodian_signing_bytes(WITNESS, &binding);
                    let sig = ed25519_dalek::Signer::sign(&witness_sk, &msg).to_bytes();
                    (
                        200,
                        json!({
                            "binding": sent["binding"],
                            "witnessDid": WITNESS,
                            "witnessKeyId": format!("{WITNESS}#labyrinth-witness-1"),
                            "witnessSignature": STANDARD_NO_PAD.encode(sig),
                        }),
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
async fn advance_epoch_elsewhere(net: &MemoryBackend, phone: &mut Labyrinth) -> Labyrinth {
    register(net, 2);
    let mut responder = phone.otc_offer().expect("offer");
    let typed = responder.code().as_str().to_owned();
    let (initiator, hello) = Labyrinth::otc_start(DID, &typed).expect("start");
    let reply = phone
        .otc_respond(&mut responder, &hello)
        .await
        .expect("respond");
    let (mut second, _) = Labyrinth::enroll_via_otc(
        DID,
        initiator,
        &reply.message,
        &reply.sealed_payload,
        Box::new(signer(2)),
        backends(net),
    )
    .await
    .expect("enroll second device");
    second.rotate_epoch().await.expect("second device rotates");
    second
}

fn witness_signing_key() -> EdSigningKey {
    EdSigningKey::from_bytes(&[0x42; 32])
}

fn witness_client(services: &Arc<FakeServices>) -> WitnessDirectoryClient {
    WitnessDirectoryClient::with_transport(
        DID,
        WITNESS,
        "https://witness.test",
        witness_signing_key().verifying_key().to_bytes(),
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
        // The witness checks bindings against the epoch attester's transport key.
        let device_key = EdSigningKey::from_bytes(&[1; 32]);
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

    /// Whether the newest epoch `phone` reached carries its own attestation.
    fn phone_attested_latest(&self) -> bool {
        self.phone
            .latest_public()
            .expect("latest epoch")
            .attestation
            .transport_public_key
            == self.phone.transport_public_key()
    }

    fn published(&self) -> Vec<RecoveryCustodianBinding> {
        self.services.published.lock().unwrap().clone()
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
async fn a_device_that_is_behind_attests_the_newest_epoch_before_publishing() {
    let mut rotation = Rotation::new(0).await;
    let second = advance_epoch_elsewhere(&rotation.net, &mut rotation.phone).await;

    rotation.run().await.expect("rotation succeeds");

    let published = rotation.published();
    assert_eq!(published.len(), 1, "no refused publish along the way");
    assert!(published[0].epoch_number > second.latest_epoch());
    assert_eq!(published[0].epoch_number, rotation.phone.latest_epoch());
    assert!(rotation.phone_attested_latest());
    published[0]
        .verify(&rotation.device_key.verifying_key())
        .expect("binding is signed by the device that attested its epoch");
    let pinned = load_pinned_custodian_binding(&*rotation.vault, DID).expect("load pin");
    assert_eq!(pinned.as_ref(), Some(&published[0]));
    assert_eq!(rotation.services.calls_to("putRecoveryShare"), 1);
    assert_eq!(rotation.services.calls_to("deleteRecoveryShare"), 1);
}

#[tokio::test]
async fn a_device_that_attested_the_newest_epoch_does_not_rotate() {
    let mut rotation = Rotation::new(0).await;
    let before = rotation.phone.latest_epoch();

    rotation.run().await.expect("rotation succeeds");

    assert_eq!(rotation.published()[0].epoch_number, before);
}

#[tokio::test]
async fn rotation_catches_up_when_another_device_rotates_during_publish() {
    let mut rotation = Rotation::new(1).await;
    let second = advance_epoch_elsewhere(&rotation.net, &mut rotation.phone).await;
    *rotation.services.rival.lock().await = Some(second);

    rotation.run().await.expect("rotation succeeds on retry");

    let published = rotation.published();
    assert_eq!(published.len(), 2);
    assert!(published[1].epoch_number > published[0].epoch_number);
    assert!(rotation.phone_attested_latest());
    published[1]
        .verify(&rotation.device_key.verifying_key())
        .expect("second binding is signed over the newer epoch");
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
    assert_eq!(rotation.published().len(), 1);
    rotation.assert_nothing_changed();
}

#[tokio::test]
async fn rotation_retries_only_once() {
    let mut rotation = Rotation::new(2).await;
    let second = advance_epoch_elsewhere(&rotation.net, &mut rotation.phone).await;
    *rotation.services.rival.lock().await = Some(second);

    let err = rotation.run().await.expect_err("second refusal is final");

    assert!(is_stale_epoch(&err), "got {err:?}");
    assert_eq!(rotation.published().len(), 2);
    rotation.assert_nothing_changed();
}

#[tokio::test]
async fn a_removed_device_cannot_catch_up_and_publishes_nothing() {
    let mut rotation = Rotation::new(0).await;
    let _second = advance_epoch_elsewhere(&rotation.net, &mut rotation.phone).await;
    let phone_key = rotation.phone.transport_public_key();
    rotation
        .net
        .remove_chat_device(DID, phone_key, 1_800_000_000_000);

    let err = rotation.run().await.expect_err("cannot attest an epoch");

    assert!(
        matches!(err, Error::Unattested | Error::NotEpochMember),
        "got {err:?}"
    );
    assert!(rotation.published().is_empty());
    rotation.assert_nothing_changed();
}

#[tokio::test]
async fn queued_writes_refuse_the_catch_up_rotation_until_flushed() {
    let mut rotation = Rotation::new(0).await;
    let second = advance_epoch_elsewhere(&rotation.net, &mut rotation.phone).await;
    let written = rotation
        .phone
        .archive_owner("thread", "message", 1, b"not yet written")
        .await
        .expect("queue an archive write");
    assert!(written.is_none(), "the write stays in the outbox");

    let err = rotation
        .run()
        .await
        .expect_err("queued writes block rotation");

    assert!(matches!(err, Error::PendingWrites), "got {err:?}");
    assert!(rotation.published().is_empty());
    rotation.assert_nothing_changed();
    assert_eq!(rotation.phone.pending("thread"), 1);
    assert_eq!(rotation.phone.latest_epoch(), second.latest_epoch());

    rotation
        .phone
        .flush()
        .await
        .expect("write the queued batch");
    assert_eq!(rotation.phone.pending("thread"), 0);

    rotation
        .run()
        .await
        .expect("rotation succeeds once flushed");

    let published = rotation.published();
    assert_eq!(published.len(), 1);
    assert!(published[0].epoch_number > second.latest_epoch());
    assert!(rotation.phone_attested_latest());
    assert_eq!(rotation.services.calls_to("putRecoveryShare"), 1);
    assert_eq!(rotation.services.calls_to("deleteRecoveryShare"), 1);
}
