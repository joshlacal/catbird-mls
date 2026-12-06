//! `circle-report-decrypt` moderation tool: decrypt one disclosed post with its post key.

#![cfg(feature = "labyrinth")]

use std::path::PathBuf;
use std::process::{Command, Output};

use atproto_spaces::kem::encode_p256_did_key;
use atproto_spaces::tokens::SpaceSigningKey;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::circles::post::{derive_post_key, seal_post, CirclePostHeader, CirclePostPayload};
use catbird_mls::circles::records::CirclePostRecord;
use catbird_mls::repo_proof::{build_repo_proof_car_v1, encode_atproto_json_record_dagcbor};
use ed25519_dalek::{Signer as _, SigningKey};
use labyrinth::mailbox::{EpochPublic, MailboxKeys};
use labyrinth::records::MailboxKeysRecord;
use labyrinth::sign::TransportSigner;
use serde_json::{json, Value};

const AUTHOR: &str = "did:plc:circleauthor0000000000000";
const AUTHOR_DEVICE_ID: &str = "11111111-1111-4111-8111-111111111111";
const CIRCLE_ID: &str = "3kcircleid22a";
const POST_URI: &str = "at://did:plc:circleauthor0000000000000/blue.catbird.circle.post/3kpost";
const CREATED: &str = "2026-11-07T12:00:00.000Z";
const COMMIT_REV: &str = "3lb2zzzzzzzzz";

struct TestTransport(SigningKey);

impl TransportSigner for TestTransport {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    labyrinth::encoding::random(&mut out).expect("rng");
    out
}

fn did_doc_json(did: &str, signing_key: &SpaceSigningKey) -> Vec<u8> {
    let SpaceSigningKey::P256 { signing_key, .. } = signing_key else {
        panic!("expected P-256 test key");
    };
    let did_key = encode_p256_did_key(&(*signing_key.verifying_key()).into());
    let multibase = did_key.strip_prefix("did:key:").expect("did:key prefix");
    serde_json::to_vec(&json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#atproto"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multibase,
        }],
    }))
    .unwrap()
}

struct Fixture {
    dir: PathBuf,
    record: CirclePostRecord,
    epoch_json: String,
    did_doc_bytes: Vec<u8>,
    repo_proof_car: Vec<u8>,
    device_proof_car: Vec<u8>,
    post_key: [u8; 32],
    payload: CirclePostPayload,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "circle-report-decrypt-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let atproto_signer = SpaceSigningKey::random_p256();
        let did_doc_bytes = did_doc_json(AUTHOR, &atproto_signer);

        let root = random32();
        let keys = MailboxKeys::derive(&root, 0);
        let transport_key = SigningKey::from_bytes(&random32());
        let transport_pub = transport_key.verifying_key().to_bytes();
        let transport = TestTransport(transport_key);
        let epoch = EpochPublic::sign(AUTHOR, 0, &keys, random32(), None, None, &transport)
            .expect("sign epoch");
        epoch.verify(AUTHOR, None).expect("verify epoch");

        let circle_key = random32();
        let header = CirclePostHeader {
            circle_id: CIRCLE_ID.into(),
            key_version: 1,
            post_uri: POST_URI.into(),
            author_did: AUTHOR.into(),
            created_at: CREATED.into(),
        };
        let payload = CirclePostPayload {
            post: json!({"text": "hello circle", "createdAt": CREATED}),
            media: vec![],
            created_at: CREATED.into(),
        };
        let sealed = seal_post(&payload, &header, &circle_key, &keys, epoch.head).expect("seal");
        let record = CirclePostRecord::from_sealed(&sealed, &header, None, vec![]);

        let epoch_val = serde_json::to_value(MailboxKeysRecord::from_public(
            &epoch,
            None,
            CREATED.to_owned(),
        ))
        .unwrap();
        let (epoch_cid, epoch_cbor) = encode_atproto_json_record_dagcbor(&epoch_val).unwrap();
        let (_, repo_proof_car) = build_repo_proof_car_v1(
            AUTHOR,
            COMMIT_REV,
            &[("blue.catbird.labyrinth.mailboxKeys/self".into(), epoch_cbor)],
            &atproto_signer,
        )
        .unwrap();

        let device_val = json!({
            "$type": "blue.catbird.chat.device",
            "algorithm": "ed25519",
            "mlsSignaturePublicKey": { "$bytes": STANDARD.encode(transport_pub) },
            "createdAt": CREATED,
        });
        let (_, device_cbor) = encode_atproto_json_record_dagcbor(&device_val).unwrap();
        let (_, device_proof_car) = build_repo_proof_car_v1(
            AUTHOR,
            COMMIT_REV,
            &[(
                format!("blue.catbird.chat.device/{AUTHOR_DEVICE_ID}"),
                device_cbor,
            )],
            &atproto_signer,
        )
        .unwrap();

        let epoch_json = envelope_with_cid(AUTHOR, &epoch_cid.to_string(), epoch_val);
        Self {
            dir,
            record,
            epoch_json,
            did_doc_bytes,
            repo_proof_car,
            device_proof_car,
            post_key: derive_post_key(&circle_key, CIRCLE_ID, POST_URI),
            payload,
        }
    }

    fn run_with_epoch(&self, epoch_json: &str) -> Output {
        self.write(&self.record);
        std::fs::write(self.dir.join("epoch.json"), epoch_json).unwrap();
        self.invoke(&self.post_key)
    }

    fn write(&self, record: &CirclePostRecord) {
        std::fs::write(
            self.dir.join("record.json"),
            serde_json::to_vec(record).unwrap(),
        )
        .unwrap();
        std::fs::write(self.dir.join("epoch.json"), &self.epoch_json).unwrap();
        std::fs::write(self.dir.join("did-doc.json"), &self.did_doc_bytes).unwrap();
        std::fs::write(self.dir.join("repo-proof.car"), &self.repo_proof_car).unwrap();
        std::fs::write(self.dir.join("device-proof.car"), &self.device_proof_car).unwrap();
    }

    fn run(&self, record: &CirclePostRecord, post_key: &[u8; 32]) -> Output {
        self.write(record);
        self.invoke(post_key)
    }

    fn invoke(&self, post_key: &[u8; 32]) -> Output {
        let record_path = self.dir.join("record.json");
        let epoch_path = self.dir.join("epoch.json");
        let did_doc_path = self.dir.join("did-doc.json");
        let repo_proof_path = self.dir.join("repo-proof.car");
        let device_proof_path = self.dir.join("device-proof.car");
        Command::new(env!("CARGO_BIN_EXE_circle-report-decrypt"))
            .arg("--record")
            .arg(&record_path)
            .args(["--post-key", &hex::encode(post_key)])
            .args(["--post-uri", POST_URI])
            .args(["--author-did", AUTHOR])
            .arg("--author-epoch")
            .arg(&epoch_path)
            .arg("--author-did-doc")
            .arg(&did_doc_path)
            .arg("--author-repo-proof")
            .arg(&repo_proof_path)
            .args(["--author-device-id", AUTHOR_DEVICE_ID])
            .arg("--author-device-proof")
            .arg(&device_proof_path)
            .output()
            .expect("run bin")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn envelope_with_cid(repo: &str, cid: &str, value: Value) -> String {
    json!({
        "uri": format!("at://{repo}/blue.catbird.labyrinth.mailboxKeys/self"),
        "cid": cid,
        "value": value,
    })
    .to_string()
}

fn envelope(repo: &str, value: Value) -> String {
    let (cid, _) = encode_atproto_json_record_dagcbor(&value).unwrap();
    envelope_with_cid(repo, &cid.to_string(), value)
}

fn assert_no_key(out: &Output, key: &[u8; 32]) {
    let hex = hex::encode(key);
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&hex));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&hex));
}

#[test]
fn decrypts_disclosed_post() {
    let f = Fixture::new("ok");
    let out = f.run(&f.record, &f.post_key);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed: Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(printed, serde_json::to_value(&f.payload).unwrap());
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&hex::encode(f.post_key)));
}

#[test]
fn tampered_ciphertext_exits_2() {
    let f = Fixture::new("tamper");
    let mut bad = f.record.clone();
    let last = bad.ciphertext.0.len() - 1;
    bad.ciphertext.0[last] ^= 1;
    let out = f.run(&bad, &f.post_key);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_no_key(&out, &f.post_key);
}

#[test]
fn wrong_post_key_exits_3() {
    let f = Fixture::new("wrongkey");
    let wrong = random32();
    let out = f.run(&f.record, &wrong);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert_no_key(&out, &wrong);
    assert_no_key(&out, &f.post_key);
}

#[test]
fn bad_usage_exits_64() {
    let out = Command::new(env!("CARGO_BIN_EXE_circle-report-decrypt"))
        .output()
        .expect("run bin");
    assert_eq!(out.status.code(), Some(64));
}

#[test]
fn flag_equals_form_works() {
    let f = Fixture::new("equals");
    f.write(&f.record);
    let out = Command::new(env!("CARGO_BIN_EXE_circle-report-decrypt"))
        .arg(format!("--record={}", f.dir.join("record.json").display()))
        .arg(format!("--post-key={}", hex::encode(f.post_key)))
        .arg(format!("--post-uri={POST_URI}"))
        .arg(format!("--author-did={AUTHOR}"))
        .arg(format!(
            "--author-epoch={}",
            f.dir.join("epoch.json").display()
        ))
        .arg(format!(
            "--author-did-doc={}",
            f.dir.join("did-doc.json").display()
        ))
        .arg(format!(
            "--author-repo-proof={}",
            f.dir.join("repo-proof.car").display()
        ))
        .arg(format!("--author-device-id={AUTHOR_DEVICE_ID}"))
        .arg(format!(
            "--author-device-proof={}",
            f.dir.join("device-proof.car").display()
        ))
        .output()
        .expect("run bin");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn unknown_argument_never_echoes_key() {
    let f = Fixture::new("unknown");
    let out = Command::new(env!("CARGO_BIN_EXE_circle-report-decrypt"))
        .arg(format!("--post-kee={}", hex::encode(f.post_key)))
        .output()
        .expect("run bin");
    assert_eq!(out.status.code(), Some(64));
    assert_no_key(&out, &f.post_key);
}

#[test]
fn flag_value_starting_with_dashes_is_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_circle-report-decrypt"))
        .args(["--record", "--post-key", "00"])
        .output()
        .expect("run bin");
    assert_eq!(out.status.code(), Some(64));
}

#[test]
fn epoch_record_from_another_repo_is_refused() {
    let f = Fixture::new("otherrepo");
    let value = serde_json::from_str::<Value>(&f.epoch_json).unwrap()["value"].clone();
    let out = f.run_with_epoch(&envelope("did:plc:someoneelse0000000000000", value));
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(err.trim().lines().count(), 1, "{err}");
    assert!(err.contains("author"), "{err}");
}

#[test]
fn bare_epoch_record_without_uri_is_refused() {
    let f = Fixture::new("bare");
    let value = serde_json::from_str::<Value>(&f.epoch_json).unwrap()["value"].clone();
    let out = f.run_with_epoch(&value.to_string());
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn epoch_record_from_another_collection_is_refused() {
    let f = Fixture::new("othercoll");
    let mut env: Value = serde_json::from_str(&f.epoch_json).unwrap();
    env["uri"] = json!(format!("at://{AUTHOR}/app.bsky.actor.profile/self"));
    let out = f.run_with_epoch(&env.to_string());
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn forged_self_signed_epoch_under_wrong_atproto_key_is_refused() {
    let f = Fixture::new("forgedcar");
    f.write(&f.record);
    let attacker_key = SpaceSigningKey::random_p256();
    let epoch_val = serde_json::from_str::<Value>(&f.epoch_json).unwrap()["value"].clone();
    let (_, epoch_cbor) = encode_atproto_json_record_dagcbor(&epoch_val).unwrap();
    let (_, forged_car) = build_repo_proof_car_v1(
        AUTHOR,
        COMMIT_REV,
        &[("blue.catbird.labyrinth.mailboxKeys/self".into(), epoch_cbor)],
        &attacker_key,
    )
    .unwrap();
    std::fs::write(f.dir.join("repo-proof.car"), forged_car).unwrap();
    let out = f.invoke(&f.post_key);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_no_key(&out, &f.post_key);
}

#[test]
fn unattested_epoch_transport_device_is_refused() {
    let f = Fixture::new("unattesteddev");
    f.write(&f.record);
    // Replace device-proof.car with a valid CAR signed by a different key or wrong device pubkey
    let other_signer = SpaceSigningKey::random_p256();
    let other_dev_val = json!({
        "$type": "blue.catbird.chat.device",
        "algorithm": "ed25519",
        "mlsSignaturePublicKey": { "$bytes": STANDARD.encode([0x99u8; 32]) },
        "createdAt": CREATED,
    });
    let (_, dev_cbor) = encode_atproto_json_record_dagcbor(&other_dev_val).unwrap();
    let (_, bad_dev_car) = build_repo_proof_car_v1(
        AUTHOR,
        COMMIT_REV,
        &[(
            format!("blue.catbird.chat.device/{AUTHOR_DEVICE_ID}"),
            dev_cbor,
        )],
        &other_signer,
    )
    .unwrap();
    std::fs::write(f.dir.join("device-proof.car"), bad_dev_car).unwrap();
    let out = f.invoke(&f.post_key);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_no_key(&out, &f.post_key);
}

#[test]
fn help_states_the_epoch_trust_runbook() {
    let out = Command::new(env!("CARGO_BIN_EXE_circle-report-decrypt"))
        .arg("--help")
        .output()
        .expect("run bin");
    assert_eq!(out.status.code(), Some(0));
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("author's own PDS"), "{help}");
    assert!(help.contains("NOT trusted on its own"), "{help}");
}
