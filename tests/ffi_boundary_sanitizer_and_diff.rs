//! Lane S5: FFI boundary ASan + C UBSan + macOS leaks + TSan sanitizer verification suite.
//!
//! Exercises real UniFFI exports (`src/ffi/uniffi_exports.rs`, `src/ffi/circles_ffi.rs`),
//! SQLCipher 4 C boundary (`MlsAccountDb`), `audiopus_sys` / libopus C boundary (`voice`),
//! OpenMLS `0x0010` (`CLEAN_CHAT_CIPHERSUITE`) push decryption (`process_push_notification`),
//! `CircleOwnerState` CRDT merges, and multi-threaded concurrent FFI + SQLCipher contention.

#![cfg(feature = "labyrinth")]

#[path = "support/circles_live_platform.rs"]
mod circles_live_platform;

use std::collections::HashMap;
use std::sync::{Arc, Barrier, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::client::{
    SpacesEligibilityInput, SpacesUnavailableReason, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::ffi::callbacks::{PlatformKeyStore, PlatformTransport, PushKeystore};
use catbird_mls::ffi::circle_roster_ffi::CircleRosterConfirmRequest;
use catbird_mls::ffi::circles_ffi::{
    CircleKeyWrapRequest, CirclePostOpenRequest, CirclePostSealRequest,
};
use catbird_mls::ffi::uniffi_exports::{
    ffi_account_did_hash_hex, ffi_decode_opus_to_pcm, ffi_evaluate_spaces_eligibility,
    ffi_parse_invite_link_url, ffi_process_push_notification, ffi_should_inline_push_ciphertext,
};
use catbird_mls::messaging::receive::{
    OriginalSenderArchiveAttestationEnvelope, PrivateMessagePlaintextEnvelope,
};
use catbird_mls::push::{AuthorizedPeerDeviceKey, PushWakePayload, INLINE_CIPHERTEXT_MAX_BYTES};
use catbird_mls::storage::{
    ConversationRow, GroupMetadataRow, MessageRow, MlsAccountDb, OpenMlsKvProvider,
    OpenMlsKvStorage, OpenMode, RusqliteKvBackend,
};
use catbird_mls::{
    get_ffi_build_id, get_ffi_build_info, CatbirdMlsClient, CatbirdMlsClientConfig,
    PlatformChangeEvent, PlatformChangeObserver, PlatformHttpRequest, PlatformHttpResponse,
};
use labyrinth::client::{CircleOwnerState, RosterConfirmed, RosterEntry, RosterState};
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{signatures::Signer as _, OpenMlsProvider};
use serde_json::{json, Value};

const CIPHERSUITE: Ciphersuite = catbird_mls::CLEAN_CHAT_CIPHERSUITE;
const OWNER_DID: &str = "did:plc:s5owneraaaaaaaaaaaaaaaaa";
const MEMBER_DID: &str = "did:plc:s5memberaaaaaaaaaaaaaaaa";
const CIRCLE_ID: &str = "3ks5circle001";
const CREATED_AT: &str = "2026-12-13T12:00:00.000Z";

#[derive(Default)]
struct InMemKeystore {
    entries: Mutex<HashMap<String, Vec<u8>>>,
}

impl PlatformKeyStore for InMemKeystore {
    fn load_or_create_db_key(
        &self,
        account_did_hash: String,
    ) -> Result<Vec<u8>, catbird_mls::PlatformCallbackError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x4Au8; 32])
            .clone())
    }

    fn load_signature_keypair(
        &self,
        key_id: String,
    ) -> Result<Option<Vec<u8>>, catbird_mls::PlatformCallbackError> {
        Ok(self.entries.lock().unwrap().get(&key_id).cloned())
    }

    fn store_signature_keypair(
        &self,
        key_id: String,
        keypair_bytes: Vec<u8>,
    ) -> Result<(), catbird_mls::PlatformCallbackError> {
        self.entries.lock().unwrap().insert(key_id, keypair_bytes);
        Ok(())
    }

    fn delete_account_keys(
        &self,
        account_did_hash: String,
    ) -> Result<(), catbird_mls::PlatformCallbackError> {
        self.entries
            .lock()
            .unwrap()
            .retain(|k, _| !k.contains(&account_did_hash));
        Ok(())
    }

    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, catbird_mls::PlatformCallbackError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .get(&format!("dpop:{account_did_hash}"))
            .and_then(|b| String::from_utf8(b.clone()).ok()))
    }

    fn store_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
        token: String,
        _expires_at_ms: i64,
    ) -> Result<(), catbird_mls::PlatformCallbackError> {
        self.entries
            .lock()
            .unwrap()
            .insert(format!("dpop:{account_did_hash}"), token.into_bytes());
        Ok(())
    }
}

struct InMemPushKeystore {
    db_key: [u8; 32],
    expected_hash: String,
}

impl PushKeystore for InMemPushKeystore {
    fn load_db_key(
        &self,
        account_did_hash: String,
    ) -> Result<Vec<u8>, catbird_mls::PlatformCallbackError> {
        if account_did_hash == self.expected_hash {
            Ok(self.db_key.to_vec())
        } else {
            Err(catbird_mls::PlatformCallbackError::invalid_input(
                "unknown account_did_hash",
            ))
        }
    }

    fn load_signature_keypair(
        &self,
        _key_id: String,
    ) -> Result<Option<Vec<u8>>, catbird_mls::PlatformCallbackError> {
        Ok(None)
    }

    fn load_cached_chat_dpop_token(
        &self,
        _account_did_hash: String,
    ) -> Result<Option<String>, catbird_mls::PlatformCallbackError> {
        Ok(None)
    }
}

struct DummyTransport;

impl PlatformTransport for DummyTransport {
    fn execute_http(
        &self,
        request: PlatformHttpRequest,
    ) -> Result<PlatformHttpResponse, catbird_mls::PlatformCallbackError> {
        let body = if request.url.contains("getConversations")
            || request.url.contains("listConversations")
        {
            br#"{"conversations":[]}"#.to_vec()
        } else {
            br#"{"ok":true}"#.to_vec()
        };
        Ok(PlatformHttpResponse {
            status: 200,
            headers: Vec::new(),
            body,
        })
    }

    fn connect_realtime_stream(
        &self,
        _home_ds_endpoint: String,
        _cursor_seq: Option<i64>,
    ) -> Result<(), catbird_mls::PlatformCallbackError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), catbird_mls::PlatformCallbackError> {
        Ok(())
    }
}

struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);

impl PlatformChangeObserver for RecordingObserver {
    fn on_change(&self, event: PlatformChangeEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[test]
fn asan_ubsan_uniffi_pure_and_boundary_inputs() {
    assert!(get_ffi_build_id().starts_with("mls-ffi-"));
    assert!(get_ffi_build_info().contains("SQLCipher: 96-hex"));

    let plc_hash = ffi_account_did_hash_hex(OWNER_DID.to_owned()).expect("valid plc did");
    assert_eq!(plc_hash.len(), 64);

    let web_a = ffi_account_did_hash_hex("did:web:Example.COM".to_owned()).expect("did:web");
    let web_b = ffi_account_did_hash_hex("did:web:example.com".to_owned()).expect("did:web lower");
    assert_eq!(web_a, web_b);

    for bad_did in [
        "",
        "not-a-did",
        "did:plc:UPPERCASE",
        "did:web:host.example:8443",
        "did:web:host.example/path",
        "did:plc:abc?query=1",
        "did:plc:abc#fragment",
        "did:plc:abc\0nul",
        &"a".repeat(3000),
    ] {
        assert!(
            ffi_account_did_hash_hex(bad_did.to_owned()).is_err(),
            "expected invalid DID error for {bad_did}"
        );
    }

    // Valid invite link encoding + decoding across all accepted schemes.
    let secret = [0x29u8; 32];
    let seq_did = "did:web:chat.catbird.blue";
    let link_id = "11111111-1111-4111-8111-111111111111";
    let canonical =
        catbird_mls::client::invite_link::encode_invite_link_url(link_id, &secret, seq_did)
            .expect("encode canonical invite");
    let parsed = ffi_parse_invite_link_url(canonical.clone()).expect("parse canonical invite");
    assert_eq!(parsed.invite_link_id, link_id);
    assert_eq!(parsed.sequencer_did, seq_did);
    assert_eq!(parsed.canonical_url, canonical);

    let fragment = canonical.split('#').nth(1).unwrap().to_owned();
    let parsed_frag = ffi_parse_invite_link_url(fragment).expect("parse bare fragment");
    assert_eq!(parsed_frag, parsed);

    for bad_link in [
        "",
        "https://evil.example/join#abc",
        "https://catbird.blue/join#!!!not_base64!!!",
        "blue.catbird://join#",
    ] {
        assert!(ffi_parse_invite_link_url(bad_link.to_owned()).is_err());
    }

    // Spaces eligibility boundary checks.
    let all_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let ok_status = ffi_evaluate_spaces_eligibility(SpacesEligibilityInput {
        account_did: OWNER_DID.to_owned(),
        pds_endpoint: "https://pds.example".to_owned(),
        pds_supports_spaces: true,
        granted_oauth_scopes: all_scopes.clone(),
    });
    assert!(ok_status.eligible);
    assert_eq!(ok_status.reason, SpacesUnavailableReason::Available);

    let no_pds = ffi_evaluate_spaces_eligibility(SpacesEligibilityInput {
        account_did: OWNER_DID.to_owned(),
        pds_endpoint: "https://pds.example".to_owned(),
        pds_supports_spaces: false,
        granted_oauth_scopes: all_scopes,
    });
    assert!(!no_pds.eligible);
    assert_eq!(
        no_pds.reason,
        SpacesUnavailableReason::PdsDoesNotSupportSpaces
    );

    assert!(ffi_should_inline_push_ciphertext(vec![]));
    assert!(ffi_should_inline_push_ciphertext(vec![
        0xAA;
        INLINE_CIPHERTEXT_MAX_BYTES
    ]));
    assert!(!ffi_should_inline_push_ciphertext(vec![
        0xAA;
        INLINE_CIPHERTEXT_MAX_BYTES
            + 1
    ]));
}

#[test]
fn asan_ubsan_sqlcipher_and_client_lifecycle_ffi() {
    let dir = tempfile::tempdir().unwrap();
    let obs = Arc::new(RecordingObserver(Mutex::new(Vec::new())));
    let ks = Arc::new(InMemKeystore::default());
    let transport = Arc::new(DummyTransport);

    // Invalid device_id must fail cleanly without leaking SQLCipher handles.
    let bad_cfg = CatbirdMlsClientConfig {
        storage_root: dir.path().display().to_string(),
        account_did: OWNER_DID.to_owned(),
        device_id: "not-a-uuidv4".to_owned(),
        home_ds_did: "did:web:chat.catbird.blue".to_owned(),
        home_ds_endpoint: "https://chat.catbird.blue".to_owned(),
        pds_endpoint: "https://pds.example".to_owned(),
    };
    assert!(CatbirdMlsClient::ffi_open(bad_cfg, ks.clone(), transport.clone(), None).is_err());

    let cfg = CatbirdMlsClientConfig {
        storage_root: dir.path().display().to_string(),
        account_did: OWNER_DID.to_owned(),
        device_id: uuid::Uuid::new_v4().to_string(),
        home_ds_did: "did:web:chat.catbird.blue".to_owned(),
        home_ds_endpoint: "https://chat.catbird.blue".to_owned(),
        pds_endpoint: "https://pds.example".to_owned(),
    };
    let client = CatbirdMlsClient::ffi_open(cfg, ks.clone(), transport, Some(obs.clone()))
        .expect("ffi_open");
    assert_eq!(client.ffi_account_did(), OWNER_DID);
    assert_eq!(
        client.ffi_account_did_hash(),
        ffi_account_did_hash_hex(OWNER_DID.to_owned()).unwrap()
    );
    assert!(!client.ffi_is_handle_closed());
    assert!(client.ffi_list_conversations(None, 20).unwrap().is_empty());
    assert!(client.ffi_list_requests(None).unwrap().is_empty());

    let bg = client
        .ffi_prepare_for_background()
        .expect("prepare_for_background");
    assert!(bg.handle_closed);
    assert!(client.ffi_is_handle_closed());
    // While backgrounded, handle_darwin_push_wakeup must fail closed cleanly with ContextClosed.
    assert!(matches!(
        client.ffi_handle_darwin_push_wakeup(),
        Err(catbird_mls::MlsFfiError::ContextClosed)
    ));
    client
        .ffi_resume_from_background()
        .expect("resume_from_background");
    assert!(!client.ffi_is_handle_closed());
    let _ = client.ffi_handle_darwin_push_wakeup();

    // Verify wrong-key SQLCipher open fails cleanly without UB or leaks.
    let db_path = dir
        .path()
        .join("catbird-mls")
        .join(format!("{}.db", client.ffi_account_did_hash()));
    assert!(MlsAccountDb::open_native(&db_path, &[0x99u8; 32], OpenMode::App).is_err());

    client.ffi_sign_out_and_wipe().expect("sign_out_and_wipe");
    assert!(client.ffi_is_handle_closed());
    assert!(client.ffi_list_conversations(None, 10).is_err());
    assert!(!obs.0.lock().unwrap().is_empty());
}

#[test]
fn asan_ubsan_libopus_c_voice_ffi_roundtrip_and_adversarial() {
    let dir = tempfile::tempdir().unwrap();
    let pcm_path = dir.path().join("voice_test.pcm");

    // 20 Opus frames @ 48kHz (960 samples/frame * 20 = 19,200 samples = 38,400 bytes).
    let mut pcm_bytes = Vec::with_capacity(19_200 * 2);
    for i in 0..19_200usize {
        let phase = (i as f32) * 2.0 * std::f32::consts::PI * 440.0 / 48_000.0;
        let sample = (phase.sin() * 12_000.0) as i16;
        pcm_bytes.extend_from_slice(&sample.to_le_bytes());
    }
    std::fs::write(&pcm_path, &pcm_bytes).unwrap();

    let encoded = catbird_mls::voice::encode_voice_message(&pcm_path.display().to_string(), 48_000)
        .expect("encode_voice_message");
    assert!(!encoded.opus_data.is_empty());
    assert_eq!(encoded.waveform.len(), 64);
    assert!(encoded.duration_ms >= 350);

    let encrypted =
        catbird_mls::blob_crypto::encrypt_blob(&encoded.opus_data).expect("encrypt_blob");
    assert!(!encrypted.ciphertext.is_empty());
    assert_eq!(encrypted.key.len(), 32);
    assert_eq!(encrypted.iv.len(), 12);

    let decoded =
        ffi_decode_opus_to_pcm(encoded.opus_data.clone()).expect("ffi_decode_opus_to_pcm");
    assert!(!decoded.is_empty());
    assert_eq!(decoded.len() % 2, 0);

    // Standalone decrypt_blob and ffi_decrypt_and_decode_voice_blob round-trip + tamper checks.
    let decrypted_opus = catbird_mls::ffi_decrypt_blob(
        encrypted.ciphertext.clone(),
        encrypted.key.clone(),
        encrypted.iv.clone(),
        encrypted.sha256.clone(),
    )
    .expect("ffi_decrypt_blob");
    assert_eq!(decrypted_opus, encoded.opus_data);

    let decoded_from_sealed = catbird_mls::ffi_decrypt_and_decode_voice_blob(
        encrypted.ciphertext.clone(),
        encrypted.key.clone(),
        encrypted.iv.clone(),
        encrypted.sha256.clone(),
    )
    .expect("ffi_decrypt_and_decode_voice_blob");
    assert_eq!(decoded_from_sealed, decoded);

    let mut tampered = encrypted.ciphertext.clone();
    tampered[0] ^= 0xff;
    assert!(matches!(
        catbird_mls::ffi_decrypt_blob(
            tampered.clone(),
            encrypted.key.clone(),
            encrypted.iv.clone(),
            encrypted.sha256.clone(),
        ),
        Err(catbird_mls::MlsFfiError::Cryptography { .. })
    ));
    assert!(matches!(
        catbird_mls::ffi_decrypt_and_decode_voice_blob(
            tampered,
            encrypted.key.clone(),
            encrypted.iv.clone(),
            encrypted.sha256.clone(),
        ),
        Err(catbird_mls::MlsFfiError::Cryptography { .. })
    ));

    // Adversarial libopus C boundary inputs: must fail closed with zero UB/overflow/leak.
    assert!(
        catbird_mls::voice::encode_voice_message(&pcm_path.display().to_string(), 11_025).is_err()
    );
    assert!(catbird_mls::voice::encode_voice_message(
        &dir.path().join("missing.pcm").display().to_string(),
        48_000
    )
    .is_err());
    let empty_path = dir.path().join("empty.pcm");
    std::fs::write(&empty_path, b"").unwrap();
    assert!(
        catbird_mls::voice::encode_voice_message(&empty_path.display().to_string(), 48_000)
            .is_err()
    );

    for bad_opus in [
        vec![],
        b"OggS\x00\x02".to_vec(),
        b"not-ogg-data-at-all-0123456789abcdef".to_vec(),
        vec![0xFFu8; 4096],
        vec![0u8; 8 * 1024 * 1024 + 1],
    ] {
        assert!(ffi_decode_opus_to_pcm(bad_opus).is_err());
    }
}

fn push_coords<P: OpenMlsProvider>(group: &MlsGroup, provider: &P, cid: &str) -> Value {
    let (gch, tag) =
        catbird_mls::client::chat_wire::compute_group_context_hash_and_tag(group, provider)
            .unwrap();
    let cid_bytes = STANDARD.encode(uuid::Uuid::parse_str(cid).unwrap().as_bytes());
    json!({
        "conversationId": cid_bytes,
        "generation": 0,
        "stateVersion": 1,
        "groupId": { "$bytes": STANDARD.encode(group.group_id().as_slice()) },
        "epoch": group.epoch().as_u64(),
        "groupContextHash": { "$bytes": STANDARD.encode(gch) },
        "confirmationTag": { "$bytes": STANDARD.encode(tag) },
        "lifecycle": "active",
    })
}

fn seed_verified_dir(tx: &catbird_mls::storage::SqlTx<'_>, did: &str) {
    use sha2::{Digest, Sha256};
    let raw = tx
        .get_account_meta(&format!("authorized_device_keys:{did}"))
        .unwrap()
        .expect("seeded directory");
    tx.put_account_meta(
        &format!("verified_device_directory_v1:{did}"),
        &hex::encode(Sha256::digest(raw.as_bytes())),
        1_760_000_000_000,
    )
    .unwrap();
}

#[test]
fn asan_ubsan_0x0010_push_and_circles_crdt_ffi() {
    // Part A: 0x0010 PQ MLS group + inline push notification decryption over FFI.
    let tmp = tempfile::tempdir().unwrap();
    let alice_hash = ffi_account_did_hash_hex(OWNER_DID.to_owned()).unwrap();
    let bob_dev = uuid::Uuid::new_v4().to_string();
    let cid = uuid::Uuid::new_v4().to_string();
    let msg_id = uuid::Uuid::new_v4().to_string();

    let alice_root = tmp.path().join("push-alice");
    let alice_db_path = alice_root
        .join("catbird-mls")
        .join(format!("{alice_hash}.db"));
    let bob_db_path = tmp.path().join("bob.db");
    let alice_key = [0x31u8; 32];
    let bob_key = [0x32u8; 32];

    let alice_signer = SignatureKeyPair::new(SignatureScheme::from(CIPHERSUITE)).unwrap();
    let bob_signer = SignatureKeyPair::new(SignatureScheme::from(CIPHERSUITE)).unwrap();

    let bob_db = MlsAccountDb::open_native(&bob_db_path, &bob_key, OpenMode::App).unwrap();
    let bob_kp = bob_db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = OpenMlsKvProvider::new(storage)?;
            bob_signer.store(provider.storage()).unwrap();
            let cred = BasicCredential::new(format!("{MEMBER_DID}#{bob_dev}").into_bytes());
            let cred_with_key = CredentialWithKey {
                credential: cred.into(),
                signature_key: bob_signer.public().into(),
            };
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(
                    Capabilities::builder()
                        .ciphersuites(vec![CIPHERSUITE])
                        .credentials(vec![CredentialType::Basic])
                        .build(),
                )
                .build(CIPHERSUITE, &provider, &bob_signer, cred_with_key)
                .unwrap();
            Ok(bundle.key_package().clone())
        })
        .unwrap();

    let alice_db = MlsAccountDb::open_native(&alice_db_path, &alice_key, OpenMode::App).unwrap();
    let group_id_bytes: Vec<u8> = b"s5-pq-0x0010-group-id-32-bytes-1".to_vec();
    let welcome_bytes = alice_db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = OpenMlsKvProvider::new(storage)?;
            alice_signer.store(provider.storage()).unwrap();
            let cred = BasicCredential::new(format!("{OWNER_DID}#dev-alice").into_bytes());
            let cred_with_key = CredentialWithKey {
                credential: cred.into(),
                signature_key: alice_signer.public().into(),
            };
            let cfg = MlsGroupCreateConfig::builder()
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .ciphersuite(CIPHERSUITE)
                .use_ratchet_tree_extension(true)
                .max_past_epochs(5)
                .build();
            let mut group = MlsGroup::new_with_group_id(
                &provider,
                &alice_signer,
                &cfg,
                GroupId::from_slice(&group_id_bytes),
                cred_with_key,
            )
            .unwrap();
            let (_commit, welcome, _) = group
                .add_members(&provider, &alice_signer, &[bob_kp])
                .unwrap();
            group.merge_pending_commit(&provider).unwrap();
            let now_ms = 1_760_000_000_000i64;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &push_coords(&group, &provider, &cid).to_string(),
                now_ms,
            )?;
            tx.put_account_meta("owner_did", OWNER_DID, now_ms)?;
            tx.put_account_meta(
                &format!("authorized_device_keys:{MEMBER_DID}"),
                &serde_json::to_string(&vec![AuthorizedPeerDeviceKey {
                    did: MEMBER_DID.to_owned(),
                    device_id: bob_dev.clone(),
                    signature_public_key: bob_signer.public().to_vec(),
                }])
                .unwrap(),
                now_ms,
            )?;
            seed_verified_dir(tx, MEMBER_DID);
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.clone(),
                group_id: group_id_bytes.clone(),
                generation: 0,
                epoch: group.epoch().as_u64() as i64,
                last_seq: 1,
                sequencer_did: "did:web:ds.example".to_owned(),
                space_uri: None,
                title: Some("S5 Sanitizer Group".to_owned()),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.upsert_group_metadata(&GroupMetadataRow {
                conversation_id: cid.clone(),
                metadata_version: 1,
                epoch: group.epoch().as_u64() as i64,
                title: Some("S5 Sanitizer Group".to_owned()),
                description: None,
                avatar_setter_did: None,
                avatar_blob_cid: None,
                avatar_sym_key: None,
                avatar_sha256: None,
                avatar_mime_type: None,
                metadata_json: r#"{"version":1,"title":"S5 Sanitizer Group"}"#.to_owned(),
                updated_at_ms: now_ms,
            })?;
            Ok(welcome.tls_serialize_detached().unwrap())
        })
        .unwrap();
    alice_db.prepare_for_background().unwrap();
    drop(alice_db);

    let ciphertext = bob_db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = OpenMlsKvProvider::new(storage)?;
            let mls_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes).unwrap();
            let welcome = match mls_in.extract() {
                MlsMessageBodyIn::Welcome(w) => w,
                _ => panic!("expected welcome"),
            };
            let join_cfg = MlsGroupJoinConfig::builder()
                .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .use_ratchet_tree_extension(true)
                .max_past_epochs(5)
                .build();
            let mut group = StagedWelcome::new_from_welcome(&provider, &join_cfg, welcome, None)
                .unwrap()
                .into_group(&provider)
                .unwrap();

            let payload_json = serde_json::to_string(&catbird_mls::MLSMessagePayload::text(
                "Sanitizer 0x0010 hello",
            ))
            .unwrap();
            let frame_nonce = [0x44u8; 32];
            let commitment = labyrinth_protocol::receipt::compute_archive_commitment(
                &frame_nonce,
                payload_json.as_bytes(),
            );
            let bob_pk: [u8; 32] = bob_signer.public().try_into().expect("32-byte Ed25519 pk");
            let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                MEMBER_DID,
                &bob_dev,
                &bob_pk,
                &cid,
                &msg_id,
                &commitment,
            );
            let attestation = OriginalSenderArchiveAttestationEnvelope {
                sender_did: MEMBER_DID.to_owned(),
                sender_device_id: bob_dev.clone(),
                sender_transport_public_key: bob_signer.public().to_vec(),
                signature: bob_signer.sign(&transcript).unwrap(),
            };
            let cid_b64 = STANDARD.encode(uuid::Uuid::parse_str(&cid).unwrap().as_bytes());
            let mid_b64 = STANDARD.encode(uuid::Uuid::parse_str(&msg_id).unwrap().as_bytes());
            let aad_json = json!({
                "protocolVersion": "1",
                "conversationId": cid_b64,
                "generation": 0,
                "messageId": mid_b64,
                "prior": push_coords(&group, &provider, &cid),
                "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
                "originalSenderAttestation": attestation.to_aad_json(),
            });
            let inner = PrivateMessagePlaintextEnvelope {
                frame_nonce,
                canonical_payload_bytes: payload_json.into_bytes(),
                original_sender_attestation: Some(attestation),
            }
            .to_padded_bytes()
            .unwrap();
            let aad = catbird_mls::canonical_transport::canonical_application_aad_bytes(&aad_json)
                .unwrap();
            group.set_aad(aad);
            let msg_out = group
                .create_message(&provider, &bob_signer, &inner)
                .unwrap();
            Ok(msg_out.tls_serialize_detached().unwrap())
        })
        .unwrap();

    let push_ks = Arc::new(InMemPushKeystore {
        db_key: alice_key,
        expected_hash: alice_hash.clone(),
    });
    let wake = PushWakePayload {
        kind: "applicationMessage".to_owned(),
        conversation_id: cid.clone(),
        generation: 0,
        entry_seq: 2,
        message_id: msg_id.clone(),
        recipient_account_hash: alice_hash,
        fetch_required: false,
        sender_did: Some(MEMBER_DID.to_owned()),
        inline_ciphertext: Some(ciphertext),
    };
    let preview = ffi_process_push_notification(
        alice_root.display().to_string(),
        wake.recipient_account_hash.clone(),
        push_ks,
        None,
        wake,
    )
    .expect("ffi_process_push_notification");
    assert_eq!(preview.body, "Sanitizer 0x0010 hello");
    assert_eq!(preview.epoch, 1);

    // Part B: Real CatbirdMlsClient Circles FFI + CircleOwnerState CRDT merge over LiveWorld.
    let world = circles_live_platform::LiveWorld::default();
    let scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let owner = world.client(OWNER_DID, &tmp.path().join("live-owner"));
    let member = world.client(MEMBER_DID, &tmp.path().join("live-member"));
    owner.enroll_device(&scopes).unwrap();
    owner.setup_recovery_code().unwrap();
    member.enroll_device(&scopes).unwrap();
    member.setup_recovery_code().unwrap();

    let space_uri = format!("at://{OWNER_DID}/blue.catbird.circle.encrypted/3ks5circle");
    let confirm =
        |circle_id: &str, space_uri: &str, members: Vec<String>| CircleRosterConfirmRequest {
            circle_id: circle_id.to_owned(),
            space_uri: space_uri.to_owned(),
            approved_dids: members.clone(),
            rejected_dids: vec![],
            server_member_dids: members,
            new_members_see_history: false,
            server_highest_key_version: 0,
        };
    // Backfill member's mailboxKeys/self on PDS before owner wraps to member.
    let own_space = format!("at://{MEMBER_DID}/blue.catbird.circle.encrypted/3kinit");
    member
        .confirm_circle_roster(confirm("3kinit0000001", &own_space, vec![]))
        .unwrap();
    let dummy_wrap = member
        .ffi_circle_key_wrap(
            CircleKeyWrapRequest {
                circle_id: "3kinit0000001".to_owned(),
                key_version: None,
                space_uri: own_space,
                reason: "created".to_owned(),
                server_member_dids: vec![],
                server_highest_key_version: 0,
                created_at: CREATED_AT.to_owned(),
            },
            member.ffi_circle_key_generate(),
        )
        .unwrap();
    assert!(dummy_wrap.excluded_dids.is_empty());

    let members = vec![MEMBER_DID.to_owned()];
    owner
        .confirm_circle_roster(confirm(CIRCLE_ID, &space_uri, members.clone()))
        .unwrap();
    let circle_key = owner.ffi_circle_key_generate();
    let wrapped = owner
        .ffi_circle_key_wrap(
            CircleKeyWrapRequest {
                circle_id: CIRCLE_ID.to_owned(),
                key_version: None,
                space_uri: space_uri.clone(),
                reason: "created".to_owned(),
                server_member_dids: members.clone(),
                server_highest_key_version: 0,
                created_at: CREATED_AT.to_owned(),
            },
            circle_key.clone(),
        )
        .unwrap();
    assert!(wrapped.excluded_dids.is_empty());
    owner
        .record_circle_key_version(CIRCLE_ID.to_owned(), wrapped.record_json.clone())
        .unwrap();

    let opened = member
        .ffi_circle_key_open(wrapped.record_json, space_uri.clone(), OWNER_DID.to_owned())
        .unwrap()
        .expect("member opens circle key");
    assert_eq!(opened.circle_key, circle_key);

    let post_uri = format!("at://{OWNER_DID}/blue.catbird.circle.post/3kpost0000001");
    let payload_json = json!({
        "post": { "$type": "app.bsky.feed.post", "text": "S5 Circle post", "createdAt": CREATED_AT },
        "media": [],
        "created_at": CREATED_AT,
    })
    .to_string();
    let sealed_post = owner
        .ffi_circle_post_seal(CirclePostSealRequest {
            circle_id: CIRCLE_ID.to_owned(),
            key_version: 1,
            circle_key: circle_key.clone(),
            post_uri: post_uri.clone(),
            author_did: OWNER_DID.to_owned(),
            created_at: CREATED_AT.to_owned(),
            payload_json,
            reply_json: None,
            attachments_json: vec![],
        })
        .unwrap();

    let author_epoch_json = world.mailbox_keys(OWNER_DID, "self").unwrap().to_string();
    let opened_post = member
        .ffi_circle_post_open(CirclePostOpenRequest {
            record_json: sealed_post,
            post_uri: post_uri.clone(),
            author_did: OWNER_DID.to_owned(),
            circle_key: circle_key.clone(),
            author_epoch_json,
        })
        .unwrap();
    let opened_val: Value = serde_json::from_str(&opened_post).unwrap();
    assert_eq!(opened_val["post"]["text"], "S5 Circle post");
    let post_key = owner
        .ffi_circle_post_key(circle_key, CIRCLE_ID.to_owned(), post_uri)
        .unwrap();
    assert_eq!(post_key.len(), 32);

    // Removing the member is saved, and owes a key version it will not receive.
    let removed = owner
        .remove_circle_member(CIRCLE_ID.to_owned(), MEMBER_DID.to_owned())
        .unwrap();
    assert!(removed.needs_new_key_version);
    let read = owner
        .circle_roster(CIRCLE_ID.to_owned(), members, 1)
        .unwrap();
    assert!(!read.members[0].approved);
    assert!(read.unapproved[0].previously_removed);

    // Regression guard: dropping CatbirdMlsClient after parking CachedNativeSession
    // must drop both CatbirdMlsClient and MlsAccountDb (no Arc reference cycle).
    let weak_owner = Arc::downgrade(&owner);
    let weak_db = Arc::downgrade(owner.db());
    drop(owner);
    assert_eq!(
        weak_owner.strong_count(),
        0,
        "CatbirdMlsClient must drop cleanly"
    );
    assert_eq!(
        weak_db.strong_count(),
        0,
        "MlsAccountDb must not leak via eviction-hook Arc cycle"
    );
}

#[test]
fn tsan_concurrent_client_sqlcipher_and_ffi_stress() {
    let dir = tempfile::tempdir().unwrap();
    let ks = Arc::new(InMemKeystore::default());
    let transport = Arc::new(DummyTransport);
    let cfg = CatbirdMlsClientConfig {
        storage_root: dir.path().display().to_string(),
        account_did: OWNER_DID.to_owned(),
        device_id: uuid::Uuid::new_v4().to_string(),
        home_ds_did: "did:web:chat.catbird.blue".to_owned(),
        home_ds_endpoint: "https://chat.catbird.blue".to_owned(),
        pds_endpoint: "https://pds.example".to_owned(),
    };
    let client = CatbirdMlsClient::ffi_open(cfg, ks, transport, None).expect("open client");

    // Separate two-process SQLCipher DB for concurrent App + PushExtension WAL stress.
    let wal_db_path = dir.path().join("tsan_wal_stress.db");
    let wal_key = [0x61u8; 32];
    let db_app = Arc::new(
        MlsAccountDb::open_native(&wal_db_path, &wal_key, OpenMode::App).expect("open app"),
    );
    let db_nse = Arc::new(
        MlsAccountDb::open_native(&wal_db_path, &wal_key, OpenMode::PushExtension)
            .expect("open nse"),
    );

    // Pre-create one synthetic PCM file for concurrent libopus encode/decode under TSan.
    let pcm_path = dir.path().join("tsan_voice.pcm");
    let mut pcm_bytes = Vec::with_capacity(9_600 * 2);
    for i in 0..9_600usize {
        let s = ((i as f32 * 0.05).sin() * 8_000.0) as i16;
        pcm_bytes.extend_from_slice(&s.to_le_bytes());
    }
    std::fs::write(&pcm_path, &pcm_bytes).unwrap();

    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();

    // Threads 0..2: concurrent CatbirdMlsClient FFI methods (lifecycle + reads + circles key derivation).
    for tid in 0..2usize {
        let client = Arc::clone(&client);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for iter in 0..20usize {
                let h = ffi_account_did_hash_hex(OWNER_DID.to_owned()).unwrap();
                assert_eq!(h, client.ffi_account_did_hash());
                match client.ffi_list_conversations(None, 10) {
                    Ok(_) | Err(catbird_mls::MlsFfiError::ContextClosed) => {}
                    Err(e) => panic!("unexpected list_conversations error: {e:?}"),
                }
                let key = client.ffi_circle_key_generate();
                let pk = client
                    .ffi_circle_post_key(
                        key,
                        CIRCLE_ID.to_owned(),
                        format!("at://{OWNER_DID}/blue.catbird.circle.post/3ktsan{tid}{iter:02}"),
                    )
                    .unwrap();
                assert_eq!(pk.len(), 32);
                if tid == 0 && iter % 5 == 0 {
                    let _ = client.ffi_prepare_for_background();
                    let _ = client.ffi_resume_from_background();
                    let _ = client.ffi_handle_darwin_push_wakeup();
                }
            }
        }));
    }

    // Threads 2..4: concurrent App + PushExtension SQLCipher writes and reads.
    for tid in 2..4usize {
        let db = if tid % 2 == 0 {
            Arc::clone(&db_app)
        } else {
            Arc::clone(&db_nse)
        };
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for iter in 0..25usize {
                let seq = (tid * 100 + iter) as i64;
                db.write_tx(|tx| {
                    tx.insert_message(&MessageRow {
                        message_id: format!("tsan-msg-{tid}-{iter}"),
                        conversation_id: "convo-tsan".to_owned(),
                        group_id: vec![1, 2, 3, 4],
                        epoch: 0,
                        seq,
                        sender_did: OWNER_DID.to_owned(),
                        sender_device_id: "dev-tsan".to_owned(),
                        plaintext_json: format!(r#"{{"text":"tsan {tid}:{iter}"}}"#),
                        created_at_ms: 1_760_000_000_000 + seq,
                        is_own: true,
                    })
                })
                .expect("concurrent write_tx");
                let rows = db
                    .read_tx(|rx| rx.list_messages("convo-tsan", None, 10))
                    .expect("concurrent read_tx");
                assert!(!rows.is_empty());
            }
        }));
    }

    // Threads 4..6: concurrent libopus C voice encode/decode + CircleOwnerState CRDT merges.
    for tid in 4..6usize {
        let pcm = pcm_path.display().to_string();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for iter in 0..8usize {
                let encoded = catbird_mls::voice::encode_voice_message(&pcm, 48_000).unwrap();
                let decoded = ffi_decode_opus_to_pcm(encoded.opus_data).unwrap();
                assert!(!decoded.is_empty());

                let mut s1 = CircleOwnerState::without_roster(
                    CIRCLE_ID,
                    &format!("at:space/{OWNER_DID}/blue.catbird.circle.encrypted/3k"),
                    CREATED_AT,
                );
                s1.current_key_version = 2;
                s1.required_key_version = 2;
                s1.roster_seq = 2;
                s1.roster_confirmed = Some(RosterConfirmed {
                    seq: 1,
                    at: CREATED_AT.to_owned(),
                });
                let entry = |state, seq| RosterEntry {
                    state,
                    seq,
                    history_from: 1,
                    settled: iter % 2 == 0,
                    decided_at: CREATED_AT.to_owned(),
                };
                let mut s2 = s1.clone();
                s1.roster
                    .insert(MEMBER_DID.to_owned(), entry(RosterState::Approved, 1));
                s2.roster
                    .insert(MEMBER_DID.to_owned(), entry(RosterState::Removed, 2));
                let merged = s1.merge(&s2).unwrap();
                assert_eq!(merged, s2.merge(&s1).unwrap());
                assert!(!merged.is_approved(MEMBER_DID));
                let _ = tid;
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread completed without panic");
    }

    let total_msgs = db_app
        .read_tx(|rx| rx.list_messages("convo-tsan", None, 100))
        .unwrap();
    assert_eq!(total_msgs.len(), 50);
}

#[test]
fn uniffi_swift_and_kotlin_binding_generation_smoke_check() {
    use std::path::PathBuf;
    use std::process::Command;

    let bindgen_bin = PathBuf::from(env!("CARGO_BIN_EXE_uniffi-bindgen"));
    let profile_dir = bindgen_bin
        .parent()
        .expect("uniffi-bindgen binary has parent directory");
    let cdylib_name = if cfg!(target_os = "macos") {
        "libcatbird_mls.dylib"
    } else if cfg!(target_os = "windows") {
        "catbird_mls.dll"
    } else {
        "libcatbird_mls.so"
    };
    let cdylib_path = profile_dir.join(cdylib_name);
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // Sanitizer lanes (ASan/TSan with `-Zbuild-std`) only compile the test harness, not the
    // cdylib, and spawning a nested cargo build without `-Zbuild-std` would fail under those
    // flags. In normal and CI unit-and-core-tests runs, build the cdylib incrementally so
    // uniffi-bindgen always inspects the current exported interface.
    let under_sanitizer = std::env::var("RUSTFLAGS")
        .map(|flags| flags.contains("-Zsanitizer="))
        .unwrap_or(false);
    if under_sanitizer && !cdylib_path.exists() {
        return;
    }
    if !under_sanitizer {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let mut build = Command::new(cargo);
        build
            .arg("build")
            .arg("--lib")
            .arg("--manifest-path")
            .arg(manifest_dir.join("Cargo.toml"));
        if !cfg!(debug_assertions) {
            build.arg("--release");
        }
        let status = build
            .status()
            .expect("invoke cargo build --lib for uniffi-bindgen smoke check");
        assert!(
            status.success(),
            "cargo build --lib failed with status {status}"
        );
    }
    assert!(
        cdylib_path.exists(),
        "expected cdylib at {}",
        cdylib_path.display()
    );

    let out = tempfile::tempdir().expect("tempdir for generated UniFFI bindings");
    let swift_dir = out.path().join("swift");
    let kotlin_dir = out.path().join("kotlin");
    let config_path = manifest_dir.join("uniffi.toml");

    for (language, out_dir) in [("swift", &swift_dir), ("kotlin", &kotlin_dir)] {
        let output = Command::new(&bindgen_bin)
            .arg("generate")
            .arg("--library")
            .arg(&cdylib_path)
            .arg("--language")
            .arg(language)
            .arg("--out-dir")
            .arg(out_dir)
            .arg("--config")
            .arg(&config_path)
            .output()
            .unwrap_or_else(|e| panic!("failed to run uniffi-bindgen for {language}: {e}"));
        assert!(
            output.status.success(),
            "uniffi-bindgen failed for {language}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    let swift_src = std::fs::read_to_string(swift_dir.join("CatbirdMLS.swift"))
        .expect("read generated CatbirdMLS.swift");
    assert!(swift_dir.join("CatbirdMLSFFI.h").exists());
    assert!(swift_dir.join("CatbirdMLSFFI.modulemap").exists());
    for expected in [
        "func downloadConversationAttachment(",
        "public struct DownloadedConversationAttachment",
        "public func decryptBlob(",
    ] {
        assert!(
            swift_src.contains(expected),
            "generated Swift bindings missing `{expected}`"
        );
    }
    #[cfg(feature = "voice")]
    for expected in [
        "func uploadVoiceMessage(",
        "func downloadAndDecodeVoiceMessage(",
        "public struct UploadedVoiceAttachment",
        "public func ffiDecryptAndDecodeVoiceBlob(",
    ] {
        assert!(
            swift_src.contains(expected),
            "generated Swift bindings missing `{expected}`"
        );
    }

    let kotlin_src = std::fs::read_to_string(kotlin_dir.join("blue/catbird/mls/catbird_mls.kt"))
        .expect("read generated catbird_mls.kt");
    for expected in [
        "fun `downloadConversationAttachment`(",
        "data class DownloadedConversationAttachment",
        "fun `decryptBlob`(",
    ] {
        assert!(
            kotlin_src.contains(expected),
            "generated Kotlin bindings missing `{expected}`"
        );
    }
    #[cfg(feature = "voice")]
    for expected in [
        "fun `uploadVoiceMessage`(",
        "fun `downloadAndDecodeVoiceMessage`(",
        "data class UploadedVoiceAttachment",
        "fun `ffiDecryptAndDecodeVoiceBlob`(",
    ] {
        assert!(
            kotlin_src.contains(expected),
            "generated Kotlin bindings missing `{expected}`"
        );
    }
}
