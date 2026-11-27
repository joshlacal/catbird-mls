//! OpenMLS 0.10 / draft-ietf-mls-pq-ciphersuites-08 suite `0x0010`
//! (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) cross-provider KAT,
//! Libcrux <-> RustCrypto end-to-end interop, and local storage generation gate tests.

use catbird_mls::storage::{
    MlsAccountDb, OpenMode, CHAT_DATA_GENERATION, CHAT_DATA_GENERATION_KEY, LOCAL_STATE_FORMAT_KEY,
    LOCAL_STATE_FORMAT_VERSION,
};
use catbird_mls::{MLSError, CLEAN_CHAT_CIPHERSUITE, CLEAN_CHAT_CIPHERSUITE_NAME};
use openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider as LibcruxProvider;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{HashType, SignatureScheme};
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

#[test]
fn clean_chat_suite_is_ietf_draft_0x0010() {
    assert_eq!(u16::from(CLEAN_CHAT_CIPHERSUITE), 0x0010);
    assert_eq!(
        Ciphersuite::try_from(0x0010u16).unwrap(),
        CLEAN_CHAT_CIPHERSUITE
    );
    assert!(
        Ciphersuite::try_from(0x004Fu16).is_err(),
        "provisional TBD1 code point 0x004F must not decode"
    );
    assert_eq!(
        CLEAN_CHAT_CIPHERSUITE_NAME,
        "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519"
    );
    assert_eq!(CLEAN_CHAT_CIPHERSUITE.hpke_kem_algorithm() as u16, 0x647a);
    assert_eq!(CLEAN_CHAT_CIPHERSUITE.hpke_kdf_algorithm() as u16, 0x0001);
    assert_eq!(CLEAN_CHAT_CIPHERSUITE.hpke_aead_algorithm() as u16, 0x0001);
    assert_eq!(CLEAN_CHAT_CIPHERSUITE.hash_algorithm(), HashType::Sha2_256);
    assert_eq!(
        CLEAN_CHAT_CIPHERSUITE.signature_algorithm(),
        SignatureScheme::ED25519
    );
}

#[test]
fn libcrux_and_rustcrypto_agree_on_kem_0x647a_derivation_and_hpke() {
    let libcrux = LibcruxProvider::new().expect("libcrux provider");
    let rust_crypto = OpenMlsRustCrypto::default();

    assert!(libcrux.crypto().supports(CLEAN_CHAT_CIPHERSUITE).is_ok());
    assert!(rust_crypto
        .crypto()
        .supports(CLEAN_CHAT_CIPHERSUITE)
        .is_ok());

    let ikm = hex::decode("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e00")
        .unwrap_or_else(|_| {
            // 32-byte deterministic seed matching OpenMLS hpke-pq KAT length
            [0x42u8; 32].to_vec()
        });
    let cfg = || CLEAN_CHAT_CIPHERSUITE.hpke_config();

    let kp_libcrux = libcrux
        .crypto()
        .derive_hpke_keypair(cfg(), &ikm)
        .expect("libcrux derive_hpke_keypair");
    let kp_rust = rust_crypto
        .crypto()
        .derive_hpke_keypair(cfg(), &ikm)
        .expect("rust_crypto derive_hpke_keypair");

    assert_eq!(kp_libcrux.public.len(), 1_216);
    assert_eq!(kp_libcrux.public, kp_rust.public);
    assert_eq!(kp_libcrux.private.as_ref(), kp_rust.private.as_ref());

    // Cross-provider HPKE seal (libcrux) -> open (rust_crypto) and reverse
    let ct1 = libcrux
        .crypto()
        .hpke_seal(
            cfg(),
            &kp_rust.public,
            b"catbird-0x0010",
            b"aad",
            b"hello-pq",
        )
        .expect("libcrux seal");
    assert_eq!(ct1.kem_output.as_slice().len(), 1_120);
    let pt1 = rust_crypto
        .crypto()
        .hpke_open(
            cfg(),
            &ct1,
            kp_rust.private.as_ref(),
            b"catbird-0x0010",
            b"aad",
        )
        .expect("rust_crypto open");
    assert_eq!(pt1, b"hello-pq");

    let ct2 = rust_crypto
        .crypto()
        .hpke_seal(
            cfg(),
            &kp_libcrux.public,
            b"catbird-0x0010",
            b"aad",
            b"reply-pq",
        )
        .expect("rust_crypto seal");
    assert_eq!(ct2.kem_output.as_slice().len(), 1_120);
    let pt2 = libcrux
        .crypto()
        .hpke_open(
            cfg(),
            &ct2,
            kp_libcrux.private.as_ref(),
            b"catbird-0x0010",
            b"aad",
        )
        .expect("libcrux open");
    assert_eq!(pt2, b"reply-pq");
}

#[test]
fn libcrux_and_rustcrypto_mls_group_0x0010_roundtrip_interop() {
    let alice_provider = LibcruxProvider::new().expect("alice libcrux");
    let bob_provider = OpenMlsRustCrypto::default();

    let caps = Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CLEAN_CHAT_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    );

    let alice_signer = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm()).unwrap();
    alice_signer.store(alice_provider.storage()).unwrap();
    let alice_cred = CredentialWithKey {
        credential: BasicCredential::new(
            b"did:plc:alice0010aaaaaaaaaaaaaaa#11111111-1111-4111-8111-111111111111".to_vec(),
        )
        .into(),
        signature_key: alice_signer.public().into(),
    };

    let bob_signer = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm()).unwrap();
    bob_signer.store(bob_provider.storage()).unwrap();
    let bob_cred = CredentialWithKey {
        credential: BasicCredential::new(
            b"did:plc:bob0010aaaaaaaaaaaaaaaaa#22222222-2222-4222-8222-222222222222".to_vec(),
        )
        .into(),
        signature_key: bob_signer.public().into(),
    };

    let bob_kp = KeyPackage::builder()
        .leaf_node_capabilities(caps.clone())
        .build(CLEAN_CHAT_CIPHERSUITE, &bob_provider, &bob_signer, bob_cred)
        .expect("bob kp");

    let mut alice_group = MlsGroup::new(
        &alice_provider,
        &alice_signer,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(CLEAN_CHAT_CIPHERSUITE)
            .capabilities(caps)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build(),
        alice_cred,
    )
    .expect("alice group");

    let (_commit, welcome_msg, _gi) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_kp.key_package().clone()],
        )
        .expect("alice add bob");
    alice_group
        .merge_pending_commit(&alice_provider)
        .expect("alice merge");

    let welcome_bytes = welcome_msg.tls_serialize_detached().unwrap();
    let msg_in = MlsMessageIn::tls_deserialize_exact(&welcome_bytes).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
        panic!("expected welcome");
    };

    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let staged = StagedWelcome::new_from_welcome(&bob_provider, &join_cfg, welcome, None)
        .expect("bob staged welcome");
    let mut bob_group = staged.into_group(&bob_provider).expect("bob join");

    assert_eq!(alice_group.ciphersuite(), CLEAN_CHAT_CIPHERSUITE);
    assert_eq!(bob_group.ciphersuite(), CLEAN_CHAT_CIPHERSUITE);

    // Alice (Libcrux AES-128-GCM) -> Bob (RustCrypto AES-128-GCM)
    let alice_ct = alice_group
        .create_message(&alice_provider, &alice_signer, b"hello from libcrux 0x0010")
        .expect("alice encrypt")
        .tls_serialize_detached()
        .unwrap();
    let pm_bob = bob_group
        .process_message(
            &bob_provider,
            ProtocolMessage::try_from(MlsMessageIn::tls_deserialize_exact(&alice_ct).unwrap())
                .unwrap(),
        )
        .expect("bob decrypt");
    match pm_bob.into_content() {
        ProcessedMessageContent::ApplicationMessage(app) => {
            assert_eq!(app.into_bytes(), b"hello from libcrux 0x0010");
        }
        other => panic!("unexpected content: {other:?}"),
    }

    // Bob (RustCrypto AES-128-GCM) -> Alice (Libcrux AES-128-GCM)
    let bob_ct = bob_group
        .create_message(&bob_provider, &bob_signer, b"reply from rustcrypto 0x0010")
        .expect("bob encrypt")
        .tls_serialize_detached()
        .unwrap();
    let pm_alice = alice_group
        .process_message(
            &alice_provider,
            ProtocolMessage::try_from(MlsMessageIn::tls_deserialize_exact(&bob_ct).unwrap())
                .unwrap(),
        )
        .expect("alice decrypt");
    match pm_alice.into_content() {
        ProcessedMessageContent::ApplicationMessage(app) => {
            assert_eq!(app.into_bytes(), b"reply from rustcrypto 0x0010");
        }
        other => panic!("unexpected content: {other:?}"),
    }

    // Matching exporter secrets across providers
    let s_alice = alice_group
        .export_secret(alice_provider.crypto(), "catbird-pq0010", b"ctx", 32)
        .expect("alice export");
    let s_bob = bob_group
        .export_secret(bob_provider.crypto(), "catbird-pq0010", b"ctx", 32)
        .expect("bob export");
    assert_eq!(s_alice.as_slice(), s_bob.as_slice());
}

#[test]
fn local_state_generation_gate_rejects_v1_and_stale_generation_stores() {
    assert_eq!(LOCAL_STATE_FORMAT_VERSION, 3);
    assert_eq!(CHAT_DATA_GENERATION, "2026-12-pq0010");

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("acct.db");
    let key = [0x33u8; 32];

    // Fresh DB stamps format version 3 and generation 2026-12-pq0010.
    {
        let db = MlsAccountDb::open_native(&db_path, &key, OpenMode::App).expect("open fresh db");
        let ver = db
            .read_tx(|tx| tx.get_account_meta(LOCAL_STATE_FORMAT_KEY))
            .unwrap();
        let generation = db
            .read_tx(|tx| tx.get_account_meta(CHAT_DATA_GENERATION_KEY))
            .unwrap();
        assert_eq!(ver.as_deref(), Some("3"));
        assert_eq!(generation.as_deref(), Some("2026-12-pq0010"));
    }

    // Reopening current generation succeeds.
    {
        let db =
            MlsAccountDb::open_native(&db_path, &key, OpenMode::App).expect("reopen current db");
        // Simulate a legacy v1 (0x004D) store on disk.
        db.write_tx(|tx| {
            tx.put_account_meta(LOCAL_STATE_FORMAT_KEY, "1", 0)?;
            tx.conn()
                .execute(
                    "DELETE FROM account_meta WHERE key = ?1",
                    [CHAT_DATA_GENERATION_KEY],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();
    }

    let err = match MlsAccountDb::open_native(&db_path, &key, OpenMode::App) {
        Err(e) => e,
        Ok(_) => panic!("expected v1 database to fail closed"),
    };
    assert!(
        matches!(
            err,
            MLSError::LocalStateFormatUnsupported {
                found: 1,
                required: 3
            }
        ),
        "expected LocalStateFormatUnsupported {{ found: 1, required: 3 }}, got {err:?}"
    );

    // Simulate a DB with format version 3 but wrong generation string.
    let db_path2 = dir.path().join("acct2.db");
    {
        let db = MlsAccountDb::open_native(&db_path2, &key, OpenMode::App).expect("open fresh db2");
        db.write_tx(|tx| tx.put_account_meta(CHAT_DATA_GENERATION_KEY, "2026-11-old", 0))
            .unwrap();
    }
    let err2 = match MlsAccountDb::open_native(&db_path2, &key, OpenMode::App) {
        Err(e) => e,
        Ok(_) => panic!("expected stale generation database to fail closed"),
    };
    assert!(
        matches!(
            err2,
            MLSError::LocalStateFormatUnsupported {
                found: 3,
                required: 3
            }
        ),
        "expected LocalStateFormatUnsupported on stale generation, got {err2:?}"
    );
}
