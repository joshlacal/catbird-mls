//! Standalone Wave 2 client integration & UniFFI boundary tests covering:
//! - OAuth scope eligibility gate (`REQUIRED_LABYRINTH_OAUTH_SCOPES` & explicit grant verification);
//! - Live 2-device hybrid PQ CPace + ML-KEM-768 OTC pairing over `OwnerMailbox` `otcSession`,
//!   3-attempt lockout, 5-minute TTL expiry, and zero plaintext digits in SQLCipher;
//! - WebAuthn passkey PRF registration and second-device restore round-trip;
//! - Monotonic `MAX` CRDT `readState` and the approved Circle member list across devices;
//! - 72-hour peer full-chain reset (`propose_peer_repin` / `repin_peer`) hold enforcement;
//! - Native UniFFI Opus voice encode/seal/decrypt/decode PCM round-trip and malformed input rejection.

#![cfg(not(target_arch = "wasm32"))]

#[path = "support/circles_live_platform.rs"]
mod circles_live_platform;

use std::sync::Arc;

use catbird_mls::blob_crypto::decrypt_blob;
use catbird_mls::client::{
    account_db_path, SpacesEligibilityInput, SpacesUnavailableReason,
    REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::ffi::circle_roster_ffi::{CircleConfirmationReason, CircleRosterConfirmRequest};
use catbird_mls::ffi::circles_ffi::{CircleFfiError, CircleKeyWrapRequest, CircleKeyWrapResult};
use catbird_mls::ffi::uniffi_exports::{
    ffi_decode_opus_to_pcm, ffi_evaluate_spaces_eligibility, ffi_prepare_voice_message,
};
use catbird_mls::sim_hooks::{FixedStepClock, SimClientHooks};
use catbird_mls::storage::{MlsAccountDb, OpenMode};
use catbird_mls::MLSError;
use circles_live_platform::LiveWorld;

const ALICE: &str = "did:plc:waveaaliceaaaaaaaaaaaaaa";
const BOB: &str = "did:plc:waveabobbbbbbbbbbbbbbbbb";
const CAROL: &str = "did:plc:waveacarolcccccccccccccc";
const CIRCLE_SPACE: &str =
    "at:space/did:plc:waveaaliceaaaaaaaaaaaaaa/app.bsky.circle/01982b6e-a100-7000-8000-000000000001";
const CIRCLE_ID: &str = "01982b6e-a100-7000-8000-000000000001";

fn all_scopes() -> Vec<String> {
    REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// The owner confirms `members`, then creates and records the next version.
fn confirm_and_wrap(
    owner: &catbird_mls::client::CatbirdMlsClient,
    circle_id: &str,
    space_uri: &str,
    members: Vec<String>,
    highest: u64,
    key: Vec<u8>,
) -> CircleKeyWrapResult {
    owner
        .confirm_circle_roster(CircleRosterConfirmRequest {
            circle_id: circle_id.to_owned(),
            space_uri: space_uri.to_owned(),
            approved_dids: members.clone(),
            rejected_dids: vec![],
            server_member_dids: members.clone(),
            new_members_see_history: false,
            server_highest_key_version: highest,
        })
        .expect("confirm");
    let wrapped = owner
        .ffi_circle_key_wrap(
            CircleKeyWrapRequest {
                circle_id: circle_id.to_owned(),
                key_version: None,
                space_uri: space_uri.to_owned(),
                reason: "created".to_owned(),
                server_member_dids: members,
                server_highest_key_version: highest,
                created_at: "2026-11-14T00:00:00.000Z".to_owned(),
            },
            key,
        )
        .expect("wrap");
    owner
        .record_circle_key_version(circle_id.to_owned(), wrapped.record_json.clone())
        .expect("record");
    wrapped
}

fn hooks_with_clock(clock: Arc<FixedStepClock>) -> SimClientHooks {
    let mut hooks = SimClientHooks::system_default();
    hooks.clock = clock;
    hooks
}

fn pick_distinct_six_digit_code(actual: &str) -> String {
    if actual == "000000" {
        "999999".to_owned()
    } else {
        "000000".to_owned()
    }
}

#[test]
fn spaces_eligibility_requires_full_wave2_oauth_scopes_and_rejects_partial_grants() {
    let canonical = ffi_evaluate_spaces_eligibility(SpacesEligibilityInput {
        account_did: ALICE.to_owned(),
        pds_endpoint: "https://pds.circles.test".to_owned(),
        pds_supports_spaces: true,
        granted_oauth_scopes: all_scopes(),
    });
    assert!(canonical.eligible, "{canonical:?}");
    assert_eq!(canonical.reason, SpacesUnavailableReason::Available);
    assert!(canonical.bluesky_dms_available);

    // Reordered query parameters and multi-action repo grants from the BFF gateway must pass.
    let reordered_gateway_grants = vec![
        "atproto".to_owned(),
        "blob:*/*".to_owned(),
        "repo:blue.catbird.partridge.mailboxKeys?action=delete&action=update&action=create"
            .to_owned(),
        "repo:blue.catbird.chat.device?action=create&action=delete".to_owned(),
        "repo:blue.catbird.chat.deviceRevocation?action=create".to_owned(),
        "space:blue.catbird.partridge.mailbox?manage=delete&manage=create&collection=blue.catbird.partridge.virtualDevice&collection=blue.catbird.partridge.readState&collection=blue.catbird.partridge.ownerBatch&collection=blue.catbird.partridge.otcSession&collection=blue.catbird.partridge.epochMember&collection=blue.catbird.partridge.epoch&collection=blue.catbird.partridge.device&collection=blue.catbird.partridge.circleOwnerState&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.inviteLinkSecret&action=update&action=read&action=delete&action=create".to_owned(),
        "space:blue.catbird.partridge.conversation?collection=blue.catbird.partridge.mek&collection=blue.catbird.partridge.batch&collection=blue.catbird.partridge.authorRedaction&collection=blue.catbird.partridge.attachmentManifest&authority=*&action=update&action=read&action=delete&action=create".to_owned(),
    ];
    let gateway_ok = ffi_evaluate_spaces_eligibility(SpacesEligibilityInput {
        account_did: ALICE.to_owned(),
        pds_endpoint: "https://pds.circles.test".to_owned(),
        pds_supports_spaces: true,
        granted_oauth_scopes: reordered_gateway_grants,
    });
    assert!(gateway_ok.eligible, "{gateway_ok:?}");

    // Missing `repo:blue.catbird.partridge.mailboxKeys` fails closed while preserving standard DMs.
    let without_mailbox_keys: Vec<String> = all_scopes()
        .into_iter()
        .filter(|s| *s != "repo:blue.catbird.partridge.mailboxKeys")
        .collect();
    let missing_repo = ffi_evaluate_spaces_eligibility(SpacesEligibilityInput {
        account_did: ALICE.to_owned(),
        pds_endpoint: "https://pds.circles.test".to_owned(),
        pds_supports_spaces: true,
        granted_oauth_scopes: without_mailbox_keys,
    });
    assert!(!missing_repo.eligible);
    assert!(missing_repo.bluesky_dms_available);
    assert_eq!(
        missing_repo.reason,
        SpacesUnavailableReason::MissingOAuthScopes {
            missing_scopes: vec!["repo:blue.catbird.partridge.mailboxKeys".to_owned()],
        }
    );

    // Delete-only `chat.device` grant is rejected because device publication requires `create`.
    let delete_only_device: Vec<String> = all_scopes()
        .into_iter()
        .map(|s| {
            if s.starts_with("repo:blue.catbird.chat.device?") {
                "repo:blue.catbird.chat.device?action=delete".to_owned()
            } else {
                s
            }
        })
        .collect();
    let missing_device_create = ffi_evaluate_spaces_eligibility(SpacesEligibilityInput {
        account_did: ALICE.to_owned(),
        pds_endpoint: "https://pds.circles.test".to_owned(),
        pds_supports_spaces: true,
        granted_oauth_scopes: delete_only_device,
    });
    assert!(!missing_device_create.eligible);
    assert_eq!(
        missing_device_create.reason,
        SpacesUnavailableReason::MissingOAuthScopes {
            missing_scopes: vec!["repo:blue.catbird.chat.device?action=create".to_owned()],
        }
    );

    // Mailbox scope missing `readState`, `circleOwnerState`, or `otcSession` fails closed.
    let missing_mailbox_collections: Vec<String> = all_scopes()
        .into_iter()
        .map(|s| {
            if s.starts_with("space:blue.catbird.partridge.mailbox?") {
                s.replace("&collection=blue.catbird.partridge.readState", "")
                    .replace("&collection=blue.catbird.partridge.circleOwnerState", "")
            } else {
                s
            }
        })
        .collect();
    let denied_collections = ffi_evaluate_spaces_eligibility(SpacesEligibilityInput {
        account_did: ALICE.to_owned(),
        pds_endpoint: "https://pds.circles.test".to_owned(),
        pds_supports_spaces: true,
        granted_oauth_scopes: missing_mailbox_collections,
    });
    assert!(!denied_collections.eligible);
    assert!(matches!(
        denied_collections.reason,
        SpacesUnavailableReason::MissingOAuthScopes { ref missing_scopes }
            if missing_scopes.len() == 1
                && missing_scopes[0].starts_with("space:blue.catbird.partridge.mailbox?")
    ));
}

#[test]
fn otc_pairing_live_two_device_handshake_attempt_cap_ttl_and_zero_sqlcipher_plaintext_digits() {
    let base_ms = chrono::Utc::now().timestamp_millis();
    let clock = Arc::new(FixedStepClock::new(base_ms, 0));
    let clock_for_world = clock.clone();
    let world = LiveWorld::with_clock(Arc::new(move || clock_for_world.peek_ms()));

    let d1_dir = tempfile::tempdir().unwrap();
    let alice_d1 = world.client_with_hooks(ALICE, d1_dir.path(), hooks_with_clock(clock.clone()));
    alice_d1.enroll_device(&all_scopes()).unwrap();
    alice_d1.advance_read_state("conv-otc-history", 17).unwrap();

    let offer1 = alice_d1.initiate_otc_pairing().unwrap();
    assert_eq!(offer1.six_digit_code.len(), 6);
    assert!(offer1.six_digit_code.chars().all(|c| c.is_ascii_digit()));

    // Verify SQLCipher stores salted SHA-256 metadata only and zero plaintext 6-digit codes.
    let d1_db_path = account_db_path(d1_dir.path(), ALICE).unwrap();
    let raw_db = MlsAccountDb::open_native(&d1_db_path, &[0x5a; 32], OpenMode::App).unwrap();
    raw_db
        .read_tx(|tx| {
            assert!(
                tx.get_labyrinth_state("pending_otc_digits")?.is_none(),
                "legacy plaintext pending_otc_digits row must never exist"
            );
            let offer_bytes = tx
                .get_labyrinth_state("pending_otc_offer")?
                .expect("salted pending_otc_offer row must exist");
            let parsed: serde_json::Value = serde_json::from_slice(&offer_bytes).unwrap();
            assert_eq!(parsed["salt_hex"].as_str().map(str::len), Some(32));
            assert_eq!(parsed["code_digest_hex"].as_str().map(str::len), Some(64));
            assert_eq!(parsed["attempts"].as_u64(), Some(0));

            let mut stmt = tx
                .conn()
                .prepare("SELECT state_key, value_bytes FROM labyrinth_state")
                .unwrap();
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let needle = offer1.six_digit_code.as_bytes();
            for (key, value) in rows {
                assert!(
                    !value.windows(needle.len()).any(|w| w == needle),
                    "state_key {key} leaked plaintext 6-digit OTC bytes"
                );
            }
            Ok(())
        })
        .unwrap();

    // Negative 1: 3 wrong guesses lock out and evict the offer, so a 4th attempt with the right code fails.
    let d2_dir = tempfile::tempdir().unwrap();
    let alice_d2 = world.client_with_hooks(ALICE, d2_dir.path(), hooks_with_clock(clock.clone()));
    let wrong_code = pick_distinct_six_digit_code(&offer1.six_digit_code);
    let dummy_init = alice_d2.ffi_start_otc_pairing(wrong_code.clone()).unwrap();
    for attempt in 1..=3 {
        let err = alice_d1
            .ffi_respond_otc_pairing(dummy_init.session_id_hex.clone(), Some(wrong_code.clone()))
            .expect_err("wrong OTC code must fail");
        assert!(
            matches!(
                err,
                catbird_mls::MlsFfiError::InsufficientPermissions { .. }
            ),
            "attempt {attempt} expected InsufficientPermissions, got {err:?}"
        );
    }
    let fourth_err = alice_d1
        .ffi_respond_otc_pairing(
            dummy_init.session_id_hex.clone(),
            Some(offer1.six_digit_code.clone()),
        )
        .expect_err("4th attempt after 3 wrong guesses must fail closed");
    assert!(
        matches!(
            fourth_err,
            catbird_mls::MlsFfiError::InsufficientPermissions { .. }
        ),
        "expected lockout InsufficientPermissions error, got {fourth_err:?}"
    );
    raw_db
        .read_tx(|tx| {
            assert!(
                tx.get_labyrinth_state("pending_otc_offer")?.is_none(),
                "exhausted offer must be evicted from SQLCipher"
            );
            Ok(())
        })
        .unwrap();

    // Negative 2: advancing past the 5-minute TTL expires a fresh offer and evicts it.
    let offer2 = alice_d1.initiate_otc_pairing().unwrap();
    clock.advance_ms(5 * 60 * 1000 + 1_000);
    let expired_err = alice_d1
        .ffi_respond_otc_pairing(
            dummy_init.session_id_hex.clone(),
            Some(offer2.six_digit_code.clone()),
        )
        .expect_err("expired OTC offer must fail closed");
    assert!(
        matches!(expired_err, catbird_mls::MlsFfiError::Internal { message: ref msg } if msg.contains("expired")),
        "expected expired error, got {expired_err:?}"
    );

    // Positive: live 2-device CPace + ML-KEM-768 handshake over OwnerMailbox `otcSession`.
    let offer3 = alice_d1.initiate_otc_pairing().unwrap();
    let d3_dir = tempfile::tempdir().unwrap();
    let alice_d3 = world.client_with_hooks(ALICE, d3_dir.path(), hooks_with_clock(clock.clone()));
    let initiated = alice_d3
        .ffi_start_otc_pairing(offer3.six_digit_code.clone())
        .expect("new device publishes otcSession initiator frame");
    assert_eq!(initiated.initiator_mlkem768_ek_len, 1184);

    alice_d1
        .ffi_respond_otc_pairing(initiated.session_id_hex.clone(), None)
        .expect("enrolled device responds to otcSession");

    let wrong_for_offer3 = pick_distinct_six_digit_code(&offer3.six_digit_code);
    let mismatch_err = alice_d3
        .complete_otc_pairing(&wrong_for_offer3)
        .expect_err("completing with mismatched code must fail without dropping session");
    assert!(matches!(
        mismatch_err,
        MLSError::InsufficientPermissions { .. }
    ));

    let completion = alice_d3
        .complete_otc_pairing(&offer3.six_digit_code)
        .expect("live 2-device OTC completion succeeds and rotates mailbox epoch");
    assert_eq!(completion.initiator_mlkem768_ek_len, 1184);
    assert_eq!(completion.responder_mlkem768_ct_len, 1088);
    assert!(completion.new_epoch_seq >= 1);

    // Paired device decrypts pre-pairing epoch-0 OwnerMailbox state (`readState`).
    let synced_read = alice_d3
        .ffi_get_read_state("conv-otc-history".to_owned())
        .expect("read_state query on paired device")
        .expect("epoch-0 readState accessible on newly paired device");
    assert_eq!(synced_read.read_through_seq, 17);
}

#[test]
fn passkey_prf_registration_and_second_device_restore_roundtrip() {
    let world = LiveWorld::default();
    let d1_dir = tempfile::tempdir().unwrap();
    let alice_d1 = world.client(ALICE, d1_dir.path());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    alice_d1.advance_read_state("conv-passkey", 42).unwrap();

    // Input validation rejects empty credential_id or non-32-byte PRF output.
    assert!(matches!(
        alice_d1.register_passkey_prf(Vec::new(), vec![0x11; 32]),
        Err(MLSError::InvalidInput { .. })
    ));
    assert!(matches!(
        alice_d1.register_passkey_prf(b"cred-1".to_vec(), vec![0x11; 31]),
        Err(MLSError::InvalidInput { .. })
    ));

    let cred_id = b"webauthn-cred-wave2-primary".to_vec();
    let prf_secret = vec![0x37_u8; 32];
    assert_eq!(world.ds_head_seqs(ALICE), vec![0]);
    assert!(world.mailbox_keys(ALICE, "000000000001").is_none());

    let registered = alice_d1
        .register_passkey_prf(cred_id.clone(), prf_secret.clone())
        .expect("register passkey PRF virtual device");
    assert!(registered.backup_enabled);
    assert!(registered.has_passkey_prf);
    assert_eq!(
        registered.epoch_seq, 1,
        "passkey registration must rotate OwnerMailbox epoch 0 -> 1 so members_hash anchors virtualDevice"
    );
    assert_eq!(world.ds_head_seqs(ALICE), vec![0, 1]);
    assert!(
        world.mailbox_keys(ALICE, "000000000001").is_some(),
        "rotated epoch 1 mailboxKeys must be published to PDS"
    );
    let mailbox_space = format!("at:space/{ALICE}/blue.catbird.partridge.mailbox/self");
    let epoch1_members: Vec<String> = world
        .archive_auth
        .space_record_rkeys(
            &mailbox_space,
            ALICE,
            labyrinth::records::nsid::EPOCH_MEMBER,
        )
        .into_iter()
        .filter(|rkey| rkey.starts_with("000000000001-"))
        .collect();
    assert_eq!(
        epoch1_members.len(),
        2,
        "epoch 1 must carry both the physical device and passkey virtualDevice: {epoch1_members:?}"
    );

    let d2_dir = tempfile::tempdir().unwrap();
    let alice_d2 = world.client(ALICE, d2_dir.path());
    assert!(matches!(
        alice_d2.ffi_restore_with_passkey_prf(Vec::new(), prf_secret.clone()),
        Err(catbird_mls::MlsFfiError::InvalidInput { .. })
    ));
    assert!(matches!(
        alice_d2.ffi_restore_with_passkey_prf(cred_id.clone(), vec![0x37_u8; 16]),
        Err(catbird_mls::MlsFfiError::InvalidInput { .. })
    ));

    // Wrong 32-byte PRF output must fail closed on unwrap.
    let wrong_prf_err = alice_d2
        .ffi_restore_with_passkey_prf(cred_id.clone(), vec![0x99_u8; 32])
        .expect_err("wrong passkey PRF secret must fail");
    assert!(!matches!(
        wrong_prf_err,
        catbird_mls::MlsFfiError::ContextClosed
    ));

    // Correct 32-byte PRF output restores the account mailbox and historical epoch roots.
    let restored = alice_d2
        .ffi_restore_with_passkey_prf(cred_id, prf_secret)
        .expect("restore second device via passkey PRF");
    assert!(restored.backup_enabled);
    assert!(restored.has_passkey_prf);
    assert_eq!(restored.epoch_seq, 2);

    let read_state = alice_d2
        .ffi_get_read_state("conv-passkey".to_owned())
        .unwrap()
        .expect("restored device reads epoch-0 readState");
    assert_eq!(read_state.read_through_seq, 42);
}

#[test]
fn read_state_monotonic_max_crdt_and_circle_roster_sync() {
    let world = LiveWorld::default();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();
    let alice_d1 = world.client(ALICE, d1_dir.path());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    let cred_id = b"cred-sync-crdt".to_vec();
    let prf = vec![0x51_u8; 32];
    alice_d1
        .register_passkey_prf(cred_id.clone(), prf.clone())
        .unwrap();

    let alice_d2 = world.client(ALICE, d2_dir.path());
    alice_d2.ffi_restore_with_passkey_prf(cred_id, prf).unwrap();

    // `readState` monotonic MAX CRDT: 10 -> 4 stays 10; 10 -> 25 advances to 25.
    let r1 = alice_d1
        .ffi_advance_read_state("conv-crdt-1".to_owned(), 10)
        .unwrap();
    assert_eq!(r1.read_through_seq, 10);

    let r2 = alice_d2
        .ffi_advance_read_state("conv-crdt-1".to_owned(), 4)
        .unwrap();
    assert_eq!(
        r2.read_through_seq, 10,
        "lower candidate seq must not regress"
    );

    let r3 = alice_d2
        .ffi_advance_read_state("conv-crdt-1".to_owned(), 25)
        .unwrap();
    assert_eq!(r3.read_through_seq, 25);

    let fetched = alice_d1
        .ffi_get_read_state("conv-crdt-1".to_owned())
        .unwrap()
        .expect("d1 observes d2 readState advance");
    assert_eq!(fetched.read_through_seq, 25);

    alice_d1
        .ffi_advance_read_state("conv-crdt-2".to_owned(), 7)
        .unwrap();
    let all_reads = alice_d2.ffi_list_read_states().unwrap();
    assert_eq!(all_reads.len(), 2);

    // The approved member list is shared by the account's devices.
    let confirm = |highest| CircleRosterConfirmRequest {
        circle_id: CIRCLE_ID.to_owned(),
        space_uri: CIRCLE_SPACE.to_owned(),
        approved_dids: vec![BOB.to_owned()],
        rejected_dids: vec![],
        server_member_dids: vec![BOB.to_owned()],
        new_members_see_history: false,
        server_highest_key_version: highest,
    };
    alice_d1.confirm_circle_roster(confirm(0)).unwrap();

    // `d2` was restored with a recovery method, so it asks the owner once.
    let offered = alice_d2
        .circle_roster(CIRCLE_ID.to_owned(), vec![BOB.to_owned()], 0)
        .unwrap();
    assert_eq!(
        offered.needs_confirmation,
        Some(CircleConfirmationReason::Restored)
    );
    assert_eq!(offered.members[0].did, BOB);
    assert!(alice_d2
        .approve_circle_member(CIRCLE_ID.to_owned(), CAROL.to_owned(), false)
        .is_err());
    alice_d2.confirm_circle_roster(confirm(0)).unwrap();
    alice_d2
        .approve_circle_member(CIRCLE_ID.to_owned(), CAROL.to_owned(), false)
        .unwrap();

    // `d1` builds on the change made by `d2`; neither change is lost.
    alice_d1
        .remove_circle_member(CIRCLE_ID.to_owned(), BOB.to_owned())
        .unwrap();
    for device in [&alice_d1, &alice_d2] {
        let roster = device
            .circle_roster(CIRCLE_ID.to_owned(), vec![BOB.to_owned()], 0)
            .unwrap();
        assert_eq!(roster.needs_confirmation, None);
        let approved: Vec<_> = roster
            .members
            .iter()
            .map(|m| (m.did.as_str(), m.approved))
            .collect();
        assert_eq!(approved, [(BOB, false), (CAROL, true)]);
        assert!(roster.needs_new_key_version);
        assert!(roster.unapproved[0].previously_removed);
        // Carol's addition has not reached the server yet, so she is not missing.
        assert!(roster.missing.is_empty());
    }

    // Once it has, a server list without her is worth telling the owner about.
    let added = alice_d2
        .circle_roster(CIRCLE_ID.to_owned(), vec![BOB.to_owned()], 0)
        .unwrap()
        .members
        .into_iter()
        .find(|m| m.did == CAROL)
        .unwrap();
    alice_d2
        .settle_circle_member(CIRCLE_ID.to_owned(), CAROL.to_owned(), added.seq)
        .unwrap();
    for device in [&alice_d1, &alice_d2] {
        let roster = device
            .circle_roster(CIRCLE_ID.to_owned(), vec![BOB.to_owned()], 0)
            .unwrap();
        assert_eq!(roster.missing, [CAROL]);
    }
    assert_eq!(alice_d1.circle_ids_with_roster().unwrap(), [CIRCLE_ID]);
}

#[test]
fn a_restored_device_wraps_nothing_until_the_owner_confirms_again() {
    let world = LiveWorld::default();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();
    let alice_d1 = world.client(ALICE, d1_dir.path());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    let credential = b"cred-roster-restore".to_vec();
    let prf = vec![0x52_u8; 32];
    alice_d1
        .register_passkey_prf(credential.clone(), prf.clone())
        .unwrap();
    let key = alice_d1.ffi_circle_key_generate();
    confirm_and_wrap(&alice_d1, CIRCLE_ID, CIRCLE_SPACE, vec![], 0, key);
    drop(alice_d1);

    let alice_d2 = world.client(ALICE, d2_dir.path());
    alice_d2
        .ffi_restore_with_passkey_prf(credential, prf)
        .unwrap();
    let read = |client: &catbird_mls::client::CatbirdMlsClient| {
        client
            .circle_roster(CIRCLE_ID.to_owned(), vec![], 1)
            .unwrap()
    };
    assert_eq!(
        read(&alice_d2).needs_confirmation,
        Some(CircleConfirmationReason::Restored)
    );
    let request = || CircleKeyWrapRequest {
        circle_id: CIRCLE_ID.to_owned(),
        key_version: None,
        space_uri: CIRCLE_SPACE.to_owned(),
        reason: "rotate".to_owned(),
        server_member_dids: vec![],
        server_highest_key_version: 1,
        created_at: "2026-12-24T10:00:00.000Z".to_owned(),
    };
    let refused = alice_d2.circle_key_wrap(request(), alice_d2.ffi_circle_key_generate());
    assert!(matches!(
        refused,
        Err(CircleFfiError::NeedsConfirmation {
            confirmation: CircleConfirmationReason::Restored
        })
    ));

    alice_d2
        .confirm_circle_roster(CircleRosterConfirmRequest {
            circle_id: CIRCLE_ID.to_owned(),
            space_uri: CIRCLE_SPACE.to_owned(),
            approved_dids: vec![],
            rejected_dids: vec![],
            server_member_dids: vec![],
            new_members_see_history: false,
            server_highest_key_version: 1,
        })
        .unwrap();
    assert_eq!(read(&alice_d2).needs_confirmation, None);
    let wrapped = alice_d2
        .circle_key_wrap(request(), alice_d2.ffi_circle_key_generate())
        .unwrap();
    assert_eq!(wrapped.key_version, 2);
    assert!(wrapped.creates_version);
}

#[test]
fn peer_repin_enforces_72h_hold_and_rejects_unproposed_or_early_confirmation() {
    let base_ms = chrono::Utc::now().timestamp_millis();
    let clock = Arc::new(FixedStepClock::new(base_ms, 0));
    let clock_for_world = clock.clone();
    let world = LiveWorld::with_clock(Arc::new(move || clock_for_world.peek_ms()));

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_old_dir = tempfile::tempdir().unwrap();
    let alice = world.client_with_hooks(ALICE, alice_dir.path(), hooks_with_clock(clock.clone()));
    let bob_old = world.client_with_hooks(BOB, bob_old_dir.path(), hooks_with_clock(clock.clone()));
    alice.enroll_device(&all_scopes()).unwrap();
    bob_old.enroll_device(&all_scopes()).unwrap();
    alice.advance_read_state("init", 1).unwrap();
    bob_old.advance_read_state("init", 1).unwrap();

    // Negative attachment validation checks at client boundary.
    assert!(matches!(
        alice.ffi_upload_conversation_attachment(
            String::new(),
            b"hello".to_vec(),
            "text/plain".into()
        ),
        Err(catbird_mls::MlsFfiError::InvalidInput { .. })
    ));
    assert!(matches!(
        alice.ffi_upload_conversation_attachment("conv-1".into(), Vec::new(), "text/plain".into()),
        Err(catbird_mls::MlsFfiError::InvalidInput { .. })
    ));

    // Alice wraps a Circle key to Bob, pinning Bob's initial epoch-0 chain head.
    let ck1 = alice.ffi_circle_key_generate();
    let initial_wrap = confirm_and_wrap(
        &alice,
        CIRCLE_ID,
        CIRCLE_SPACE,
        vec![BOB.to_owned()],
        0,
        ck1,
    );
    assert!(
        initial_wrap.excluded_dids.is_empty(),
        "Bob must be wrapped cleanly before chain reset: {initial_wrap:?}"
    );

    // Simulate Bob deleting their old account state and starting an unchained fresh epoch-0 mailbox.
    bob_old
        .ffi_delete_account_data()
        .expect("bob_old purges OwnerMailbox, mailboxKeys, and mls-ds epoch chain");
    assert!(bob_old.is_handle_closed());
    world.reset_peer_chain(BOB);
    let bob_new_dir = tempfile::tempdir().unwrap();
    let bob_new = world.client_with_hooks(BOB, bob_new_dir.path(), hooks_with_clock(clock.clone()));
    bob_new.enroll_device(&all_scopes()).unwrap();
    bob_new.advance_read_state("init", 1).unwrap();
    let ck_bob_init = bob_new.ffi_circle_key_generate();
    confirm_and_wrap(&bob_new, "01982b6e-a200-7000-8000-000000000002", "at:space/did:plc:waveabobbbbbbbbbbbbbbbbb/app.bsky.circle/01982b6e-a200-7000-8000-000000000002", Vec::new(), 0, ck_bob_init);

    // Alice's next wrap to Bob refuses to wrap to Bob's unchained epoch-0 reset (`excluded_dids`).
    let ck2 = alice.ffi_circle_key_generate();
    let excluded_wrap = confirm_and_wrap(
        &alice,
        CIRCLE_ID,
        CIRCLE_SPACE,
        vec![BOB.to_owned()],
        1,
        ck2.clone(),
    );
    assert_eq!(
        excluded_wrap.excluded_dids,
        vec![BOB.to_owned()],
        "unchained peer reset must be excluded with zero wraps: {excluded_wrap:?}"
    );
    assert!(
        bob_new
            .ffi_circle_key_open(
                excluded_wrap.record_json,
                CIRCLE_SPACE.to_owned(),
                ALICE.to_owned(),
            )
            .expect("open excluded record")
            .is_none(),
        "bob_new must receive zero wrapped keys before repin"
    );

    // Calling `repin_peer` without `propose_peer_repin` is rejected.
    let unproposed_err = alice
        .ffi_repin_peer(BOB.to_owned(), vec![0xAB; 32])
        .expect_err("unproposed head must fail");
    assert!(
        matches!(unproposed_err, catbird_mls::MlsFfiError::Internal { message: ref msg } if msg.contains("PeerRepinProposalRequired")),
        "got {unproposed_err:?}"
    );

    let proposal = alice
        .ffi_propose_peer_repin(BOB.to_owned())
        .expect("propose_peer_repin inspects new head and starts 72h hold");
    assert_eq!(proposal.previous_seq, Some(0));
    assert_eq!(proposal.offered_seq, 0);
    assert_eq!(proposal.hold_remaining_ms, 72 * 60 * 60 * 1000);
    assert!(!proposal.safety_number.is_empty());
    let offered_head = hex::decode(&proposal.offered_head_hex).unwrap();

    // Confirming at +71h (still inside 72h hold window) fails closed.
    clock.advance_ms(71 * 60 * 60 * 1000);
    let hold_err = alice
        .ffi_repin_peer(BOB.to_owned(), offered_head.clone())
        .expect_err("repin before 72h hold expires must fail");
    assert!(
        matches!(hold_err, catbird_mls::MlsFfiError::Internal { message: ref msg } if msg.contains("PeerRepinHoldActive")),
        "got {hold_err:?}"
    );

    // Advancing past 72h unlocks `repin_peer`, and `bob_new` decrypts the newly wrapped Circle key.
    clock.advance_ms(60 * 60 * 1000 + 1_000);
    alice
        .ffi_repin_peer(BOB.to_owned(), offered_head)
        .expect("repin succeeds once 72h hold has elapsed");

    let wrapped = confirm_and_wrap(
        &alice,
        CIRCLE_ID,
        CIRCLE_SPACE,
        vec![BOB.to_owned()],
        1,
        ck2.clone(),
    );
    assert!(wrapped.excluded_dids.is_empty(), "{wrapped:?}");
    let opened = bob_new
        .ffi_circle_key_open(
            wrapped.record_json,
            CIRCLE_SPACE.to_owned(),
            ALICE.to_owned(),
        )
        .expect("bob_new opens repinned wrap")
        .expect("recipient entry present");
    assert_eq!(opened.circle_key, ck2);
}

#[test]
fn ffi_voice_opus_prepare_and_decode_pcm_roundtrip_and_invalid_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let empty_path = dir.path().join("empty.pcm");
    std::fs::write(&empty_path, []).unwrap();
    assert!(matches!(
        ffi_prepare_voice_message(empty_path.display().to_string(), 48_000),
        Err(catbird_mls::MlsFfiError::InvalidInput { .. })
    ));

    // Synthesize 500ms of a 440 Hz sine wave at 48 kHz 16-bit LE mono (`24_000` samples).
    let sample_rate = 48_000_u32;
    let total_samples = 24_000_usize;
    let mut pcm_bytes = Vec::with_capacity(total_samples * 2);
    for i in 0..total_samples {
        let t = i as f32 / sample_rate as f32;
        let sample = ((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 12_000.0) as i16;
        pcm_bytes.extend_from_slice(&sample.to_le_bytes());
    }
    let pcm_path = dir.path().join("tone440.pcm");
    std::fs::write(&pcm_path, &pcm_bytes).unwrap();

    // Unsupported sample rate `0` fails closed.
    assert!(matches!(
        ffi_prepare_voice_message(pcm_path.display().to_string(), 0),
        Err(catbird_mls::MlsFfiError::InvalidInput { .. })
    ));

    let prepared = ffi_prepare_voice_message(pcm_path.display().to_string(), sample_rate)
        .expect("ffi_prepare_voice_message encodes Opus-in-OGG and encrypts AES-256-GCM blob");
    assert!(
        (450..=550).contains(&prepared.duration_ms),
        "duration_ms={}",
        prepared.duration_ms
    );
    assert_eq!(prepared.waveform.len(), 64);
    assert!(prepared.waveform.iter().any(|&bar| bar > 0.01));
    assert_eq!(prepared.key.len(), 32);
    assert_eq!(prepared.iv.len(), 12);
    assert_eq!(prepared.size, prepared.opus_data.len() as u64);
    assert_eq!(prepared.encrypted_blob.len(), prepared.opus_data.len() + 16);
    assert!(prepared.opus_data.starts_with(b"OggS"));

    let decrypted_ogg = decrypt_blob(
        &prepared.encrypted_blob,
        &prepared.key,
        &prepared.iv,
        &prepared.sha256,
    )
    .expect("AES-256-GCM voice blob decrypts cleanly");
    assert_eq!(decrypted_ogg, prepared.opus_data);

    let decoded_pcm = ffi_decode_opus_to_pcm(decrypted_ogg)
        .expect("ffi_decode_opus_to_pcm decodes Opus-in-OGG back to 48 kHz 16-bit LE PCM");
    assert_eq!(decoded_pcm.len() % 2, 0);
    let decoded_samples = decoded_pcm.len() / 2;
    assert!(
        (20_000..=28_800).contains(&decoded_samples),
        "unexpected decoded sample count: {decoded_samples}"
    );
    let max_abs = decoded_pcm
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| i16::from_le_bytes([b[0], b[1]]).unsigned_abs())
        .max()
        .unwrap_or(0);
    assert!(
        max_abs > 1_000,
        "decoded waveform lost audible signal: max_abs={max_abs}"
    );

    // Corrupt OGG/Opus bytes fail closed.
    assert!(matches!(
        ffi_decode_opus_to_pcm(b"not-a-valid-ogg-opus-stream".to_vec()),
        Err(catbird_mls::MlsFfiError::InvalidInput { .. })
    ));
}

#[test]
fn concurrent_circle_roster_changes_from_two_devices_both_survive() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let world = LiveWorld::default();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();
    let alice_d1 = world.client(ALICE, d1_dir.path());
    alice_d1.enroll_device(&all_scopes()).unwrap();
    let cred_id = b"cred-cas-create-race".to_vec();
    let prf = vec![0x63_u8; 32];
    alice_d1
        .register_passkey_prf(cred_id.clone(), prf.clone())
        .unwrap();
    let alice_d2 = world.client(ALICE, d2_dir.path());
    alice_d2.ffi_restore_with_passkey_prf(cred_id, prf).unwrap();

    // Version 1 is `d1`'s answer, version 2 the one the restored `d2` asks for.
    let confirm = || CircleRosterConfirmRequest {
        circle_id: CIRCLE_ID.to_owned(),
        space_uri: CIRCLE_SPACE.to_owned(),
        approved_dids: vec![BOB.to_owned()],
        rejected_dids: vec![],
        server_member_dids: vec![BOB.to_owned()],
        new_members_see_history: false,
        server_highest_key_version: 0,
    };
    alice_d1.confirm_circle_roster(confirm()).unwrap();
    alice_d2.confirm_circle_roster(confirm()).unwrap();

    // Capture `d2`'s encrypted write of version 3, then restore the Space to
    // version 2 so that the write lands right as `d1` submits its own version 3.
    let target_rkey = format!("{CIRCLE_ID}-000000000003");
    let v2_snap = world.archive_auth.snapshot_space_state();
    let _ = world.archive_auth.drain_apply_calls();
    alice_d2
        .remove_circle_member(CIRCLE_ID.to_owned(), BOB.to_owned())
        .unwrap();
    let d2_calls = world.archive_auth.drain_apply_calls();
    assert!(!d2_calls.is_empty(), "d2 must emit applyWrites");
    world.archive_auth.restore_space_state(v2_snap);

    let conflict_injected = Arc::new(AtomicBool::new(false));
    {
        let world_for_hook = world.clone();
        let target_rkey_for_hook = target_rkey.clone();
        let fired = conflict_injected.clone();
        world
            .archive_auth
            .set_before_apply_hook(Some(Arc::new(move |_account, body| {
                let is_create = body["writes"].as_array().is_some_and(|writes| {
                    writes.iter().any(|w| {
                        w["$type"].as_str() == Some("com.atproto.space.applyWrites#create")
                            && w["collection"].as_str()
                                == Some(labyrinth::records::nsid::CIRCLE_OWNER_STATE)
                            && w["rkey"].as_str() == Some(target_rkey_for_hook.as_str())
                    })
                });
                if is_create && !fired.swap(true, Ordering::SeqCst) {
                    world_for_hook.archive_auth.set_before_apply_hook(None);
                    for (acct, call_body) in &d2_calls {
                        let resp = world_for_hook
                            .archive_auth
                            .replay_apply(acct, call_body)
                            .expect("d2 replay succeeds");
                        assert_eq!(resp.status, 200);
                    }
                }
            })));
    }

    // `d2` wins version 3, so `d1` reads again and applies its change on top.
    alice_d1
        .approve_circle_member(CIRCLE_ID.to_owned(), CAROL.to_owned(), false)
        .expect("d1 retries after RecordAlreadyExists");
    assert!(
        conflict_injected.load(Ordering::SeqCst),
        "the conflicting write must land"
    );

    for device in [&alice_d1, &alice_d2] {
        let roster = device
            .circle_roster(CIRCLE_ID.to_owned(), vec![], 0)
            .unwrap();
        assert_eq!(roster.needs_confirmation, None);
        let members: Vec<_> = roster
            .members
            .iter()
            .map(|m| (m.did.as_str(), m.approved))
            .collect();
        assert_eq!(members, [(BOB, false), (CAROL, true)]);
    }

    let mailbox_space = format!("at:space/{ALICE}/blue.catbird.partridge.mailbox/self");
    let remaining_rkeys = world.archive_auth.space_record_rkeys(
        &mailbox_space,
        ALICE,
        labyrinth::records::nsid::CIRCLE_OWNER_STATE,
    );
    assert_eq!(
        remaining_rkeys,
        vec![format!("{CIRCLE_ID}-000000000004")],
        "versioned CAS compacts superseded rows v1..=v3 after writing v4"
    );

    // Also verify true mid-flight `#create` conflict on `readState` merges monotonic `MAX(readThroughSeq)`.
    alice_d1
        .ffi_advance_read_state("conv-race-max".to_owned(), 5)
        .unwrap();
    let read_v1_snap = world.archive_auth.snapshot_space_state();
    let _ = world.archive_auth.drain_apply_calls();
    alice_d2
        .ffi_advance_read_state("conv-race-max".to_owned(), 38)
        .expect("d2 produces encrypted readState version 2 with seq=38");
    let d2_read_v2_calls = world.archive_auth.drain_apply_calls();
    assert!(
        !d2_read_v2_calls.is_empty(),
        "d2 must emit applyWrites for readState version 2"
    );
    world.archive_auth.restore_space_state(read_v1_snap);

    let read_conflict_injected = Arc::new(AtomicBool::new(false));
    {
        let world_for_hook = world.clone();
        let fired = read_conflict_injected.clone();
        world
            .archive_auth
            .set_before_apply_hook(Some(Arc::new(move |_account, body| {
                let is_read_v2_create = body["writes"].as_array().is_some_and(|writes| {
                    writes.iter().any(|w| {
                        w["$type"].as_str() == Some("com.atproto.space.applyWrites#create")
                            && w["collection"].as_str()
                                == Some(labyrinth::records::nsid::READ_STATE)
                            && w["rkey"].as_str() == Some("conv-race-max-000000000002")
                    })
                });
                if is_read_v2_create && !fired.swap(true, Ordering::SeqCst) {
                    world_for_hook.archive_auth.set_before_apply_hook(None);
                    for (acct, call_body) in &d2_read_v2_calls {
                        let resp = world_for_hook
                            .archive_auth
                            .replay_apply(acct, call_body)
                            .expect("d2 readState version 2 replay succeeds");
                        assert_eq!(resp.status, 200);
                    }
                }
            })));
    }
    let settled_read = alice_d1
        .ffi_advance_read_state("conv-race-max".to_owned(), 12)
        .expect("d1 retries readState conflict and merges MAX(12, 38)");
    assert!(read_conflict_injected.load(Ordering::SeqCst));
    assert_eq!(settled_read.read_through_seq, 38);
    assert_eq!(
        alice_d2
            .ffi_get_read_state("conv-race-max".to_owned())
            .unwrap()
            .unwrap()
            .read_through_seq,
        38
    );
}

#[tokio::test]
async fn resolving_space_thread_store_find_meks_probes_batch_author_first_o1_with_fallback() {
    use catbird_mls::labyrinth::space::ResolvingSpaceThreadStore;
    use catbird_mls::labyrinth::state::StateVault;
    use labyrinth::records::{Bytes, MekDistribution, MekSenderDef, TransportSenderDef};
    use labyrinth::store::space::{SpaceError, SpaceRef, SpaceRpc};
    use labyrinth::store::ThreadStore as _;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemVault(Mutex<BTreeMap<String, Vec<u8>>>);
    impl StateVault for MemVault {
        fn load(&self, key: &str) -> Result<Option<Vec<u8>>, MLSError> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn delete(&self, key: &str) -> Result<(), MLSError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
        fn compare_exchange(
            &self,
            key: &str,
            expected: Option<&[u8]>,
            next: &[u8],
        ) -> Result<bool, MLSError> {
            let mut g = self.0.lock().unwrap();
            if g.get(key).map(Vec::as_slice) != expected {
                return Ok(false);
            }
            g.insert(key.to_owned(), next.to_vec());
            Ok(true)
        }
    }

    #[derive(Default)]
    struct MockMekSpaceRpc {
        mek_records: Mutex<BTreeMap<(String, String), serde_json::Value>>,
        writers: Mutex<Vec<String>>,
        mek_get_repos: Mutex<Vec<String>>,
        list_writers_calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl SpaceRpc for MockMekSpaceRpc {
        fn authenticates_responses(&self) -> bool {
            true
        }

        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
            let param = |k: &str| {
                params
                    .iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or_default()
            };
            match nsid {
                "com.atproto.space.getRecord" => {
                    let repo = param("repo").to_owned();
                    let collection = param("collection");
                    let rkey = param("rkey").to_owned();
                    if collection == labyrinth::records::nsid::MEK {
                        self.mek_get_repos.lock().unwrap().push(repo.clone());
                    }
                    match self
                        .mek_records
                        .lock()
                        .unwrap()
                        .get(&(repo.clone(), rkey.clone()))
                    {
                        Some(val) => Ok(serde_json::to_vec(&serde_json::json!({
                            "uri": format!("at:space/{repo}/rec/{collection}/{rkey}"),
                            "cid": "bafyreimek0000000000000000000000000000000000000000000000",
                            "value": val,
                        }))
                        .unwrap()),
                        None => Err(SpaceError {
                            status: 404,
                            error: Some("RecordNotFound".into()),
                            message: Some("not found".into()),
                        }),
                    }
                }
                "com.atproto.space.listWriters" => {
                    self.list_writers_calls
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let repos: Vec<serde_json::Value> = self
                        .writers
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|did| {
                            serde_json::json!({
                                "$type": "com.atproto.space.defs#repoWrite",
                                "repo": did,
                                "repoRev": "2222222222222",
                                "spaceRev": "2222222222222",
                                "data": { "$bytes": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
                            })
                        })
                        .collect();
                    Ok(serde_json::to_vec(&serde_json::json!({
                        "repos": repos,
                        "complete": true,
                    }))
                    .unwrap())
                }
                other => Err(SpaceError {
                    status: 501,
                    error: Some("Unmocked".into()),
                    message: Some(other.into()),
                }),
            }
        }

        async fn procedure(&self, nsid: &str, _body: &[u8]) -> Result<Vec<u8>, SpaceError> {
            Err(SpaceError {
                status: 501,
                error: Some("Unmocked".into()),
                message: Some(nsid.into()),
            })
        }

        async fn upload_blob(&self, _: &[u8], _: &str) -> Result<String, SpaceError> {
            unreachable!()
        }

        async fn get_blob(&self, _: &str, _: &str, _: &str) -> Result<Vec<u8>, SpaceError> {
            unreachable!()
        }
    }

    let rpc = Arc::new(MockMekSpaceRpc::default());
    let mek_id: [u8; 12] = [0x42; 12];
    let mek_rkey = hex::encode(mek_id);
    let dist = MekDistribution {
        type_: labyrinth::records::nsid::MEK.to_owned(),
        thread_id: "conv-o1".to_owned(),
        mek_id: Bytes(mek_id.to_vec()),
        roster_hash: Bytes(vec![0x33; 32]),
        sender: MekSenderDef::Transport(TransportSenderDef {
            transport_pubkey: Bytes(vec![0x44; 32]),
            ephemeral_auth_pubkey: Bytes(vec![0x55; 32]),
            sig: Bytes(vec![0x66; 64]),
        }),
        recipients: Vec::new(),
        created_at: "2026-11-14T00:00:00.000Z".to_owned(),
    };
    let dist_json = serde_json::to_value(&dist).unwrap();

    // Populate 14 writers in `listWriters`, with BOB and CAROL both holding valid MEK distributions.
    let mut all_writers = vec![ALICE.to_owned(), BOB.to_owned(), CAROL.to_owned()];
    for idx in 0..11u8 {
        all_writers.push(format!("did:plc:peerwriter{idx:012}"));
    }
    *rpc.writers.lock().unwrap() = all_writers;
    rpc.mek_records
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), mek_rkey.clone()), dist_json.clone());
    rpc.mek_records
        .lock()
        .unwrap()
        .insert((CAROL.to_owned(), mek_rkey.clone()), dist_json);

    let store = ResolvingSpaceThreadStore::new(
        ALICE,
        rpc.clone(),
        None,
        Arc::new(MemVault::default()),
        Some(circles_live_platform::DS_DID.to_owned()),
    );
    store.set_thread_space(
        "conv-o1",
        SpaceRef::conversation(circles_live_platform::DS_DID, "conv-o1-0"),
    );
    assert!(store.supports_author_mek_fast_path());

    // 1. O(1) author fast path: `find_mek_from_author(BOB)` issues 1 `getRecord` and 0 `listWriters`.
    let author_hit = store
        .find_mek_from_author("conv-o1", BOB, &mek_id)
        .await
        .expect("author fast path query succeeds")
        .expect("BOB holds valid MekDistribution");
    assert_eq!(author_hit.author, BOB);
    assert_eq!(
        rpc.list_writers_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "O(1) author fast path must not call listWriters"
    );
    assert_eq!(
        *rpc.mek_get_repos.lock().unwrap(),
        vec![BOB.to_owned()],
        "O(1) author fast path must probe only batch author BOB"
    );

    // 2. When batch author BOB lacks the MEK record, `find_meks_with_hint(..., Some(BOB))` probes BOB first,
    // then falls back across remaining `listWriters` without re-querying BOB and recovers CAROL's record.
    rpc.mek_records
        .lock()
        .unwrap()
        .remove(&(BOB.to_owned(), mek_rkey));
    rpc.mek_get_repos.lock().unwrap().clear();

    let fallback_hits = store
        .find_meks_with_hint("conv-o1", &mek_id, Some(BOB))
        .await
        .expect("bounded fallback across writers succeeds");
    assert_eq!(fallback_hits.len(), 1);
    assert_eq!(fallback_hits[0].author, CAROL);
    assert_eq!(
        rpc.list_writers_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "fallback queries listWriters once"
    );
    let probed = rpc.mek_get_repos.lock().unwrap().clone();
    assert_eq!(probed.first().map(String::as_str), Some(BOB));
    assert_eq!(
        probed.iter().filter(|d| d.as_str() == BOB).count(),
        1,
        "BOB must not be re-probed during fallback sweep"
    );
}

#[derive(Default)]
struct CountingConversationsObserver {
    conversations_updated: std::sync::atomic::AtomicUsize,
}

impl CountingConversationsObserver {
    fn take(&self) -> usize {
        self.conversations_updated
            .swap(0, std::sync::atomic::Ordering::SeqCst)
    }
}

impl catbird_mls::client::PlatformChangeObserver for CountingConversationsObserver {
    fn on_change(&self, event: catbird_mls::client::PlatformChangeEvent) {
        if matches!(
            event,
            catbird_mls::client::PlatformChangeEvent::ConversationsUpdated
        ) {
            self.conversations_updated
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

fn seed_unread_conversation_on_db(db: &MlsAccountDb, conversation_id: &str, peer_seqs: &[i64]) {
    let group_id = conversation_id.as_bytes();
    let last_seq = peer_seqs.iter().copied().max().unwrap_or(0);
    let unread_count = peer_seqs.len() as i64;
    db.write_tx(|tx| {
        tx.conn()
            .execute(
                "INSERT OR REPLACE INTO conversations \
                 (conversation_id, group_id, last_seq, unread_count, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, 1000);",
                rusqlite::params![conversation_id, group_id, last_seq, unread_count],
            )
            .map_err(|e| MLSError::Internal(e.to_string()))?;
        for &seq in peer_seqs {
            let msg_id = format!("{conversation_id}-msg-{seq}");
            tx.conn()
                .execute(
                    "INSERT OR REPLACE INTO messages \
                     (message_id, conversation_id, group_id, epoch, seq, sender_did, \
                      sender_device_id, plaintext_json, created_at_ms, is_own) \
                     VALUES (?1, ?2, ?3, 0, ?4, ?5, 'peer-dev', '{\"text\":\"hi\"}', 1000, 0);",
                    rusqlite::params![msg_id, conversation_id, group_id, seq, BOB],
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
        }
        Ok(())
    })
    .expect("seed unread conversation");
}

fn seed_unread_conversation(
    storage_root: &std::path::Path,
    account_did: &str,
    conversation_id: &str,
    peer_seqs: &[i64],
) {
    let db_path = account_db_path(storage_root, account_did).unwrap();
    let db = MlsAccountDb::open_native(&db_path, &[0x5a; 32], OpenMode::App).unwrap();
    seed_unread_conversation_on_db(&db, conversation_id, peer_seqs);
}

fn read_unread_count(
    storage_root: &std::path::Path,
    account_did: &str,
    conversation_id: &str,
) -> i64 {
    let db_path = account_db_path(storage_root, account_did).unwrap();
    let db = MlsAccountDb::open_native(&db_path, &[0x5a; 32], OpenMode::App).unwrap();
    db.read_tx(|tx| {
        tx.conn()
            .query_row(
                "SELECT unread_count FROM conversations WHERE conversation_id = ?1;",
                [conversation_id],
                |row| row.get(0),
            )
            .map_err(|e| MLSError::Internal(e.to_string()))
    })
    .expect("read unread_count")
}

fn read_pending_read_state_ops(
    storage_root: &std::path::Path,
    account_did: &str,
) -> Vec<(String, u64)> {
    let db_path = account_db_path(storage_root, account_did).unwrap();
    let db = MlsAccountDb::open_native(&db_path, &[0x5a; 32], OpenMode::App).unwrap();
    db.read_tx(|tx| {
        let rows = tx.list_pending_ops_by_kind("native_read_state_advance")?;
        Ok(rows
            .into_iter()
            .map(|(k, raw)| {
                let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
                (k, v["read_through_seq"].as_u64().unwrap())
            })
            .collect())
    })
    .expect("read pending_ops")
}

fn read_stored_watermark(
    storage_root: &std::path::Path,
    account_did: &str,
    conversation_id: &str,
) -> Option<u64> {
    let db_path = account_db_path(storage_root, account_did).unwrap();
    let db = MlsAccountDb::open_native(&db_path, &[0x5a; 32], OpenMode::App).unwrap();
    let key = format!("native.read_watermark:{conversation_id}");
    db.read_tx(|tx| {
        Ok(tx.get_account_meta(&key)?.map(|raw| {
            let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
            v["read_through_seq"].as_u64().unwrap()
        }))
    })
    .expect("read watermark")
}

#[test]
fn mark_conversation_read_offline_coalescing_flush_retry_and_multi_device_reconciliation() {
    let world = LiveWorld::default();
    let d1_dir = tempfile::tempdir().unwrap();
    let d2_dir = tempfile::tempdir().unwrap();

    let d1_obs = Arc::new(CountingConversationsObserver::default());
    let d2_obs = Arc::new(CountingConversationsObserver::default());

    let alice_d1 = world.client_with_observer(ALICE, d1_dir.path(), Some(d1_obs.clone()));
    alice_d1.enroll_device(&all_scopes()).unwrap();
    let cred_id = b"cred-unified-read".to_vec();
    let prf = vec![0x61_u8; 32];
    alice_d1
        .register_passkey_prf(cred_id.clone(), prf.clone())
        .unwrap();

    let alice_d2 = world.client_with_observer(ALICE, d2_dir.path(), Some(d2_obs.clone()));
    alice_d2.ffi_restore_with_passkey_prf(cred_id, prf).unwrap();

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    seed_unread_conversation(d1_dir.path(), ALICE, cid_a, &[1, 2, 3, 4, 5]);
    seed_unread_conversation(d1_dir.path(), ALICE, cid_b, &[1, 2, 3, 4, 5]);
    seed_unread_conversation(d2_dir.path(), ALICE, cid_a, &[1, 2, 3, 4, 5]);
    seed_unread_conversation(d2_dir.path(), ALICE, cid_b, &[1, 2, 3, 4, 5]);
    d1_obs.take();
    d2_obs.take();

    // 1. Offline read marking succeeds synchronously, emits ConversationsUpdated only when
    // unread_count drops, and coalesces pending_ops via MAX(read_through_seq).
    world.set_offline(true);

    assert_eq!(alice_d1.mark_conversation_read(cid_a, 2).unwrap(), 3);
    assert_eq!(read_unread_count(d1_dir.path(), ALICE, cid_a), 3);
    assert_eq!(d1_obs.take(), 1);
    assert_eq!(
        read_pending_read_state_ops(d1_dir.path(), ALICE),
        vec![(cid_a.to_owned(), 2)]
    );

    // Older read_through_seq must not raise unread_count, emit an event, or regress pending_ops.
    assert_eq!(alice_d1.mark_conversation_read(cid_a, 1).unwrap(), 3);
    assert_eq!(d1_obs.take(), 0);
    assert_eq!(
        read_pending_read_state_ops(d1_dir.path(), ALICE),
        vec![(cid_a.to_owned(), 2)]
    );

    // Higher read_through_seq lowers unread_count to 0 and coalesces into the single pending_ops row.
    assert_eq!(alice_d1.mark_conversation_read(cid_a, 5).unwrap(), 0);
    assert_eq!(read_unread_count(d1_dir.path(), ALICE, cid_a), 0);
    assert_eq!(d1_obs.take(), 1);
    assert_eq!(
        read_pending_read_state_ops(d1_dir.path(), ALICE),
        vec![(cid_a.to_owned(), 5)]
    );

    // Repeated call with equal seq produces no event and no extra queue row.
    assert_eq!(alice_d1.mark_conversation_read(cid_a, 5).unwrap(), 0);
    assert_eq!(d1_obs.take(), 0);
    assert_eq!(
        read_pending_read_state_ops(d1_dir.path(), ALICE),
        vec![(cid_a.to_owned(), 5)]
    );

    // Queue a second conversation while offline.
    assert_eq!(alice_d1.mark_conversation_read(cid_b, 3).unwrap(), 2);
    assert_eq!(d1_obs.take(), 1);
    assert_eq!(read_pending_read_state_ops(d1_dir.path(), ALICE).len(), 2);

    // 2. Flush fails while offline and leaves pending_ops queued for retry.
    assert!(
        alice_d1.flush_labyrinth_queue_report().is_err(),
        "flush must fail while offline"
    );
    assert_eq!(
        read_pending_read_state_ops(d1_dir.path(), ALICE).len(),
        2,
        "failed flush must preserve pending read-state ops"
    );

    // 3. Reconnect and flush: publishes queued watermarks, updates account_meta, deletes pending_ops.
    world.set_offline(false);
    let writes_before_flush = world.read_state_write_count();
    let report = alice_d1.flush_labyrinth_queue_report().unwrap();
    assert_eq!(
        report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert!(
        world.read_state_write_count() >= writes_before_flush + 2,
        "flush must publish both queued read watermarks to OwnerMailbox"
    );
    assert!(
        read_pending_read_state_ops(d1_dir.path(), ALICE).is_empty(),
        "completed pending_ops rows must be deleted after flush"
    );
    assert_eq!(read_stored_watermark(d1_dir.path(), ALICE, cid_a), Some(5));
    assert_eq!(read_stored_watermark(d1_dir.path(), ALICE, cid_b), Some(3));

    // Repeated mark/advance at or below stored watermark produces zero redundant mailbox writes
    // and zero spurious ConversationsUpdated events.
    let writes_after_flush = world.read_state_write_count();
    assert_eq!(alice_d1.mark_conversation_read(cid_a, 5).unwrap(), 0);
    assert_eq!(alice_d1.mark_conversation_read(cid_a, 3).unwrap(), 0);
    assert!(read_pending_read_state_ops(d1_dir.path(), ALICE).is_empty());
    assert_eq!(
        alice_d1
            .advance_read_state(cid_a, 5)
            .unwrap()
            .read_through_seq,
        5
    );
    assert_eq!(
        alice_d1
            .advance_read_state(cid_a, 2)
            .unwrap()
            .read_through_seq,
        5
    );
    assert_eq!(world.read_state_write_count(), writes_after_flush);
    assert_eq!(d1_obs.take(), 0);

    // 4. Multi-device reconciliation on device 2 via get_read_state, list_read_states, and advance_read_state.
    assert_eq!(read_unread_count(d2_dir.path(), ALICE, cid_a), 5);
    assert_eq!(read_unread_count(d2_dir.path(), ALICE, cid_b), 5);

    // get_read_state lowers cid_a unread_count from 5 -> 0 and emits ConversationsUpdated once.
    let fetched_a = alice_d2
        .get_read_state(cid_a)
        .unwrap()
        .expect("d2 sees cid_a read state from mailbox");
    assert_eq!(fetched_a.read_through_seq, 5);
    assert_eq!(read_unread_count(d2_dir.path(), ALICE, cid_a), 0);
    assert_eq!(d2_obs.take(), 1);

    // Repeated get_read_state with same watermark emits no spurious ConversationsUpdated.
    assert_eq!(
        alice_d2
            .get_read_state(cid_a)
            .unwrap()
            .unwrap()
            .read_through_seq,
        5
    );
    assert_eq!(d2_obs.take(), 0);

    // list_read_states lowers cid_b unread_count from 5 -> 2 and emits ConversationsUpdated once.
    let listed = alice_d2.list_read_states().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(read_unread_count(d2_dir.path(), ALICE, cid_b), 2);
    assert_eq!(d2_obs.take(), 1);

    // Repeated list_read_states emits no spurious ConversationsUpdated.
    assert_eq!(alice_d2.list_read_states().unwrap().len(), 2);
    assert_eq!(d2_obs.take(), 0);

    // advance_read_state on d2 lowers cid_b unread_count from 2 -> 0 and emits ConversationsUpdated once.
    let advanced_b = alice_d2.advance_read_state(cid_b, 5).unwrap();
    assert_eq!(advanced_b.read_through_seq, 5);
    assert_eq!(read_unread_count(d2_dir.path(), ALICE, cid_b), 0);
    assert_eq!(d2_obs.take(), 1);

    // Repeated advance_read_state with equal or lower seq makes zero mailbox writes and emits no event.
    let writes_before_repeat = world.read_state_write_count();
    assert_eq!(
        alice_d2
            .advance_read_state(cid_b, 5)
            .unwrap()
            .read_through_seq,
        5
    );
    assert_eq!(
        alice_d2
            .advance_read_state(cid_b, 2)
            .unwrap()
            .read_through_seq,
        5
    );
    assert_eq!(world.read_state_write_count(), writes_before_repeat);
    assert_eq!(d2_obs.take(), 0);
}

#[test]
fn mark_conversation_read_with_backup_disabled_updates_locally_without_queuing() {
    let world = LiveWorld::default();
    let dir = tempfile::tempdir().unwrap();
    let obs = Arc::new(CountingConversationsObserver::default());
    let alice = world.client_with_observer(ALICE, dir.path(), Some(obs.clone()));
    alice.enroll_device(&all_scopes()).unwrap();

    // Disable Labyrinth backup in status_json.
    let db_path = account_db_path(dir.path(), ALICE).unwrap();
    let db = MlsAccountDb::open_native(&db_path, &[0x5a; 32], OpenMode::App).unwrap();
    db.write_tx(|tx| {
        let raw = tx
            .get_labyrinth_state("status_json")?
            .expect("status_json initialized");
        let mut status: catbird_mls::client::LabyrinthBackupStatus =
            serde_json::from_slice(&raw).unwrap();
        status.backup_enabled = false;
        tx.put_labyrinth_state("status_json", &serde_json::to_vec(&status).unwrap(), 1000)
    })
    .unwrap();

    let cid = "33333333-3333-4333-8333-333333333333";
    seed_unread_conversation(dir.path(), ALICE, cid, &[1, 2, 3]);
    obs.take();

    assert_eq!(alice.mark_conversation_read(cid, 2).unwrap(), 1);
    assert_eq!(read_unread_count(dir.path(), ALICE, cid), 1);
    assert_eq!(obs.take(), 1);
    assert!(
        read_pending_read_state_ops(dir.path(), ALICE).is_empty(),
        "no pending_ops entries may accumulate when backup is disabled"
    );

    assert_eq!(alice.mark_conversation_read(cid, 3).unwrap(), 0);
    assert_eq!(read_unread_count(dir.path(), ALICE, cid), 0);
    assert_eq!(obs.take(), 1);
    assert!(read_pending_read_state_ops(dir.path(), ALICE).is_empty());

    // Repeated call emits no spurious event and queues nothing.
    assert_eq!(alice.mark_conversation_read(cid, 3).unwrap(), 0);
    assert_eq!(obs.take(), 0);
    assert!(read_pending_read_state_ops(dir.path(), ALICE).is_empty());
}

#[test]
fn read_state_only_flush_reuses_warm_session_skips_recovery_listing_and_batches_sqlite_commits() {
    let world = LiveWorld::default();
    let dir = tempfile::tempdir().unwrap();
    let alice = world.client(ALICE, dir.path());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .register_passkey_prf(b"cred-warm-read-flush".to_vec(), vec![0x62_u8; 32])
        .unwrap();

    let cid_a = "44444444-4444-4444-8444-444444444441";
    let cid_b = "44444444-4444-4444-8444-444444444442";
    let cid_c = "44444444-4444-4444-8444-444444444443";
    seed_unread_conversation_on_db(alice.db(), cid_a, &[1, 2, 3, 4, 5]);
    seed_unread_conversation_on_db(alice.db(), cid_b, &[1, 2, 3, 4, 5]);
    seed_unread_conversation_on_db(alice.db(), cid_c, &[1, 2, 3, 4, 5]);

    // Warm the session via a full idle flush (which reconciles epochs and parks the session).
    let warm_report = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(
        warm_report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert!(alice.has_parked_native_session());
    assert!(alice.has_native_epoch_sync_mark());

    // Queue three read-state advances (and no conversations, deletes, or control markers).
    assert_eq!(alice.mark_conversation_read(cid_a, 5).unwrap(), 0);
    assert_eq!(alice.mark_conversation_read(cid_b, 4).unwrap(), 1);
    assert_eq!(alice.mark_conversation_read(cid_c, 3).unwrap(), 2);
    assert_eq!(read_pending_read_state_ops(dir.path(), ALICE).len(), 3);

    world.state.lock().unwrap().log.clear();
    let writes_before = world.read_state_write_count();
    let commits_before = alice.db().durable_commit_count();

    let report = alice.flush_labyrinth_queue_report().unwrap();
    let commits_delta = alice.db().durable_commit_count() - commits_before;
    let http_log = world.state.lock().unwrap().log.clone();

    assert_eq!(
        report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert_eq!(report.flushed_count, 3);
    assert_eq!(world.read_state_write_count(), writes_before + 3);
    // Warm session reuse eliminates the cold-open vault save, leaving only the internal
    // `LabyrinthSession::finish` writes across the 3 `advance_read_state` calls plus 1 batched
    // SQLite write_tx for all 3 watermarks, pending_ops deletions, and unread reconciliations.
    assert_eq!(
        commits_delta, 6,
        "multi-conversation warm read-state flush must batch all 3 watermark/pending_ops updates into 1 SQLite write_tx"
    );

    // Warm session reuse within EPOCH_SYNC_TTL must not cold-open (no genesis epoch 000000000000
    // walk before the first `getRepo` readState lookup) and must not run
    // `finish_revoked_recovery_deletions` (virtualDevice listing).
    assert!(
        !http_log
            .iter()
            .any(|entry| entry.contains("blue.catbird.partridge.virtualDevice")),
        "warm read-state-only flush must not run finish_revoked_recovery_deletions; log={http_log:#?}"
    );
    assert!(
        http_log
            .first()
            .is_some_and(|entry| entry.contains("com.atproto.space.getRepo")),
        "warm read-state-only flush must go straight to readState lookup without cold-opening session; first={:?}, log={http_log:#?}",
        http_log.first()
    );

    assert!(read_pending_read_state_ops(dir.path(), ALICE).is_empty());
    assert_eq!(read_stored_watermark(dir.path(), ALICE, cid_a), Some(5));
    assert_eq!(read_stored_watermark(dir.path(), ALICE, cid_b), Some(4));
    assert_eq!(read_stored_watermark(dir.path(), ALICE, cid_c), Some(3));

    // Seed 3 stale (already-covered) pending_ops rows and verify they are filtered and
    // deleted in exactly 1 SQLite write_tx with 0 HTTP calls total (proving cached session
    // reuse within EPOCH_SYNC_TTL without invoking `deps.enable().await`).
    alice
        .db()
        .write_tx(|tx| {
            for (cid, seq) in [(cid_a, 2u64), (cid_b, 2), (cid_c, 1)] {
                let payload = serde_json::json!({
                    "conversation_id": cid,
                    "read_through_seq": seq,
                })
                .to_string();
                tx.put_pending_op("native_read_state_advance", cid, &payload, 1000)?;
            }
            Ok(())
        })
        .unwrap();
    world.state.lock().unwrap().log.clear();
    let covered_writes_before = world.read_state_write_count();
    let covered_commits_before = alice.db().durable_commit_count();
    let covered_report = alice.flush_labyrinth_queue_report().unwrap();
    let covered_commits_delta = alice.db().durable_commit_count() - covered_commits_before;
    let covered_http_log = world.state.lock().unwrap().log.clone();
    assert_eq!(
        covered_report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert_eq!(covered_report.flushed_count, 0);
    assert_eq!(world.read_state_write_count(), covered_writes_before);
    assert!(
        covered_http_log.is_empty(),
        "warm read-state-only flush with already-covered items must make 0 HTTP calls; log={covered_http_log:#?}"
    );
    assert_eq!(
        covered_commits_delta, 1,
        "all 3 already-covered pending_ops deletions must commit in exactly 1 SQLite write_tx"
    );
    assert!(read_pending_read_state_ops(dir.path(), ALICE).is_empty());

    // Delete-only flush must also skip `finish_revoked_recovery_deletions` (virtualDevice listing).
    alice
        .db()
        .write_tx(|tx| {
            let payload = serde_json::json!({
                "conversation_id": cid_a,
                "message_id": "msg-del-1",
                "sender_did": ALICE,
                "timestamp_ms": 1_700_000_000_000u64,
            })
            .to_string();
            tx.put_pending_op(
                "native_delete_for_me",
                &format!("{cid_a}:msg-del-1"),
                &payload,
                1000,
            )
        })
        .unwrap();
    world.state.lock().unwrap().log.clear();
    // `cid_a` is a synthetic conversation without a real sequencer receipt, so
    // `publish_pending_deletes_for_me` may return Err after passing the recovery-deletion guard.
    let _ = alice.flush_labyrinth_queue_report();
    let del_http_log = world.state.lock().unwrap().log.clone();
    assert!(
        !del_http_log.is_empty(),
        "delete-only flush must enter the full flush path (not short-circuit as IdleFresh)"
    );
    assert!(
        !del_http_log
            .iter()
            .any(|entry| entry.contains("blue.catbird.partridge.virtualDevice")),
        "delete-only flush must not run finish_revoked_recovery_deletions; log={del_http_log:#?}"
    );
}

#[test]
fn read_state_flush_commits_partial_progress_on_mid_batch_network_error() {
    let world = LiveWorld::default();
    let dir = tempfile::tempdir().unwrap();
    let alice = world.client(ALICE, dir.path());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .register_passkey_prf(b"cred-partial-read-flush".to_vec(), vec![0x63_u8; 32])
        .unwrap();

    let cid_a = "55555555-5555-4555-8555-555555555551";
    let cid_b = "55555555-5555-4555-8555-555555555552";
    let cid_c = "55555555-5555-4555-8555-555555555553";
    seed_unread_conversation_on_db(alice.db(), cid_a, &[1, 2, 3, 4, 5]);
    seed_unread_conversation_on_db(alice.db(), cid_b, &[1, 2, 3, 4, 5]);
    seed_unread_conversation_on_db(alice.db(), cid_c, &[1, 2, 3, 4, 5]);

    // Warm the session first.
    alice.flush_labyrinth_queue_report().unwrap();

    assert_eq!(alice.mark_conversation_read(cid_a, 5).unwrap(), 0);
    assert_eq!(alice.mark_conversation_read(cid_b, 4).unwrap(), 1);
    assert_eq!(alice.mark_conversation_read(cid_c, 3).unwrap(), 2);
    assert_eq!(read_pending_read_state_ops(dir.path(), ALICE).len(), 3);

    // Allow the 1st read-state write to succeed, then fail the 2nd.
    world.state.lock().unwrap().fail_read_state_write_after = Some(1);
    let writes_before = world.read_state_write_count();

    assert!(
        alice.flush_labyrinth_queue_report().is_err(),
        "mid-batch network error must surface as Err"
    );
    assert_eq!(world.read_state_write_count(), writes_before + 1);

    // Partial progress must be committed: 1 watermark saved, 2 pending_ops still queued.
    let remaining = read_pending_read_state_ops(dir.path(), ALICE);
    assert_eq!(
        remaining.len(),
        2,
        "completed item must be dequeued while failed and remaining items stay queued"
    );
    let stored_count = [cid_a, cid_b, cid_c]
        .iter()
        .filter(|cid| read_stored_watermark(dir.path(), ALICE, cid).is_some())
        .count();
    assert_eq!(
        stored_count, 1,
        "completed watermark must be persisted before returning mid-batch error"
    );

    // Clear the fault and retry: only the remaining 2 items are published (no duplicate write).
    world.state.lock().unwrap().fail_read_state_write_after = None;
    let report = alice.flush_labyrinth_queue_report().unwrap();
    assert_eq!(
        report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert_eq!(report.flushed_count, 2);
    assert_eq!(world.read_state_write_count(), writes_before + 3);
    assert!(read_pending_read_state_ops(dir.path(), ALICE).is_empty());
    assert_eq!(read_stored_watermark(dir.path(), ALICE, cid_a), Some(5));
    assert_eq!(read_stored_watermark(dir.path(), ALICE, cid_b), Some(4));
    assert_eq!(read_stored_watermark(dir.path(), ALICE, cid_c), Some(3));
}

#[test]
fn full_flush_does_not_park_or_mark_fresh_after_db_eviction_hook() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let world = LiveWorld::default();
    let dir = tempfile::tempdir().unwrap();
    let alice = world.client(ALICE, dir.path());
    alice.enroll_device(&all_scopes()).unwrap();
    alice
        .register_passkey_prf(b"cred-full-flush-evict".to_vec(), vec![0x64_u8; 32])
        .unwrap();

    let evictions = Arc::new(AtomicUsize::new(0));
    {
        let evictions_ref = Arc::clone(&evictions);
        alice.db().register_cache_eviction_hook(Arc::new(move || {
            evictions_ref.fetch_add(1, Ordering::SeqCst);
        }));
    }

    // During the full flush's network phase (after `take_for_checkout()` at the start of the
    // full-flush path and before `save_native_archive_status` + parking), simulate an external
    // process (e.g. NSE) committing to SQLite so `PRAGMA data_version` advances and fires the
    // real `I7` database eviction hook on the next `write_tx` inside the full flush.
    let external_write_done = Arc::new(AtomicBool::new(false));
    let db_path = account_db_path(dir.path(), ALICE).unwrap();
    world.state.lock().unwrap().on_http_request = Some(Arc::new(move |_url| {
        if external_write_done
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let external_db =
                MlsAccountDb::open_native(&db_path, &[0x5a; 32], OpenMode::App).unwrap();
            external_db
                .write_tx(|tx| tx.put_labyrinth_state("test.external_eviction_probe", b"1", 1000))
                .unwrap();
        }
    }));

    let evictions_before = evictions.load(Ordering::SeqCst);
    let report = alice.flush_labyrinth_queue_report().unwrap();
    world.state.lock().unwrap().on_http_request = None;

    assert_eq!(
        report.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert!(
        evictions.load(Ordering::SeqCst) > evictions_before,
        "I7 database eviction hook must have fired during the full flush"
    );
    assert!(
        !alice.has_parked_native_session(),
        "stale pre-eviction session must not be parked after an intervening DB eviction"
    );
    assert!(
        !alice.has_native_epoch_sync_mark(),
        "stale pre-eviction session must not mark the replacement generation fresh"
    );

    // Confirm behavioral consequence: a subsequent read-state-only flush cannot reuse a parked
    // session or fresh epoch-sync mark, so it cold-opens and reconciles epochs before writing,
    // and then parks the new generation's healthy session.
    let cid = "66666666-6666-4666-8666-666666666661";
    seed_unread_conversation(dir.path(), ALICE, cid, &[1, 2, 3]);
    assert_eq!(alice.mark_conversation_read(cid, 3).unwrap(), 0);
    world.state.lock().unwrap().log.clear();

    let follow_up = alice.flush_labyrinth_queue_report().unwrap();
    let http_log = world.state.lock().unwrap().log.clone();
    assert_eq!(
        follow_up.state,
        catbird_mls::client::LabyrinthFlushState::Flushed
    );
    assert_eq!(follow_up.flushed_count, 1);
    assert!(
        http_log.iter().any(|entry| entry.contains("getEpochHead")
            || entry.contains("blue.catbird.partridge.mailboxKeys")),
        "follow-up flush after eviction must cold-open and reconcile epochs; log={http_log:#?}"
    );
    assert!(
        alice.has_parked_native_session(),
        "post-eviction generation session should be parked after succeeding"
    );
    assert!(
        alice.has_native_epoch_sync_mark(),
        "post-eviction generation should be marked fresh after succeeding"
    );
}

#[test]
fn repeated_roster_reads_reuse_the_session_but_recheck_the_directory_and_owner_state() {
    let world = LiveWorld::default();
    let dir = tempfile::tempdir().unwrap();
    let alice = world.client(ALICE, dir.path());
    alice.enroll_device(&all_scopes()).unwrap();
    let read = || alice.circle_roster(CIRCLE_ID.into(), vec![BOB.into()], 0);
    assert!(read().is_err());
    assert!(!alice.has_parked_native_session());

    alice
        .register_passkey_prf(b"cred-warm-roster".to_vec(), vec![0x51; 32])
        .unwrap();
    alice
        .confirm_circle_roster(CircleRosterConfirmRequest {
            circle_id: CIRCLE_ID.into(),
            space_uri: CIRCLE_SPACE.into(),
            approved_dids: vec![BOB.into()],
            rejected_dids: vec![],
            server_member_dids: vec![BOB.into()],
            new_members_see_history: false,
            server_highest_key_version: 0,
        })
        .unwrap();
    assert!(read().unwrap().members.iter().any(|m| m.did == BOB));
    assert!(alice.has_parked_native_session());

    world.state.lock().unwrap().log.clear();
    assert!(read().unwrap().members.iter().any(|m| m.did == BOB));
    let log = world.state.lock().unwrap().log.clone();
    let hits = |method: &str| log.iter().filter(|line| line.contains(method)).count();
    // A full reopen plus the mandatory roster sync used to request the head five times.
    assert!((1..5).contains(&hits("blue.catbird.partridge.getEpochHead")));
    assert!(hits("blue.catbird.partridge.getChatDeviceKeys") > 0);
    assert_eq!(hits("blue.catbird.partridge.circleOwnerState"), 1);

    // A failed freshness check must drop the session and never serve the cached list.
    world
        .state
        .lock()
        .unwrap()
        .fail_device_keys_for
        .insert(ALICE.into());
    assert!(read().is_err());
    assert!(!alice.has_parked_native_session());
    world.state.lock().unwrap().fail_device_keys_for.clear();
    assert!(read().unwrap().members.iter().any(|m| m.did == BOB));
    assert!(alice.has_parked_native_session());
}
