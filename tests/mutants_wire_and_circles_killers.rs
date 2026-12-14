//! Targeted mutant-killer suite for `catbird-mls/src/circles/keys.rs` and
//! `catbird-mls/src/client/chat_wire.rs` (scoped wire/recovery/commit/welcome/I4/I13 validators).

#![cfg(feature = "labyrinth")]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ::labyrinth::hpke::hawk::hawk_decrypt;
use ::labyrinth::mailbox::{EpochPublic, MailboxKeys};
use ::labyrinth::sign::TransportSigner;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::canonical_transport::{derive_key_id, CanonicalOperation};
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::circles::error::CircleError;
use catbird_mls::circles::keys::{
    bucket_size, circle_key_aad, circle_key_generate, open_circle_key,
    require_owner_is_space_authority, wrap_circle_key, CircleKeyParams, VerifiedRecipient,
};
use catbird_mls::client::chat_wire::*;
use catbird_mls::client::invite_link::{InviteLinkMode, VerifiedActiveInviteLink};
use catbird_mls::push::AuthorizedPeerDeviceKey;
use catbird_mls::CLEAN_CHAT_CIPHERSUITE;
use ed25519_dalek::Signer as _;
use openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};

const OWNER: &str = "did:plc:owner";
const ALICE: &str = "did:plc:alice";
const BOB: &str = "did:plc:bob";
const CAROL: &str = "did:plc:carol";
const SPACE: &str = "at://did:plc:owner/blue.catbird.circle.encrypted/3kcircle";
const CIRCLE_ID: &str = "3kcircleid22a";
const CID: &str = "11111111-1111-4111-8111-111111111111";
const ENTRY_ID: &str = "33333333-3333-4333-8333-333333333333";
const SEQUENCER: &str = "did:web:sequencer.example.com";

struct TestTransport(ed25519_dalek::SigningKey);

impl TransportSigner for TestTransport {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

fn test_epoch(did: &str, seed: u8, seq: u64) -> ([u8; 32], MailboxKeys, EpochPublic) {
    let transport = TestTransport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]));
    let root = [seed.wrapping_add(10); 32];
    let keys = MailboxKeys::derive(&root, seq);
    let epoch = EpochPublic::sign(
        did,
        seq,
        &keys,
        [seed.wrapping_add(20); 32],
        None,
        None,
        &transport,
    )
    .expect("sign epoch");
    (root, keys, epoch)
}

fn sample_coord(cid: &str, gen: i64, sv: i64, ep: i64, gid_byte: u8) -> Value {
    json!({
        "conversationId": cid,
        "generation": gen,
        "stateVersion": sv,
        "groupId": { "$bytes": STANDARD.encode([gid_byte; 32]) },
        "epoch": ep,
        "groupContextHash": { "$bytes": STANDARD.encode([gid_byte.wrapping_add(1); 32]) },
        "confirmationTag": { "$bytes": STANDARD.encode([gid_byte.wrapping_add(2); 32]) },
        "lifecycle": "active",
    })
}

fn sec1(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec()
}

fn signed_receipt(key: &p256::ecdsa::SigningKey, kid: &str, seq: u64, gid: &[u8]) -> Value {
    let payload = labyrinth_protocol::receipt::SequencerReceiptPayload {
        sequencer_did: SEQUENCER.into(),
        conversation_id: CID.into(),
        group_id: gid.to_vec(),
        epoch: 3,
        sender_device_did_url: "did:plc:sender#device".into(),
        entry_id: ENTRY_ID.into(),
        archive_commitment: [9; 32],
        seq,
        issued_at_ms: 1_762_000_000_000,
    };
    let signed = labyrinth_protocol::receipt::sign_sequencer_receipt(key, kid, &payload).unwrap();
    json!({
        "kid": signed.key_id,
        "sequencerDid": SEQUENCER,
        "conversationId": CID,
        "generation": 0,
        "groupId": { "$bytes": STANDARD.encode(gid) },
        "epoch": 3,
        "seq": seq,
        "entryId": ENTRY_ID,
        "senderDid": "did:plc:sender",
        "senderDeviceId": "device",
        "archiveCommitment": { "$bytes": STANDARD.encode([9u8; 32]) },
        "issuedAtMs": 1_762_000_000_000i64,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

#[test]
fn chat_wire_and_circles_keys_kill_all_mutants() {
    // 1. bucket_size boundaries
    assert_eq!(bucket_size(0), Ok(8));
    assert_eq!(bucket_size(8), Ok(8));
    assert_eq!(bucket_size(9), Ok(16));
    assert_eq!(bucket_size(512), Ok(512));
    assert_eq!(bucket_size(513), Err(CircleError::TooManyRecipients(513)));

    // 2. circle_key_generate & circle_key_aad
    let k1 = circle_key_generate();
    let k2 = circle_key_generate();
    assert_ne!(k1, [0u8; 32]);
    assert_ne!(k1, [1u8; 32]);
    assert_ne!(k1, k2);
    let aad = circle_key_aad(CIRCLE_ID, 7, &[1u8; 32], &[2u8; 32], SPACE);
    assert!(aad.starts_with(b"catbird.circle.key.v1:circle_id="));

    // 3. require_owner_is_space_authority & circle_space_uri edge cases
    assert_eq!(
        require_owner_is_space_authority(
            "at:space/did:plc:owner/blue.catbird.circle.encrypted/3kcircle",
            OWNER
        ),
        Ok(())
    );
    assert_eq!(require_owner_is_space_authority(SPACE, OWNER), Ok(()));
    assert!(require_owner_is_space_authority(SPACE, ALICE).is_err());
    assert!(require_owner_is_space_authority(
        "at://did:plc:owner/blue.catbird.circle.encrypted/3kcircle/extra",
        OWNER
    )
    .is_err());
    assert!(require_owner_is_space_authority(
        "at://did:plc:owner/blue.catbird.other.col/3kcircle",
        OWNER
    )
    .is_err());

    // 4. wrap_circle_key validation & open_circle_key + Debug redaction
    let (_, owner_keys, owner_epoch) = test_epoch(OWNER, 1, 0);
    let (_, alice_keys, alice_epoch) = test_epoch(ALICE, 2, 0);
    let (_, _alice_keys_2, alice_epoch_2) = test_epoch(ALICE, 3, 0);
    let (_, bob_keys, bob_epoch) = test_epoch(BOB, 4, 0);
    let params = CircleKeyParams {
        circle_id: CIRCLE_ID.to_owned(),
        key_version: 2,
        space_uri: SPACE.to_owned(),
        reason: "created".to_owned(),
    };

    // Duplicate DID with different head:
    let err = wrap_circle_key(
        &k1,
        &params,
        OWNER,
        &owner_keys,
        &owner_epoch,
        &[
            VerifiedRecipient {
                did: OWNER.to_owned(),
                epoch: owner_epoch.clone(),
            },
            VerifiedRecipient {
                did: ALICE.to_owned(),
                epoch: alice_epoch.clone(),
            },
            VerifiedRecipient {
                did: ALICE.to_owned(),
                epoch: alice_epoch_2.clone(),
            },
        ],
        "2026-11-07T00:00:00.000Z",
    )
    .unwrap_err();
    assert_eq!(err, CircleError::Malformed("duplicate recipient".into()));

    // Owner DID in recipients with wrong epoch (not owner_epoch):
    let (_, owner_other_keys, owner_other_epoch) = test_epoch(OWNER, 5, 0);
    let _ = owner_other_keys;
    let err = wrap_circle_key(
        &k1,
        &params,
        OWNER,
        &owner_keys,
        &owner_epoch,
        &[VerifiedRecipient {
            did: OWNER.to_owned(),
            epoch: owner_other_epoch,
        }],
        "2026-11-07T00:00:00.000Z",
    )
    .unwrap_err();
    assert_eq!(
        err,
        CircleError::Malformed("owner not in recipients".into())
    );

    // Owner missing from recipients even if another DID holds same epoch (fails verify first or owner missing):
    let err = wrap_circle_key(
        &k1,
        &params,
        OWNER,
        &owner_keys,
        &owner_epoch,
        &[VerifiedRecipient {
            did: ALICE.to_owned(),
            epoch: alice_epoch.clone(),
        }],
        "2026-11-07T00:00:00.000Z",
    )
    .unwrap_err();
    assert_eq!(
        err,
        CircleError::Malformed("owner not in recipients".into())
    );

    // Owner keys mismatch owner_epoch:
    let err = wrap_circle_key(
        &k1,
        &params,
        OWNER,
        &alice_keys,
        &owner_epoch,
        &[VerifiedRecipient {
            did: OWNER.to_owned(),
            epoch: owner_epoch.clone(),
        }],
        "2026-11-07T00:00:00.000Z",
    )
    .unwrap_err();
    assert!(matches!(err, CircleError::Malformed(_)));

    // 5. crypto error mapping & random_index boundary + Fisher-Yates bounds via with_random_hook
    let fail_hook: ::labyrinth::encoding::RandomFillHook =
        Arc::new(|_| Err(::labyrinth::Error::Backend("rng-offline".into())));
    let err = ::labyrinth::encoding::with_random_hook(fail_hook, || {
        wrap_circle_key(
            &k1,
            &params,
            OWNER,
            &owner_keys,
            &owner_epoch,
            &[VerifiedRecipient {
                did: OWNER.to_owned(),
                epoch: owner_epoch.clone(),
            }],
            "2026-11-07T00:00:00.000Z",
        )
    })
    .unwrap_err();
    assert_eq!(
        err,
        CircleError::Crypto("storage backend error: rng-offline".into())
    );

    // Test random_index rejection zone boundary (`u64::MAX - 1` == zone for bound=7) and `9 % 7 == 2`,
    // plus bounded call count so `<` -> `==` fails with Err instead of looping forever.
    let call_idx = Arc::new(AtomicUsize::new(0));
    let idx_ref = call_idx.clone();
    // There are 7 padding wraps (each calls random(&mut head) 32 bytes + random(32) filler + hawk_encrypt ephemeral),
    // and then 7 Fisher-Yates steps (each draws 8 bytes in random_index).
    // If we return deterministic bytes where any 8-byte call during Fisher-Yates starts with `zone` for bound=7 on step 1,
    // wait: hawk_encrypt also calls random() inside labyrinth::hpke::hawk! Let's feed deterministic PRNG bytes for hawk
    // and only test exact Fisher-Yates variation + rejection boundary using a hook that emits `u64::MAX - 1` on the 8-byte
    // reads once padding finishes, or simpler: feed 8-byte values [u64::MAX - 1, 9, 1, 1, 1, 1, 1, ...] when `out.len() == 8`!
    // Check if hawk calls random with out.len() == 8: hawk uses 32-byte keys/nonces, never 8!
    let len8_idx = Arc::new(AtomicUsize::new(0));
    let len8_ref = len8_idx.clone();
    let seq_hook: ::labyrinth::encoding::RandomFillHook = Arc::new(move |out: &mut [u8]| {
        let n = idx_ref.fetch_add(1, Ordering::SeqCst);
        if out.len() == 8 {
            let k = len8_ref.fetch_add(1, Ordering::SeqCst);
            // For i = 7 -> bound = 8: u64::MAX % 8 == 7 -> zone = u64::MAX - 7. Feed u64::MAX - 7 (exact zone!), then 9 (9 % 8 = 1).
            // For i = 6 -> bound = 7: u64::MAX % 7 == 1 -> zone = u64::MAX - 1. Feed u64::MAX - 1 (exact zone!), then 9 (9 % 7 = 2).
            // Fail if k > 20 so `v == zone` infinite loop fails fast with Crypto instead of timing out!
            if k > 20 {
                return Err(::labyrinth::Error::Rng);
            }
            let val: u64 = match k {
                0 => u64::MAX - 7, // exact zone for bound=8: must be rejected!
                1 => 9,            // 9 % 8 == 1 (vs 9/8==1 -> wait: 10 % 8 == 2 != 10/8==1!)
                2 => u64::MAX - 1, // exact zone for bound=7: must be rejected!
                3 => 10,           // 10 % 7 == 3 (vs 10/7 == 1, 10+7 == 17 panics)
                4 => 1, // for i = 1 (final step): bound = 2, 1 % 2 == 1 (vs i*1=1 -> 1%1=0!)
                _ => 1,
            };
            out.copy_from_slice(&val.to_le_bytes());
        } else {
            for (i, b) in out.iter_mut().enumerate() {
                *b = ((n * 31 + i * 7 + 3) & 0xff) as u8;
            }
        }
        Ok(())
    });
    let det_body = ::labyrinth::encoding::with_random_hook(seq_hook, || {
        wrap_circle_key(
            &k1,
            &params,
            OWNER,
            &owner_keys,
            &owner_epoch,
            &[
                VerifiedRecipient {
                    did: OWNER.to_owned(),
                    epoch: owner_epoch.clone(),
                },
                VerifiedRecipient {
                    did: ALICE.to_owned(),
                    epoch: alice_epoch.clone(),
                },
                VerifiedRecipient {
                    did: BOB.to_owned(),
                    epoch: bob_epoch.clone(),
                },
            ],
            "2026-11-07T00:00:00.000Z",
        )
    })
    .unwrap();
    // Verify exact deterministic permutation of owner/alice/bob entries under Fisher-Yates!
    // Trace:
    // Start: [owner(0), alice(1), bob(2), pad(3..7)]
    // i=7 (bound 8): k=0 rejected (u64::MAX-7), k=1 val=9 -> j = 9 % 8 = 1. Swap(7, 1) -> alice at 7, pad at 1.
    // i=6 (bound 7): k=2 rejected (u64::MAX-1), k=3 val=10 -> j = 10 % 7 = 3. Swap(6, 3) -> pad at 6.
    // i=5 (bound 6): k=4 val=1 -> j = 1 % 6 = 1. Swap(5, 1).
    // i=4 (bound 5): k=5 val=1 -> j = 1 % 5 = 1. Swap(4, 1).
    // i=3 (bound 4): k=6 val=1 -> j = 1 % 4 = 1. Swap(3, 1).
    // i=2 (bound 3): k=7 val=1 -> j = 1 % 3 = 1. Swap(2, 1) -> bob at 1, pad at 2.
    // i=1 (bound 2): k=8 val=1 -> j = 1 % 2 = 1. Swap(1, 1) -> bob stays at 1! (If i*1, j=0, owner & bob swap!)
    let entry_aad = |head: &[u8; 32]| circle_key_aad(CIRCLE_ID, 2, head, &owner_epoch.head, SPACE);
    assert!(hawk_decrypt(
        &owner_keys.enc_public,
        &owner_keys.enc_secret,
        &owner_epoch.keys.auth,
        &entry_aad(&owner_epoch.head),
        &det_body.recipients[0]
    )
    .is_ok());
    assert!(hawk_decrypt(
        &bob_keys.enc_public,
        &bob_keys.enc_secret,
        &owner_epoch.keys.auth,
        &entry_aad(&bob_epoch.head),
        &det_body.recipients[1]
    )
    .is_ok());
    assert!(hawk_decrypt(
        &alice_keys.enc_public,
        &alice_keys.enc_secret,
        &owner_epoch.keys.auth,
        &entry_aad(&alice_epoch.head),
        &det_body.recipients[7]
    )
    .is_ok());

    let opened = open_circle_key(
        &det_body,
        SPACE,
        OWNER,
        &[owner_epoch.head],
        &[(alice_epoch.seq, alice_keys.clone())],
        &[alice_epoch.head],
    )
    .unwrap()
    .expect("alice opens");
    assert_eq!(opened.key, k1);
    let dbg = format!("{opened:?}");
    assert!(dbg.contains("OpenedCircleKey"));
    assert!(dbg.contains("<redacted>"));
    assert!(dbg.contains(CIRCLE_ID));
    assert!(!dbg.contains(&hex::encode(k1)));

    // 6. Negative & boundary coverage for circles/keys (explicitly in killer binary)
    // 6a. Tampered recipient self_sig rejected in wrap_circle_key
    let mut bad_recip_epoch = bob_epoch.clone();
    bad_recip_epoch.self_sig[0] ^= 0xff;
    let err = wrap_circle_key(
        &k1,
        &params,
        OWNER,
        &owner_keys,
        &owner_epoch,
        &[
            VerifiedRecipient {
                did: OWNER.to_owned(),
                epoch: owner_epoch.clone(),
            },
            VerifiedRecipient {
                did: BOB.to_owned(),
                epoch: bad_recip_epoch,
            },
        ],
        "2026-11-07T00:00:00.000Z",
    )
    .unwrap_err();
    assert!(matches!(err, CircleError::UnverifiedRecipient { .. }));

    // 6b. Too many recipients (> 512) rejected in wrap_circle_key
    let mut too_many = Vec::with_capacity(513);
    too_many.push(VerifiedRecipient {
        did: OWNER.to_owned(),
        epoch: owner_epoch.clone(),
    });
    for i in 1..513 {
        too_many.push(VerifiedRecipient {
            did: format!("did:plc:member{i:04}"),
            epoch: alice_epoch.clone(),
        });
    }
    assert_eq!(
        wrap_circle_key(
            &k1,
            &params,
            OWNER,
            &owner_keys,
            &owner_epoch,
            &too_many,
            "2026-11-07T00:00:00.000Z",
        )
        .unwrap_err(),
        CircleError::TooManyRecipients(513)
    );

    // 6c. open_circle_key returning Ok(None) when keys do not match or list is empty
    let (_, carol_keys, carol_epoch) = test_epoch(CAROL, 6, 0);
    assert_eq!(
        open_circle_key(
            &det_body,
            SPACE,
            OWNER,
            &[owner_epoch.head],
            &[(carol_epoch.seq, carol_keys)],
            &[carol_epoch.head],
        )
        .unwrap(),
        None
    );
    assert_eq!(
        open_circle_key(&det_body, SPACE, OWNER, &[owner_epoch.head], &[], &[]).unwrap(),
        None
    );

    // 6d. open_circle_key succeeding when target epoch is NOT the first in my_keys / my_heads
    let (_, old_alice_keys, old_alice_epoch) = test_epoch(ALICE, 7, 0);
    let (_, alice_keys_again, _) = test_epoch(ALICE, 2, 0);
    let opened_retained = open_circle_key(
        &det_body,
        SPACE,
        OWNER,
        &[owner_epoch.head],
        &[
            (old_alice_epoch.seq, old_alice_keys),
            (alice_epoch.seq, alice_keys_again),
        ],
        &[old_alice_epoch.head, alice_epoch.head],
    )
    .unwrap()
    .expect("opens with retained + current epoch");
    assert_eq!(opened_retained.key, k1);

    // 6e. open_circle_key rejects wrong owner_did / mismatched sender / unverified head / tampered self_sig / bad bucket size
    assert!(matches!(
        open_circle_key(
            &det_body,
            SPACE,
            ALICE,
            &[owner_epoch.head],
            &[(alice_epoch.seq, alice_keys.clone())],
            &[alice_epoch.head],
        )
        .unwrap_err(),
        CircleError::UntrustedSender { .. }
    ));
    let mut wrong_sender_body = det_body.clone();
    wrong_sender_body.sender_did = ALICE.to_owned();
    assert!(matches!(
        open_circle_key(
            &wrong_sender_body,
            SPACE,
            OWNER,
            &[owner_epoch.head],
            &[(alice_epoch.seq, alice_keys.clone())],
            &[alice_epoch.head],
        )
        .unwrap_err(),
        CircleError::UntrustedSender { .. }
    ));
    assert!(matches!(
        open_circle_key(
            &det_body,
            SPACE,
            OWNER,
            &[alice_epoch.head],
            &[(alice_epoch.seq, alice_keys.clone())],
            &[alice_epoch.head],
        )
        .unwrap_err(),
        CircleError::UntrustedSender { .. }
    ));
    let mut bad_sig_body = det_body.clone();
    bad_sig_body.sender_epoch.self_sig[0] ^= 0xff;
    assert!(matches!(
        open_circle_key(
            &bad_sig_body,
            SPACE,
            OWNER,
            &[owner_epoch.head],
            &[(alice_epoch.seq, alice_keys.clone())],
            &[alice_epoch.head],
        )
        .unwrap_err(),
        CircleError::UntrustedSender { .. }
    ));
    let mut bad_bucket_body = det_body.clone();
    bad_bucket_body.recipients.pop(); // 7 recipients (not a bucket size)
    assert!(matches!(
        open_circle_key(
            &bad_bucket_body,
            SPACE,
            OWNER,
            &[owner_epoch.head],
            &[(alice_epoch.seq, alice_keys.clone())],
            &[alice_epoch.head],
        )
        .unwrap_err(),
        CircleError::Malformed(_)
    ));

    // 6f. 31-byte decrypted plaintext inside a valid HAWK ciphertext rejected as Malformed
    let (_, alice_keys_31, _) = test_epoch(ALICE, 2, 0);
    let short_ct = ::labyrinth::hpke::hawk::hawk_encrypt(
        &alice_epoch.keys.enc,
        &owner_keys.auth_secret,
        &owner_keys.auth_public,
        &entry_aad(&alice_epoch.head),
        &[0x42u8; 31],
    )
    .unwrap();
    let mut short_body = det_body.clone();
    short_body.recipients[0] = short_ct;
    assert!(matches!(
        open_circle_key(
            &short_body,
            SPACE,
            OWNER,
            &[owner_epoch.head],
            &[(alice_epoch.seq, alice_keys_31)],
            &[alice_epoch.head],
        )
        .unwrap_err(),
        CircleError::Malformed(_)
    ));
}

#[test]
fn chat_wire_recovery_and_coordinate_validators_kill_all_mutants() {
    // RecoveryKind::parse
    assert_eq!(RecoveryKind::parse("add"), Some(RecoveryKind::Add));
    assert_eq!(RecoveryKind::parse("replace"), Some(RecoveryKind::Replace));
    assert_eq!(RecoveryKind::parse("joinAdd"), Some(RecoveryKind::JoinAdd));
    assert_eq!(RecoveryKind::parse("other"), None);

    // recovery_coordinate_admissible
    let gid = [1u8; 32];
    let gch = [2u8; 32];
    let tag = [3u8; 32];
    let bound = RecoveryCoordinate {
        conversation_id: CID,
        generation: 3,
        state_version: 10,
        epoch: 4,
        group_id: &gid,
        group_context_hash: &gch,
        confirmation_tag: &tag,
        lifecycle: "active",
    };
    let same = bound;
    let forward = RecoveryCoordinate {
        state_version: 11,
        epoch: 5,
        group_context_hash: &[9u8; 32],
        confirmation_tag: &[8u8; 32],
        ..bound
    };
    assert!(recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &same
    ));
    assert!(recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &forward
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &RecoveryCoordinate {
            conversation_id: "other",
            ..forward
        }
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &RecoveryCoordinate {
            generation: 4,
            ..forward
        }
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &RecoveryCoordinate {
            group_id: &[9u8; 32],
            ..forward
        }
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &RecoveryCoordinate {
            lifecycle: "superseded",
            ..forward
        }
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &RecoveryCoordinate {
            state_version: 9,
            ..forward
        }
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::JoinAdd,
        &bound,
        &RecoveryCoordinate {
            epoch: 3,
            ..forward
        }
    ));
    assert!(recovery_coordinate_admissible(
        RecoveryKind::Add,
        &bound,
        &same
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::Add,
        &bound,
        &forward
    ));
    assert!(recovery_coordinate_admissible(
        RecoveryKind::Replace,
        &bound,
        &same
    ));
    assert!(!recovery_coordinate_admissible(
        RecoveryKind::Replace,
        &bound,
        &forward
    ));

    // verify_coordinate_step & verify_state_version_step & steps_from_local & reset_successor
    let c0 = sample_coord(CID, 1, 5, 4, 1);
    let c1 = sample_coord(CID, 1, 6, 4, 1);
    let c1_retired = json!({
        "conversationId": CID,
        "generation": 1,
        "stateVersion": 6,
        "groupId": { "$bytes": STANDARD.encode([1u8; 32]) },
        "epoch": 4,
        "groupContextHash": { "$bytes": STANDARD.encode([2u8; 32]) },
        "confirmationTag": { "$bytes": STANDARD.encode([3u8; 32]) },
        "lifecycle": "superseded",
    });
    assert_eq!(
        verify_coordinate_step(&c0, &c1, CID, "active").unwrap(),
        canonicalize_wire_coordinate(&c1, None).unwrap()
    );
    assert_eq!(
        verify_state_version_step(&json!({ "prior": c0, "next": c1 }), CID).unwrap(),
        canonicalize_wire_coordinate(&c1, None).unwrap()
    );
    assert!(verify_coordinate_step(&c0, &c1, "other-cid", "active").is_err());
    assert!(
        verify_coordinate_step(&sample_coord("other", 1, 5, 4, 1), &c1, CID, "active").is_err()
    );
    assert!(
        verify_coordinate_step(&c0, &sample_coord("other", 1, 6, 4, 1), CID, "active").is_err()
    );
    assert!(verify_coordinate_step(&c1_retired, &c1, CID, "active").is_err());
    assert!(verify_coordinate_step(&c0, &c1_retired, CID, "active").is_err());
    let mut c1_bad_ep = c1.clone();
    c1_bad_ep["epoch"] = json!(5);
    assert!(verify_coordinate_step(&c0, &c1_bad_ep, CID, "active").is_err());

    assert_eq!(steps_from_local(&c0, &c1, None, false, CID).unwrap(), true);
    assert_eq!(
        steps_from_local(&c0, &c1, Some(&c0), false, CID).unwrap(),
        true
    );
    assert_eq!(
        steps_from_local(&c0, &c1, Some(&c1), true, CID).unwrap(),
        false
    );
    assert!(steps_from_local(&c0, &c1, Some(&c1), false, CID).is_err());
    assert!(steps_from_local(&c0, &c1, Some(&sample_coord(CID, 1, 9, 4, 1)), true, CID).is_err());

    let succ = sample_coord(CID, 2, 0, 0, 9);
    let reset_body = json!({ "prior": c0, "retired": c1_retired, "successor": succ });
    assert_eq!(
        reset_successor(&reset_body, CID).unwrap(),
        canonicalize_wire_coordinate(&succ, None).unwrap()
    );
    for mut_fn in [
        Box::new(|b: &mut Value| b["successor"]["conversationId"] = json!("other"))
            as Box<dyn FnOnce(&mut Value)>,
        Box::new(|b: &mut Value| b["successor"]["lifecycle"] = json!("superseded")),
        Box::new(|b: &mut Value| b["successor"]["generation"] = json!(3)),
        Box::new(|b: &mut Value| b["successor"]["stateVersion"] = json!(1)),
        Box::new(|b: &mut Value| b["successor"]["epoch"] = json!(1)),
        Box::new(|b: &mut Value| {
            b["successor"]["groupId"] = json!({ "$bytes": STANDARD.encode([1u8; 32]) })
        }),
    ] {
        let mut bad = reset_body.clone();
        mut_fn(&mut bad);
        assert!(reset_successor(&bad, CID).is_err());
    }

    // leaf_recovery_authorization & leaf_recovery_request_authorization
    let auth = leaf_recovery_authorization(
        &json!({
            "recoveryRequestId": "req-acc",
            "actorDid": ALICE,
            "actorDeviceId": "a1",
            "keyId": "k1",
            "authGeneration": 1,
            "prior": c0,
            "next": c1,
        }),
        CID,
    )
    .unwrap();
    assert_eq!(auth["recoveryKind"], "add");
    assert_eq!(
        auth["boundCoordinate"],
        canonicalize_wire_coordinate(&c1, None).unwrap()
    );

    let req_auth = leaf_recovery_request_authorization(
        &json!({
            "recoveryRequestId": "req-1",
            "actorDid": BOB,
            "actorDeviceId": "b1",
            "keyId": "k2",
            "authGeneration": 2,
            "recoveryKind": "replace",
            "prior": c0,
        }),
        CID,
    )
    .unwrap();
    assert_eq!(req_auth["recoveryKind"], "replace");
    assert!(leaf_recovery_request_authorization(
        &json!({ "prior": sample_coord("other", 1, 5, 4, 1), "recoveryKind": "add" }),
        CID
    )
    .is_err());
    assert!(leaf_recovery_request_authorization(
        &json!({ "prior": c1_retired, "recoveryKind": "add" }),
        CID
    )
    .is_err());
    assert!(leaf_recovery_request_authorization(
        &json!({ "prior": c0, "recoveryKind": "joinAdd" }),
        CID
    )
    .is_err());

    // recovery_request_entitled: own_did != did && own_device == device (cross-account same device ID) IS allowed!
    let leaves = vec![
        (ALICE.to_owned(), "dev1".to_owned()),
        (BOB.to_owned(), "dev1".to_owned()),
    ];
    assert!(recovery_request_entitled(
        &json!({ "requesterDid": BOB, "requesterDeviceId": "dev1", "recoveryKind": "replace" }),
        &leaves,
        None,
        false,
        false,
        ALICE,
        "dev1"
    ));
    assert!(!recovery_request_entitled(
        &json!({ "requesterDid": ALICE, "requesterDeviceId": "dev1", "recoveryKind": "replace" }),
        &leaves,
        None,
        false,
        true,
        ALICE,
        "dev1"
    ));
    assert!(recovery_request_entitled(
        &json!({ "requesterDid": BOB, "requesterDeviceId": "dev2", "recoveryKind": "add" }),
        &leaves,
        None,
        false,
        true,
        ALICE,
        "dev1"
    ));
    assert!(!recovery_request_entitled(
        &json!({ "requesterDid": BOB, "requesterDeviceId": "dev2", "recoveryKind": "add" }),
        &leaves,
        None,
        false,
        false,
        ALICE,
        "dev1"
    ));
    assert!(!recovery_request_entitled(
        &json!({ "requesterDid": BOB, "requesterDeviceId": "dev1", "recoveryKind": "add" }),
        &leaves,
        None,
        false,
        true,
        ALICE,
        "dev1"
    ));
    let active_roster = roster_from_participants(&json!([
        { "userDid": ALICE, "role": "admin", "status": "active" },
        { "userDid": CAROL, "role": "member", "status": "active" },
    ]))
    .unwrap();
    assert!(recovery_request_entitled(
        &json!({ "requesterDid": CAROL, "requesterDeviceId": "c1", "recoveryKind": "add" }),
        &leaves,
        Some(&active_roster),
        true,
        true,
        ALICE,
        "dev1"
    ));
    assert!(!recovery_request_entitled(
        &json!({ "requesterDid": CAROL, "requesterDeviceId": "c1", "recoveryKind": "add" }),
        &leaves,
        Some(&active_roster),
        true,
        false,
        ALICE,
        "dev1"
    ));
    assert!(!recovery_request_entitled(
        &json!({ "requesterDid": CAROL, "requesterDeviceId": "c1", "recoveryKind": "add" }),
        &leaves,
        Some(&active_roster),
        false,
        true,
        ALICE,
        "dev1"
    ));

    // own_leaf_recovery_record & own_leaf_recovery_open & own_recovery_welcome_conflicts
    let kp_ref = [5u8; 32];
    let view = json!({
        "recoveryRequestId": "req-1",
        "conversationId": CID,
        "requesterDid": BOB,
        "requesterDeviceId": "b1",
        "recoveryKind": "joinAdd",
        "status": "open",
        "boundCoordinate": c0,
        "boundGeneration": 1,
        "expiresAt": "2026-11-07T00:05:00.000Z",
        "reservation": { "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) } },
    });
    let rec = own_leaf_recovery_record(&view, CID, BOB, "b1").unwrap();
    let exp = rec["expiresAtMs"].as_i64().unwrap();
    assert!(own_leaf_recovery_open(&rec, &c0, CID, exp - 1));
    assert!(own_leaf_recovery_open(&rec, &c1, CID, exp - 1));
    assert!(!own_leaf_recovery_open(&rec, &c1, CID, exp));
    assert!(!own_leaf_recovery_open(
        &rec,
        &sample_coord(CID, 2, 0, 0, 1),
        CID,
        exp - 1
    ));

    // Legacy joinAdd record without boundCoordinate:
    let mut rec_no_coord = rec.clone();
    rec_no_coord["boundCoordinate"] = Value::Null;
    assert!(own_leaf_recovery_open(&rec_no_coord, &c1, CID, exp - 1));
    assert!(!own_recovery_welcome_conflicts(
        &rec_no_coord,
        &json!({ "recoveryRequestId": "req-1" }),
        &c1,
        &kp_ref
    ));
    assert!(own_recovery_welcome_conflicts(
        &rec_no_coord,
        &json!({ "recoveryRequestId": "req-1" }),
        &json!({ "generation": 1, "groupId": "malformed" }),
        &kp_ref
    ));

    for mut_view in [
        Box::new(|v: &mut Value| v["conversationId"] = json!("other"))
            as Box<dyn FnOnce(&mut Value)>,
        Box::new(|v: &mut Value| v["boundCoordinate"]["conversationId"] = json!("other")),
        Box::new(|v: &mut Value| v["requesterDid"] = json!(ALICE)),
        Box::new(|v: &mut Value| v["requesterDeviceId"] = json!("other")),
        Box::new(|v: &mut Value| v["status"] = json!("fulfilled")),
        Box::new(|v: &mut Value| v["recoveryRequestId"] = json!(42)),
    ] {
        let mut bad = view.clone();
        mut_view(&mut bad);
        assert!(own_leaf_recovery_record(&bad, CID, BOB, "b1").is_err());
    }

    // own_recovery_welcome_conflicts exhaustive
    let malformed = json!({ "conversationId": CID, "generation": 1, "groupId": "bad" });
    let mut own_add = rec.clone();
    own_add["recoveryKind"] = json!("add");
    assert!(!own_recovery_welcome_conflicts(
        &own_add,
        &json!({ "recoveryRequestId": "req-1" }),
        &c0,
        &kp_ref
    ));
    assert!(own_recovery_welcome_conflicts(
        &own_add,
        &json!({ "recoveryRequestId": "req-1" }),
        &c1,
        &kp_ref
    ));
    assert!(own_recovery_welcome_conflicts(
        &own_add,
        &json!({ "recoveryRequestId": "req-other" }),
        &c0,
        &kp_ref
    ));
    assert!(!own_recovery_welcome_conflicts(
        &own_add,
        &json!({ "recoveryRequestId": "req-other" }),
        &c1,
        &kp_ref
    ));
    assert!(own_recovery_welcome_conflicts(
        &own_add,
        &json!({ "recoveryRequestId": "req-1" }),
        &c0,
        &[9u8; 32]
    ));
    let mut own_mal = own_add.clone();
    own_mal["boundCoordinate"] = malformed.clone();
    assert!(own_recovery_welcome_conflicts(
        &own_mal,
        &json!({ "recoveryRequestId": "req-1" }),
        &malformed,
        &kp_ref
    ));

    // authorized_recovery_reservation for add, replace, joinAdd + all failure paths
    let kp_bytes = vec![0xAAu8; 64];
    let make_res_case = |kind: &str, bound_coord: &Value, cur_coord: &Value| {
        let authz = json!({
            "recoveryRequestId": "req-1",
            "requesterDid": BOB,
            "requesterDeviceId": "b1",
            "keyId": "kid-1",
            "authGeneration": 3,
            "recoveryKind": kind,
            "boundCoordinate": bound_coord,
            "boundGeneration": bound_coord["generation"],
            "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
        });
        let req = json!({
            "recoveryRequestId": "req-1",
            "conversationId": CID,
            "requesterDid": BOB,
            "requesterDeviceId": "b1",
            "recoveryKind": kind,
            "status": "open",
            "boundCoordinate": bound_coord,
            "boundGeneration": bound_coord["generation"],
            "reservation": {
                "recoveryRequestId": "req-1",
                "conversationId": CID,
                "requesterDid": BOB,
                "requesterDeviceId": "b1",
                "requesterKeyId": "kid-1",
                "requesterAuthGeneration": 3,
                "boundCoordinate": bound_coord,
                "keyPackage": { "bytes": { "$bytes": STANDARD.encode(&kp_bytes) } },
                "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            }
        });
        (authz, req, cur_coord.clone())
    };
    for kind in ["add", "replace"] {
        let (a, r, s) = make_res_case(kind, &c0, &c0);
        let (out_b, out_r) = authorized_recovery_reservation(&a, &r, &s, &c0, CID).unwrap();
        assert_eq!(out_b, kp_bytes);
        assert_eq!(out_r, kp_ref);
    }
    let (ja, jr, js) = make_res_case("joinAdd", &c0, &c1);
    let (out_b, out_r) = authorized_recovery_reservation(&ja, &jr, &js, &c1, CID).unwrap();
    assert_eq!(out_b, kp_bytes);
    assert_eq!(out_r, kp_ref);

    // Every single error branch on authorized_recovery_reservation:
    assert!(authorized_recovery_reservation(&ja, &jr, &c0, &c1, CID).is_err());
    for mut_fn in [
        Box::new(|a: &mut Value, _: &mut Value| a["boundGeneration"] = json!(99))
            as Box<dyn FnOnce(&mut Value, &mut Value)>,
        Box::new(|a: &mut Value, _: &mut Value| {
            a["keyPackageRef"] = json!({ "$bytes": STANDARD.encode([0u8; 32]) })
        }),
        Box::new(|_: &mut Value, r: &mut Value| r["boundCoordinate"]["generation"] = json!(99)),
        Box::new(|_: &mut Value, r: &mut Value| r["boundCoordinate"]["epoch"] = json!(99)),
        Box::new(|_: &mut Value, r: &mut Value| r["boundGeneration"] = json!(99)),
        Box::new(|_: &mut Value, r: &mut Value| {
            r["reservation"]["boundCoordinate"]["generation"] = json!(99)
        }),
        Box::new(|_: &mut Value, r: &mut Value| {
            r["reservation"]["boundCoordinate"]["epoch"] = json!(99)
        }),
        Box::new(|a: &mut Value, _: &mut Value| a["recoveryRequestId"] = json!(1)),
        Box::new(|a: &mut Value, _: &mut Value| a["requesterDid"] = json!(1)),
        Box::new(|a: &mut Value, _: &mut Value| a["requesterDeviceId"] = json!(1)),
        Box::new(|_: &mut Value, r: &mut Value| r["recoveryRequestId"] = json!("wrong")),
        Box::new(|_: &mut Value, r: &mut Value| r["conversationId"] = json!("wrong")),
        Box::new(|_: &mut Value, r: &mut Value| r["requesterDid"] = json!("wrong")),
        Box::new(|_: &mut Value, r: &mut Value| r["requesterDeviceId"] = json!("wrong")),
        Box::new(|_: &mut Value, r: &mut Value| {
            r["reservation"]["recoveryRequestId"] = json!("wrong")
        }),
        Box::new(|_: &mut Value, r: &mut Value| {
            r["reservation"]["conversationId"] = json!("wrong")
        }),
        Box::new(|_: &mut Value, r: &mut Value| r["reservation"]["requesterDid"] = json!("wrong")),
        Box::new(|_: &mut Value, r: &mut Value| {
            r["reservation"]["requesterDeviceId"] = json!("wrong")
        }),
        Box::new(|_: &mut Value, r: &mut Value| r["recoveryKind"] = json!("add")),
        Box::new(|_: &mut Value, r: &mut Value| r["status"] = json!("closed")),
        Box::new(|_: &mut Value, r: &mut Value| {
            r["reservation"]["requesterKeyId"] = json!("wrong")
        }),
        Box::new(|_: &mut Value, r: &mut Value| {
            r["reservation"]["requesterAuthGeneration"] = json!(99)
        }),
    ] {
        let (mut a, mut r, s) = make_res_case("joinAdd", &c0, &c1);
        mut_fn(&mut a, &mut r);
        assert!(authorized_recovery_reservation(&a, &r, &s, &c1, CID).is_err());
    }
    let (mut bad_add_a, bad_add_r, bad_add_s) = make_res_case("add", &c0, &c0);
    bad_add_a["boundCoordinate"] = c1.clone();
    assert!(authorized_recovery_reservation(&bad_add_a, &bad_add_r, &bad_add_s, &c0, CID).is_err());

    // attested_active_invite_links, invitation_provenance, fulfillment_welcome_next
    let link = VerifiedActiveInviteLink {
        invite_link_id: ENTRY_ID.to_owned(),
        invite_public_key: [7u8; 32],
        mode: InviteLinkMode::Open,
        allowed_dids: None,
        max_uses: Some(5),
        use_count: 1,
        expires_at: None,
        created_seq: 2,
        denied_did_hashes_after_created_seq: vec![[3u8; 32]],
    };
    let Extension::Unknown(_, UnknownExtension(att_bytes)) =
        recovery_attestation_extension_with_invite_links(
            CID,
            2,
            Some(&active_roster),
            true,
            Some(&[link.clone()]),
        )
        .unwrap()
    else {
        panic!("expected unknown extension");
    };
    assert_eq!(
        attested_active_invite_links(&att_bytes, CID, 2).unwrap(),
        Some(vec![link.clone()])
    );
    assert_eq!(
        attested_history_backup(&att_bytes, CID, 2).unwrap(),
        Some(true)
    );
    assert!(attested_active_invite_links(&att_bytes, "other", 2).is_err());
    assert!(attested_active_invite_links(&att_bytes, CID, 3).is_err());
    // Exact 10 distinct links allowed, 11th rejected (boundary > 10 vs >= 10)
    let make_link = |idx: u8| VerifiedActiveInviteLink {
        invite_link_id: format!("33333333-3333-4333-8333-3333333333{idx:02}"),
        invite_public_key: [idx.wrapping_add(10); 32],
        mode: InviteLinkMode::Open,
        allowed_dids: None,
        max_uses: Some(5),
        use_count: 1,
        expires_at: None,
        created_seq: 2 + u64::from(idx),
        denied_did_hashes_after_created_seq: vec![],
    };
    let ten_links: Vec<_> = (0..10u8).map(make_link).collect();
    let Extension::Unknown(_, UnknownExtension(att_ten_bytes)) =
        recovery_attestation_extension_with_invite_links(
            CID,
            2,
            Some(&active_roster),
            true,
            Some(&ten_links),
        )
        .unwrap()
    else {
        panic!("expected unknown extension");
    };
    assert_eq!(
        attested_active_invite_links(&att_ten_bytes, CID, 2)
            .unwrap()
            .unwrap()
            .len(),
        10
    );
    let mut eleven_links_json: Value = serde_json::from_slice(&att_ten_bytes).unwrap();
    let mut link11 = eleven_links_json["activeInviteLinks"][0].clone();
    link11["inviteLinkId"] = json!("33333333-3333-4333-8333-333333333399");
    link11["invitePublicKey"] = json!({ "$bytes": STANDARD.encode([0x99u8; 32]) });
    eleven_links_json["activeInviteLinks"]
        .as_array_mut()
        .unwrap()
        .push(link11);
    assert!(
        attested_active_invite_links(&serde_json::to_vec(&eleven_links_json).unwrap(), CID, 2)
            .is_err()
    );

    // roster_from_participants & attested_roster negative + stripping edge cases
    let active_with_stray = json!([
        {
            "userDid": ALICE,
            "role": "admin",
            "status": "active",
            "invitationProvenance": {
                "invitationTransitionId": "tr-x",
                "invitedByDid": BOB,
                "invitedByDeviceId": "b1",
            }
        }
    ]);
    let canonical_roster = roster_from_participants(&active_with_stray).unwrap();
    assert!(canonical_roster[ALICE]
        .get("invitationProvenance")
        .is_none());

    let mut bad_att_stray: Value = serde_json::from_slice(&att_ten_bytes).unwrap();
    bad_att_stray["roster"][ALICE]["invitationProvenance"] = json!({
        "invitationTransitionId": "tr-x",
        "invitedByDid": BOB,
        "invitedByDeviceId": "b1",
    });
    assert!(attested_roster(
        &serde_json::to_vec(&bad_att_stray).unwrap(),
        CID,
        2,
        ALICE,
        &[ALICE.to_owned()]
    )
    .is_err());

    let mut bad_att_extra: Value = serde_json::from_slice(&att_ten_bytes).unwrap();
    bad_att_extra["roster"][ALICE]["extra"] = json!(true);
    assert!(attested_roster(
        &serde_json::to_vec(&bad_att_extra).unwrap(),
        CID,
        2,
        ALICE,
        &[ALICE.to_owned()]
    )
    .is_err());

    assert!(attested_roster(&att_ten_bytes, CID, 2, BOB, &[ALICE.to_owned()]).is_err());
    assert!(attested_roster(&att_ten_bytes, CID, 2, ALICE, &[BOB.to_owned()]).is_err());
    let mut pending_own_att: Value = serde_json::from_slice(&att_ten_bytes).unwrap();
    pending_own_att["roster"][CAROL]["status"] = json!("pending");
    assert!(attested_roster(
        &serde_json::to_vec(&pending_own_att).unwrap(),
        CID,
        2,
        CAROL,
        &[ALICE.to_owned()]
    )
    .is_err());

    // invitation_provenance
    let prov = json!({
        "invitationTransitionId": "tr-1",
        "invitedByDid": ALICE,
        "invitedByDeviceId": "a1",
    });
    let creation_body = json!({
        "conversationId": CID,
        "transitionId": "tr-1",
        "actorDid": ALICE,
        "actorDeviceId": "a1",
        "next": { "conversationId": CID },
        "manifest": {
            "participants": [{ "userDid": CAROL, "status": "pending", "invitationProvenance": prov }]
        }
    });
    assert_eq!(
        invitation_provenance(SignedMutationKind::Creation, &creation_body, CID, CAROL),
        Some(prov.clone())
    );
    assert_eq!(
        invitation_provenance(SignedMutationKind::Creation, &creation_body, "other", CAROL),
        None
    );
    let policy_body = json!({
        "prior": { "conversationId": CID },
        "next": { "conversationId": CID },
        "transitionId": "tr-1",
        "actorDid": ALICE,
        "actorDeviceId": "a1",
        "participantChanges": [{
            "$type": "blue.catbird.chat.defs#addParticipant",
            "userDid": CAROL,
            "status": "pending",
            "invitationProvenance": prov,
        }]
    });
    assert_eq!(
        invitation_provenance(
            SignedMutationKind::PolicyTransition,
            &policy_body,
            CID,
            CAROL
        ),
        Some(prov.clone())
    );
    let mut bad_policy = policy_body.clone();
    bad_policy["participantChanges"][0]["$type"] =
        json!("blue.catbird.chat.defs#removeParticipant");
    assert_eq!(
        invitation_provenance(
            SignedMutationKind::PolicyTransition,
            &bad_policy,
            CID,
            CAROL
        ),
        None
    );
    let mut bad_actor = policy_body.clone();
    bad_actor["actorDeviceId"] = json!("other");
    assert_eq!(
        invitation_provenance(SignedMutationKind::PolicyTransition, &bad_actor, CID, CAROL),
        None
    );

    // fulfillment_welcome_next
    let w_bytes = b"welcome-bytes";
    let w_sha = Sha256::digest(w_bytes);
    let ful_body = json!({
        "recoveryRequestId": "req-1",
        "prior": c0,
        "next": c1,
        "manifest": {
            "leafRecoveryRequestId": "req-1",
            "leafChanges": [{
                "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                "userDid": BOB,
                "deviceId": "b1",
                "recoveryRequestId": "req-1",
            }],
            "welcomeBundle": {
                "opaqueWelcome": { "$bytes": STANDARD.encode(w_bytes) },
                "sha256": { "$bytes": STANDARD.encode(w_sha) },
                "deliveries": [{
                    "recipientDid": BOB,
                    "recipientDeviceId": "b1",
                    "provenance": { "recoveryRequestId": "req-1" },
                }],
            }
        }
    });
    assert_eq!(
        fulfillment_welcome_next(&ful_body, CID, w_bytes, BOB, "b1").unwrap(),
        canonicalize_wire_coordinate(&c1, None).unwrap()
    );
    for mut_fn in [
        Box::new(|b: &mut Value| b["prior"]["conversationId"] = json!("other"))
            as Box<dyn FnOnce(&mut Value)>,
        Box::new(|b: &mut Value| b["next"]["conversationId"] = json!("other")),
        Box::new(|b: &mut Value| b["recoveryRequestId"] = json!(7)),
        Box::new(|b: &mut Value| b["manifest"]["leafRecoveryRequestId"] = json!("other")),
        Box::new(|b: &mut Value| b["manifest"]["leafChanges"][0]["userDid"] = json!(ALICE)),
        Box::new(|b: &mut Value| b["manifest"]["welcomeBundle"]["deliveries"] = json!([])),
        Box::new(|b: &mut Value| {
            b["manifest"]["welcomeBundle"]["deliveries"][0]["recipientDid"] = json!(ALICE)
        }),
        Box::new(|b: &mut Value| {
            b["manifest"]["welcomeBundle"]["deliveries"][0]["recipientDeviceId"] = json!("b2")
        }),
        Box::new(|b: &mut Value| {
            b["manifest"]["welcomeBundle"]["deliveries"][0]["provenance"]["recoveryRequestId"] =
                json!("other")
        }),
        Box::new(|b: &mut Value| {
            b["manifest"]["welcomeBundle"]["opaqueWelcome"] =
                json!({ "$bytes": STANDARD.encode(b"tampered") })
        }),
        Box::new(|b: &mut Value| {
            b["manifest"]["welcomeBundle"]["sha256"] =
                json!({ "$bytes": STANDARD.encode([0u8; 32]) })
        }),
    ] {
        let mut bad = ful_body.clone();
        mut_fn(&mut bad);
        assert!(fulfillment_welcome_next(&bad, CID, w_bytes, BOB, "b1").is_err());
    }
}

#[test]
fn chat_wire_0x0010_mls_commit_i4_signed_mutation_and_i13_kill_all_mutants() {
    let provider = OpenMlsRustCrypto::default();
    let caps = Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CLEAN_CHAT_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    );
    let alice_did = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
    let alice_dev = "11111111-1111-4111-8111-111111111111";
    let bob_did = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";
    let bob_dev = "22222222-2222-4222-8222-222222222222";

    let alice_signer = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm()).unwrap();
    alice_signer.store(provider.storage()).unwrap();
    let alice_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{alice_did}#{alice_dev}").into_bytes()).into(),
        signature_key: alice_signer.public().into(),
    };
    let bob_signer = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm()).unwrap();
    bob_signer.store(provider.storage()).unwrap();
    let bob_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{bob_did}#{bob_dev}").into_bytes()).into(),
        signature_key: bob_signer.public().into(),
    };
    let bob_kp = KeyPackage::builder()
        .leaf_node_capabilities(caps.clone())
        .build(CLEAN_CHAT_CIPHERSUITE, &provider, &bob_signer, bob_cred)
        .unwrap();
    let bob_kp_ref = bob_kp.key_package().hash_ref(provider.crypto()).unwrap();

    // require_recovery_key_package
    let kp_auth = json!({
        "requesterDid": bob_did,
        "requesterDeviceId": bob_dev,
        "keyId": derive_key_id(bob_signer.public()),
    });
    require_recovery_key_package(
        &kp_auth,
        bob_kp.key_package(),
        bob_kp_ref.as_slice(),
        bob_signer.public(),
        &provider,
    )
    .unwrap();
    assert!(require_recovery_key_package(
        &kp_auth,
        bob_kp.key_package(),
        &[0u8; 32],
        bob_signer.public(),
        &provider
    )
    .is_err());
    assert!(require_recovery_key_package(
        &kp_auth,
        bob_kp.key_package(),
        bob_kp_ref.as_slice(),
        alice_signer.public(),
        &provider
    )
    .is_err());
    let mut bad_auth = kp_auth.clone();
    bad_auth["keyId"] = json!("wrong-kid");
    assert!(require_recovery_key_package(
        &bad_auth,
        bob_kp.key_package(),
        bob_kp_ref.as_slice(),
        bob_signer.public(),
        &provider
    )
    .is_err());
    let mut bad_did = kp_auth.clone();
    bad_did["requesterDid"] = json!(alice_did);
    assert!(require_recovery_key_package(
        &bad_did,
        bob_kp.key_package(),
        bob_kp_ref.as_slice(),
        bob_signer.public(),
        &provider
    )
    .is_err());

    // Create real 0x0010 group and check require_coordinate_names_group, authorized_leaf_key, verify_staged_commit_pds_map_i4, verify_staged_commit_slice_i4
    let mut group = MlsGroup::builder()
        .with_group_id(GroupId::from_slice(&[0x11u8; 32]))
        .ciphersuite(CLEAN_CHAT_CIPHERSUITE)
        .with_capabilities(caps)
        .use_ratchet_tree_extension(true)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(&provider, &alice_signer, alice_cred)
        .unwrap();

    let (gch, tag) = compute_group_context_hash_and_tag(&group, &provider).unwrap();
    let coord = json!({
        "conversationId": CID,
        "generation": 0,
        "stateVersion": 0,
        "groupId": { "$bytes": STANDARD.encode(group.group_id().as_slice()) },
        "epoch": group.epoch().as_u64(),
        "groupContextHash": { "$bytes": STANDARD.encode(&gch) },
        "confirmationTag": { "$bytes": STANDARD.encode(&tag) },
        "lifecycle": "active",
    });
    require_coordinate_names_group(&coord, &group, &provider).unwrap();
    for field in ["groupId", "epoch", "groupContextHash", "confirmationTag"] {
        let mut bad = coord.clone();
        bad[field] = if field == "epoch" {
            json!(99)
        } else {
            json!({ "$bytes": STANDARD.encode([0xEEu8; 32]) })
        };
        assert!(
            require_coordinate_names_group(&bad, &group, &provider).is_err(),
            "{field}"
        );
    }

    let mut auth_map = BTreeMap::new();
    auth_map.insert(
        alice_did.to_owned(),
        vec![(alice_dev.to_owned(), alice_signer.public().to_vec())],
    );
    auth_map.insert(
        bob_did.to_owned(),
        vec![(bob_dev.to_owned(), bob_signer.public().to_vec())],
    );
    assert_eq!(
        authorized_leaf_key(&group, alice_did, alice_dev, &auth_map).unwrap(),
        alice_signer.public()
    );
    assert!(authorized_leaf_key(&group, alice_did, "other", &auth_map).is_err());
    assert!(authorized_leaf_key(&group, bob_did, bob_dev, &auth_map).is_err());

    // Stage Add commit & verify via I4 helpers
    let (commit_msg, _welcome, _gi) = group
        .add_members(&provider, &alice_signer, &[bob_kp.key_package().clone()])
        .unwrap();
    let commit_bytes = commit_msg.tls_serialize_detached().unwrap();
    let _alice_mirror = {
        group.merge_pending_commit(&provider).unwrap();
        let upd_bundle = group
            .self_update(&provider, &alice_signer, LeafNodeParameters::default())
            .unwrap();
        group.merge_pending_commit(&provider).unwrap();
        upd_bundle.into_commit()
    };

    // Build a second 0x0010 group to stage an unmerged commit cleanly on a receiver:
    let alice2_prov = OpenMlsRustCrypto::default();
    let bob2_prov = OpenMlsRustCrypto::default();
    let alice2_signer =
        SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm()).unwrap();
    alice2_signer.store(alice2_prov.storage()).unwrap();
    let bob2_signer = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm()).unwrap();
    bob2_signer.store(bob2_prov.storage()).unwrap();
    let a2_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{alice_did}#{alice_dev}").into_bytes()).into(),
        signature_key: alice2_signer.public().into(),
    };
    let b2_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{bob_did}#{bob_dev}").into_bytes()).into(),
        signature_key: bob2_signer.public().into(),
    };
    let caps2 = Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CLEAN_CHAT_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    );
    let b2_kp = KeyPackage::builder()
        .leaf_node_capabilities(caps2.clone())
        .build(CLEAN_CHAT_CIPHERSUITE, &bob2_prov, &bob2_signer, b2_cred)
        .unwrap();
    let mut g_a2 = MlsGroup::new(
        &alice2_prov,
        &alice2_signer,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(CLEAN_CHAT_CIPHERSUITE)
            .capabilities(caps2)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build(),
        a2_cred,
    )
    .unwrap();
    let (_c, w_msg, _gi) = g_a2
        .add_members(&alice2_prov, &alice2_signer, &[b2_kp.key_package().clone()])
        .unwrap();
    g_a2.merge_pending_commit(&alice2_prov).unwrap();
    let MlsMessageBodyIn::Welcome(w) =
        MlsMessageIn::tls_deserialize_exact(&w_msg.tls_serialize_detached().unwrap())
            .unwrap()
            .extract()
    else {
        panic!("expected welcome");
    };
    let mut g_b2 = StagedWelcome::new_from_welcome(
        &bob2_prov,
        &MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build(),
        w,
        None,
    )
    .unwrap()
    .into_group(&bob2_prov)
    .unwrap();

    // Alice2 sends a SelfUpdate commit; Bob2 processes it into a StagedCommit
    let upd_bundle = g_a2
        .self_update(&alice2_prov, &alice2_signer, LeafNodeParameters::default())
        .unwrap();
    let upd_bytes = upd_bundle.into_commit().tls_serialize_detached().unwrap();
    let pm = g_b2
        .process_message(
            &bob2_prov,
            ProtocolMessage::try_from(MlsMessageIn::tls_deserialize_exact(&upd_bytes).unwrap())
                .unwrap(),
        )
        .unwrap();
    let sender = pm.sender().clone();
    let ProcessedMessageContent::StagedCommitMessage(staged) = pm.into_content() else {
        panic!("expected staged commit");
    };
    let mut auth2 = BTreeMap::new();
    auth2.insert(
        alice_did.to_owned(),
        vec![(alice_dev.to_owned(), alice2_signer.public().to_vec())],
    );
    auth2.insert(
        bob_did.to_owned(),
        vec![(bob_dev.to_owned(), bob2_signer.public().to_vec())],
    );
    let slice_keys = vec![
        AuthorizedPeerDeviceKey {
            did: alice_did.to_owned(),
            device_id: alice_dev.to_owned(),
            signature_public_key: alice2_signer.public().to_vec(),
        },
        AuthorizedPeerDeviceKey {
            did: bob_did.to_owned(),
            device_id: bob_dev.to_owned(),
            signature_public_key: bob2_signer.public().to_vec(),
        },
    ];
    verify_staged_commit_pds_map_i4(&g_b2, &sender, &staged, &auth2).unwrap();
    verify_staged_commit_slice_i4(&g_b2, &sender, &staged, &slice_keys).unwrap();
    assert!(
        verify_staged_commit_pds_map_i4(&g_b2, &Sender::NewMemberCommit, &staged, &auth2).is_err()
    );
    assert!(verify_staged_commit_pds_map_i4(&g_b2, &sender, &staged, &BTreeMap::new()).is_err());
    assert!(verify_staged_commit_slice_i4(&g_b2, &sender, &staged, &[]).is_err());
    g_b2.merge_staged_commit(&bob2_prov, *staged).unwrap();
    g_a2.merge_pending_commit(&alice2_prov).unwrap();

    // verify_leaf_pds_map_i4 direct scoped/unscoped/negative checks
    assert_eq!(
        verify_leaf_pds_map_i4(
            format!("{alice_did}#{alice_dev}").as_bytes(),
            alice2_signer.public(),
            &auth2
        )
        .unwrap(),
        (alice_did.to_owned(), alice_dev.to_owned())
    );
    assert_eq!(
        verify_leaf_pds_map_i4(alice_did.as_bytes(), alice2_signer.public(), &auth2).unwrap(),
        (alice_did.to_owned(), String::new())
    );
    assert!(verify_leaf_pds_map_i4(
        format!("{alice_did}#{alice_dev}").as_bytes(),
        bob2_signer.public(),
        &auth2
    )
    .is_err());
    assert!(verify_leaf_pds_map_i4(
        format!("{alice_did}#other").as_bytes(),
        alice2_signer.public(),
        &auth2
    )
    .is_err());
    assert!(verify_leaf_pds_map_i4(CAROL.as_bytes(), alice2_signer.public(), &auth2).is_err());

    // verify_staged_commit_pds_map_i4 AddProposal rejection when new member leaf key mismatches PDS map
    let carol_prov = OpenMlsRustCrypto::default();
    let carol_signer = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm()).unwrap();
    carol_signer.store(carol_prov.storage()).unwrap();
    let carol_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{CAROL}#c1").into_bytes()).into(),
        signature_key: carol_signer.public().into(),
    };
    let carol_kp = KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[CLEAN_CHAT_CIPHERSUITE]),
            Some(&[]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        ))
        .build(
            CLEAN_CHAT_CIPHERSUITE,
            &carol_prov,
            &carol_signer,
            carol_cred,
        )
        .unwrap();
    let (add_carol_commit, _, _) = g_a2
        .add_members(
            &alice2_prov,
            &alice2_signer,
            &[carol_kp.key_package().clone()],
        )
        .unwrap();
    let add_carol_bytes = add_carol_commit.tls_serialize_detached().unwrap();
    let pm_add = g_b2
        .process_message(
            &bob2_prov,
            ProtocolMessage::try_from(
                MlsMessageIn::tls_deserialize_exact(&add_carol_bytes).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let add_sender = pm_add.sender().clone();
    let ProcessedMessageContent::StagedCommitMessage(staged_add) = pm_add.into_content() else {
        panic!("expected staged add commit");
    };
    let mut auth_wrong_carol = auth2.clone();
    auth_wrong_carol.insert(
        CAROL.to_owned(),
        vec![("c1".to_owned(), bob2_signer.public().to_vec())],
    );
    assert!(
        verify_staged_commit_pds_map_i4(&g_b2, &add_sender, &staged_add, &auth_wrong_carol)
            .is_err()
    );
    let mut auth_with_carol = auth2.clone();
    auth_with_carol.insert(
        CAROL.to_owned(),
        vec![("c1".to_owned(), carol_signer.public().to_vec())],
    );
    verify_staged_commit_pds_map_i4(&g_b2, &add_sender, &staged_add, &auth_with_carol).unwrap();

    let _ = commit_bytes;

    // signed_entry_kind + verify_signed_mutation_body(_and_digest)
    let op_id = "00000000-0000-4000-8000-00000000e501";
    let key_id = derive_key_id(alice_signer.public());
    let body = json!({
        "$type": "blue.catbird.chat.defs#policyTransitionBody",
        "signatureDomain": "CATBIRD-CHAT-POLICY\0",
        "transitionId": op_id,
        "actorDid": alice_did,
        "actorDeviceId": alice_dev,
        "authGeneration": 1,
        "idempotencyKey": op_id,
        "keyId": key_id,
        "signedAt": "2026-11-13T00:00:00.000Z",
        "prior": coord,
        "next": sample_coord(CID, 0, 1, 0, 1),
        "participantChanges": [{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": bob_did,
            "role": "admin",
        }],
    });
    let mut wrong_kind_body = body.clone();
    wrong_kind_body["participantChanges"] = json!([]);
    let prepared = sign_clean_chat_mutation(
        alice_did,
        alice_dev,
        Some(1),
        CanonicalOperation::SubmitTransition,
        &body,
        &alice_signer,
    )
    .unwrap();
    let submitted: Value = serde_json::from_slice(&prepared.body.unwrap()).unwrap();
    let signed = &submitted["signedRequest"];

    let (verified_body, digest) = verify_signed_mutation_body_and_digest(
        signed,
        SignedMutationKind::PolicyTransition,
        alice_signer.public(),
    )
    .unwrap();
    assert_eq!(verified_body["transitionId"], op_id);
    assert_ne!(digest, [0u8; 32]);
    assert_ne!(digest, [1u8; 32]);
    assert_eq!(
        verify_signed_mutation_body(
            signed,
            SignedMutationKind::PolicyTransition,
            alice_signer.public()
        )
        .unwrap(),
        verified_body
    );
    assert!(verify_signed_mutation_body_and_digest(
        signed,
        SignedMutationKind::CommitTransition,
        alice_signer.public()
    )
    .is_err());
    let (_, own_digest) = verify_own_commit_body_and_digest(signed, alice_signer.public()).unwrap();
    assert_eq!(own_digest, digest);

    let entry_ok = json!({
        "$type": entry_kind_of(SignedMutationKind::PolicyTransition).unwrap(),
        "signedRequest": signed,
    });
    assert_eq!(
        signed_entry_kind(&entry_ok).unwrap(),
        SignedMutationKind::PolicyTransition
    );
    let entry_unlabelled = json!({ "signedRequest": signed });
    assert_eq!(
        signed_entry_kind(&entry_unlabelled).unwrap(),
        SignedMutationKind::PolicyTransition
    );
    let entry_relabelled = json!({
        "$type": entry_kind_of(SignedMutationKind::CommitTransition).unwrap(),
        "signedRequest": signed,
    });
    assert!(signed_entry_kind(&entry_relabelled).is_err());

    // parse_and_verify_i13_sequencer_receipt original_sender_attestation & field mismatches
    let r_signer = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let r_pub = sec1(&r_signer);
    let receipt = signed_receipt(
        &r_signer,
        &format!("{SEQUENCER}#mls-receipt-1"),
        4,
        &[7u8; 32],
    );
    let (seq, gen, archived_json) = parse_and_verify_i13_sequencer_receipt(
        &receipt, &r_pub, SEQUENCER, CID, &[7u8; 32], 3, ENTRY_ID, ENTRY_ID, &[9u8; 32], None,
    )
    .unwrap();
    assert_eq!((seq, gen), (4, 0));
    assert!(archived_json.contains(ENTRY_ID));
    assert!(parse_and_verify_i13_sequencer_receipt(
        &receipt, &r_pub, SEQUENCER, CID, &[7u8; 32], 3, ENTRY_ID, ENTRY_ID, &[8u8; 32], None
    )
    .is_err());
    assert!(parse_and_verify_i13_sequencer_receipt(
        &receipt,
        &sec1(&p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap()),
        SEQUENCER,
        CID,
        &[7u8; 32],
        3,
        ENTRY_ID,
        ENTRY_ID,
        &[9u8; 32],
        None
    )
    .is_err());

    // parse_and_verify_i13_sequencer_receipt with Some(original_sender_attestation)
    let sender_sk = ed25519_dalek::SigningKey::from_bytes(&[0x31u8; 32]);
    let sender_pk = sender_sk.verifying_key().to_bytes();
    let att_msg = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
        "did:plc:sender",
        "device",
        &sender_pk,
        CID,
        ENTRY_ID,
        &[9u8; 32],
    );
    let valid_att = catbird_mls::messaging::receive::OriginalSenderArchiveAttestationEnvelope {
        sender_did: "did:plc:sender".to_owned(),
        sender_device_id: "device".to_owned(),
        sender_transport_public_key: sender_pk.to_vec(),
        signature: sender_sk.sign(&att_msg).to_bytes().to_vec(),
    };
    parse_and_verify_i13_sequencer_receipt(
        &receipt,
        &r_pub,
        SEQUENCER,
        CID,
        &[7u8; 32],
        3,
        ENTRY_ID,
        ENTRY_ID,
        &[9u8; 32],
        Some(&valid_att),
    )
    .unwrap();

    let mut wrong_did_att = valid_att.clone();
    wrong_did_att.sender_did = ALICE.to_owned();
    assert!(parse_and_verify_i13_sequencer_receipt(
        &receipt,
        &r_pub,
        SEQUENCER,
        CID,
        &[7u8; 32],
        3,
        ENTRY_ID,
        ENTRY_ID,
        &[9u8; 32],
        Some(&wrong_did_att),
    )
    .is_err());

    let mut wrong_dev_att = valid_att.clone();
    wrong_dev_att.sender_device_id = "other-device".to_owned();
    assert!(parse_and_verify_i13_sequencer_receipt(
        &receipt,
        &r_pub,
        SEQUENCER,
        CID,
        &[7u8; 32],
        3,
        ENTRY_ID,
        ENTRY_ID,
        &[9u8; 32],
        Some(&wrong_dev_att),
    )
    .is_err());

    let mut bad_sig_att = valid_att.clone();
    bad_sig_att.signature[0] ^= 0xff;
    assert!(parse_and_verify_i13_sequencer_receipt(
        &receipt,
        &r_pub,
        SEQUENCER,
        CID,
        &[7u8; 32],
        3,
        ENTRY_ID,
        ENTRY_ID,
        &[9u8; 32],
        Some(&bad_sig_att),
    )
    .is_err());
}
