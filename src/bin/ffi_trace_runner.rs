//! Lane S5: Pure-Rust deterministic JSON trace generator, Pure-Rust executor, and
//! local HTTP transport proxy for the Swift/UniFFI differential trace driver.
//!
//! Invoked by `tools/ffi-diff-runner` via:
//!   ffi_trace_runner generate --count 50 --seed <u64> --out <traces.jsonl>
//!   ffi_trace_runner run-rust --traces <traces.jsonl> --out <rust_outcomes.jsonl>
//!   ffi_trace_runner serve-proxy --traces <traces.jsonl> --port-file <port_file>

#![cfg(feature = "labyrinth")]

#[path = "../../tests/support/circles_live_platform.rs"]
mod circles_live_platform;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use catbird_mls::canonical_transport::CanonicalOperation;
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::client::{
    account_did_hash_hex, evaluate_spaces_eligibility, invite_link, parse_invite_link_url,
    SpacesEligibilityInput, SpacesUnavailableReason, REQUIRED_LABYRINTH_OAUTH_SCOPES,
};
use catbird_mls::ffi::circles_ffi::{
    CircleKeyWrapRequest, CirclePostOpenRequest, CirclePostSealRequest,
};
use catbird_mls::messaging::receive::{
    OriginalSenderArchiveAttestationEnvelope, PrivateMessagePlaintextEnvelope,
};
use catbird_mls::push::{
    process_push_notification, AuthorizedPeerDeviceKey, FetchedPushEntry, PushFetchBundle,
    PushFetchTransport, PushKeystore, PushWakePayload,
};
use catbird_mls::storage::{
    ConversationRow, GroupMetadataRow, MlsAccountDb, OpenMlsKvProvider, OpenMlsKvStorage, OpenMode,
    RusqliteKvBackend,
};
use catbird_mls::{
    CatbirdMlsClient, CatbirdMlsClientConfig, CircleOwnerStateDto, MLSError, PlatformHttpHeader,
    PlatformHttpRequest, PlatformHttpResponse, PlatformKeyStore, PlatformTransport,
};
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{signatures::Signer as _, OpenMlsProvider};
use p256::ecdsa::SigningKey as P256SigningKey;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CIPHERSUITE: Ciphersuite = catbird_mls::CLEAN_CHAT_CIPHERSUITE;
const DS_DID: &str = "did:web:ds.circles.test";
const DS_URL: &str = "https://ds.circles.test";
const PDS_URL: &str = "https://pds.circles.test";
const BASE32_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let mut p = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        p.push(format!("catbird-s5-diff-{label}-{pid}-{nanos}"));
        std::fs::create_dir_all(&p).expect("create temp root");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn deterministic_plc_did(rng: &mut StdRng, prefix: &str) -> String {
    let mut s = String::with_capacity(32);
    s.push_str("did:plc:");
    s.push_str(prefix);
    while s.len() < 32 {
        let idx = (rng.next_u32() as usize) % BASE32_ALPHABET.len();
        s.push(BASE32_ALPHABET[idx] as char);
    }
    s
}

fn deterministic_uuid_v4(rng: &mut StdRng) -> String {
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(b).hyphenated().to_string()
}

fn deterministic_tid(rng: &mut StdRng) -> String {
    const LEAD: &[u8] = b"234567abcdefghij";
    let mut out = String::with_capacity(13);
    out.push(LEAD[(rng.next_u32() as usize) % LEAD.len()] as char);
    for _ in 0..12 {
        out.push(BASE32_ALPHABET[(rng.next_u32() as usize) % BASE32_ALPHABET.len()] as char);
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiffTrace {
    trace_id: u64,
    seed: u64,
    account_did: String,
    web_did_mixed: String,
    invalid_did: String,
    invite_link_id: String,
    invite_secret_hex: String,
    invite_sequencer_did: String,
    invite_url: String,
    invite_fragment: String,
    spaces_input: SpacesInputTrace,
    client_device_id: String,
    push_fixture: PushFixtureTrace,
    owner_state: OwnerStateTrace,
    circles: CirclesTrace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpacesInputTrace {
    account_did: String,
    pds_endpoint: String,
    pds_supports_spaces: bool,
    granted_oauth_scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PushFixtureTrace {
    owner_did: String,
    sender_did: String,
    sender_device_id: String,
    sender_pub_b64: String,
    account_did_hash: String,
    db_key_hex: String,
    db_b64: String,
    conversation_id: String,
    group_id_hex: String,
    expected_epoch: u64,
    message_id: String,
    entry_seq: i64,
    fetch_required: bool,
    inline_ciphertext_b64: Option<String>,
    fetched_entries: Vec<FetchedEntryTrace>,
    expected_body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FetchedEntryTrace {
    entry_id: String,
    seq: i64,
    epoch: i64,
    entry_kind: String,
    sender_did: String,
    mls_bytes_b64: String,
    signed_request_b64: Option<String>,
    sequencer_receipt_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OwnerStateTrace {
    circle_id: String,
    space_uri: String,
    member_did: String,
    carol_did: String,
    v1_updated_at: String,
    v2_updated_at: String,
    v3_updated_at: String,
    rotate_acl: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CirclesTrace {
    owner_did: String,
    member_did: String,
    owner_device_id: String,
    member_device_id: String,
    circle_id: String,
    space_uri: String,
    circle_key_hex: String,
    post_uri: String,
    created_at: String,
    post_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TraceOutcome {
    trace_id: u64,
    did_hash_plc: String,
    did_hash_web: String,
    invalid_did_rejected: bool,
    invite_url_parsed: ParsedInviteOutcome,
    invite_fragment_parsed: ParsedInviteOutcome,
    spaces_eligible: bool,
    spaces_reason: String,
    spaces_missing_count: usize,
    lifecycle: LifecycleOutcome,
    push_0x0010: PushOutcome,
    crdt_owner_state: OwnerStateOutcome,
    circles: CirclesOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ParsedInviteOutcome {
    invite_link_id: String,
    sequencer_did: String,
    canonical_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LifecycleOutcome {
    account_did_hash: String,
    bg_handle_closed: bool,
    is_closed_after_bg: bool,
    is_closed_after_resume: bool,
    wakeup_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PushOutcome {
    message_id: String,
    conversation_id: String,
    group_id_hex: String,
    sender_did: String,
    body: String,
    epoch: i64,
    seq: i64,
    darwin_notification_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OwnerStateOutcome {
    circle_id: String,
    space_uri: String,
    current_key_version: u64,
    joined_at_version_json: String,
    pending_ops_json: String,
    updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CirclesOutcome {
    wrapped_rkey: String,
    excluded_count: usize,
    opened_circle_key_hex: String,
    opened_circle_id: String,
    opened_key_version: u64,
    derived_post_key_hex: String,
    decrypted_post_text: String,
    decrypted_created_at: String,
}

fn push_coords<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    cid: &str,
    state_version: u64,
) -> Value {
    let (gch, tag) =
        catbird_mls::client::chat_wire::compute_group_context_hash_and_tag(group, provider)
            .unwrap();
    json!({
        "conversationId": cid,
        "generation": 0,
        "stateVersion": state_version,
        "groupId": { "$bytes": STANDARD.encode(group.group_id().as_slice()) },
        "epoch": group.epoch().as_u64(),
        "groupContextHash": { "$bytes": STANDARD.encode(gch) },
        "confirmationTag": { "$bytes": STANDARD.encode(tag) },
        "lifecycle": "active",
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_i13_receipt_json(
    key: &P256SigningKey,
    sequencer_did: &str,
    kid: &str,
    conversation_id: &str,
    generation: u64,
    group_id: &[u8],
    epoch: u64,
    sender_did: &str,
    sender_device_id: &str,
    entry_id: &str,
    commitment: &[u8; 32],
    seq: u64,
) -> Value {
    let payload = labyrinth_protocol::receipt::SequencerReceiptPayload {
        sequencer_did: sequencer_did.to_string(),
        conversation_id: conversation_id.to_string(),
        group_id: group_id.to_vec(),
        epoch,
        sender_device_did_url: format!("{sender_did}#{sender_device_id}"),
        entry_id: entry_id.to_string(),
        archive_commitment: *commitment,
        seq,
        issued_at_ms: 1_700_000_000_001,
    };
    let signed = labyrinth_protocol::receipt::sign_sequencer_receipt(key, kid, &payload).unwrap();
    json!({
        "conversationId": conversation_id,
        "generation": generation,
        "groupId": { "$bytes": STANDARD.encode(group_id) },
        "epoch": epoch,
        "senderDid": sender_did,
        "senderDeviceId": sender_device_id,
        "entryId": entry_id,
        "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
        "seq": seq,
        "issuedAtMs": 1_700_000_000_001i64,
        "sequencerDid": sequencer_did,
        "kid": kid,
        "signature": { "$bytes": STANDARD.encode(signed.signature) },
    })
}

fn generate_push_fixture(trace_id: u64, rng: &mut StdRng) -> PushFixtureTrace {
    let tmp = TempRoot::new(&format!("gen-{trace_id}"));
    let owner_did = deterministic_plc_did(rng, "pown");
    let sender_did = deterministic_plc_did(rng, "psnd");
    let sender_device_id = deterministic_uuid_v4(rng);
    let account_did_hash = account_did_hash_hex(&owner_did).unwrap();
    let conversation_id = deterministic_uuid_v4(rng);
    let message_id = deterministic_uuid_v4(rng);

    let mut db_key = [0u8; 32];
    rng.fill_bytes(&mut db_key);
    let mut bob_key = [0u8; 32];
    rng.fill_bytes(&mut bob_key);
    let mut group_id_bytes = [0u8; 32];
    rng.fill_bytes(&mut group_id_bytes);

    let mut seq_key_bytes = [0x34u8; 32];
    seq_key_bytes[1..9].copy_from_slice(&trace_id.to_be_bytes());
    let sequencer_signer = P256SigningKey::from_bytes((&seq_key_bytes).into()).unwrap();
    let seq_point = sequencer_signer.verifying_key().to_encoded_point(true);
    let mut codec_prefixed = vec![0x80u8, 0x24];
    codec_prefixed.extend_from_slice(seq_point.as_bytes());
    let sequencer_pub_multibase = multibase::encode(multibase::Base::Base58Btc, &codec_prefixed);

    let alice_root = tmp.path().join("alice");
    let alice_db_path = alice_root
        .join("catbird-mls")
        .join(format!("{account_did_hash}.db"));
    let bob_db_path = tmp.path().join("bob.db");

    let alice_signer = SignatureKeyPair::new(SignatureScheme::from(CIPHERSUITE)).unwrap();
    let bob_signer = SignatureKeyPair::new(SignatureScheme::from(CIPHERSUITE)).unwrap();

    let bob_db = MlsAccountDb::open_native(&bob_db_path, &bob_key, OpenMode::App).unwrap();
    let bob_kp = bob_db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = OpenMlsKvProvider::new(storage)?;
            bob_signer.store(provider.storage()).unwrap();
            let cred =
                BasicCredential::new(format!("{sender_did}#{sender_device_id}").into_bytes());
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

    let alice_db = MlsAccountDb::open_native(&alice_db_path, &db_key, OpenMode::App).unwrap();
    let welcome_bytes = alice_db
        .write_tx(|tx| {
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = OpenMlsKvProvider::new(storage)?;
            alice_signer.store(provider.storage()).unwrap();
            let cred = BasicCredential::new(format!("{owner_did}#dev-alice").into_bytes());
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
            let now_ms = 1_760_000_000_000i64 + (trace_id as i64) * 1_000;
            tx.put_account_meta(
                &format!("conversation_coords:{conversation_id}"),
                &push_coords(&group, &provider, &conversation_id, 1).to_string(),
                now_ms,
            )?;
            tx.put_account_meta("owner_did", &owner_did, now_ms)?;
            tx.put_account_meta(
                "device_id",
                &deterministic_uuid_v4(&mut StdRng::seed_from_u64(trace_id + 9000)),
                now_ms,
            )?;
            tx.put_account_meta(
                "enrolled_signer_json",
                &serde_json::to_string(&alice_signer).unwrap(),
                now_ms,
            )?;
            tx.put_account_meta(
                "did_doc:did:web:ds.example",
                &json!({
                    "id": "did:web:ds.example",
                    "verificationMethod": [{
                        "id": "did:web:ds.example#mls-receipt-1",
                        "type": "Multikey",
                        "controller": "did:web:ds.example",
                        "publicKeyMultibase": sequencer_pub_multibase,
                    }],
                })
                .to_string(),
                now_ms,
            )?;
            tx.put_account_meta(
                "did_doc_meta:did:web:ds.example",
                &json!({
                    "source": "strict-v1",
                    "fetchedAtMs": chrono::Utc::now().timestamp_millis(),
                })
                .to_string(),
                now_ms,
            )?;
            let auth_json = serde_json::to_string(&vec![AuthorizedPeerDeviceKey {
                did: sender_did.clone(),
                device_id: sender_device_id.clone(),
                signature_public_key: bob_signer.public().to_vec(),
            }])
            .unwrap();
            tx.put_account_meta(
                &format!("authorized_device_keys:{sender_did}"),
                &auth_json,
                now_ms,
            )?;
            tx.put_account_meta(
                &format!("verified_device_directory_v1:{sender_did}"),
                &hex::encode(Sha256::digest(auth_json.as_bytes())),
                now_ms,
            )?;
            tx.upsert_conversation(&ConversationRow {
                conversation_id: conversation_id.clone(),
                group_id: group_id_bytes.to_vec(),
                generation: 0,
                epoch: group.epoch().as_u64() as i64,
                last_seq: 1,
                sequencer_did: "did:web:ds.example".to_owned(),
                space_uri: None,
                title: Some(format!("Diff Group #{trace_id}")),
                unread_count: 0,
                updated_at_ms: now_ms,
            })?;
            tx.upsert_group_metadata(&GroupMetadataRow {
                conversation_id: conversation_id.clone(),
                metadata_version: 1,
                epoch: group.epoch().as_u64() as i64,
                title: Some(format!("Diff Group #{trace_id}")),
                description: None,
                avatar_setter_did: None,
                avatar_blob_cid: None,
                avatar_sym_key: None,
                avatar_sha256: None,
                avatar_mime_type: None,
                metadata_json: format!(r#"{{"version":1,"title":"Diff Group #{trace_id}"}}"#),
                updated_at_ms: now_ms,
            })?;
            Ok(welcome.tls_serialize_detached().unwrap())
        })
        .unwrap();
    alice_db.prepare_for_background().unwrap();
    drop(alice_db);
    let db_b64 = STANDARD.encode(std::fs::read(&alice_db_path).unwrap());

    let fetch_required = trace_id % 2 == 1;
    let commit_steps = if fetch_required {
        1 + (rng.next_u32() % 2) as usize
    } else {
        0
    };
    let expected_body = format!(
        "diff-0x0010-msg trace={} salt={:08x}",
        trace_id,
        rng.next_u32()
    );

    let (inline_ciphertext_b64, fetched_entries, expected_epoch, entry_seq) = bob_db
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

            let convo_uuid = uuid::Uuid::parse_str(&conversation_id).unwrap();
            let cid_b64 = STANDARD.encode(convo_uuid.as_bytes());
            let mut entries = Vec::new();
            let mut seq_cursor = 2i64;
            let mut state_version = 1u64;
            for step in 0..commit_steps {
                let transition_id = deterministic_uuid_v4(&mut StdRng::seed_from_u64(
                    trace_id * 1000 + step as u64 + 77,
                ));
                let prior_coord = push_coords(&group, &provider, &conversation_id, state_version);
                let mut aad_prior = prior_coord.clone();
                aad_prior["conversationId"] = json!(cid_b64);
                let aad_val = json!({
                    "protocolVersion": "1",
                    "conversationId": cid_b64,
                    "generation": 0,
                    "transitionId": STANDARD.encode(uuid::Uuid::parse_str(&transition_id).unwrap().as_bytes()),
                    "prior": aad_prior,
                });
                group.set_aad(
                    catbird_mls::canonical_transport::canonical_commit_aad_bytes(&aad_val)
                        .unwrap(),
                );
                let pre_epoch = group.epoch().as_u64() as i64;
                let bundle = group
                    .self_update(&provider, &bob_signer, LeafNodeParameters::default())
                    .unwrap();
                let commit_bytes = bundle.into_commit().tls_serialize_detached().unwrap();
                group.merge_pending_commit(&provider).unwrap();
                state_version += 1;
                let next_coord = push_coords(&group, &provider, &conversation_id, state_version);
                let next_gch =
                    catbird_mls::client::chat_wire::json_bytes(&next_coord["groupContextHash"])
                        .unwrap();
                let next_ctag =
                    catbird_mls::client::chat_wire::json_bytes(&next_coord["confirmationTag"])
                        .unwrap();
                let meta_snap =
                    catbird_mls::client::chat_wire::build_encrypted_metadata_snapshot_json_with_nonce(
                        &[0x42u8; 32],
                        &group_id_bytes,
                        &convo_uuid,
                        0,
                        next_coord["epoch"].as_u64().unwrap(),
                        &next_gch,
                        &next_ctag,
                        &transition_id,
                        state_version,
                        1,
                        &sender_did,
                        &sender_device_id,
                        1,
                        bob_signer.public(),
                        &format!("Diff Group #{trace_id}"),
                        "",
                        None,
                        [0x11u8; 12],
                    )
                    .unwrap();
                let body = json!({
                    "$type": "blue.catbird.chat.defs#commitTransitionBody",
                    "signatureDomain": "CATBIRD-CHAT-COMMIT\0",
                    "transitionId": transition_id,
                    "idempotencyKey": transition_id,
                    "actorDid": sender_did,
                    "actorDeviceId": sender_device_id,
                    "keyId": URL_SAFE_NO_PAD.encode(Sha256::digest(bob_signer.public())),
                    "authGeneration": 1,
                    "signedAt": "2026-12-13T12:00:00.000Z",
                    "prior": prior_coord,
                    "next": next_coord,
                    "aad": aad_val,
                    "manifest": {
                        "participantChanges": [],
                        "leafChanges": [],
                    },
                    "commit": {
                        "framing": "mlsMessage",
                        "contentType": "publicMessageCommit",
                        "bytes": { "$bytes": STANDARD.encode(&commit_bytes) },
                        "sha256": STANDARD.encode(Sha256::digest(&commit_bytes)),
                    },
                    "metadataSnapshot": meta_snap,
                });
                let prep = catbird_mls::client::chat_wire::sign_clean_chat_mutation(
                    &sender_did,
                    &sender_device_id,
                    Some(1),
                    CanonicalOperation::SubmitTransition,
                    &body,
                    &bob_signer,
                )
                .unwrap();
                let wire_val: Value = serde_json::from_slice(&prep.body.unwrap()).unwrap();
                let signed_req = wire_val["signedRequest"].clone();
                let (_, digest) =
                    catbird_mls::client::chat_wire::verify_signed_mutation_body_and_digest(
                        &signed_req,
                        SignedMutationKind::CommitTransition,
                        bob_signer.public(),
                    )
                    .unwrap();
                let receipt = sign_i13_receipt_json(
                    &sequencer_signer,
                    "did:web:ds.example",
                    "did:web:ds.example#mls-receipt-1",
                    &conversation_id,
                    0,
                    &group_id_bytes,
                    next_coord["epoch"].as_u64().unwrap(),
                    &sender_did,
                    &sender_device_id,
                    &transition_id,
                    &digest,
                    seq_cursor as u64,
                );
                entries.push(FetchedEntryTrace {
                    entry_id: transition_id,
                    seq: seq_cursor,
                    epoch: pre_epoch,
                    entry_kind: catbird_mls::chat_v2::wire::COMMIT_ENTRY_KIND.to_owned(),
                    sender_did: sender_did.clone(),
                    mls_bytes_b64: STANDARD.encode(&commit_bytes),
                    signed_request_b64: Some(STANDARD.encode(serde_json::to_vec(&signed_req).unwrap())),
                    sequencer_receipt_b64: Some(STANDARD.encode(serde_json::to_vec(&receipt).unwrap())),
                });
                seq_cursor += 1;
            }

            let payload_json =
                serde_json::to_string(&catbird_mls::MLSMessagePayload::text(&expected_body))
                    .unwrap();
            let mut frame_nonce = [0u8; 32];
            rng.fill_bytes(&mut frame_nonce);
            let commitment = labyrinth_protocol::receipt::compute_archive_commitment(
                &frame_nonce,
                payload_json.as_bytes(),
            );
            let sender_pk: [u8; 32] = bob_signer.public().try_into().unwrap();
            let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                &sender_did,
                &sender_device_id,
                &sender_pk,
                &conversation_id,
                &message_id,
                &commitment,
            );
            let attestation = OriginalSenderArchiveAttestationEnvelope {
                sender_did: sender_did.clone(),
                sender_device_id: sender_device_id.clone(),
                sender_transport_public_key: bob_signer.public().to_vec(),
                signature: bob_signer.sign(&transcript).unwrap(),
            };
            let mid_b64 = STANDARD.encode(uuid::Uuid::parse_str(&message_id).unwrap().as_bytes());
            let mut app_prior = push_coords(&group, &provider, &conversation_id, state_version);
            app_prior["conversationId"] = json!(cid_b64);
            let aad_json = json!({
                "protocolVersion": "1",
                "conversationId": cid_b64,
                "generation": 0,
                "messageId": mid_b64,
                "prior": app_prior,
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
            group.set_aad(
                catbird_mls::canonical_transport::canonical_application_aad_bytes(&aad_json)
                    .unwrap(),
            );
            let msg_out = group.create_message(&provider, &bob_signer, &inner).unwrap();
            let msg_bytes = msg_out.tls_serialize_detached().unwrap();
            let msg_epoch = group.epoch().as_u64();

            if fetch_required {
                let app_receipt = sign_i13_receipt_json(
                    &sequencer_signer,
                    "did:web:ds.example",
                    "did:web:ds.example#mls-receipt-1",
                    &conversation_id,
                    0,
                    &group_id_bytes,
                    msg_epoch,
                    &sender_did,
                    &sender_device_id,
                    &message_id,
                    &commitment,
                    seq_cursor as u64,
                );
                entries.push(FetchedEntryTrace {
                    entry_id: message_id.clone(),
                    seq: seq_cursor,
                    epoch: msg_epoch as i64,
                    entry_kind: catbird_mls::chat_v2::wire::APPLICATION_ENTRY_KIND.to_owned(),
                    sender_did: sender_did.clone(),
                    mls_bytes_b64: STANDARD.encode(&msg_bytes),
                    signed_request_b64: None,
                    sequencer_receipt_b64: Some(
                        STANDARD.encode(serde_json::to_vec(&app_receipt).unwrap()),
                    ),
                });
                Ok((None, entries, msg_epoch, seq_cursor))
            } else {
                Ok((Some(STANDARD.encode(&msg_bytes)), Vec::new(), msg_epoch, 2))
            }
        })
        .unwrap();

    PushFixtureTrace {
        owner_did,
        sender_did,
        sender_device_id,
        sender_pub_b64: STANDARD.encode(bob_signer.public()),
        account_did_hash,
        db_key_hex: hex::encode(db_key),
        db_b64,
        conversation_id,
        group_id_hex: hex::encode(group_id_bytes),
        expected_epoch,
        message_id,
        entry_seq,
        fetch_required,
        inline_ciphertext_b64,
        fetched_entries,
        expected_body,
    }
}

fn generate_traces(count: usize, seed: u64, out_path: &Path) {
    let mut master_rng = StdRng::seed_from_u64(seed);
    let mut out =
        std::io::BufWriter::new(std::fs::File::create(out_path).expect("create traces out"));
    let all_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    for trace_id in 0..count {
        let trace_seed = master_rng.next_u64();
        let mut rng = StdRng::seed_from_u64(trace_seed);

        let account_did = deterministic_plc_did(&mut rng, "acct");
        let web_did_mixed = format!(
            "did:web:Node{}.Diff-{}.Example",
            trace_id,
            rng.next_u32() % 97
        );
        let invalid_did = match trace_id % 3 {
            0 => format!("did:plc:UPPER{}", trace_id),
            1 => format!("did:web:bad{}.example:8443/path", trace_id),
            _ => format!("did:plc:bad{}?q=1", trace_id),
        };

        let invite_link_id = deterministic_uuid_v4(&mut rng);
        let mut invite_secret = [0u8; 32];
        rng.fill_bytes(&mut invite_secret);
        let invite_sequencer_did = format!("did:web:seq{}.catbird.blue", trace_id % 5);
        let canonical_url = invite_link::encode_invite_link_url(
            &invite_link_id,
            &invite_secret,
            &invite_sequencer_did,
        )
        .unwrap();
        let invite_fragment = canonical_url.split('#').nth(1).unwrap().to_owned();
        let invite_url = match trace_id % 3 {
            0 => canonical_url.clone(),
            1 => canonical_url.replace(
                "https://catbird.blue/join#",
                "https://catmos.catbird.blue/join#",
            ),
            _ => canonical_url.replace("https://catbird.blue/join#", "blue.catbird://join#"),
        };

        let spaces_input = match trace_id % 3 {
            0 => SpacesInputTrace {
                account_did: account_did.clone(),
                pds_endpoint: PDS_URL.to_owned(),
                pds_supports_spaces: true,
                granted_oauth_scopes: all_scopes.clone(),
            },
            1 => SpacesInputTrace {
                account_did: account_did.clone(),
                pds_endpoint: PDS_URL.to_owned(),
                pds_supports_spaces: false,
                granted_oauth_scopes: all_scopes.clone(),
            },
            _ => {
                let drop_idx = (trace_id / 3) % all_scopes.len();
                let mut partial = all_scopes.clone();
                partial.remove(drop_idx);
                SpacesInputTrace {
                    account_did: account_did.clone(),
                    pds_endpoint: PDS_URL.to_owned(),
                    pds_supports_spaces: true,
                    granted_oauth_scopes: partial,
                }
            }
        };

        let client_device_id = deterministic_uuid_v4(&mut rng);
        let push_fixture = generate_push_fixture(trace_id as u64, &mut rng);

        let circle_owner = deterministic_plc_did(&mut rng, "cown");
        let circle_member = deterministic_plc_did(&mut rng, "cmem");
        let circle_carol = deterministic_plc_did(&mut rng, "ccar");
        let circle_id = deterministic_tid(&mut rng);
        let space_skey = deterministic_tid(&mut rng);
        let space_uri = format!("at://{circle_owner}/blue.catbird.circle.encrypted/{space_skey}");

        let owner_state = OwnerStateTrace {
            circle_id: circle_id.clone(),
            space_uri: space_uri.clone(),
            member_did: circle_member.clone(),
            carol_did: circle_carol,
            v1_updated_at: format!("2030-12-13T12:{:02}:00.000Z", trace_id % 50),
            v2_updated_at: format!("2030-12-13T12:{:02}:15.000Z", trace_id % 50),
            v3_updated_at: format!("2030-12-13T12:{:02}:30.000Z", trace_id % 50),
            rotate_acl: trace_id % 2 == 0,
        };

        let mut circle_key = [0u8; 32];
        rng.fill_bytes(&mut circle_key);
        let post_tid = deterministic_tid(&mut rng);
        let circles = CirclesTrace {
            owner_did: circle_owner.clone(),
            member_did: circle_member,
            owner_device_id: deterministic_uuid_v4(&mut rng),
            member_device_id: deterministic_uuid_v4(&mut rng),
            circle_id,
            space_uri,
            circle_key_hex: hex::encode(circle_key),
            post_uri: format!("at://{circle_owner}/blue.catbird.circle.post/{post_tid}"),
            created_at: format!("2026-12-13T12:{:02}:45.000Z", trace_id % 50),
            post_text: format!(
                "Differential trace #{} payload {:08x}",
                trace_id,
                rng.next_u32()
            ),
        };

        let trace = DiffTrace {
            trace_id: trace_id as u64,
            seed: trace_seed,
            account_did,
            web_did_mixed,
            invalid_did,
            invite_link_id,
            invite_secret_hex: hex::encode(invite_secret),
            invite_sequencer_did,
            invite_url,
            invite_fragment,
            spaces_input,
            client_device_id,
            push_fixture,
            owner_state,
            circles,
        };
        serde_json::to_writer(&mut out, &trace).unwrap();
        writeln!(out).unwrap();
    }
    out.flush().unwrap();
}

#[derive(Default)]
struct MemKeyStore(Mutex<HashMap<String, Vec<u8>>>);

impl PlatformKeyStore for MemKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .entry(format!("db:{account_did_hash}"))
            .or_insert_with(|| vec![0x5Au8; 32])
            .clone())
    }
    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(self.0.lock().unwrap().get(&key_id).cloned())
    }
    fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
        self.0.lock().unwrap().insert(key_id, bytes);
        Ok(())
    }
    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.0
            .lock()
            .unwrap()
            .retain(|k, _| !k.contains(&account_did_hash));
        Ok(())
    }
    fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
        Ok(None)
    }
    fn store_cached_chat_dpop_token(&self, _: String, _: String, _: i64) -> Result<(), MLSError> {
        Ok(())
    }
}

struct TracePushKeystore {
    expected_hash: String,
    db_key: Vec<u8>,
    token: Option<String>,
}

impl PushKeystore for TracePushKeystore {
    fn load_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        if account_did_hash == self.expected_hash {
            Ok(self.db_key.clone())
        } else {
            Err(MLSError::InvalidInput {
                message: "unexpected account_did_hash".to_owned(),
            })
        }
    }
    fn load_signature_keypair(&self, _: String) -> Result<Option<Vec<u8>>, MLSError> {
        Ok(None)
    }
    fn load_cached_chat_dpop_token(&self, _: String) -> Result<Option<String>, MLSError> {
        Ok(self.token.clone())
    }
}

struct TracePushTransport {
    entries: Vec<FetchedPushEntry>,
    sender_key: AuthorizedPeerDeviceKey,
}

impl PushFetchTransport for TracePushTransport {
    fn fetch_missing_entries(
        &self,
        _canonical_query: String,
        _read_headers: Vec<PlatformHttpHeader>,
        _chat_dpop_token: String,
    ) -> Result<PushFetchBundle, MLSError> {
        Ok(PushFetchBundle {
            entries: self.entries.clone(),
            metadata_snapshot: None,
            authorized_device_keys: vec![self.sender_key.clone()],
        })
    }

    fn get_authorized_device_keys(
        &self,
        did: String,
        _chat_dpop_token: Option<String>,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        if did == self.sender_key.did {
            Ok(vec![self.sender_key.clone()])
        } else {
            Ok(Vec::new())
        }
    }
}

struct LifecycleDummyTransport;

impl PlatformTransport for LifecycleDummyTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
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
    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }
    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

fn spaces_reason_tag(reason: &SpacesUnavailableReason) -> (String, usize) {
    match reason {
        SpacesUnavailableReason::Available => ("Available".to_owned(), 0),
        SpacesUnavailableReason::PdsDoesNotSupportSpaces => {
            ("PdsDoesNotSupportSpaces".to_owned(), 0)
        }
        SpacesUnavailableReason::MissingOAuthScopes { missing_scopes } => {
            ("MissingOAuthScopes".to_owned(), missing_scopes.len())
        }
    }
}

fn run_single_trace_rust(trace: &DiffTrace) -> TraceOutcome {
    let tmp = TempRoot::new(&format!("rust-{}", trace.trace_id));

    // 1. DID hashing
    let did_hash_plc = account_did_hash_hex(&trace.account_did).unwrap();
    let did_hash_web = account_did_hash_hex(&trace.web_did_mixed).unwrap();
    let invalid_did_rejected = account_did_hash_hex(&trace.invalid_did).is_err();

    // 2. Invite link parsing
    let u = parse_invite_link_url(&trace.invite_url).unwrap();
    let f = parse_invite_link_url(&trace.invite_fragment).unwrap();

    // 3. Spaces eligibility
    let sp = evaluate_spaces_eligibility(&SpacesEligibilityInput {
        account_did: trace.spaces_input.account_did.clone(),
        pds_endpoint: trace.spaces_input.pds_endpoint.clone(),
        pds_supports_spaces: trace.spaces_input.pds_supports_spaces,
        granted_oauth_scopes: trace.spaces_input.granted_oauth_scopes.clone(),
    });
    let (spaces_reason, spaces_missing_count) = spaces_reason_tag(&sp.reason);

    // 4. CatbirdMlsClient SQLCipher lifecycle
    let lc_client = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: tmp.path().join("lifecycle").display().to_string(),
            account_did: trace.account_did.clone(),
            device_id: trace.client_device_id.clone(),
            home_ds_did: DS_DID.to_owned(),
            home_ds_endpoint: DS_URL.to_owned(),
            pds_endpoint: PDS_URL.to_owned(),
        },
        Arc::new(MemKeyStore::default()),
        Arc::new(LifecycleDummyTransport),
        None,
    )
    .unwrap();
    let lc_hash = lc_client.account_did_hash().to_owned();
    let bg = lc_client.prepare_for_background().unwrap();
    let closed_after_bg = lc_client.is_handle_closed();
    lc_client.resume_from_background().unwrap();
    let closed_after_resume = lc_client.is_handle_closed();
    let wakeup_ok = lc_client.handle_darwin_push_wakeup().is_ok();
    drop(lc_client);

    // 5. 0x0010 MLS push/group transitions
    let push_root = tmp.path().join("push");
    let push_db_dir = push_root.join("catbird-mls");
    std::fs::create_dir_all(&push_db_dir).unwrap();
    let db_bytes = STANDARD.decode(&trace.push_fixture.db_b64).unwrap();
    std::fs::write(
        push_db_dir.join(format!("{}.db", trace.push_fixture.account_did_hash)),
        db_bytes,
    )
    .unwrap();
    let push_db_key = hex::decode(&trace.push_fixture.db_key_hex).unwrap();
    let push_ks = Arc::new(TracePushKeystore {
        expected_hash: trace.push_fixture.account_did_hash.clone(),
        db_key: push_db_key.clone(),
        token: if trace.push_fixture.fetch_required {
            Some("diff-dpop-token".to_owned())
        } else {
            None
        },
    });
    let push_transport: Option<Arc<dyn PushFetchTransport>> = if trace.push_fixture.fetch_required {
        let entries = trace
            .push_fixture
            .fetched_entries
            .iter()
            .map(|e| FetchedPushEntry {
                entry_id: e.entry_id.clone(),
                seq: e.seq,
                epoch: e.epoch,
                entry_kind: e.entry_kind.clone(),
                sender_did: e.sender_did.clone(),
                mls_bytes: STANDARD.decode(&e.mls_bytes_b64).unwrap(),
                signed_request: e
                    .signed_request_b64
                    .as_ref()
                    .map(|b| STANDARD.decode(b).unwrap()),
                sequencer_receipt: e
                    .sequencer_receipt_b64
                    .as_ref()
                    .map(|b| STANDARD.decode(b).unwrap()),
            })
            .collect();
        Some(Arc::new(TracePushTransport {
            entries,
            sender_key: AuthorizedPeerDeviceKey {
                did: trace.push_fixture.sender_did.clone(),
                device_id: trace.push_fixture.sender_device_id.clone(),
                signature_public_key: STANDARD.decode(&trace.push_fixture.sender_pub_b64).unwrap(),
            },
        }))
    } else {
        None
    };
    let wake = PushWakePayload {
        kind: "application_message".to_owned(),
        conversation_id: trace.push_fixture.conversation_id.clone(),
        generation: 0,
        entry_seq: trace.push_fixture.entry_seq,
        message_id: trace.push_fixture.message_id.clone(),
        recipient_account_hash: trace.push_fixture.account_did_hash.clone(),
        fetch_required: trace.push_fixture.fetch_required,
        sender_did: Some(trace.push_fixture.sender_did.clone()),
        inline_ciphertext: trace
            .push_fixture
            .inline_ciphertext_b64
            .as_ref()
            .map(|b| STANDARD.decode(b).unwrap()),
    };
    let preview = process_push_notification(
        &push_root,
        &trace.push_fixture.account_did_hash,
        push_ks,
        push_transport,
        &wake,
    )
    .unwrap();

    // Open CatbirdMlsClient on the updated DB to read persisted group_id_hex & epoch.
    let push_client_ks = Arc::new(MemKeyStore::default());
    push_client_ks.0.lock().unwrap().insert(
        format!("db:{}", trace.push_fixture.account_did_hash),
        push_db_key,
    );
    let push_client = CatbirdMlsClient::open(
        CatbirdMlsClientConfig {
            storage_root: push_root.display().to_string(),
            account_did: trace.push_fixture.owner_did.clone(),
            device_id: trace.client_device_id.clone(),
            home_ds_did: DS_DID.to_owned(),
            home_ds_endpoint: DS_URL.to_owned(),
            pds_endpoint: PDS_URL.to_owned(),
        },
        push_client_ks,
        Arc::new(LifecycleDummyTransport),
        None,
    )
    .unwrap();
    let convos = push_client.list_conversations(None, 10).unwrap();
    let convo = convos
        .iter()
        .find(|c| c.conversation_id == trace.push_fixture.conversation_id)
        .expect("conversation exists");
    let group_id_hex = hex::encode(&convo.group_id);
    drop(push_client);

    // 6 & 7. LiveWorld for Circles + CircleOwnerState CRDT merges
    let world = circles_live_platform::LiveWorld::default();
    let all_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let owner = world.client(&trace.circles.owner_did, &tmp.path().join("c-owner"));
    let member = world.client(&trace.circles.member_did, &tmp.path().join("c-member"));
    owner.enroll_device(&all_scopes).unwrap();
    owner.setup_recovery_code().unwrap();
    member.enroll_device(&all_scopes).unwrap();
    member.setup_recovery_code().unwrap();

    // Backfill member's mailboxKeys/self on PDS before wrapping to member.
    let dummy_key = member.circle_key_generate();
    member
        .circle_key_wrap(
            CircleKeyWrapRequest {
                circle_id: "3kinit0000001".to_owned(),
                key_version: 1,
                space_uri: format!(
                    "at://{}/blue.catbird.circle.encrypted/3kinit",
                    trace.circles.member_did
                ),
                reason: "created".to_owned(),
                member_dids: vec![],
                created_at: trace.circles.created_at.clone(),
            },
            dummy_key,
        )
        .unwrap();

    // CircleOwnerState CRDT put + merge
    let init_dto = CircleOwnerStateDto {
        circle_id: trace.owner_state.circle_id.clone(),
        space_uri: trace.owner_state.space_uri.clone(),
        current_key_version: 1,
        joined_at_version_json: json!({
            &trace.owner_state.member_did: 1,
            &trace.owner_state.carol_did: 1,
        })
        .to_string(),
        pending_ops_json: "{}".to_owned(),
        updated_at: trace.owner_state.v1_updated_at.clone(),
        record_cid: None,
    };
    owner.put_circle_owner_state(init_dto, None).unwrap();

    let acl_key = format!("__acl__:{}", trace.owner_state.member_did);
    let acl_val = if trace.owner_state.rotate_acl {
        "aclRemovePending:rotated"
    } else {
        "aclRemovePending"
    };
    let acl_ver_key = format!("__acl_ver__:{}", trace.owner_state.member_did);
    owner
        .merge_circle_owner_state(CircleOwnerStateDto {
            circle_id: trace.owner_state.circle_id.clone(),
            space_uri: trace.owner_state.space_uri.clone(),
            current_key_version: 2,
            joined_at_version_json: json!({ &trace.owner_state.carol_did: 2 }).to_string(),
            pending_ops_json: json!({
                acl_key.clone(): acl_val,
                acl_ver_key: "2",
            })
            .to_string(),
            updated_at: trace.owner_state.v2_updated_at.clone(),
            record_cid: None,
        })
        .unwrap();

    // Concurrent stale update with old member join at v1 must NOT resurrect evicted member!
    let final_state = owner
        .merge_circle_owner_state(CircleOwnerStateDto {
            circle_id: trace.owner_state.circle_id.clone(),
            space_uri: trace.owner_state.space_uri.clone(),
            current_key_version: 3,
            joined_at_version_json: json!({
                &trace.owner_state.member_did: 1,
                &trace.owner_state.carol_did: 3,
            })
            .to_string(),
            pending_ops_json: "{}".to_owned(),
            updated_at: trace.owner_state.v3_updated_at.clone(),
            record_cid: None,
        })
        .unwrap();

    // Circles wrap/open + post seal/open + post key
    let circle_key = hex::decode(&trace.circles.circle_key_hex).unwrap();
    let wrapped = owner
        .circle_key_wrap(
            CircleKeyWrapRequest {
                circle_id: trace.circles.circle_id.clone(),
                key_version: 1,
                space_uri: trace.circles.space_uri.clone(),
                reason: "created".to_owned(),
                member_dids: vec![trace.circles.member_did.clone()],
                created_at: trace.circles.created_at.clone(),
            },
            circle_key.clone(),
        )
        .unwrap();
    let opened_key = member
        .circle_key_open(
            wrapped.record_json,
            trace.circles.space_uri.clone(),
            trace.circles.owner_did.clone(),
        )
        .unwrap()
        .expect("member opens key");

    let payload_json = json!({
        "post": {
            "$type": "app.bsky.feed.post",
            "text": trace.circles.post_text,
            "createdAt": trace.circles.created_at,
        },
        "media": [],
        "created_at": trace.circles.created_at,
    })
    .to_string();
    let sealed_post = owner
        .circle_post_seal(CirclePostSealRequest {
            circle_id: trace.circles.circle_id.clone(),
            key_version: 1,
            circle_key: opened_key.circle_key.clone(),
            post_uri: trace.circles.post_uri.clone(),
            author_did: trace.circles.owner_did.clone(),
            created_at: trace.circles.created_at.clone(),
            payload_json,
            reply_json: None,
            attachments_json: vec![],
        })
        .unwrap();
    let author_epoch_json = world
        .mailbox_keys(&trace.circles.owner_did, "self")
        .unwrap()
        .to_string();
    let opened_post_json = member
        .circle_post_open(CirclePostOpenRequest {
            record_json: sealed_post,
            post_uri: trace.circles.post_uri.clone(),
            author_did: trace.circles.owner_did.clone(),
            circle_key: opened_key.circle_key.clone(),
            author_epoch_json,
        })
        .unwrap();
    let opened_post_val: Value = serde_json::from_str(&opened_post_json).unwrap();
    let post_key = owner
        .circle_post_key(
            opened_key.circle_key.clone(),
            trace.circles.circle_id.clone(),
            trace.circles.post_uri.clone(),
        )
        .unwrap();

    TraceOutcome {
        trace_id: trace.trace_id,
        did_hash_plc,
        did_hash_web,
        invalid_did_rejected,
        invite_url_parsed: ParsedInviteOutcome {
            invite_link_id: u.invite_link_id,
            sequencer_did: u.sequencer_did,
            canonical_url: u.canonical_url,
        },
        invite_fragment_parsed: ParsedInviteOutcome {
            invite_link_id: f.invite_link_id,
            sequencer_did: f.sequencer_did,
            canonical_url: f.canonical_url,
        },
        spaces_eligible: sp.eligible,
        spaces_reason,
        spaces_missing_count,
        lifecycle: LifecycleOutcome {
            account_did_hash: lc_hash,
            bg_handle_closed: bg.handle_closed,
            is_closed_after_bg: closed_after_bg,
            is_closed_after_resume: closed_after_resume,
            wakeup_ok,
        },
        push_0x0010: PushOutcome {
            message_id: preview.message_id,
            conversation_id: preview.conversation_id,
            group_id_hex,
            sender_did: preview.sender_did,
            body: preview.body,
            epoch: preview.epoch,
            seq: preview.seq,
            darwin_notification_name: preview.darwin_notification_name,
        },
        crdt_owner_state: OwnerStateOutcome {
            circle_id: final_state.circle_id,
            space_uri: final_state.space_uri,
            current_key_version: final_state.current_key_version,
            joined_at_version_json: final_state.joined_at_version_json,
            pending_ops_json: final_state.pending_ops_json,
            updated_at: final_state.updated_at,
        },
        circles: CirclesOutcome {
            wrapped_rkey: wrapped.rkey,
            excluded_count: wrapped.excluded_dids.len(),
            opened_circle_key_hex: hex::encode(&opened_key.circle_key),
            opened_circle_id: opened_key.circle_id.clone(),
            opened_key_version: opened_key.key_version,
            derived_post_key_hex: hex::encode(post_key),
            decrypted_post_text: opened_post_val["post"]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            decrypted_created_at: opened_post_val["created_at"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        },
    }
}

#[derive(Deserialize)]
struct ProxyHttpIn {
    trace_id: u64,
    account_did: String,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body_b64: Option<String>,
}

#[derive(Serialize)]
struct ProxyHttpOut {
    status: u16,
    headers: Vec<(String, String)>,
    body_b64: String,
}

fn serve_proxy(traces_path: &Path, port_file: &Path) {
    let file = std::fs::File::open(traces_path).expect("open traces");
    let traces: Vec<DiffTrace> = BufReader::new(file)
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();

    let worlds: Arc<Mutex<HashMap<u64, Arc<circles_live_platform::LiveWorld>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    type ProxyTransports = Arc<Mutex<HashMap<(u64, String), Arc<dyn PlatformTransport>>>>;
    let transports: ProxyTransports = Arc::new(Mutex::new(HashMap::new()));

    for t in &traces {
        let w = Arc::new(circles_live_platform::LiveWorld::default());
        worlds.lock().unwrap().insert(t.trace_id, w);
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let port = listener.local_addr().unwrap().port();
    std::fs::write(port_file, format!("{port}\n")).expect("write port file");

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let worlds = Arc::clone(&worlds);
        let transports = Arc::clone(&transports);

        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            continue;
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");

        let mut content_len = 0usize;
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).unwrap_or(0) == 0 {
                break;
            }
            if h.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body_buf = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body_buf).unwrap();
        }

        let (status, resp_body) = if method == "POST" && path == "/shutdown" {
            let resp = b"{\"ok\":true}".to_vec();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&resp);
            let _ = stream.flush();
            break;
        } else if method == "POST" && path == "/xrpc-proxy" {
            let req_in: ProxyHttpIn = serde_json::from_slice(&body_buf).unwrap();
            let transport = {
                let mut tmap = transports.lock().unwrap();
                tmap.entry((req_in.trace_id, req_in.account_did.clone()))
                    .or_insert_with(|| {
                        let wmap = worlds.lock().unwrap();
                        let w = wmap.get(&req_in.trace_id).expect("unknown trace_id");
                        // Obtain a PlatformTransport bound to `req_in.account_did` via LiveWorld.
                        let tmp = TempRoot::new("proxy-tmp");
                        let c = w.client(&req_in.account_did, tmp.path());
                        Arc::clone(c.transport_handle())
                    })
                    .clone()
            };
            let plat_req = PlatformHttpRequest {
                method: req_in.method,
                url: req_in.url,
                headers: req_in
                    .headers
                    .into_iter()
                    .map(|(name, value)| PlatformHttpHeader { name, value })
                    .collect(),
                body: req_in.body_b64.map(|b| STANDARD.decode(b).unwrap()),
            };
            let resp = transport.execute_http(plat_req).unwrap();
            let out = ProxyHttpOut {
                status: resp.status,
                headers: resp
                    .headers
                    .into_iter()
                    .map(|h| (h.name, h.value))
                    .collect(),
                body_b64: STANDARD.encode(resp.body),
            };
            (200, serde_json::to_vec(&out).unwrap())
        } else if method == "GET" && path.starts_with("/mailbox-keys") {
            let q = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut tid = 0u64;
            let mut did = String::new();
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "trace_id" {
                        tid = v.parse().unwrap_or(0);
                    } else if k == "did" {
                        did = v.replace("%3A", ":").replace("%3a", ":");
                    }
                }
            }
            let wmap = worlds.lock().unwrap();
            let w = wmap.get(&tid).expect("trace world");
            let val = w.mailbox_keys(&did, "self").expect("mailboxKeys/self");
            (200, serde_json::to_vec(&val).unwrap())
        } else {
            (404, b"{\"error\":\"NotFound\"}".to_vec())
        };

        let hdr = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.write_all(&resp_body);
        let _ = stream.flush();
    }
}

fn canonical_crdt_sha256(state: &OwnerStateOutcome) -> String {
    let joined: std::collections::BTreeMap<String, u64> =
        serde_json::from_str(&state.joined_at_version_json).expect("joined_at_version_json");
    let ops: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&state.pending_ops_json).expect("pending_ops_json");
    let canonical = serde_json::json!({
        "circleId": state.circle_id,
        "spaceUri": state.space_uri,
        "currentKeyVersion": state.current_key_version,
        "joinedAtVersionByDid": joined,
        "pendingOps": ops,
        "updatedAt": state.updated_at,
    });
    let bytes = serde_json::to_vec(&canonical).expect("canonical serialize");
    hex::encode(Sha256::digest(&bytes))
}

fn load_outcomes(path: &Path) -> Vec<TraceOutcome> {
    let file = std::fs::File::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    BufReader::new(file)
        .lines()
        .filter_map(|l| {
            let line = l.expect("read line");
            if line.trim().is_empty() {
                None
            } else {
                Some(
                    serde_json::from_str::<TraceOutcome>(&line).unwrap_or_else(|e| {
                        panic!("parse outcome in {}: {e}\nline={line}", path.display())
                    }),
                )
            }
        })
        .collect()
}

fn compare_outcomes(rust_path: &Path, swift_path: &Path, min_traces: usize) {
    let rust_outcomes = load_outcomes(rust_path);
    let swift_outcomes = load_outcomes(swift_path);

    assert!(
        rust_outcomes.len() >= min_traces,
        "expected >= {min_traces} Pure-Rust outcomes, got {}",
        rust_outcomes.len()
    );
    assert_eq!(
        rust_outcomes.len(),
        swift_outcomes.len(),
        "trace count mismatch: rust={} vs swift={}",
        rust_outcomes.len(),
        swift_outcomes.len()
    );

    let mut mismatches = 0usize;
    let mut inline_push_count = 0usize;
    let mut commit_fetch_push_count = 0usize;
    for (r, s) in rust_outcomes.iter().zip(swift_outcomes.iter()) {
        let r_digest = canonical_crdt_sha256(&r.crdt_owner_state);
        let s_digest = canonical_crdt_sha256(&s.crdt_owner_state);
        if r != s || r_digest != s_digest {
            mismatches += 1;
            eprintln!(
                "MISMATCH on trace_id={}: rust_sha256={r_digest} swift_sha256={s_digest}\n  rust={r:?}\n  swift={s:?}",
                r.trace_id
            );
        }
        if r.trace_id % 2 == 0 {
            inline_push_count += 1;
            assert_eq!(
                r.push_0x0010.epoch, 1,
                "trace {} even inline epoch",
                r.trace_id
            );
            assert!(
                r.push_0x0010.body.starts_with("diff-0x0010-msg "),
                "trace {} inline push_0x0010 fell back instead of decrypting: {:?}",
                r.trace_id,
                r.push_0x0010.body
            );
        } else {
            commit_fetch_push_count += 1;
            // P0-1: NSE unconditionally defers incoming MLS Commits to foreground sync
            // and renders the generic fallback preview (`epoch == 0`).
            assert_eq!(
                r.push_0x0010.epoch, 0,
                "trace {} odd commit-fetch trace must defer commit under P0-1 (epoch 0), got {}",
                r.trace_id, r.push_0x0010.epoch
            );
            assert_eq!(
                r.push_0x0010.body, "New encrypted message",
                "trace {} odd commit-fetch trace must return P0-1 generic fallback, got {:?}",
                r.trace_id, r.push_0x0010.body
            );
        }
        assert!(
            r.invalid_did_rejected,
            "trace {} invalid DID must fail closed",
            r.trace_id
        );
        assert!(r.lifecycle.is_closed_after_bg);
        assert!(!r.lifecycle.is_closed_after_resume);
        assert!(r.lifecycle.wakeup_ok);
        assert!(!r.push_0x0010.group_id_hex.is_empty());
        assert_eq!(r.circles.excluded_count, 0);
    }

    if mismatches > 0 {
        eprintln!(
            "FAIL: {mismatches}/{} traces diverged between Pure Rust and Swift/UniFFI",
            rust_outcomes.len()
        );
        std::process::exit(1);
    }

    println!(
        "PASS: {}/{} differential traces matched bit-for-bit (inline_0x0010={}, commit_fetch_0x0010={}, crdt_parity=100%, circles_parity=100%)",
        rust_outcomes.len(),
        rust_outcomes.len(),
        inline_push_count,
        commit_fetch_push_count
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: ffi_trace_runner <generate|run-rust|serve-proxy|compare> ...");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "generate" => {
            let mut count = 50usize;
            let mut seed = 0x55A5_1337_CAFE_BABEu64;
            let mut out = PathBuf::from("traces.jsonl");
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--count" => {
                        count = args[i + 1].parse().unwrap();
                        i += 2;
                    }
                    "--seed" => {
                        seed = args[i + 1].parse().unwrap();
                        i += 2;
                    }
                    "--out" => {
                        out = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    other => panic!("unknown arg: {other}"),
                }
            }
            generate_traces(count, seed, &out);
        }
        "run-rust" => {
            let mut traces_path = PathBuf::from("traces.jsonl");
            let mut out_path = PathBuf::from("rust_outcomes.jsonl");
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--traces" => {
                        traces_path = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--out" => {
                        out_path = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    other => panic!("unknown arg: {other}"),
                }
            }
            let file = std::fs::File::open(&traces_path).expect("open traces");
            let mut out =
                std::io::BufWriter::new(std::fs::File::create(&out_path).expect("create rust out"));
            for line in BufReader::new(file).lines() {
                let trace: DiffTrace = serde_json::from_str(&line.unwrap()).unwrap();
                let outcome = run_single_trace_rust(&trace);
                serde_json::to_writer(&mut out, &outcome).unwrap();
                writeln!(out).unwrap();
                out.flush().unwrap();
                if (trace.trace_id + 1).is_multiple_of(10) {
                    eprintln!("run-rust: completed {}/...", trace.trace_id + 1);
                }
            }
            out.flush().unwrap();
        }
        "serve-proxy" => {
            let mut traces_path = PathBuf::from("traces.jsonl");
            let mut port_file = PathBuf::from("proxy.port");
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--traces" => {
                        traces_path = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--port-file" => {
                        port_file = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    other => panic!("unknown arg: {other}"),
                }
            }
            serve_proxy(&traces_path, &port_file);
        }
        "compare" => {
            let mut rust_path: Option<PathBuf> = None;
            let mut swift_path: Option<PathBuf> = None;
            let mut min_traces = 50usize;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--rust" => {
                        rust_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--swift" => {
                        swift_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--min-traces" => {
                        min_traces = args[i + 1].parse().expect("min-traces usize");
                        i += 2;
                    }
                    other => panic!("unknown arg: {other}"),
                }
            }
            compare_outcomes(
                rust_path.as_deref().expect("--rust <path> required"),
                swift_path.as_deref().expect("--swift <path> required"),
                min_traces,
            );
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
