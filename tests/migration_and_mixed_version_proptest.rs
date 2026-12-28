//! SQLCipher schema/state migration & mixed-version (`N-1`/`N`) wire compatibility proptests.
//!
//! Covers:
//! 1. Historical SQLCipher DB construction (`local_state_format_version=2`, pre-`kv_codec=2`,
//!    legacy JSON codec-1 `openmls_kv` entries, missing `idx_pending_ops_kind_conversation`,
//!    legacy `at://{did}/space/...` URIs pre-`SPACE_URI_REWRITE_MARKER_KEY`, pre-identity-migration
//!    messages/pending_ops/labyrinth_queue PKs and legacy conversation alias rows), opening via
//!    `MlsAccountDb::open_native`, asserting zero data loss, lossless codec-1 + codec-2 coexistence,
//!    idempotent reopen (`App` and `PushExtension`), and live `0x0010` OpenMLS group ops.
//! 2. Mixed `N-1` / `N` `joinAdd` & group wire peer convergence / fail-closed invariants.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catbird_mls::client::chat_wire::{
    attested_active_invite_links, authorized_recovery_reservation, own_leaf_recovery_open,
    own_recovery_welcome_conflicts, recovery_attestation_extension,
    recovery_attestation_extension_with_invite_links, recovery_coordinate_admissible,
    RecoveryCoordinate, RecoveryKind, ROSTER_ATTESTATION_EXTENSION_TYPE,
};
use catbird_mls::client::invite_link::{InviteLinkMode, VerifiedActiveInviteLink};
use catbird_mls::storage::openmls_kv::KV_CODEC_BINARY_V2;
use catbird_mls::storage::queries::{ConversationRow, LabyrinthQueueRow, MessageRow, RequestRow};
use catbird_mls::storage::schema::{
    CHAT_DATA_GENERATION, CHAT_DATA_GENERATION_KEY, KV_CODEC_KEY, KV_CODEC_VERSION,
    LOCAL_STATE_FORMAT_KEY, LOCAL_STATE_FORMAT_VERSION,
};
use catbird_mls::storage::space_uri_rewrite::SPACE_URI_REWRITE_MARKER_KEY;
use catbird_mls::storage::{MlsAccountDb, OpenMode};
use catbird_mls::CLEAN_CHAT_CIPHERSUITE;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use proptest::prelude::*;
use serde_json::{json, Value};
use tempfile::TempDir;
use tls_codec::{Deserialize as _, Serialize as _};

#[derive(Clone, Debug)]
struct HistoricalConvoSpec {
    did: String,
    rkey: String,
    msg_count: usize,
    include_alias_msg: bool,
    include_non_space_uri: bool,
    include_mixed_codec2_row: bool,
    epoch_bumps: usize,
}

fn arb_historical_spec() -> impl Strategy<Value = Vec<HistoricalConvoSpec>> {
    prop::collection::vec(
        (
            prop_oneof![
                Just("did:plc:alice0000000000000000000".to_owned()),
                Just("did:plc:bob000000000000000000000".to_owned()),
                Just("did:web:ds.catbird.example".to_owned()),
            ],
            "[a-z0-9]{6,12}",
            1usize..=4,
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            0usize..=2,
        )
            .prop_map(
                |(
                    did,
                    rkey,
                    msg_count,
                    include_alias_msg,
                    include_non_space_uri,
                    include_mixed_codec2_row,
                    epoch_bumps,
                )| HistoricalConvoSpec {
                    did,
                    rkey,
                    msg_count,
                    include_alias_msg,
                    include_non_space_uri,
                    include_mixed_codec2_row,
                    epoch_bumps,
                },
            ),
        1..=3,
    )
}

fn cbor_to_legacy_json(v: ciborium::Value) -> Value {
    match v {
        ciborium::Value::Null => Value::Null,
        ciborium::Value::Bool(b) => Value::Bool(b),
        ciborium::Value::Integer(i) => {
            let n = i128::from(i);
            if let Ok(u) = u64::try_from(n) {
                Value::from(u)
            } else if let Ok(s) = i64::try_from(n) {
                Value::from(s)
            } else {
                Value::from(n as f64)
            }
        }
        ciborium::Value::Float(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        ciborium::Value::Bytes(b) => Value::Array(b.into_iter().map(Value::from).collect()),
        ciborium::Value::Text(s) => Value::String(s),
        ciborium::Value::Array(arr) => {
            Value::Array(arr.into_iter().map(cbor_to_legacy_json).collect())
        }
        ciborium::Value::Map(entries) => {
            let mut map = serde_json::Map::new();
            for (k, val) in entries {
                let key = match k {
                    ciborium::Value::Text(s) => s,
                    other => cbor_to_legacy_json(other).to_string(),
                };
                map.insert(key, cbor_to_legacy_json(val));
            }
            Value::Object(map)
        }
        ciborium::Value::Tag(6, inner) => match *inner {
            ciborium::Value::Bytes(b) => Value::Array(b.into_iter().map(Value::from).collect()),
            other => cbor_to_legacy_json(other),
        },
        ciborium::Value::Tag(_, inner) => cbor_to_legacy_json(*inner),
        _ => Value::Null,
    }
}

fn convert_codec2_to_legacy_codec1(bytes: &[u8]) -> Vec<u8> {
    if bytes.first() != Some(&KV_CODEC_BINARY_V2) {
        return bytes.to_vec();
    }
    let cbor: ciborium::Value =
        ciborium::from_reader(&bytes[1..]).expect("decode codec-2 CBOR body");
    let json_val = cbor_to_legacy_json(cbor);
    serde_json::to_vec(&json_val).expect("re-encode as legacy JSON codec-1")
}

fn build_historical_db_and_verify(specs: Vec<HistoricalConvoSpec>) -> Result<(), TestCaseError> {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("historical.db");
    let db_key = [0x42u8; 32];

    let db = MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("initial open");

    // 1. Populate real 0x0010 OpenMLS group state, keypackages, and application rows.
    type CreatedGroup = (String, Vec<u8>, Vec<u8>, Vec<u8>);
    let mut created_groups: Vec<CreatedGroup> = Vec::new();
    let mut expected_msg_count = 0usize;

    db.write_tx(|tx| {
        let provider = tx.openmls_provider();
        let cs = CLEAN_CHAT_CIPHERSUITE;
        let signer = SignatureKeyPair::new(cs.signature_algorithm()).expect("sig");
        signer.store(provider.storage()).expect("store sig");
        let cred = CredentialWithKey {
            credential: BasicCredential::new(b"did:plc:alice#dev1".to_vec()).into(),
            signature_key: signer.public().into(),
        };
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(cs)
            .use_ratchet_tree_extension(true)
            .build();

        for (idx, spec) in specs.iter().enumerate() {
            let cid = format!("convo-{idx}-{}", spec.rkey);
            let mut gid_raw = [0u8; 32];
            gid_raw[0..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
            let gid = GroupId::from_slice(&gid_raw);
            let mut group =
                MlsGroup::new_with_group_id(&provider, &signer, &cfg, gid.clone(), cred.clone())
                    .expect("create 0x0010 group");
            for _ in 0..spec.epoch_bumps {
                group
                    .self_update(&provider, &signer, LeafNodeParameters::default())
                    .expect("self_update");
                group
                    .merge_pending_commit(&provider)
                    .expect("merge_pending_commit");
            }
            let auth = group.epoch_authenticator().as_slice().to_vec();
            let gid_hex = hex::encode(gid.as_slice());
            let legacy_space = if spec.include_non_space_uri {
                format!("at://{}/app.bsky.feed.post/{}", spec.did, spec.rkey)
            } else {
                format!(
                    "at://{}/space/blue.catbird.partridge.thread/{}",
                    spec.did, spec.rkey
                )
            };

            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.clone(),
                group_id: gid_raw.to_vec(),
                generation: 0,
                epoch: group.epoch().as_u64() as i64,
                last_seq: spec.msg_count as i64,
                sequencer_did: "did:web:ds.catbird.example".to_owned(),
                space_uri: Some(legacy_space.clone()),
                title: Some(format!("Circle {idx}")),
                unread_count: 1,
                updated_at_ms: 1_760_000_000_000 + idx as i64,
            })?;

            // Set `state_json` so alias-normalization test has an unambiguous alias mapping.
            tx.conn().execute(
                "UPDATE conversations SET state_json = ?2 WHERE conversation_id = ?1",
                rusqlite::params![
                    cid,
                    json!({
                        "group_id_str": gid_hex,
                        "view": {
                            "conversation_id": cid,
                            "group_id": gid_hex,
                        }
                    })
                    .to_string()
                ],
            ).map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;

            for m in 0..spec.msg_count {
                tx.insert_message(&MessageRow {
                    message_id: format!("msg-{idx}-{m}"),
                    conversation_id: cid.clone(),
                    group_id: gid_raw.to_vec(),
                    epoch: group.epoch().as_u64() as i64,
                    seq: (m + 1) as i64,
                    sender_did: "did:plc:alice".to_owned(),
                    sender_device_id: "dev1".to_owned(),
                    plaintext_json: json!({
                        "text": format!("hello {idx}-{m}"),
                        "timestamp_rfc3339": "2026-11-15T10:00:00.000Z"
                    })
                    .to_string(),
                    created_at_ms: 1_760_000_000_000 + m as i64,
                    is_own: true,
                })?;
                expected_msg_count += 1;
            }

            if spec.include_alias_msg {
                tx.insert_message(&MessageRow {
                    message_id: format!("alias-msg-{idx}"),
                    conversation_id: gid_hex.clone(),
                    group_id: Vec::new(),
                    epoch: 0,
                    seq: 99,
                    sender_did: "did:plc:alice".to_owned(),
                    sender_device_id: String::new(),
                    plaintext_json: json!({
                        "text": "legacy alias message",
                        "timestamp_rfc3339": "2026-11-15T10:01:00.000Z"
                    })
                    .to_string(),
                    created_at_ms: 1_760_000_000_500,
                    is_own: false,
                })?;
                expected_msg_count += 1;
            }

            tx.upsert_request(&RequestRow {
                request_id: format!("req-{idx}"),
                conversation_id: cid.clone(),
                sender_did: "did:plc:bob".to_owned(),
                recipient_did: "did:plc:alice".to_owned(),
                consent: "accepted".to_owned(),
                first_message_id: Some(format!("msg-{idx}-0")),
                first_message_archived: true,
                payload_json: json!({"note": "hi"}).to_string(),
                expires_at_ms: 1_800_000_000_000,
                updated_at_ms: 1_760_000_000_000,
            })?;

            // Pending op carrying legacy space_uri in $.archive.space_uri
            tx.put_pending_op(
                "application_send",
                &format!("op-{idx}"),
                &json!({
                    "archive": {
                        "conversation_id": cid,
                        "space_uri": format!("at://{}/space/blue.catbird.partridge.thread/{}", spec.did, spec.rkey),
                        "ciphertext_b64": STANDARD.encode(b"opaque-encrypted-bytes"),
                    }
                })
                .to_string(),
                1_760_000_000_000,
            )?;

            // Labyrinth queue carrying legacy top-level space_uri
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: format!("lq-{idx}"),
                conversation_id: cid.clone(),
                group_id_hex: gid_hex.clone(),
                seq: 1,
                payload_bytes: serde_json::to_vec(&json!({
                    "space_uri": format!("at://{}/space/blue.catbird.partridge.thread/{}", spec.did, spec.rkey),
                    "sealed": "do-not-touch"
                }))
                .unwrap(),
                created_at_ms: 1_760_000_000_000,
            })?;

            // Labyrinth state pins & writer floors carrying legacy space URIs
            tx.put_labyrinth_state(
                &format!("native.placements:{cid}"),
                &serde_json::to_vec(&json!({
                    "space_uri": format!("at://{}/space/blue.catbird.partridge.thread/{}", spec.did, spec.rkey),
                    "generation": 0
                }))
                .unwrap(),
                1_760_000_000_000,
            )?;
            tx.put_account_meta(
                &format!("c33_pending_opening:{cid}"),
                &json!({
                    "space_uri": format!("at://{}/space/blue.catbird.partridge.thread/{}", spec.did, spec.rkey),
                    "seq": 1
                })
                .to_string(),
                1_760_000_000_000,
            )?;

            created_groups.push((cid, gid_raw.to_vec(), auth, signer.public().to_vec()));
        }

        // Also store a KeyPackage row (which won't be rewritten on group load, proving codec-1
        // and codec-2 rows coexist peacefully after live group ops).
        let _extra_kp = KeyPackage::builder()
            .build(cs, &provider, &signer, cred)
            .expect("extra kp");

        // 2. Downgrade `openmls_kv` rows into legacy JSON codec-1 (leaving an optional codec-2
        //    row when `include_mixed_codec2_row` is set to exercise mixed-codec DBs).
        let rows: Vec<(i64, String, Vec<u8>, Vec<u8>)> = {
            let mut stmt = tx
                .conn()
                .prepare("SELECT rowid, scope, key_bytes, value_bytes FROM openmls_kv")
                .expect("prepare openmls_kv");
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .expect("query openmls_kv")
                .map(|r| r.expect("row"))
                .collect()
        };
        for (i, (rowid, _scope, _key, val)) in rows.into_iter().enumerate() {
            if specs[0].include_mixed_codec2_row && i == 0 {
                continue;
            }
            let legacy_json = convert_codec2_to_legacy_codec1(&val);
            tx.conn()
                .execute(
                    "UPDATE openmls_kv SET value_bytes = ?2 WHERE rowid = ?1",
                    rusqlite::params![rowid, legacy_json],
                )
                .expect("downgrade openmls_kv to codec 1");
        }

        // 3. Downgrade schema back to historical version 2 (pre-identity-migration, missing
        //    native index, missing kv_codec, missing SPACE_URI_REWRITE_MARKER_KEY).
        tx.conn()
            .execute_batch(
                "DROP INDEX IF EXISTS idx_pending_ops_kind_conversation;
                 DROP INDEX IF EXISTS idx_messages_convo_seq;
                 DROP INDEX IF EXISTS idx_pending_ops_kind;
                 DROP INDEX IF EXISTS idx_labyrinth_queue_convo_seq;
                 ALTER TABLE messages RENAME TO messages_cur;
                 ALTER TABLE pending_ops RENAME TO pending_ops_cur;
                 ALTER TABLE labyrinth_queue RENAME TO labyrinth_queue_cur;
                 CREATE TABLE messages (
                     message_id TEXT PRIMARY KEY,
                     conversation_id TEXT NOT NULL,
                     group_id BLOB NOT NULL,
                     epoch INTEGER NOT NULL,
                     seq INTEGER NOT NULL,
                     sender_did TEXT NOT NULL,
                     sender_device_id TEXT NOT NULL,
                     plaintext_json TEXT NOT NULL,
                     archive_commitment BLOB,
                     receipt_json TEXT,
                     created_at_ms INTEGER NOT NULL,
                     is_own INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE pending_ops (
                     op_kind TEXT NOT NULL,
                     op_key TEXT NOT NULL,
                     payload_json TEXT NOT NULL,
                     created_at_ms INTEGER NOT NULL DEFAULT 0,
                     PRIMARY KEY (op_kind, op_key)
                 );
                 CREATE TABLE labyrinth_queue (
                     item_id TEXT PRIMARY KEY,
                     conversation_id TEXT NOT NULL,
                     group_id_hex TEXT NOT NULL,
                     seq INTEGER NOT NULL,
                     payload_bytes BLOB NOT NULL,
                     created_at_ms INTEGER NOT NULL
                 );
                 INSERT INTO messages SELECT message_id, conversation_id, group_id, epoch, seq,
                     sender_did, sender_device_id, plaintext_json, archive_commitment, receipt_json,
                     created_at_ms, is_own FROM messages_cur;
                 INSERT INTO pending_ops SELECT op_kind, op_key, payload_json, created_at_ms FROM pending_ops_cur;
                 INSERT INTO labyrinth_queue SELECT item_id, conversation_id, group_id_hex, seq,
                     payload_bytes, created_at_ms FROM labyrinth_queue_cur;
                 DROP TABLE messages_cur;
                 DROP TABLE pending_ops_cur;
                 DROP TABLE labyrinth_queue_cur;
                 DELETE FROM account_meta WHERE key IN ('kv_codec', 'space_uri_at_space_rewrite_v1');
                 UPDATE account_meta SET value_json = '2' WHERE key = 'local_state_format_version';",
            )
            .expect("downgrade schema to v2");
        Ok(())
    })
    .expect("setup historical tx");
    drop(db);

    // 4. Reopen with real MlsAccountDb::open_native (runs all migrations!).
    let migrated = MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App)
        .expect("open_native must migrate historical v2 DB");

    migrated
        .read_tx(|tx| {
            assert_eq!(
                tx.get_account_meta(LOCAL_STATE_FORMAT_KEY)?,
                Some(LOCAL_STATE_FORMAT_VERSION.to_string())
            );
            assert_eq!(
                tx.get_account_meta(CHAT_DATA_GENERATION_KEY)?,
                Some(CHAT_DATA_GENERATION.to_owned())
            );
            assert_eq!(
                tx.get_account_meta(KV_CODEC_KEY)?,
                Some(KV_CODEC_VERSION.to_owned())
            );
            assert_eq!(
                tx.get_account_meta(SPACE_URI_REWRITE_MARKER_KEY)?,
                Some("1".to_owned())
            );

            let has_native_idx: i64 = tx
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_pending_ops_kind_conversation'",
                    [],
                    |r| r.get(0),
                )
                .expect("idx check");
            assert_eq!(has_native_idx, 1);

            let convos = tx.list_conversations(None, 100)?;
            assert_eq!(convos.len(), specs.len());

            let total_msgs: usize = tx
                .conn()
                .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
                .expect("count msgs");
            assert_eq!(total_msgs, expected_msg_count);

            for (idx, spec) in specs.iter().enumerate() {
                let cid = format!("convo-{idx}-{}", spec.rkey);
                let c = tx.get_conversation(&cid)?.expect("convo present");
                if spec.include_non_space_uri {
                    assert_eq!(
                        c.space_uri.as_deref(),
                        Some(format!("at://{}/app.bsky.feed.post/{}", spec.did, spec.rkey).as_str())
                    );
                } else {
                    assert_eq!(
                        c.space_uri.as_deref(),
                        Some(format!("at:space/{}/blue.catbird.partridge.thread/{}", spec.did, spec.rkey).as_str())
                    );
                }
                // Verify alias message was migrated to canonical conversation_id and non-empty group_id.
                if spec.include_alias_msg {
                    let msgs = tx.list_messages(&cid, None, 100)?;
                    let alias = msgs
                        .iter()
                        .find(|m| m.message_id == format!("alias-msg-{idx}"))
                        .expect("alias msg migrated to canonical cid");
                    assert!(!alias.group_id.is_empty());
                }
                // Verify pending_op, labyrinth_queue, labyrinth_state, account_meta rewrote Space URI
                let po_json = tx
                    .get_pending_op("application_send", &format!("op-{idx}"))?
                    .expect("pending_op");
                let po_val: Value = serde_json::from_str(&po_json).unwrap();
                let expected_space = format!(
                    "at:space/{}/blue.catbird.partridge.thread/{}",
                    spec.did, spec.rkey
                );
                assert_eq!(po_val["archive"]["space_uri"].as_str(), Some(expected_space.as_str()));
                assert_eq!(
                    po_val["archive"]["ciphertext_b64"].as_str(),
                    Some(STANDARD.encode(b"opaque-encrypted-bytes").as_str())
                );

                let lq = tx.list_labyrinth_queue(Some(&cid), 10)?;
                assert_eq!(lq.len(), 1);
                let lq_val: Value = serde_json::from_slice(&lq[0].payload_bytes).unwrap();
                assert_eq!(lq_val["space_uri"].as_str(), Some(expected_space.as_str()));

                let ls = tx
                    .get_labyrinth_state(&format!("native.placements:{cid}"))?
                    .expect("labyrinth_state");
                let ls_val: Value = serde_json::from_slice(&ls).unwrap();
                assert_eq!(ls_val["space_uri"].as_str(), Some(expected_space.as_str()));

                let c33 = tx
                    .get_account_meta(&format!("c33_pending_opening:{cid}"))?
                    .expect("c33 meta");
                let c33_val: Value = serde_json::from_str(&c33).unwrap();
                assert_eq!(c33_val["space_uri"].as_str(), Some(expected_space.as_str()));
            }
            Ok(())
        })
        .expect("read_tx verify");

    // 5. Verify lossless codec-1 + codec-2 coexistence & live 0x0010 OpenMLS group operations.
    migrated
        .write_tx(|tx| {
            let provider = tx.openmls_provider();
            let (cid, gid_raw, expected_auth, sig_pub) = &created_groups[0];
            let gid = GroupId::from_slice(gid_raw);
            let mut group = MlsGroup::load(provider.storage(), &gid)
                .expect("load migrated 0x0010 group")
                .expect("group exists");
            assert_eq!(group.ciphersuite(), CLEAN_CHAT_CIPHERSUITE);
            assert_eq!(
                group.epoch_authenticator().as_slice(),
                expected_auth.as_slice()
            );

            let sig = SignatureKeyPair::read(
                provider.storage(),
                sig_pub,
                CLEAN_CHAT_CIPHERSUITE.signature_algorithm(),
            )
            .expect("read signer from legacy codec-1 storage");

            // Create a live 0x0010 application message & self-update commit (lazily writes codec-2).
            let msg_out = group
                .create_message(&provider, &sig, b"post-migration-live-msg")
                .expect("create_message");
            assert!(!msg_out.to_bytes().unwrap().is_empty());

            // Create a second peer and add them to the live 0x0010 group.
            let bob_provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
            let bob_sig = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm())
                .expect("bob sig");
            let bob_cred = CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:bob#dev1".to_vec()).into(),
                signature_key: bob_sig.public().into(),
            };
            let bob_kp = KeyPackage::builder()
                .build(CLEAN_CHAT_CIPHERSUITE, &bob_provider, &bob_sig, bob_cred)
                .expect("bob kp");
            let (_commit, welcome, _) = group
                .add_members(&provider, &sig, &[bob_kp.key_package().clone()])
                .expect("add bob post-migration");
            group
                .merge_pending_commit(&provider)
                .expect("merge post-migration");

            let MlsMessageBodyIn::Welcome(w) =
                MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap())
                    .unwrap()
                    .extract()
            else {
                panic!("expected welcome");
            };
            let bob_group = StagedWelcome::new_from_welcome(
                &bob_provider,
                &MlsGroupJoinConfig::builder()
                    .use_ratchet_tree_extension(true)
                    .build(),
                w,
                None,
            )
            .expect("bob stage")
            .into_group(&bob_provider)
            .expect("bob join");
            assert_eq!(
                bob_group.epoch_authenticator().as_slice(),
                group.epoch_authenticator().as_slice()
            );

            // Verify both codec-2 (0x02 prefix) and untouched codec-1 (JSON '{'/'[') rows coexist!
            let kv_blobs: Vec<Vec<u8>> = {
                let mut stmt = tx
                    .conn()
                    .prepare("SELECT value_bytes FROM openmls_kv")
                    .expect("select blobs");
                stmt.query_map([], |r| r.get(0))
                    .expect("map")
                    .map(|r| r.unwrap())
                    .collect()
            };
            let has_codec2 = kv_blobs
                .iter()
                .any(|b| b.first() == Some(&KV_CODEC_BINARY_V2));
            let has_codec1 = kv_blobs
                .iter()
                .any(|b| b.first().is_some_and(|&f| f != KV_CODEC_BINARY_V2));
            assert!(has_codec2, "live ops must emit codec-2 rows");
            assert!(has_codec1, "untouched legacy codec-1 rows must coexist");
            let _ = cid;
            Ok(())
        })
        .expect("live 0x0010 ops");
    drop(migrated);

    // 6. Idempotent reopen in both App and PushExtension modes.
    let reopened_app =
        MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("idempotent reopen App");
    let kv_count_app = reopened_app
        .read_tx(|tx| tx.count_openmls_kv_rows())
        .expect("count");
    drop(reopened_app);

    let reopened_nse = MlsAccountDb::open_native(&db_path, &db_key, OpenMode::PushExtension)
        .expect("idempotent reopen PushExtension");
    reopened_nse
        .write_tx(|tx| {
            assert_eq!(tx.count_openmls_kv_rows()?, kv_count_app);
            let gid = GroupId::from_slice(&created_groups[0].1);
            let group = MlsGroup::load(tx.openmls_provider().storage(), &gid)
                .expect("load after reopen")
                .expect("group exists");
            assert_eq!(group.ciphersuite(), CLEAN_CHAT_CIPHERSUITE);
            Ok(())
        })
        .expect("verify PushExtension reopen");

    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    #[test]
    fn historical_sqlcipher_db_migrates_losslessly_and_coexists(
        specs in arb_historical_spec()
    ) {
        build_historical_db_and_verify(specs)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Mixed `N-1` / `N` `joinAdd` coordinate admission and reservation convergence/fail-closed checks:
    /// - `N-1` peer without `boundCoordinate` (generation-scoped) and `N` peer with monotone
    ///   `(stateVersion, epoch)` forward progress in the same `(cid, generation, groupId, lifecycle)`
    ///   both admit Welcomes and keep requests open;
    /// - any epoch/stateVersion regression, `groupId`/`generation`/`lifecycle` swap, or uncanonical
    ///   coordinate fails closed (`false` / `Err`).
    #[test]
    fn mixed_n_minus_1_and_n_join_add_wire_converges_and_fails_closed(
        gen_num in 0i64..=8,
        bound_sv in 0i64..=10,
        bound_ep in 0i64..=10,
        delta_sv in -3i64..=6,
        delta_ep in -3i64..=6,
        swap_gid in any::<bool>(),
        swap_gen in any::<bool>(),
        unpadded_b64 in any::<bool>(),
        corrupt_b64 in any::<bool>(),
    ) {
        let cid = "convo-mixed-join-add";
        let cand_sv = bound_sv + delta_sv;
        let cand_ep = bound_ep + delta_ep;
        let gid_a = [0x11u8; 8];
        let gid_b = if swap_gid { [0x22u8; 8] } else { [0x11u8; 8] };
        let cand_gen = if swap_gen { gen_num + 1 } else { gen_num };
        let gch = [0x33u8; 8];
        let tag = [0x44u8; 8];
        let kp_ref = [0x55u8; 16];

        let enc = |b: &[u8]| {
            if corrupt_b64 {
                "!!!invalid-base64!!!".to_owned()
            } else if unpadded_b64 {
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(b)
            } else {
                STANDARD.encode(b)
            }
        };

        let bound_coord = json!({
            "conversationId": cid,
            "generation": gen_num,
            "stateVersion": bound_sv,
            "epoch": bound_ep,
            "groupId": { "$bytes": STANDARD.encode(gid_a) },
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(tag) },
            "lifecycle": "active",
        });
        let current_coord = json!({
            "conversationId": cid,
            "generation": cand_gen,
            "stateVersion": cand_sv,
            "epoch": cand_ep,
            "groupId": { "$bytes": enc(&gid_b) },
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(tag) },
            "lifecycle": "active",
        });

        let expected_admissible = !corrupt_b64
            && !swap_gid
            && !swap_gen
            && bound_sv <= cand_sv
            && bound_ep <= cand_ep;

        if !corrupt_b64 {
            let rc_bound = RecoveryCoordinate {
                conversation_id: cid,
                generation: gen_num,
                state_version: bound_sv,
                epoch: bound_ep,
                group_id: &gid_a,
                group_context_hash: &gch,
                confirmation_tag: &tag,
                lifecycle: "active",
            };
            let rc_cand = RecoveryCoordinate {
                conversation_id: cid,
                generation: cand_gen,
                state_version: cand_sv,
                epoch: cand_ep,
                group_id: &gid_b,
                group_context_hash: &gch,
                confirmation_tag: &tag,
                lifecycle: "active",
            };
            prop_assert_eq!(
                recovery_coordinate_admissible(RecoveryKind::JoinAdd, &rc_bound, &rc_cand),
                expected_admissible
            );
        }

        // N peer recorded request (carries boundCoordinate + boundGeneration).
        let n_own = json!({
            "recoveryRequestId": "req-join-add",
            "recoveryKind": "joinAdd",
            "boundGeneration": gen_num,
            "boundCoordinate": bound_coord,
            "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            "expiresAtMs": 2_000_000_000_000i64,
        });
        // N-1 peer recorded request (omits boundCoordinate, generation-scoped only).
        let n_minus_1_own = json!({
            "recoveryRequestId": "req-join-add",
            "recoveryKind": "joinAdd",
            "boundGeneration": gen_num,
            "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            "expiresAtMs": 2_000_000_000_000i64,
        });

        let open_n = own_leaf_recovery_open(&n_own, &current_coord, cid, 1_760_000_000_000);
        let open_n1 = own_leaf_recovery_open(&n_minus_1_own, &current_coord, cid, 1_760_000_000_000);
        prop_assert_eq!(open_n, expected_admissible);
        prop_assert_eq!(open_n1, !corrupt_b64 && !swap_gen);

        let body = json!({ "recoveryRequestId": "req-join-add" });
        let conflict_n = own_recovery_welcome_conflicts(&n_own, &body, &current_coord, &kp_ref);
        prop_assert_eq!(conflict_n, !expected_admissible);

        // Reservation admission against current_coord (with N peer boundCoordinate vs N current).
        let auth = json!({
            "recoveryRequestId": "req-join-add",
            "recoveryKind": "joinAdd",
            "requesterDid": "did:plc:bob",
            "requesterDeviceId": "dev-bob",
            "keyId": "kid-1",
            "authGeneration": 1,
            "boundGeneration": gen_num,
            "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
        });
        let req = json!({
            "recoveryRequestId": "req-join-add",
            "conversationId": cid,
            "recoveryKind": "joinAdd",
            "requesterDid": "did:plc:bob",
            "requesterDeviceId": "dev-bob",
            "status": "open",
            "boundGeneration": gen_num,
            "boundCoordinate": bound_coord,
            "reservation": {
                "recoveryRequestId": "req-join-add",
                "conversationId": cid,
                "requesterDid": "did:plc:bob",
                "requesterDeviceId": "dev-bob",
                "requesterKeyId": "kid-1",
                "requesterAuthGeneration": 1,
                "boundCoordinate": bound_coord,
                "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
                "keyPackage": { "bytes": { "$bytes": STANDARD.encode(b"kp-payload") } },
            }
        });
        let res = authorized_recovery_reservation(&auth, &req, &current_coord, &current_coord, cid);
        prop_assert_eq!(res.is_ok(), expected_admissible);
    }

    /// Mixed `N-1` / `N` `0xff01` GroupInfo attestation convergence:
    /// - `N-1` omits `activeInviteLinks` -> `Ok(None)` (empty baseline fail-closed);
    /// - `N` encodes sorted canonical `<= 10` `VerifiedActiveInviteLink` entries -> exact round-trip.
    #[test]
    fn mixed_n_minus_1_and_n_0xff01_invite_link_attestation(
        link_count in 0usize..=10,
        use_count in 0u64..=5,
        max_uses in 5u64..=10,
    ) {
        let cid = "convo-0xff01-mixed";
        let ext_n1 = recovery_attestation_extension(cid, 3, None, true).expect("n-1 0xff01");
        let openmls_ext_bytes = match ext_n1 {
            Extension::Unknown(t, UnknownExtension(b)) => {
                prop_assert_eq!(t, ROSTER_ATTESTATION_EXTENSION_TYPE);
                b
            }
            _ => unreachable!(),
        };
        prop_assert_eq!(
            attested_active_invite_links(&openmls_ext_bytes, cid, 3).expect("n-1 decode"),
            None
        );

        let links: Vec<VerifiedActiveInviteLink> = (0..link_count)
            .map(|i| VerifiedActiveInviteLink {
                invite_link_id: format!("550e8400-e29b-41d4-a716-4466554400{i:02x}"),
                invite_public_key: [i as u8 + 1; 32],
                mode: InviteLinkMode::Open,
                allowed_dids: None,
                max_uses: Some(max_uses),
                use_count,
                expires_at: Some("2027-01-01T00:00:00.000Z".to_owned()),
                created_seq: (i as u64) + 1,
                denied_did_hashes_after_created_seq: vec![[i as u8 + 0x40; 32]],
            })
            .collect();
        let ext_n = recovery_attestation_extension_with_invite_links(
            cid,
            3,
            None,
            true,
            Some(&links),
        )
        .expect("n 0xff01");
        let n_bytes = match ext_n {
            Extension::Unknown(t, UnknownExtension(b)) => {
                prop_assert_eq!(t, ROSTER_ATTESTATION_EXTENSION_TYPE);
                b
            }
            _ => unreachable!(),
        };
        let decoded = attested_active_invite_links(&n_bytes, cid, 3)
            .expect("n decode")
            .expect("Some links");
        prop_assert_eq!(decoded, links);
    }
}
