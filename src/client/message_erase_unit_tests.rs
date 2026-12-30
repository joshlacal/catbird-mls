use super::*;
use crate::storage::{LabyrinthQueueRow, MessageRow, MlsAccountDb};

const CID: &str = "c-1";
const MID: &str = "m-1";
const BOB: &str = "did:plc:bob";
const EVE: &str = "did:plc:eve";
const DFM: EraseKind<'static> = EraseKind::DeletedForMe { published: false };

fn row(message_id: &str) -> MessageRow {
    MessageRow {
        message_id: message_id.into(),
        conversation_id: CID.into(),
        group_id: vec![1, 2, 3],
        epoch: 1,
        seq: 7,
        sender_did: "did:plc:bob".into(),
        sender_device_id: "dev".into(),
        plaintext_json: r#"{"version":1,"messageType":"text","text":"secret","embed":{"images":[{"blobId":"b-2"},{"blobId":"b-1"}]}}"#.into(),
        created_at_ms: 1_000,
        is_own: false,
    }
}

fn seed(db: &MlsAccountDb, message_id: &str) {
    db.write_tx(|tx| {
        tx.insert_message(&row(message_id))?;
        tx.put_labyrinth_state(&format!("native.message:{CID}:{message_id}"), b"{}", 1)?;
        tx.put_labyrinth_state(
            &format!("push.verified_receipt:{CID}:{message_id}"),
            b"1",
            1,
        )?;
        tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
            item_id: message_id.into(),
            conversation_id: CID.into(),
            group_id_hex: "010203".into(),
            seq: 7,
            payload_bytes: b"{}".to_vec(),
            created_at_ms: 1,
        })?;
        tx.put_pending_op(
            crate::push::processor::NATIVE_ARCHIVE_RECEIPT_OP,
            message_id,
            &serde_json::json!({"conversation_id": CID, "seq": 7}).to_string(),
            1,
        )
    })
    .unwrap();
}

fn state(db: &MlsAccountDb, key: &str) -> Option<Vec<u8>> {
    db.read_tx(|tx| tx.get_labyrinth_state(key)).unwrap()
}

fn unsent(db: &MlsAccountDb, message_id: &str) -> UnsentMarker {
    serde_json::from_slice(&state(db, &unsent_message_key(CID, message_id)).unwrap()).unwrap()
}

fn listed(db: &MlsAccountDb) -> Vec<String> {
    db.read_tx(|tx| tx.list_messages(CID, None, 10))
        .unwrap()
        .into_iter()
        .map(|row| row.message_id)
        .collect()
}

fn insert_row(db: &MlsAccountDb, message_id: &str, sender: &str, plaintext_json: &str) {
    db.write_tx(|tx| {
        tx.insert_message(&MessageRow {
            sender_did: sender.into(),
            plaintext_json: plaintext_json.into(),
            ..row(message_id)
        })
    })
    .unwrap();
}

fn marker() -> Vec<u8> {
    DeletedForMeMarker {
        v: 1,
        at_ms: 5,
        sender_did: "did:plc:bob".into(),
        published: false,
    }
    .to_bytes()
    .unwrap()
}

#[test]
fn erase_removes_row_evidence_queue_and_pending_op_and_writes_marker() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    let key = deleted_for_me_key(CID, MID);
    let erased = db
        .write_tx(|tx| erase_message_content(tx, CID, MID, Some(BOB), DFM, 5))
        .unwrap();
    assert!(erased.existed);
    assert_eq!(erased.blob_ids, vec!["b-1".to_owned(), "b-2".to_owned()]);
    assert_eq!(erased.sender_did.as_deref(), Some("did:plc:bob"));
    assert!(db.read_tx(|tx| tx.get_message(MID)).unwrap().is_none());
    assert!(state(&db, &format!("native.message:{CID}:{MID}")).is_none());
    assert!(state(&db, &format!("push.verified_receipt:{CID}:{MID}")).is_none());
    assert!(db
        .read_tx(|tx| tx.list_labyrinth_queue(Some(CID), 10))
        .unwrap()
        .is_empty());
    assert!(db
        .read_tx(|tx| tx.get_pending_op(crate::push::processor::NATIVE_ARCHIVE_RECEIPT_OP, MID))
        .unwrap()
        .is_none());
    assert_eq!(state(&db, &key), Some(marker()));
    assert!(db.read_tx(|tx| is_locally_erased(tx, CID, MID)).unwrap());
    assert!(db.read_tx(|tx| is_erased_for(tx, CID, MID, BOB)).unwrap());
    assert!(!db.read_tx(|tx| is_erased_for(tx, CID, MID, EVE)).unwrap());
}

#[test]
fn erase_is_idempotent() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    let first = db
        .write_tx(|tx| {
            erase_message_content(tx, CID, MID, Some(BOB), EraseKind::Unsent("unsent"), 5)
        })
        .unwrap();
    let second = db
        .write_tx(|tx| {
            erase_message_content(tx, CID, MID, Some(BOB), EraseKind::Unsent("unsent"), 6)
        })
        .unwrap();
    assert!(first.existed);
    assert_eq!(second, ErasedMessage::default());
    assert_eq!(unsent(&db, MID).senders, vec![BOB.to_owned()]);
    assert!(db.read_tx(|tx| is_erased_for(tx, CID, MID, BOB)).unwrap());
    assert!(!db.read_tx(|tx| is_erased_for(tx, CID, MID, EVE)).unwrap());
}

#[test]
fn erase_rolls_back_with_its_transaction() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    let key = deleted_for_me_key(CID, MID);
    let crashed: Result<(), MLSError> = db.write_tx(|tx| {
        erase_message_content(tx, CID, MID, Some(BOB), DFM, 5)?;
        Err(MLSError::Internal("crash before commit".into()))
    });
    assert!(crashed.is_err());
    assert!(db.read_tx(|tx| tx.get_message(MID)).unwrap().is_some());
    assert!(
        state(&db, &key).is_none(),
        "marker and erase roll back together"
    );
    assert!(state(&db, &format!("native.message:{CID}:{MID}")).is_some());
    let erased = db
        .write_tx(|tx| erase_message_content(tx, CID, MID, Some(BOB), DFM, 6))
        .unwrap();
    assert!(erased.existed);
    assert!(db.read_tx(|tx| tx.get_message(MID)).unwrap().is_none());
}

#[test]
fn list_messages_hides_a_row_under_either_marker() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    seed(&db, "m-2");
    seed(&db, "m-3");
    db.write_tx(|tx| {
        erase_message_content(tx, CID, MID, Some(BOB), DFM, 5)?;
        erase_message_content(tx, CID, "m-2", Some(BOB), EraseKind::Unsent("unsent"), 5)?;
        // A row put back by any later path stays hidden by its marker.
        tx.insert_message(&row(MID))?;
        tx.insert_message(&row("m-2"))
    })
    .unwrap();
    let listed: Vec<String> = db
        .read_tx(|tx| tx.list_messages(CID, None, 10))
        .unwrap()
        .into_iter()
        .map(|row| row.message_id)
        .collect();
    assert_eq!(listed, vec!["m-3".to_owned()]);
}

#[test]
fn erase_leaves_other_conversations_rows() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    let erased = db
        .write_tx(|tx| erase_message_content(tx, "other", MID, Some(BOB), DFM, 5))
        .unwrap();
    assert!(!erased.existed);
    assert!(db.read_tx(|tx| tx.get_message(MID)).unwrap().is_some());
}

/// Finding 1: a verified redaction by eve that names bob's message id erases nothing of bob's.
/// The marker it leaves covers eve only.
#[test]
fn a_redaction_naming_another_senders_id_keeps_that_message() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    let erased = db
        .write_tx(|tx| {
            erase_message_content(tx, CID, MID, Some(EVE), EraseKind::Unsent("unsent-peer"), 5)
        })
        .unwrap();
    assert!(!erased.existed);
    assert!(db.read_tx(|tx| tx.get_message(MID)).unwrap().is_some());
    assert!(state(&db, &format!("native.message:{CID}:{MID}")).is_some());
    assert_eq!(
        db.read_tx(|tx| tx.list_labyrinth_queue(Some(CID), 10))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(unsent(&db, MID).senders, vec![EVE.to_owned()]);
    assert!(db.read_tx(|tx| is_erased_for(tx, CID, MID, EVE)).unwrap());
    assert!(!db.read_tx(|tx| is_erased_for(tx, CID, MID, BOB)).unwrap());
    assert_eq!(listed(&db), vec![MID.to_owned()], "bob's row stays listed");
}

/// Finding 1, fresh restore: with no local row the marker is still bound to the redaction's
/// author, so bob's copy restored afterwards is kept and listed.
#[test]
fn a_redaction_marker_without_a_local_row_is_bound_to_its_author() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    db.write_tx(|tx| {
        erase_message_content(tx, CID, MID, Some(EVE), EraseKind::Unsent("unsent-peer"), 5)
    })
    .unwrap();
    assert!(db.read_tx(|tx| is_locally_erased(tx, CID, MID)).unwrap());
    assert!(!db.read_tx(|tx| is_erased_for(tx, CID, MID, BOB)).unwrap());
    let text = r#"{"version":1,"messageType":"text","text":"bob"}"#;
    assert!(!db
        .read_tx(|tx| is_frame_erased(tx, CID, MID, BOB, text))
        .unwrap());
    insert_row(&db, MID, BOB, text);
    assert_eq!(listed(&db), vec![MID.to_owned()]);

    // Bob's own later unsend still erases his copy: the marker widens to both senders.
    db.write_tx(|tx| {
        erase_message_content(tx, CID, MID, Some(BOB), EraseKind::Unsent("unsent"), 6)
    })
    .unwrap();
    assert!(db.read_tx(|tx| tx.get_message(MID)).unwrap().is_none());
    assert_eq!(
        unsent(&db, MID).senders,
        vec![BOB.to_owned(), EVE.to_owned()]
    );
}

/// A marker written before markers named their sender covers every sender.
#[test]
fn a_legacy_unsent_marker_covers_every_sender() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    db.write_tx(|tx| tx.put_labyrinth_state(&unsent_message_key(CID, MID), b"unsent", 1))
        .unwrap();
    assert!(db.read_tx(|tx| is_erased_for(tx, CID, MID, BOB)).unwrap());
    assert!(db.read_tx(|tx| is_erased_for(tx, CID, MID, EVE)).unwrap());
    insert_row(&db, MID, BOB, "{}");
    assert!(listed(&db).is_empty());
}

/// Finding 2: an edit row holds the message's current text. Erasing the message erases the
/// sender's edits (with their evidence) under their own markers; another sender's edit of the
/// same id is not the author's and is kept. A later edit of the erased message is refused.
#[test]
fn erase_removes_the_senders_edits_of_the_message() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    let edit = |target: &str, text: &str| {
        format!(
            r#"{{"version":1,"messageType":"edit","edit":{{"targetMessageId":"{target}","newText":"{text}"}}}}"#
        )
    };
    insert_row(&db, "e-1", BOB, &edit(MID, "edited secret"));
    db.write_tx(|tx| tx.put_labyrinth_state(&format!("native.message:{CID}:e-1"), b"{}", 1))
        .unwrap();
    insert_row(&db, "e-2", EVE, &edit(MID, "not the author"));
    // As stored on receive: a frame without a top-level text string is wrapped in one.
    let wrapped = |frame: String| serde_json::json!({ "text": frame }).to_string();
    insert_row(&db, "e-5", BOB, &wrapped(edit(MID, "wrapped secret")));
    insert_row(&db, "x", BOB, "not json");
    db.write_tx(|tx| erase_message_content(tx, CID, MID, Some(BOB), DFM, 5))
        .unwrap();
    assert!(db.read_tx(|tx| tx.get_message("e-1")).unwrap().is_none());
    assert!(state(&db, &format!("native.message:{CID}:e-1")).is_none());
    assert!(db.read_tx(|tx| is_erased_for(tx, CID, "e-1", BOB)).unwrap());
    assert!(db.read_tx(|tx| tx.get_message("e-5")).unwrap().is_none());
    assert!(db.read_tx(|tx| tx.get_message("e-2")).unwrap().is_some());
    assert!(db.read_tx(|tx| tx.get_message("x")).unwrap().is_some());
    let no_row_has_text = db
        .read_tx(|tx| tx.list_messages(CID, None, 10))
        .unwrap()
        .iter()
        .all(|row| {
            !row.plaintext_json.contains("edited secret")
                && !row.plaintext_json.contains("wrapped secret")
        });
    assert!(no_row_has_text);

    let late = edit(MID, "edited again");
    assert!(db
        .read_tx(|tx| is_frame_erased(tx, CID, "e-3", BOB, &late))
        .unwrap());
    assert!(!db
        .read_tx(|tx| is_frame_erased(tx, CID, "e-4", EVE, &late))
        .unwrap());
    assert!(db
        .read_tx(|tx| is_frame_erased(tx, CID, "e-6", BOB, &wrapped(late.clone())))
        .unwrap());
}

/// Finding 3: a direct-request opening keeps its text in the request preview and the staged
/// opening. Erasing the opening clears both.
#[test]
fn erase_clears_a_request_opening_preview_and_staged_opening() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed(&db, MID);
    let stage_key = format!("c33_pending_opening:{CID}");
    db.write_tx(|tx| {
        tx.upsert_request(&crate::storage::RequestRow {
            request_id: "r-1".into(),
            conversation_id: CID.into(),
            sender_did: BOB.into(),
            recipient_did: EVE.into(),
            consent: "incomingPending".into(),
            first_message_id: Some(MID.into()),
            first_message_archived: false,
            payload_json: r#"{"text":"secret opening"}"#.into(),
            expires_at_ms: 9,
            updated_at_ms: 1,
        })?;
        tx.put_account_meta(
            &stage_key,
            &serde_json::json!({
                "message_id": MID,
                "sender_did": BOB,
                "plaintext_json": "secret opening",
            })
            .to_string(),
            1,
        )
    })
    .unwrap();
    db.write_tx(|tx| erase_message_content(tx, CID, MID, Some(BOB), DFM, 5))
        .unwrap();
    let request = db
        .read_tx(|tx| tx.list_requests(None))
        .unwrap()
        .into_iter()
        .find(|row| row.request_id == "r-1")
        .unwrap();
    assert_eq!(request.payload_json, "{}");
    assert_eq!(request.consent, "incomingPending", "consent is untouched");
    assert_eq!(
        db.read_tx(|tx| tx.get_account_meta(&stage_key))
            .unwrap()
            .as_deref(),
        Some("")
    );
}

fn seed_conversation_with_unread(db: &MlsAccountDb, unread_count: i64) {
    db.write_tx(|tx| {
        tx.upsert_conversation(&crate::storage::ConversationRow {
            conversation_id: CID.into(),
            group_id: vec![1, 2, 3],
            sequencer_did: "did:web:chat.catbird.blue".into(),
            space_uri: None,
            generation: 1,
            epoch: 1,
            last_seq: 10,
            unread_count,
            title: None,
            updated_at_ms: 1,
        })
    })
    .unwrap();
}

fn unread_count(db: &MlsAccountDb) -> i64 {
    db.read_tx(|tx| tx.get_conversation(CID))
        .unwrap()
        .unwrap()
        .unread_count
}

#[test]
fn erase_reconciles_unread_count_for_unread_peer_displayable_rows() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed_conversation_with_unread(&db, 2);
    let displayable = r#"{"version":1,"messageType":"text","text":"hello"}"#;
    db.write_tx(|tx| {
        tx.insert_message(&MessageRow {
            seq: 8,
            plaintext_json: displayable.into(),
            ..row("m-read")
        })?;
        tx.insert_message(&MessageRow {
            seq: 9,
            plaintext_json: displayable.into(),
            ..row("m-unread-1")
        })?;
        tx.insert_message(&MessageRow {
            seq: 10,
            plaintext_json: displayable.into(),
            ..row("m-unread-2")
        })?;
        tx.put_account_meta(&format!("{LOCAL_READ_WATERMARK_PREFIX}{CID}"), "8", 1)
    })
    .unwrap();

    // Erasing an already-read message (seq <= watermark) leaves unread_count at 2.
    let read_erased = db
        .write_tx(|tx| {
            erase_message_content(
                tx,
                CID,
                "m-read",
                Some(BOB),
                EraseKind::Unsent("unsent-peer"),
                5,
            )
        })
        .unwrap();
    assert!(read_erased.existed);
    assert!(!read_erased.unread_changed);
    assert_eq!(unread_count(&db), 2);

    // Forged sender does not erase row or lower unread_count.
    let forged = db
        .write_tx(|tx| {
            erase_message_content(
                tx,
                CID,
                "m-unread-1",
                Some(EVE),
                EraseKind::Unsent("unsent-peer"),
                6,
            )
        })
        .unwrap();
    assert!(!forged.existed);
    assert!(!forged.unread_changed);
    assert_eq!(unread_count(&db), 2);

    // Erasing an unread peer message lowers unread_count to 1 and reports unread_changed.
    let first = db
        .write_tx(|tx| {
            erase_message_content(
                tx,
                CID,
                "m-unread-1",
                Some(BOB),
                EraseKind::Unsent("unsent-peer"),
                7,
            )
        })
        .unwrap();
    assert!(first.existed);
    assert!(first.unread_changed);
    assert_eq!(unread_count(&db), 1);

    // Erasing the last unread peer message via delete-for-me lowers unread_count to 0.
    let second = db
        .write_tx(|tx| erase_message_content(tx, CID, "m-unread-2", Some(BOB), DFM, 8))
        .unwrap();
    assert!(second.existed);
    assert!(second.unread_changed);
    assert_eq!(unread_count(&db), 0);
}

#[test]
fn erase_does_not_lower_unread_count_for_own_or_non_displayable_rows() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed_conversation_with_unread(&db, 1);
    db.write_tx(|tx| {
        tx.insert_message(&MessageRow {
            seq: 8,
            is_own: true,
            ..row("m-own")
        })?;
        tx.insert_message(&MessageRow {
            seq: 9,
            plaintext_json: r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"m-other","emoji":"👍","action":"add"}}"#.into(),
            ..row("m-reaction")
        })?;
        tx.insert_message(&MessageRow {
            seq: 10,
            ..row("m-peer-unread")
        })
    })
    .unwrap();

    let own = db
        .write_tx(|tx| {
            erase_message_content(tx, CID, "m-own", Some(BOB), EraseKind::Unsent("unsent"), 5)
        })
        .unwrap();
    assert!(own.existed);
    assert!(!own.unread_changed);
    assert_eq!(unread_count(&db), 1);

    let reaction = db
        .write_tx(|tx| erase_message_content(tx, CID, "m-reaction", Some(BOB), DFM, 6))
        .unwrap();
    assert!(reaction.existed);
    assert!(!reaction.unread_changed);
    assert_eq!(unread_count(&db), 1);
}

#[test]
fn cross_client_fixture_delivery_non_author_noop_and_repeated_retries_preserve_unread_count() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/cross_client_retraction_fixtures.json"
    ))
    .expect("parse cross-client retraction fixture");
    let cid = fixture["conversation"]["conversation_id_uuid"]
        .as_str()
        .unwrap();
    let alice = fixture["actors"]["alice_did"].as_str().unwrap();
    let eve = fixture["actors"]["eve_did"].as_str().unwrap();
    let originals = fixture["original_messages"].as_array().unwrap();

    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    db.write_tx(|tx| {
        tx.upsert_conversation(&crate::storage::ConversationRow {
            conversation_id: cid.into(),
            group_id: vec![0u8; 32],
            sequencer_did: "did:web:chat.catbird.blue".into(),
            space_uri: None,
            generation: 1,
            epoch: 3,
            last_seq: 12,
            unread_count: 2,
            title: None,
            updated_at_ms: 1,
        })?;
        // Read watermark covers seq 9 ("read_message"); seq 10 and seq 11 are unread.
        tx.put_account_meta(&format!("{LOCAL_READ_WATERMARK_PREFIX}{cid}"), "9", 1)?;
        for msg in originals {
            let seq = msg["seq"].as_i64().unwrap();
            let mid = msg["message_id_uuid"].as_str().unwrap();
            let sender = msg["sender_did"].as_str().unwrap();
            let plaintext = if msg["kind"].as_str() == Some("edit") {
                serde_json::json!({
                    "version": 1,
                    "messageType": "edit",
                    "edit": {
                        "targetMessageId": msg["target_message_id_uuid"].as_str().unwrap(),
                        "newText": msg["text"].as_str().unwrap(),
                    }
                })
                .to_string()
            } else {
                serde_json::json!({
                    "version": 1,
                    "messageType": "text",
                    "text": msg["text"].as_str().unwrap(),
                })
                .to_string()
            };
            tx.insert_message(&MessageRow {
                message_id: mid.into(),
                conversation_id: cid.into(),
                group_id: vec![0u8; 32],
                epoch: 3,
                seq,
                sender_did: sender.into(),
                sender_device_id: "dev".into(),
                plaintext_json: plaintext,
                created_at_ms: seq * 1000,
                is_own: false,
            })?;
        }
        Ok(())
    })
    .unwrap();

    let convo_unread = || {
        db.read_tx(|tx| tx.get_conversation(cid))
            .unwrap()
            .unwrap()
            .unread_count
    };

    // 1. Non-author no-op: Eve attempting to retract Alice's seq 10 message leaves row & unread intact.
    let n2b_target_id = fixture["cases"]["native_to_browser_delivery"]["resolved_target"]
        ["target_message_id_uuid"]
        .as_str()
        .unwrap();
    let noop = db
        .write_tx(|tx| {
            erase_message_content(
                tx,
                cid,
                n2b_target_id,
                Some(eve),
                EraseKind::Unsent("unsent-peer"),
                20,
            )
        })
        .unwrap();
    assert!(!noop.existed);
    assert!(!noop.unread_changed);
    assert!(db
        .read_tx(|tx| tx.get_conversation_message(cid, n2b_target_id))
        .unwrap()
        .is_some());
    assert_eq!(convo_unread(), 2);

    // 2. Native-to-browser delivery + retries / repeated delivery:
    // First delivery erases seq 10 (and its edit at seq 12) and drops unread_count 2 -> 1.
    let first = db
        .write_tx(|tx| {
            erase_message_content(
                tx,
                cid,
                n2b_target_id,
                Some(alice),
                EraseKind::Unsent("unsent-peer"),
                21,
            )
        })
        .unwrap();
    assert!(first.existed);
    assert!(first.unread_changed);
    assert_eq!(convo_unread(), 1);
    let edit_id = originals
        .iter()
        .find(|m| m["label"] == "edit_of_seq_10")
        .unwrap()["message_id_uuid"]
        .as_str()
        .unwrap();
    assert!(db
        .read_tx(|tx| tx.get_conversation_message(cid, edit_id))
        .unwrap()
        .is_none());

    // Repeated deliveries / retries must be idempotent with unchanged unread_count.
    for attempt in 2..=3 {
        let retry = db
            .write_tx(|tx| {
                erase_message_content(
                    tx,
                    cid,
                    n2b_target_id,
                    Some(alice),
                    EraseKind::Unsent("unsent-peer"),
                    20 + attempt,
                )
            })
            .unwrap();
        assert!(
            !retry.existed,
            "retry {attempt} must report existed == false"
        );
        assert!(
            !retry.unread_changed,
            "retry {attempt} must not report unread_changed"
        );
        assert_eq!(
            convo_unread(),
            1,
            "retry {attempt} must leave unread_count unchanged"
        );
    }

    // 3. Browser-to-native delivery: erases seq 11 and drops unread_count 1 -> 0; retry keeps 0.
    let b2n_target_id = fixture["cases"]["browser_to_native_delivery"]["expected_native_target"]
        ["target_message_id_uuid"]
        .as_str()
        .unwrap();
    let b2n = db
        .write_tx(|tx| {
            erase_message_content(
                tx,
                cid,
                b2n_target_id,
                Some(alice),
                EraseKind::Unsent("unsent-peer"),
                25,
            )
        })
        .unwrap();
    assert!(b2n.existed);
    assert!(b2n.unread_changed);
    assert_eq!(convo_unread(), 0);

    let b2n_retry = db
        .write_tx(|tx| {
            erase_message_content(
                tx,
                cid,
                b2n_target_id,
                Some(alice),
                EraseKind::Unsent("unsent-peer"),
                26,
            )
        })
        .unwrap();
    assert!(!b2n_retry.existed);
    assert!(!b2n_retry.unread_changed);
    assert_eq!(convo_unread(), 0);
}

#[test]
fn cross_client_retraction_fixtures_conform_to_tombstone_lexicon_and_round_trip_both_directions() {
    use base64::Engine;
    use serde_json::{json, Value};

    fn uuid_str_to_16_bytes(id: &str) -> Result<[u8; 16], String> {
        let parsed = uuid::Uuid::parse_str(id).map_err(|e| format!("invalid UUID '{id}': {e}"))?;
        Ok(*parsed.as_bytes())
    }

    fn bytes_16_to_uuid_str(bytes: &[u8]) -> Result<String, String> {
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| format!("expected 16 UUID bytes, got {}", bytes.len()))?;
        Ok(uuid::Uuid::from_bytes(arr).hyphenated().to_string())
    }

    fn native_retraction_to_tombstone_frame(
        frame_message_id_uuid: &str,
        context: &Value,
        native_payload: &Value,
        resolved_target_seq: u64,
    ) -> Result<Value, String> {
        if native_payload.get("messageType").and_then(Value::as_str) != Some("unsend") {
            return Err("expected native payload with messageType == 'unsend'".into());
        }
        let target_uuid = native_payload
            .pointer("/unsend/messageId")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing /unsend/messageId".to_string())?;
        if resolved_target_seq < 1 {
            return Err("targetSeq must be >= 1".into());
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        Ok(json!({
            "protocol": "blue.catbird.chat.application",
            "version": 1,
            "messageId": { "$bytes": b64.encode(uuid_str_to_16_bytes(frame_message_id_uuid)?) },
            "context": context,
            "body": {
                "$type": "blue.catbird.chat.defs#tombstoneFrameVariant",
                "tombstone": {
                    "target": {
                        "targetSeq": resolved_target_seq,
                        "targetMessageId": { "$bytes": b64.encode(uuid_str_to_16_bytes(target_uuid)?) }
                    }
                }
            }
        }))
    }

    fn tombstone_frame_to_native_target(frame: &Value) -> Result<(u64, String), String> {
        crate::orchestrator::canonical_application_content(frame)
            .map_err(|e| format!("invalid applicationFrame: {e}"))?;
        if frame.pointer("/body/$type").and_then(Value::as_str)
            != Some("blue.catbird.chat.defs#tombstoneFrameVariant")
        {
            return Err("expected blue.catbird.chat.defs#tombstoneFrameVariant".into());
        }
        let target_seq = frame
            .pointer("/body/tombstone/target/targetSeq")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing targetSeq".to_string())?;
        let target_b64 = frame
            .pointer("/body/tombstone/target/targetMessageId/$bytes")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing targetMessageId.$bytes".to_string())?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(target_b64)
            .map_err(|e| format!("invalid base64 targetMessageId: {e}"))?;
        Ok((target_seq, bytes_16_to_uuid_str(&raw)?))
    }

    fn resolve_earlier_original_message<'a>(
        originals: &'a [Value],
        frame_seq: u64,
        sender_did: &str,
        target_seq: u64,
        target_uuid: &str,
    ) -> Option<&'a Value> {
        if target_seq >= frame_seq {
            return None;
        }
        originals.iter().find(|msg| {
            msg.get("kind").and_then(Value::as_str) == Some("message")
                && msg.get("seq").and_then(Value::as_u64) == Some(target_seq)
                && msg.get("message_id_uuid").and_then(Value::as_str) == Some(target_uuid)
                && msg.get("sender_did").and_then(Value::as_str) == Some(sender_did)
        })
    }

    let fixture: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/cross_client_retraction_fixtures.json"
    ))
    .expect("parse fixture json");
    let context = &fixture["conversation"]["context"];
    let originals = fixture["original_messages"].as_array().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;

    // Verify UUID <-> 16-byte $bytes consistency in fixture.
    assert_eq!(
        b64.encode(
            uuid_str_to_16_bytes(
                fixture["conversation"]["conversation_id_uuid"]
                    .as_str()
                    .unwrap()
            )
            .unwrap()
        ),
        fixture["conversation"]["conversation_id_bytes_b64"]
            .as_str()
            .unwrap()
    );
    for msg in originals {
        assert_eq!(
            b64.encode(uuid_str_to_16_bytes(msg["message_id_uuid"].as_str().unwrap()).unwrap()),
            msg["message_id_bytes_b64"].as_str().unwrap()
        );
    }

    // 1. Native-to-browser translation matches canonical DAG-CBOR byte-for-byte.
    let n2b = &fixture["cases"]["native_to_browser_delivery"];
    let translated = native_retraction_to_tombstone_frame(
        n2b["frame_message_id_uuid"].as_str().unwrap(),
        context,
        &n2b["native_legacy_payload"],
        n2b["resolved_target"]["target_seq"].as_u64().unwrap(),
    )
    .expect("native -> browser translation");
    let translated_cbor = crate::orchestrator::canonical_application_content(&translated)
        .expect("translated DAG-CBOR");
    let fixture_cbor =
        crate::orchestrator::canonical_application_content(&n2b["canonical_application_frame"])
            .expect("fixture DAG-CBOR");
    assert_eq!(translated_cbor, fixture_cbor);
    let (n2b_seq, n2b_uuid) =
        tombstone_frame_to_native_target(&translated).expect("browser -> native round-trip");
    assert_eq!(
        n2b_seq,
        n2b["resolved_target"]["target_seq"].as_u64().unwrap()
    );
    assert_eq!(
        n2b_uuid,
        n2b["resolved_target"]["target_message_id_uuid"]
            .as_str()
            .unwrap()
    );
    assert!(resolve_earlier_original_message(
        originals,
        n2b["frame_seq"].as_u64().unwrap(),
        n2b["sender_did"].as_str().unwrap(),
        n2b_seq,
        &n2b_uuid,
    )
    .is_some());

    // 2. Browser-to-native translation validates DAG-CBOR and yields exact (targetSeq, UUIDv4).
    let b2n = &fixture["cases"]["browser_to_native_delivery"];
    let (b2n_seq, b2n_uuid) = tombstone_frame_to_native_target(&b2n["canonical_application_frame"])
        .expect("browser -> native translation");
    assert_eq!(
        b2n_seq,
        b2n["expected_native_target"]["target_seq"]
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        b2n_uuid,
        b2n["expected_native_target"]["target_message_id_uuid"]
            .as_str()
            .unwrap()
    );
    assert!(resolve_earlier_original_message(
        originals,
        b2n["frame_seq"].as_u64().unwrap(),
        b2n["sender_did"].as_str().unwrap(),
        b2n_seq,
        &b2n_uuid,
    )
    .is_some());

    // 3. Non-author tombstone is schema-valid on the wire, but rejected as a no-op by author check.
    let non_author = &fixture["cases"]["non_author_noop"];
    let (na_seq, na_uuid) =
        tombstone_frame_to_native_target(&non_author["canonical_application_frame"])
            .expect("non-author frame is structurally valid DAG-CBOR");
    assert!(resolve_earlier_original_message(
        originals,
        non_author["frame_seq"].as_u64().unwrap(),
        non_author["sender_did"].as_str().unwrap(),
        na_seq,
        &na_uuid,
    )
    .is_none());

    // 4. Targeting an edit mutation (seq 12) rather than an original message is rejected.
    let edit_entry = originals
        .iter()
        .find(|m| m["label"] == "edit_of_seq_10")
        .unwrap();
    assert!(resolve_earlier_original_message(
        originals,
        16,
        edit_entry["sender_did"].as_str().unwrap(),
        edit_entry["seq"].as_u64().unwrap(),
        edit_entry["message_id_uuid"].as_str().unwrap(),
    )
    .is_none());

    // 5. Invalid frames (non-16-byte targetMessageId, targetSeq == 0) fail canonical schema validation.
    for invalid in fixture["invalid_frames"].as_array().unwrap() {
        let label = invalid["label"].as_str().unwrap();
        assert!(
            crate::orchestrator::canonical_application_content(&invalid["frame"]).is_err(),
            "invalid fixture '{label}' must fail canonical_application_content"
        );
    }
}

#[test]
fn erase_pre_upgrade_without_local_watermark_reconciles_unread_and_preserves_unread_on_read_delete()
{
    let displayable = r#"{"version":1,"messageType":"text","text":"hello"}"#;

    // Case 1: Pre-upgrade conversation read locally with backup disabled:
    // seq 8 is read, seq 9 is the only unread peer message, and no read watermark key exists.
    // Deleting seq 9 must drop unread_count from 1 to 0.
    let db_delete_unread = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed_conversation_with_unread(&db_delete_unread, 1);
    db_delete_unread
        .write_tx(|tx| {
            tx.insert_message(&MessageRow {
                seq: 8,
                plaintext_json: displayable.into(),
                ..row("m-read-8")
            })?;
            tx.insert_message(&MessageRow {
                seq: 9,
                plaintext_json: displayable.into(),
                ..row("m-unread-9")
            })
        })
        .unwrap();
    assert_eq!(
        db_delete_unread
            .read_tx(|tx| stored_read_watermark(tx, CID))
            .unwrap(),
        0,
        "pre-upgrade DB has no stored read watermark"
    );

    let erased_9 = db_delete_unread
        .write_tx(|tx| {
            erase_message_content(
                tx,
                CID,
                "m-unread-9",
                Some(BOB),
                EraseKind::Unsent("unsent-peer"),
                10,
            )
        })
        .unwrap();
    assert!(erased_9.existed);
    assert!(
        erased_9.unread_changed,
        "deleting the only unread peer message (seq 9) must lower unread_count"
    );
    assert_eq!(unread_count(&db_delete_unread), 0);

    // Case 2 (paired): Same pre-upgrade state, but deleting the already-read seq 8 must keep
    // seq 9 unread (unread_count stays 1, unread_changed == false).
    let db_delete_read = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed_conversation_with_unread(&db_delete_read, 1);
    db_delete_read
        .write_tx(|tx| {
            tx.insert_message(&MessageRow {
                seq: 8,
                plaintext_json: displayable.into(),
                ..row("m-read-8")
            })?;
            tx.insert_message(&MessageRow {
                seq: 9,
                plaintext_json: displayable.into(),
                ..row("m-unread-9")
            })
        })
        .unwrap();

    let erased_8 = db_delete_read
        .write_tx(|tx| erase_message_content(tx, CID, "m-read-8", Some(BOB), DFM, 10))
        .unwrap();
    assert!(erased_8.existed);
    assert!(
        !erased_8.unread_changed,
        "deleting an already-read peer message (seq 8) must keep seq 9 unread"
    );
    assert_eq!(unread_count(&db_delete_read), 1);

    // Case 3: Legacy pre-upgrade rows with is_displayable IS NULL also infer the read watermark.
    let db_legacy = MlsAccountDb::open_in_memory_for_test().unwrap();
    seed_conversation_with_unread(&db_legacy, 1);
    db_legacy
        .write_tx(|tx| {
            tx.insert_message(&MessageRow {
                seq: 8,
                plaintext_json: displayable.into(),
                ..row("m-legacy-8")
            })?;
            tx.insert_message(&MessageRow {
                seq: 9,
                plaintext_json: displayable.into(),
                ..row("m-legacy-9")
            })?;
            tx.conn()
                .execute(
                    "UPDATE messages SET is_displayable = NULL WHERE conversation_id = ?1",
                    [CID],
                )
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            Ok(())
        })
        .unwrap();
    let erased_legacy = db_legacy
        .write_tx(|tx| erase_message_content(tx, CID, "m-legacy-9", Some(BOB), DFM, 11))
        .unwrap();
    assert!(erased_legacy.existed);
    assert!(erased_legacy.unread_changed);
    assert_eq!(unread_count(&db_legacy), 0);
}

#[test]
fn stored_read_watermark_verifies_conversation_id_for_archived_and_queued_entries() {
    let db = MlsAccountDb::open_in_memory_for_test().unwrap();
    db.write_tx(|tx| {
        tx.put_account_meta(
            &format!("native.read_watermark:{CID}"),
            &serde_json::json!({
                "conversation_id": "other-conv",
                "read_through_seq": 50,
                "updated_at": 1
            })
            .to_string(),
            1,
        )?;
        tx.put_pending_op(
            "native_read_state_advance",
            CID,
            &serde_json::json!({
                "conversation_id": "other-conv",
                "read_through_seq": 60
            })
            .to_string(),
            1,
        )
    })
    .unwrap();

    // Mismatched conversation_id payloads must be ignored.
    assert_eq!(db.read_tx(|tx| stored_read_watermark(tx, CID)).unwrap(), 0);

    // Matching archived watermark is accepted; mismatched queued payload stays ignored.
    db.write_tx(|tx| {
        tx.put_account_meta(
            &format!("native.read_watermark:{CID}"),
            &serde_json::json!({
                "conversation_id": CID,
                "read_through_seq": 12,
                "updated_at": 2
            })
            .to_string(),
            2,
        )
    })
    .unwrap();
    assert_eq!(db.read_tx(|tx| stored_read_watermark(tx, CID)).unwrap(), 12);

    // Matching queued payload advances the watermark.
    db.write_tx(|tx| {
        tx.put_pending_op(
            "native_read_state_advance",
            CID,
            &serde_json::json!({
                "conversation_id": CID,
                "read_through_seq": 15
            })
            .to_string(),
            3,
        )
    })
    .unwrap();
    assert_eq!(db.read_tx(|tx| stored_read_watermark(tx, CID)).unwrap(), 15);
}
