//! Replay Quint delivery schedules against two native clients and the fixture's sequencer.

use super::*;
use serde::{Deserialize, Deserializer};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Deserialize)]
enum Action {
    Init,
    SendAlice,
    SendBob,
    LoseBobReply,
    RetryBob,
    SyncAlice,
    SyncBob,
    ReopenBob,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct State {
    last_action: Action,
    #[serde(deserialize_with = "itf_nat")]
    accepted: usize,
    #[serde(deserialize_with = "itf_nat")]
    issued: usize,
    #[serde(deserialize_with = "itf_nat")]
    pending: usize,
    #[serde(deserialize_with = "itf_nat")]
    alice_synced: usize,
    #[serde(deserialize_with = "itf_nat")]
    bob_synced: usize,
}

fn itf_nat<'de, D: Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    #[derive(Deserialize)]
    struct BigInt {
        #[serde(rename = "#bigint")]
        digits: String,
    }
    BigInt::deserialize(deserializer)?
        .digits
        .parse()
        .map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
struct Trace {
    states: Vec<State>,
}

struct Sent {
    id: String,
    text: String,
    sender: &'static str,
}

impl Sent {
    fn new(ordinal: usize, sender: &'static str) -> Self {
        let id = format!("00000000-0000-4000-8000-{ordinal:012x}");
        Self {
            id,
            text: format!("Quint delivery {ordinal} from {sender}"),
            sender,
        }
    }
}

fn check_sequencer(ds: &SharedMockDs, cid: &str, baseline: i64, sent: &[Sent], accepted: usize) {
    let ds = ds.inner.lock().unwrap();
    let entries = &ds.entries[cid][baseline as usize..];
    assert_eq!(entries.len(), accepted, "sequenced message count");
    assert_eq!(entries.len(), sent.len(), "one entry per original send");
    for (index, (entry, message)) in entries.iter().zip(sent).enumerate() {
        assert_eq!(entry["seq"], baseline + index as i64 + 1);
        assert_eq!(entry["signedRequest"]["body"]["messageId"], message.id);
    }
}

fn send_requests(ds: &SharedMockDs) -> usize {
    ds.inner
        .lock()
        .unwrap()
        .http_log
        .iter()
        .filter(|(_, url, _)| url.ends_with("/xrpc/blue.catbird.chat.sendMessage"))
        .count()
}

/// list_messages returns newest first. A send can expose rows ahead of the last explicit sync.
/// Validate every visible row and additionally require every row in the confirmed prefix.
fn check_transcript(
    client: &CatbirdMlsClient,
    cid: &str,
    baseline: i64,
    sent: &[Sent],
    confirmed: usize,
    previous_cursor: i64,
) -> i64 {
    let cursor = last_seq(client, cid);
    assert!(
        cursor >= previous_cursor,
        "cursor regressed for {}",
        client.account_did()
    );
    let durable_prefix = usize::try_from(cursor - baseline).expect("cursor precedes initial sync");
    assert!(
        (confirmed..=sent.len()).contains(&durable_prefix),
        "cursor {cursor} outside modeled prefix for {}",
        client.account_did()
    );
    let mut before = None;
    let mut prefix_count = 0;
    loop {
        let rows = client.list_messages(cid, before, 100).unwrap();
        for row in &rows {
            assert!(
                before.is_none_or(|seq| row.seq < seq),
                "duplicate or unordered sequence {}",
                row.seq
            );
            before = Some(row.seq);
            if row.seq <= baseline {
                break;
            }
            let ordinal = (row.seq - baseline) as usize;
            let message = &sent[ordinal - 1];
            assert_eq!(
                row.message_id, message.id,
                "message id at ordinal {ordinal}"
            );
            assert_eq!(
                row.sender_did, message.sender,
                "sender at ordinal {ordinal}"
            );
            assert_eq!(
                row.is_own,
                message.sender == client.account_did(),
                "message ownership at ordinal {ordinal}"
            );
            let payload: Value = serde_json::from_str(&row.plaintext_json).unwrap();
            assert_eq!(
                payload["text"], message.text,
                "plaintext at ordinal {ordinal}"
            );
            if ordinal <= durable_prefix {
                prefix_count += 1;
            }
        }
        if rows.len() < 100 || before.is_some_and(|seq| seq <= baseline) {
            break;
        }
    }
    assert_eq!(prefix_count, durable_prefix, "durable synchronized prefix");
    cursor
}

fn run(trace: Trace, path: &Path) {
    assert!(
        trace.states.len() > 1,
        "{}: no delivery steps",
        path.display()
    );
    let SendOrderFixture {
        cid,
        tmp,
        ds,
        alice,
        mut bob,
        bob_dev,
        bob_keys,
        ..
    } = send_order_fixture(false);
    alice.sync().unwrap();
    bob.sync().unwrap();
    let baseline = ds.entry_count(&cid);
    let (mut alice_cursor, mut bob_cursor) = (baseline, baseline);
    let mut sent = Vec::<Sent>::new();
    let mut pending = 0;
    let mut alice_synced = 0;
    let mut bob_synced = 0;

    for (i, state) in trace.states.iter().enumerate() {
        let action = &state.last_action;
        eprintln!("{} step {} {action:?}", path.display(), i + 1);
        assert_eq!(
            i == 0,
            *action == Action::Init,
            "Init must be first and unique"
        );
        match action {
            Action::Init => {}
            Action::SendAlice | Action::SendBob | Action::LoseBobReply => {
                let (sender, client) = if *action == Action::SendAlice {
                    (ALICE_DID, &alice)
                } else {
                    (BOB_DID, &bob)
                };
                let ordinal = sent.len() + 1;
                let message = Sent::new(ordinal, sender);
                if *action == Action::LoseBobReply {
                    assert_eq!(pending, 0, "only one outstanding caller retry");
                    ds.inner.lock().unwrap().lose_next_send_response = true;
                }
                let result = client.send_message(&cid, &message.id, &message.text);
                if *action == Action::LoseBobReply {
                    assert!(result.is_err(), "Bob must observe the dropped response");
                    pending = ordinal;
                } else {
                    assert_eq!(result.unwrap().seq, baseline + ordinal as i64);
                }
                sent.push(message);
            }
            Action::RetryBob => {
                assert_ne!(pending, 0, "missing original lost reply");
                let message = &sent[pending - 1];
                let (journal, original, messages) = bob
                    .db()
                    .read_tx(|tx| {
                        Ok((
                            tx.get_message_pending_op("application_send", &cid, &message.id)?,
                            tx.get_conversation_message(&cid, &message.id)?,
                            tx.list_messages(&cid, None, 500)?.len(),
                        ))
                    })
                    .unwrap();
                let requests = send_requests(&ds);
                let row = bob.send_message(&cid, &message.id, &message.text).unwrap();
                assert_eq!(
                    row.seq,
                    baseline + pending as i64,
                    "retry returns original position"
                );
                // A lost reply can still need exact network replay. Once sync has reconciled
                // the journal and stored the verified row, the caller can retry locally.
                if let (None, Some(original)) = (journal, original) {
                    assert_eq!(row, original);
                    assert_eq!(
                        send_requests(&ds),
                        requests,
                        "reconciled retry posted again"
                    );
                    assert_eq!(bob.list_messages(&cid, None, 500).unwrap().len(), messages);
                    assert!(bob
                        .db()
                        .read_tx(|tx| tx.get_message_pending_op(
                            "application_send",
                            &cid,
                            &message.id
                        ))
                        .unwrap()
                        .is_none());
                }
                pending = 0;
            }
            Action::SyncAlice => {
                alice.sync().unwrap();
                alice_synced = sent.len();
            }
            Action::SyncBob => {
                bob.sync().unwrap();
                bob_synced = sent.len();
            }
            Action::ReopenBob => {
                drop(bob);
                bob = live_client(tmp.path(), &ds, "bob", BOB_DID, &bob_dev, &bob_keys);
            }
        }

        check_sequencer(&ds, &cid, baseline, &sent, state.accepted);
        assert_eq!(state.issued, sent.len(), "distinct caller sends");
        assert_eq!(state.pending, pending, "outstanding caller retry");
        assert_eq!(
            (state.alice_synced, state.bob_synced),
            (alice_synced, bob_synced)
        );
        alice_cursor = check_transcript(
            &alice,
            &cid,
            baseline,
            &sent,
            state.alice_synced,
            alice_cursor,
        );
        bob_cursor = check_transcript(&bob, &cid, baseline, &sent, state.bob_synced, bob_cursor);
        if pending != 0 {
            let id = &sent[pending - 1].id;
            let recoverable = bob
                .db()
                .read_tx(|tx| {
                    Ok(tx
                        .get_message_pending_op("application_send", &cid, id)?
                        .is_some()
                        || tx.get_conversation_message(&cid, id)?.is_some())
                })
                .unwrap();
            assert!(
                recoverable,
                "lost reply has neither a durable journal nor a delivered row"
            );
        }
    }

    eprintln!("{} final sync", path.display());
    alice.sync().unwrap();
    bob.sync().unwrap();
    check_sequencer(&ds, &cid, baseline, &sent, sent.len());
    let head = baseline + sent.len() as i64;
    assert_eq!(
        check_transcript(&alice, &cid, baseline, &sent, sent.len(), alice_cursor),
        head
    );
    assert_eq!(
        check_transcript(&bob, &cid, baseline, &sent, sent.len(), bob_cursor),
        head
    );
    for message in &sent {
        let sender = if message.sender == BOB_DID {
            &bob
        } else {
            &alice
        };
        let pending = sender
            .db()
            .read_tx(|tx| tx.get_message_pending_op("application_send", &cid, &message.id))
            .unwrap();
        assert!(
            pending.is_none(),
            "final sync left a pending send for {}",
            message.id
        );
    }
}

fn read_trace(path: &Path) -> Trace {
    let data = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&data).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn witness() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/quint/delivery-witness.itf.json")
}

#[test]
fn replay_witness() {
    let path = witness();
    run(read_trace(&path), &path);
}

#[test]
fn replay_reconciled_retry_witness() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/quint/reconciled-retry.itf.json");
    run(read_trace(&path), &path);
}

#[test]
fn reordered_json_retries_preserve_the_original_pending_and_settled_send() {
    let f = send_order_fixture(false);
    let id = new_id();
    let original = r#"{"version":1,"messageType":"text","text":"caption","embed":{"type":"image","data":{"blob_id":"photo-a","alt_text":"cat"}}}"#;
    let reordered = r#"{"embed":{"data":{"alt_text":"cat","blob_id":"photo-a"},"type":"image"},"text":"caption","messageType":"text","version":1}"#;
    let changed = reordered.replace("photo-a", "photo-b");
    f.ds.inner.lock().unwrap().lose_next_send_response = true;
    assert!(f.bob.send_message(&f.cid, &id, original).is_err());
    let requests = send_requests(&f.ds);
    assert!(f.bob.send_message(&f.cid, &id, &changed).is_err());
    assert_eq!(send_requests(&f.ds), requests);
    let row = f.bob.send_message(&f.cid, &id, reordered).unwrap();
    assert_eq!(
        send_requests(&f.ds),
        requests + 1,
        "pending retry reaches sequencer"
    );
    let attempts = f.ds.send_attempts(&id);
    assert_eq!(attempts.len(), 2);
    assert_eq!(
        attempts[0].2, attempts[1].2,
        "pending retry reused ciphertext"
    );
    let requests = send_requests(&f.ds);
    assert_eq!(f.bob.send_message(&f.cid, &id, reordered).unwrap(), row);
    assert!(f.bob.send_message(&f.cid, &id, &changed).is_err());
    assert_eq!(
        send_requests(&f.ds),
        requests,
        "settled requests stay local"
    );
}

#[test]
fn typed_image_retries_preserve_the_original_pending_and_settled_send() {
    use catbird_mls::{OutgoingImageAttachment, OutgoingMessagePayload};

    let f = send_order_fixture(false);
    let id = new_id();
    let image = OutgoingImageAttachment {
        blob_id: "photo-a".to_string(),
        key: vec![0x11; 32],
        iv: vec![0x22; 12],
        sha256: "a".repeat(64),
        content_type: "image/jpeg".to_string(),
        size: 1024,
        width: 800,
        height: 600,
        alt_text: Some("cat".to_string()),
        blurhash: None,
    };
    let original = OutgoingMessagePayload::Image {
        caption: Some("caption".to_string()),
        image: image.clone(),
        reply_to: None,
    };
    let changed = OutgoingMessagePayload::Image {
        caption: Some("caption".to_string()),
        image: OutgoingImageAttachment {
            blob_id: "photo-b".to_string(),
            ..image
        },
        reply_to: None,
    };
    f.ds.inner.lock().unwrap().lose_next_send_response = true;
    assert!(f.bob.send_payload(&f.cid, &id, original.clone()).is_err());
    let requests = send_requests(&f.ds);
    assert!(f.bob.send_payload(&f.cid, &id, changed.clone()).is_err());
    assert_eq!(send_requests(&f.ds), requests);
    let row = f.bob.send_payload(&f.cid, &id, original.clone()).unwrap();
    assert_eq!(
        send_requests(&f.ds),
        requests + 1,
        "pending retry reaches sequencer"
    );
    let attempts = f.ds.send_attempts(&id);
    assert_eq!(attempts.len(), 2);
    assert_eq!(
        attempts[0].2, attempts[1].2,
        "pending retry reused ciphertext"
    );
    let requests = send_requests(&f.ds);
    assert_eq!(f.bob.send_payload(&f.cid, &id, original).unwrap(), row);
    assert!(f.bob.send_payload(&f.cid, &id, changed).is_err());
    assert_eq!(
        send_requests(&f.ds),
        requests,
        "settled requests stay local"
    );
}

#[test]
fn retry_repairs_an_acknowledged_send_ahead_of_the_local_cursor() {
    let f = send_order_fixture(false);
    let peer = f
        .alice
        .send_message(&f.cid, &new_id(), "in the missing prefix")
        .unwrap();
    let id = new_id();
    let text = "accepted after the missing prefix";
    f.ds.inner.lock().unwrap().fail_next_entries = true;
    assert!(f.bob.send_message(&f.cid, &id, text).is_err());
    let own = f
        .bob
        .db()
        .read_tx(|tx| tx.get_conversation_message(&f.cid, &id))
        .unwrap()
        .unwrap();
    assert!(last_seq(&f.bob, &f.cid) < peer.seq);
    let requests = send_requests(&f.ds);
    assert_eq!(f.bob.send_message(&f.cid, &id, text).unwrap(), own);
    assert_eq!(send_requests(&f.ds), requests);
    assert_eq!(last_seq(&f.bob, &f.cid), own.seq);
    let peer_local = f
        .bob
        .db()
        .read_tx(|tx| tx.get_conversation_message(&f.cid, &peer.message_id))
        .unwrap()
        .unwrap();
    assert_eq!(peer_local.seq, peer.seq);
    assert_eq!(
        serde_json::from_str::<Value>(&peer_local.plaintext_json).unwrap()["text"],
        "in the missing prefix"
    );
}

#[test]
fn settled_send_rejects_changed_text_other_sender_and_erased_retries() {
    let f = send_order_fixture(false);
    let id = new_id();
    let text = "original private message";
    let original = f.bob.send_message(&f.cid, &id, text).unwrap();
    f.alice.sync().unwrap();
    let requests = send_requests(&f.ds);
    assert!(f.bob.send_message(&f.cid, &id, "different body").is_err());
    assert!(f.alice.send_message(&f.cid, &id, text).is_err());
    assert_eq!(
        send_requests(&f.ds),
        requests,
        "a conflicting send reached the service"
    );
    let stored = f
        .bob
        .db()
        .read_tx(|tx| tx.get_conversation_message(&f.cid, &id))
        .unwrap();
    assert_eq!(stored, Some(original));

    f.bob.delete_message_for_me(&f.cid, &id).unwrap();
    let requests = send_requests(&f.ds);
    let error = f
        .bob
        .send_message(&f.cid, &id, text)
        .expect_err("deleted message is unavailable");
    assert!(!error.to_string().contains(text));
    assert_eq!(
        send_requests(&f.ds),
        requests,
        "an erased message was reposted"
    );
    let (row, pending) = f
        .bob
        .db()
        .read_tx(|tx| {
            Ok((
                tx.get_conversation_message(&f.cid, &id)?,
                tx.get_message_pending_op("application_send", &f.cid, &id)?,
            ))
        })
        .unwrap();
    assert!(
        row.is_none() && pending.is_none(),
        "an erased message was recreated locally"
    );
}

#[test]
fn imported_own_row_without_verified_receipt_cannot_confirm_a_send() {
    let f = send_order_fixture(false);
    let text = "locally attributed history";
    let mut imported = f.bob.send_message(&f.cid, &new_id(), text).unwrap();
    let id = new_id();
    imported.message_id = id.clone();
    imported.seq += 1;
    assert_eq!(
        f.bob
            .import_conversation_history(&f.cid, vec![imported.clone()])
            .unwrap(),
        1
    );
    let requests = send_requests(&f.ds);
    assert!(
        f.bob.send_message(&f.cid, &id, text).is_err(),
        "imported history cannot confirm a send"
    );
    assert_eq!(send_requests(&f.ds), requests);
    let row = f
        .bob
        .db()
        .read_tx(|tx| tx.get_conversation_message(&f.cid, &id))
        .unwrap();
    assert_eq!(row, Some(imported));
}

#[test]
fn same_message_id_is_independent_across_conversations() {
    let f = send_order_fixture(false);
    let other = new_id();
    f.alice
        .create_group(
            &other,
            DS_DID,
            vec![BOB_DID.to_string()],
            Some("Other group".into()),
            None,
        )
        .unwrap();
    f.bob.sync().unwrap();
    f.alice.sync().unwrap();
    f.bob.sync().unwrap();

    let id = new_id();
    for (cid, text) in [(&f.cid, "first group"), (&other, "second group")] {
        let row = f.bob.send_message(cid, &id, text).unwrap();
        assert_eq!(row.conversation_id, *cid);
        assert_eq!(row.message_id, id);
        assert_eq!(
            serde_json::from_str::<Value>(&row.plaintext_json).unwrap()["text"],
            text
        );
    }
    let requests = send_requests(&f.ds);
    for (cid, text) in [(&f.cid, "first group"), (&other, "second group")] {
        let row = f.bob.send_message(cid, &id, text).unwrap();
        assert_eq!(row.conversation_id, *cid);
        assert_eq!(
            serde_json::from_str::<Value>(&row.plaintext_json).unwrap()["text"],
            text
        );
    }
    assert_eq!(send_requests(&f.ds), requests);
}

#[test]
#[should_panic(expected = "sequenced message count")]
fn rejects_inflated_sequence_count() {
    let path = witness();
    let mut trace = read_trace(&path);
    trace
        .states
        .iter_mut()
        .find(|s| s.accepted > 0)
        .expect("witness contains a send")
        .accepted += 1;
    run(trace, &path);
}

#[test]
#[ignore = "requires CATBIRD_QUINT_TRACES generated by the Quint runner"]
fn replay_traces() {
    let path =
        PathBuf::from(std::env::var_os("CATBIRD_QUINT_TRACES").expect("CATBIRD_QUINT_TRACES"));
    let is_trace = |p: &Path| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".itf.json"))
    };
    let mut files = if path.is_dir() {
        std::fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| p.is_file() && is_trace(p))
            .collect::<Vec<_>>()
    } else {
        assert!(is_trace(&path), "{}: expected *.itf.json", path.display());
        vec![path.clone()]
    };
    assert!(!files.is_empty(), "{}: no *.itf.json files", path.display());
    files.sort();
    for file in files {
        run(read_trace(&file), &file);
    }
}
