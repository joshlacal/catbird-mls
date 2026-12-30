//! End-to-end live-plane tests for typed UniFFI send payloads, plain-text literal JSON
//! preservation, pre-send validation, and `set_history_backup_enabled` control frames.

use super::*;
use catbird_mls::blob_crypto::encrypt_blob;
use catbird_mls::client::{
    OutgoingImageAttachment, OutgoingMessagePayload, OutgoingPostAttachment,
    OutgoingReactionAction, OutgoingReplyReference, OutgoingVoiceAttachment,
    QueuedLabyrinthArchivePayload,
};
use catbird_mls::voice::encode_voice_message;
use catbird_mls::{MLSMessagePayload, MLSMessageType, MlsFfiError, ReactionAction};

fn queued_archive_payload(
    client: &CatbirdMlsClient,
    cid: &str,
    message_id: &str,
) -> QueuedLabyrinthArchivePayload {
    client
        .db()
        .read_tx(|tx| {
            let rows = tx.list_labyrinth_queue(Some(cid), 200)?;
            let row = rows
                .into_iter()
                .find(|r| r.item_id == message_id)
                .unwrap_or_else(|| panic!("expected queued archive row for {message_id}"));
            let payload: QueuedLabyrinthArchivePayload =
                serde_json::from_slice(&row.payload_bytes).expect("decode queued archive payload");
            Ok(payload)
        })
        .expect("read labyrinth queue")
}

fn find_message(
    client: &CatbirdMlsClient,
    cid: &str,
    message_id: &str,
) -> catbird_mls::storage::MessageRow {
    client
        .list_messages(cid, None, 200)
        .expect("list_messages")
        .into_iter()
        .find(|m| m.message_id == message_id)
        .unwrap_or_else(|| panic!("expected message {message_id}"))
}

#[test]
fn send_message_preserves_literal_json_without_stripping_or_divergence() {
    let f = send_order_fixture(false);
    let cid = f.cid.as_str();
    let msg_id = new_id();
    let literal_json = r#"{"text":"hello","extra":1}"#;

    let sent = f
        .alice
        .ffi_send_message(cid.to_string(), msg_id.clone(), literal_json.to_string())
        .expect("ffi_send_message literal JSON");
    f.bob.sync().expect("bob sync");

    let alice_row = find_message(&f.alice, cid, &msg_id);
    let bob_row = find_message(&f.bob, cid, &msg_id);
    let alice_archive = queued_archive_payload(&f.alice, cid, &msg_id);
    let bob_archive = queued_archive_payload(&f.bob, cid, &msg_id);

    assert_eq!(sent.plaintext_json, alice_row.plaintext_json);
    assert_eq!(alice_row.plaintext_json, alice_archive.labyrinth_frame_json);
    assert_eq!(alice_row.plaintext_json, bob_row.plaintext_json);
    assert_eq!(bob_row.plaintext_json, bob_archive.labyrinth_frame_json);

    let decoded = MLSMessagePayload::decode(bob_row.plaintext_json.as_bytes())
        .expect("recipient frame decodes as MLSMessagePayload");
    assert_eq!(decoded.message_type, MLSMessageType::Text);
    assert_eq!(decoded.text.as_deref(), Some(literal_json));
}

#[test]
fn typed_text_and_legacy_application_frames_remain_distinct_over_ffi() {
    let f = send_order_fixture(false);
    let cid = f.cid.as_str();
    let reaction = r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"m","emoji":"👍","action":"add"}}"#;
    let typed_id = new_id();
    let legacy_id = new_id();
    f.alice
        .ffi_send_payload(
            cid.into(),
            typed_id.clone(),
            OutgoingMessagePayload::Text {
                text: reaction.into(),
            },
        )
        .unwrap();
    f.alice
        .ffi_send_message(cid.into(), legacy_id.clone(), reaction.into())
        .unwrap();
    f.bob.sync().unwrap();
    let typed = find_message(&f.bob, cid, &typed_id);
    let literal = MLSMessagePayload::decode(typed.plaintext_json.as_bytes()).unwrap();
    assert_eq!(literal.message_type, MLSMessageType::Text);
    assert_eq!(literal.text.as_deref(), Some(reaction));
    let legacy = find_message(&f.bob, cid, &legacy_id);
    let decoded = MLSMessagePayload::decode(legacy.plaintext_json.as_bytes()).unwrap();
    assert_eq!(decoded.message_type, MLSMessageType::Reaction);
    assert_eq!(decoded.reaction.unwrap().message_id, "m");
}

fn shared_post_snapshot() -> serde_json::Value {
    serde_json::json!({
        "uri": "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3jzfcijpj2z2a",
        "author_did": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        "author_handle": "example.test",
        "text": "Shared post",
        "created_at": "2026-12-20T10:05:30Z",
        "like_count": 3,
        "images": [{"thumb": "https://example.test/thumb.jpg", "alt": "sunrise"}]
    })
}

#[test]
fn apple_post_shares_preserve_preview_and_caption_on_both_send_paths() {
    let f = send_order_fixture(false);
    let cid = f.cid.as_str();
    let post = shared_post_snapshot();
    for caption in ["", "Look at this"] {
        // PostShareServices caches this exact encoded envelope for retries.
        let legacy = serde_json::json!({
            "version": 1, "messageType": "text", "text": caption,
            "embed": {"type": "post", "data": post}
        });
        let legacy_id = new_id();
        let typed_id = new_id();
        f.alice
            .ffi_send_message(cid.into(), legacy_id.clone(), legacy.to_string())
            .unwrap();
        f.alice
            .ffi_send_payload(
                cid.into(),
                typed_id.clone(),
                OutgoingMessagePayload::Post {
                    caption: caption.into(),
                    post: serde_json::from_value(post.clone()).unwrap(),
                },
            )
            .unwrap();
        f.bob.sync().unwrap();
        // The engine stamps its own history policy after validating the application payload.
        let mut expected = legacy;
        expected["backupPolicy"] = serde_json::json!(1);
        for id in [&typed_id, &legacy_id] {
            let sender = find_message(&f.alice, cid, id);
            let recipient = find_message(&f.bob, cid, id);
            assert_eq!(sender.plaintext_json, recipient.plaintext_json);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&recipient.plaintext_json).unwrap(),
                expected
            );
        }
    }
}

#[test]
fn typed_uni_ffi_sends_produce_identical_sender_and_recipient_frames() {
    let f = send_order_fixture(false);
    let cid = f.cid.as_str();

    // 1. Seed an original message to reply to and react to.
    let base_id = new_id();
    f.alice
        .ffi_send_payload(
            cid.to_string(),
            base_id.clone(),
            OutgoingMessagePayload::Text {
                text: "Original message".into(),
            },
        )
        .expect("send base text");

    // 2. Image attachment with caption via ffi_send_image_message.
    let img_id = new_id();
    let img = OutgoingImageAttachment {
        blob_id: "img-blob-001".into(),
        key: vec![0x42; 32],
        iv: vec![0x24; 12],
        sha256: "b".repeat(64),
        content_type: "image/webp".into(),
        size: 4096,
        width: 800,
        height: 600,
        alt_text: Some("Sunset".into()),
        blurhash: Some("LKO2?U%2Tw=w]~RBVZRi};RPxuwH".into()),
    };
    f.alice
        .ffi_send_image_message(
            cid.to_string(),
            img_id.clone(),
            Some("Check out this photo".into()),
            img.clone(),
            None,
        )
        .expect("ffi_send_image_message");

    // 3. Voice message encoded with encode_voice_message + encrypt_blob -> ffi_send_voice_message.
    let tmp = tempfile::tempdir().expect("tempdir");
    let pcm_path = tmp.path().join("voice.pcm");
    let pcm_samples: Vec<u8> = (0..4_800usize)
        .flat_map(|i| {
            let sample = ((i as f32 * 0.05).sin() * 12_000.0) as i16;
            sample.to_le_bytes()
        })
        .collect();
    std::fs::write(&pcm_path, &pcm_samples).expect("write pcm");
    let encoded = encode_voice_message(&pcm_path.display().to_string(), 48_000)
        .expect("encode_voice_message");
    let encrypted = encrypt_blob(&encoded.opus_data).expect("encrypt_blob");

    let voice_id = new_id();
    let voice = OutgoingVoiceAttachment {
        blob_id: "voice-blob-001".into(),
        key: encrypted.key.clone(),
        iv: encrypted.iv.clone(),
        sha256: encrypted.sha256.clone(),
        content_type: "audio/ogg; codecs=opus".into(),
        size: encoded.opus_data.len() as u64,
        duration_ms: encoded.duration_ms,
        waveform: encoded.waveform.clone(),
        transcript: Some("Hello voice note".into()),
    };
    f.alice
        .ffi_send_voice_message(cid.to_string(), voice_id.clone(), None, voice.clone(), None)
        .expect("ffi_send_voice_message");

    // 4. Reply via ffi_send_reply_message.
    let reply_id = new_id();
    let reply_ref = OutgoingReplyReference {
        message_id: base_id.clone(),
        sender_did: Some(ALICE_DID.to_string()),
        preview_text: Some("Original message".into()),
    };
    f.alice
        .ffi_send_reply_message(
            cid.to_string(),
            reply_id.clone(),
            "Replying right back!".into(),
            reply_ref.clone(),
        )
        .expect("ffi_send_reply_message");

    // 5. Reaction via ffi_send_reaction.
    let reaction_id = new_id();
    f.alice
        .ffi_send_reaction(
            cid.to_string(),
            reaction_id.clone(),
            base_id.clone(),
            "🎉".into(),
            OutgoingReactionAction::Add,
        )
        .expect("ffi_send_reaction");

    f.bob.sync().expect("bob syncs all typed messages");

    for msg_id in [&base_id, &img_id, &voice_id, &reply_id, &reaction_id] {
        let alice_row = find_message(&f.alice, cid, msg_id);
        let bob_row = find_message(&f.bob, cid, msg_id);
        let alice_archive = queued_archive_payload(&f.alice, cid, msg_id);
        let bob_archive = queued_archive_payload(&f.bob, cid, msg_id);

        assert_eq!(
            alice_row.plaintext_json, alice_archive.labyrinth_frame_json,
            "sender local plaintext_json must match labyrinth_frame_json for {msg_id}"
        );
        assert_eq!(
            alice_row.plaintext_json, bob_row.plaintext_json,
            "sender and recipient plaintext_json must match byte-for-byte for {msg_id}"
        );
        assert_eq!(
            bob_row.plaintext_json, bob_archive.labyrinth_frame_json,
            "recipient plaintext_json must match labyrinth_frame_json for {msg_id}"
        );
    }

    // Verify decoded structured fields on recipient.
    let bob_img =
        MLSMessagePayload::decode(find_message(&f.bob, cid, &img_id).plaintext_json.as_bytes())
            .expect("decode image");
    assert_eq!(bob_img.text.as_deref(), Some("Check out this photo"));
    let decoded_img = bob_img.image_embed().expect("image embed");
    assert_eq!(decoded_img.blob_id, img.blob_id);
    assert_eq!(decoded_img.width, img.width);
    assert_eq!(decoded_img.height, img.height);
    assert_eq!(decoded_img.key, img.key);

    let bob_voice = MLSMessagePayload::decode(
        find_message(&f.bob, cid, &voice_id)
            .plaintext_json
            .as_bytes(),
    )
    .expect("decode voice");
    let decoded_voice = bob_voice.audio_embed().expect("audio embed");
    assert_eq!(decoded_voice.blob_id, voice.blob_id);
    assert_eq!(decoded_voice.duration_ms, encoded.duration_ms);
    assert_eq!(decoded_voice.sha256, encrypted.sha256);
    assert_eq!(
        decoded_voice.transcript.as_deref(),
        Some("Hello voice note")
    );

    let bob_reply = MLSMessagePayload::decode(
        find_message(&f.bob, cid, &reply_id)
            .plaintext_json
            .as_bytes(),
    )
    .expect("decode reply");
    assert_eq!(bob_reply.text.as_deref(), Some("Replying right back!"));
    let decoded_reply = bob_reply.reply_to.expect("reply_to");
    assert_eq!(decoded_reply.message_id, base_id);
    assert_eq!(decoded_reply.sender_did.as_deref(), Some(ALICE_DID));

    let bob_reaction = MLSMessagePayload::decode(
        find_message(&f.bob, cid, &reaction_id)
            .plaintext_json
            .as_bytes(),
    )
    .expect("decode reaction");
    assert_eq!(bob_reaction.message_type, MLSMessageType::Reaction);
    let decoded_reaction = bob_reaction.reaction.expect("reaction payload");
    assert_eq!(decoded_reaction.message_id, base_id);
    assert_eq!(decoded_reaction.emoji, "🎉");
    assert_eq!(decoded_reaction.action, ReactionAction::Add);
}

#[test]
fn invalid_typed_inputs_fail_before_advancing_mls_state_or_local_rows() {
    let f = send_order_fixture(false);
    let cid = f.cid.as_str();
    let counter_key = chat_wire::send_counter_key(cid);

    let before_msgs = f.alice.list_messages(cid, None, 200).unwrap().len();
    let before_counter = f
        .alice
        .db()
        .read_tx(|tx| tx.get_account_meta(&counter_key))
        .unwrap();

    // A public share cannot be redirected to a different author or a private record.
    for uri in [
        "at://did:web:other.example/app.bsky.feed.post/rkey",
        "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/blue.catbird.circle.post/rkey",
    ] {
        let mut post: OutgoingPostAttachment =
            serde_json::from_value(shared_post_snapshot()).unwrap();
        post.uri = uri.into();
        let err = f
            .alice
            .ffi_send_payload(
                cid.into(),
                new_id(),
                OutgoingMessagePayload::Post {
                    caption: String::new(),
                    post,
                },
            )
            .unwrap_err();
        assert!(matches!(err, MlsFfiError::InvalidInput { .. }));
    }

    // Empty reaction target
    let err = f
        .alice
        .ffi_send_reaction(
            cid.to_string(),
            new_id(),
            "".into(),
            "👍".into(),
            OutgoingReactionAction::Add,
        )
        .unwrap_err();
    assert!(matches!(err, MlsFfiError::InvalidInput { .. }));

    // Malformed image attachment (bad key length)
    let err = f
        .alice
        .ffi_send_image_message(
            cid.to_string(),
            new_id(),
            None,
            OutgoingImageAttachment {
                blob_id: "bad-img".into(),
                key: vec![1, 2, 3],
                iv: vec![0; 12],
                sha256: "c".repeat(64),
                content_type: "image/png".into(),
                size: 100,
                width: 100,
                height: 100,
                alt_text: None,
                blurhash: None,
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(err, MlsFfiError::InvalidInput { .. }));

    // Empty reply target
    let err = f
        .alice
        .ffi_send_reply_message(
            cid.to_string(),
            new_id(),
            "reply".into(),
            OutgoingReplyReference {
                message_id: "  ".into(),
                sender_did: None,
                preview_text: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, MlsFfiError::InvalidInput { .. }));

    let after_msgs = f.alice.list_messages(cid, None, 200).unwrap().len();
    let after_counter = f
        .alice
        .db()
        .read_tx(|tx| tx.get_account_meta(&counter_key))
        .unwrap();
    assert_eq!(
        before_msgs, after_msgs,
        "invalid typed sends must not write local message rows"
    );
    assert_eq!(
        before_counter, after_counter,
        "invalid typed sends must not advance send counter"
    );

    // Subsequent valid send still works cleanly.
    let ok_id = new_id();
    f.alice
        .ffi_send_message(cid.to_string(), ok_id.clone(), "still healthy".into())
        .expect("valid send after rejected invalid sends");
    f.bob.sync().expect("bob sync");
    let bob_row = find_message(&f.bob, cid, &ok_id);
    let decoded = MLSMessagePayload::decode(bob_row.plaintext_json.as_bytes()).unwrap();
    assert_eq!(decoded.text.as_deref(), Some("still healthy"));
}

#[test]
fn set_history_backup_enabled_preserves_authenticated_control_fields() {
    let f = send_order_fixture(false);
    let cid = f.cid.as_str();

    let off = f.bob.set_history_backup_enabled(cid, false).unwrap();
    f.alice.sync().unwrap();
    let alice_off = find_message(&f.alice, cid, &off.message_id);

    assert_eq!(off.plaintext_json, alice_off.plaintext_json);
    let val: Value = serde_json::from_str(&alice_off.plaintext_json).unwrap();
    assert_eq!(val["messageType"], "system");
    assert_eq!(val["historyBackupChange"], json!(false));
    assert_eq!(val["backupPolicy"], json!(1));
    assert_eq!(val["noBackup"], json!(true));
    assert!(!f.alice.history_backup_enabled(cid).unwrap());
    assert!(!f.bob.history_backup_enabled(cid).unwrap());
}
