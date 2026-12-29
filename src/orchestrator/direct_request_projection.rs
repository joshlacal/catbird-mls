//! Direct-request close-proof canonicalization tests.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;

use crate::orchestrator::{OrchestratorError, Result};

fn invalid() -> OrchestratorError {
    OrchestratorError::InvalidInput("Invalid direct request projection".into())
}

pub(crate) struct DirectRequestCloseProof;

pub(crate) fn normalize_control_sequencer_receipt(entry: &mut Value) -> Result<Value> {
    let receipt = entry
        .get("sequencerReceipt")
        .filter(|receipt| receipt.is_object())
        .ok_or_else(invalid)?;
    let normalized = crate::chat_v2::transcript::direct_request::normalize_read_presentation(
        &serde_json::to_vec(receipt).map_err(|_| invalid())?,
        "sequencerReceipt",
        false,
    )
    .map_err(|_| invalid())?;
    entry["sequencerReceipt"] = normalized.clone();
    Ok(normalized)
}

pub(crate) fn normalized_close_entry(mut entry: Value) -> Result<Value> {
    normalize_control_sequencer_receipt(&mut entry)?;
    for (pointer, expected) in [
        ("/$type", "blue.catbird.chat.defs#conversationCloseEntry"),
        (
            "/signedRequest/body/$type",
            "blue.catbird.chat.defs#conversationCloseBody",
        ),
    ] {
        if let Some(tag) = entry.pointer(pointer) {
            if tag != expected {
                return Err(invalid());
            }
        }
    }
    entry["$type"] = Value::String("blue.catbird.chat.defs#conversationCloseEntry".into());
    entry["signedRequest"]["body"]["$type"] =
        Value::String("blue.catbird.chat.defs#conversationCloseBody".into());
    crate::chat_v2::transcript::direct_request::normalize_read_bytes(
        "conversationCloseEntry",
        &mut entry,
    )
    .map_err(|_| invalid())?;
    Ok(entry)
}

impl DirectRequestCloseProof {
    /// Caller normalizes the read-boundary entry once before hashing or replay.
    pub(crate) fn hash(entry: &Value) -> Result<[u8; 32]> {
        use crate::chat_v2::transcript::{
            control_entry_fingerprint, decode_strict_json, project_ref, project_signed_body,
            ControlEntryKind, ControlServerFields, EntryRow, SignedMutationKind, SigningTranscript,
        };
        let mut plain = entry.clone();
        plain
            .as_object_mut()
            .ok_or_else(invalid)?
            .remove("sequencerReceipt")
            .ok_or_else(invalid)?;
        for (pointer, expected) in [
            ("", "conversationCloseEntry"),
            ("/signedRequest", "signedConversationClose"),
            ("/tombstone", "conversationCloseTombstone"),
        ] {
            let object = plain
                .pointer_mut(pointer)
                .and_then(Value::as_object_mut)
                .ok_or_else(invalid)?;
            if let Some(tag) = object.remove("$type") {
                if tag != format!("blue.catbird.chat.defs#{expected}") {
                    return Err(invalid());
                }
            }
        }
        let strict = decode_strict_json(&serde_json::to_vec(&plain).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        project_ref("conversationCloseEntry", &strict, false).map_err(|_| invalid())?;
        let body = decode_strict_json(
            &serde_json::to_vec(&entry["signedRequest"]["body"]).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let transcript = SigningTranscript::build_for(
            SignedMutationKind::ConversationClose,
            &project_signed_body(SignedMutationKind::ConversationClose, &body)
                .map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let tombstone =
            decode_strict_json(&serde_json::to_vec(&plain["tombstone"]).map_err(|_| invalid())?)
                .map_err(|_| invalid())?;
        let fields = ControlServerFields::single(
            ControlEntryKind::ConversationClose,
            "tombstone",
            project_ref("conversationCloseTombstone", &tombstone, false).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let row = EntryRow {
            entry_id: *uuid::Uuid::parse_str(entry["entryId"].as_str().ok_or_else(invalid)?)
                .map_err(|_| invalid())?
                .as_bytes(),
            conversation_id: *uuid::Uuid::parse_str(
                entry["conversationId"].as_str().ok_or_else(invalid)?,
            )
            .map_err(|_| invalid())?
            .as_bytes(),
            seq: entry["seq"].as_u64().ok_or_else(invalid)?,
            request_digest: *transcript.request_digest(),
            signature: STANDARD
                .decode(
                    entry["signedRequest"]["signature"]
                        .as_str()
                        .ok_or_else(invalid)?,
                )
                .map_err(|_| invalid())?
                .try_into()
                .map_err(|_| invalid())?,
            received_at: entry["receivedAt"].as_str().ok_or_else(invalid)?.to_owned(),
        };
        Ok(
            *control_entry_fingerprint(ControlEntryKind::ConversationClose, &row, &fields)
                .map_err(|_| invalid())?
                .fingerprint()
                .as_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    fn sample_close_entry() -> Value {
        let tombstone = json!({
            "$type": "blue.catbird.chat.defs#conversationCloseTombstone",
            "conversationId": "11111111-1111-4111-9111-111111111111",
            "conversationKind": "direct",
            "retired": {
                "conversationId": "11111111-1111-4111-9111-111111111111",
                "groupId": STANDARD.encode([2u8; 32]),
                "generation": 0,
                "epoch": 0,
                "stateVersion": 1,
                "groupContextHash": STANDARD.encode([3u8; 32]),
                "confirmationTag": STANDARD.encode([4u8; 32]),
                "lifecycle": "superseded"
            },
            "closedByDid": "did:plc:alicefixtureaaaaaaaaaaaa",
            "closedByDeviceId": "72727272-7272-4272-b272-727272727272",
            "terminalSeq": 10,
            "closedAt": "2026-07-22T12:34:56.000Z"
        });
        json!({
            "$type": "blue.catbird.chat.defs#conversationCloseEntry",
            "entryId": "66666666-6666-4666-a666-666666666666",
            "conversationId": "11111111-1111-4111-9111-111111111111",
            "seq": 10,
            "signedRequest": {
                "body": {
                    "$type": "blue.catbird.chat.defs#conversationCloseBody",
                    "actorDid": "did:plc:alicefixtureaaaaaaaaaaaa",
                    "actorDeviceId": "72727272-7272-4272-b272-727272727272",
                    "authGeneration": 1,
                    "conversationKind": "direct",
                    "idempotencyKey": "67676767-6767-4767-a767-676767676767",
                    "keyId": "OQpJSMbjoMkp9Mz8qJRGo6zAieMT1g9qNZJr8WtW6i8",
                    "prior": {
                        "conversationId": "11111111-1111-4111-9111-111111111111",
                        "groupId": STANDARD.encode([2u8; 32]),
                        "generation": 0,
                        "epoch": 0,
                        "stateVersion": 0,
                        "groupContextHash": STANDARD.encode([3u8; 32]),
                        "confirmationTag": STANDARD.encode([4u8; 32]),
                        "lifecycle": "active"
                    },
                    "retired": {
                        "conversationId": "11111111-1111-4111-9111-111111111111",
                        "groupId": STANDARD.encode([2u8; 32]),
                        "generation": 0,
                        "epoch": 0,
                        "stateVersion": 1,
                        "groupContextHash": STANDARD.encode([3u8; 32]),
                        "confirmationTag": STANDARD.encode([4u8; 32]),
                        "lifecycle": "superseded"
                    },
                    "signatureDomain": "CATBIRD-CHAT-CLOSE\0",
                    "signedAt": "2026-07-22T12:34:55.000Z",
                    "transitionId": "03adfab0-b088-4e86-b992-0f611d2eb64a"
                },
                "signature": STANDARD.encode([5u8; 64])
            },
            "receivedAt": "2026-07-22T12:34:56.000Z",
            "sequencerReceipt": {
                "sequencerDid": "did:web:chat.catbird.blue",
                "conversationId": "11111111-1111-4111-9111-111111111111",
                "generation": 0,
                "groupId": STANDARD.encode([2u8; 32]),
                "epoch": 0,
                "senderDid": "did:plc:alicefixtureaaaaaaaaaaaa",
                "senderDeviceId": "72727272-7272-4272-b272-727272727272",
                "entryId": "66666666-6666-4666-a666-666666666666",
                "archiveCommitment": STANDARD.encode([6u8; 32]),
                "seq": 10,
                "issuedAtMs": 1,
                "kid": "did:web:chat.catbird.blue#mls-receipt-1",
                "signature": STANDARD.encode([7u8; 64])
            },
            "tombstone": tombstone
        })
    }

    #[test]
    fn close_proof_hash_matches_normalized_read_bytes_and_rejects_forged_tags() {
        let canonical = sample_close_entry();
        let canonical_hash = DirectRequestCloseProof::hash(&canonical).unwrap();

        // Server read-boundary entry presents byte fields as {"$bytes": "..."}
        let mut read_entry = canonical.clone();
        read_entry["signedRequest"]["signature"] = json!({
            "$bytes": canonical["signedRequest"]["signature"]
        });
        let read_hash =
            DirectRequestCloseProof::hash(&normalized_close_entry(read_entry.clone()).unwrap())
                .unwrap();
        assert_eq!(canonical_hash, read_hash);

        // Mismatched signature fails to match the original hash
        let mut mismatched = canonical.clone();
        mismatched["signedRequest"]["signature"] = json!(STANDARD.encode([99u8; 64]));
        let mismatched_hash = DirectRequestCloseProof::hash(&mismatched).unwrap();
        assert_ne!(canonical_hash, mismatched_hash);

        // Mismatched read entry also hashes to the mismatched hash
        let mut mismatched_read = mismatched.clone();
        mismatched_read["signedRequest"]["signature"] = json!({
            "$bytes": mismatched["signedRequest"]["signature"]
        });
        assert_eq!(
            mismatched_hash,
            DirectRequestCloseProof::hash(&normalized_close_entry(mismatched_read).unwrap())
                .unwrap()
        );
        let mut forged_tag = read_entry.clone();
        forged_tag["$type"] = json!("blue.catbird.chat.defs#directRequestEntry");
        assert!(normalized_close_entry(forged_tag.clone()).is_err());
        forged_tag["$type"] = canonical["$type"].clone();
        forged_tag["signedRequest"]["body"]["$type"] =
            json!("blue.catbird.chat.defs#directRequestBody");
        assert!(normalized_close_entry(forged_tag).is_err());
    }
}
