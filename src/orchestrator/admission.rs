//! Authenticated admission policy is distinct from cryptographic MLS access.
use crate::atproto::chat::defs::ConversationState as CanonicalState;

use super::{OrchestratorError, Result};

fn invalid(message: &str) -> OrchestratorError {
    OrchestratorError::InvalidInput(format!("Invalid conversation policy: {message}"))
}

/// Validate policy semantics after the schema codec has preserved its fields.
/// No value here establishes cryptographic group membership.
pub fn validate_conversation_policy(state: &CanonicalState) -> Result<()> {
    use crate::chat_v2::ids::{BareDid, CanonicalUuid, MAX_SAFE_INTEGER};
    let coordinate = &state.coordinates;
    CanonicalUuid::parse(coordinate.conversation_id.as_str())
        .map_err(|_| invalid("conversation ID"))?;
    for number in [
        coordinate.epoch,
        coordinate.generation,
        coordinate.state_version,
        state.snapshot_seq,
    ] {
        if !(0..=MAX_SAFE_INTEGER).contains(&number) {
            return Err(invalid("coordinate range"));
        }
    }
    if coordinate.group_id.0.len() != 32
        || coordinate.group_context_hash.0.len() != 32
        || coordinate.confirmation_tag.0.len() != 32
        || !matches!(coordinate.lifecycle.as_str(), "active" | "superseded")
        || !matches!(state.conversation_kind.as_str(), "direct" | "group")
    {
        return Err(invalid("coordinate or conversation kind"));
    }
    let mut participants = std::collections::HashSet::new();
    for participant in &state.participants {
        BareDid::parse(participant.user_did.as_str()).map_err(|_| invalid("participant DID"))?;
        if !participants.insert(participant.user_did.to_string())
            || !matches!(participant.role.as_str(), "admin" | "member")
            || !matches!(participant.status.as_str(), "active" | "pending")
            || !(0..=20).contains(&participant.leaf_count)
        {
            return Err(invalid("participant status, role, or duplicate"));
        }
        if participant.status.as_str() == "pending"
            && ((participant.leaf_count != 0 && state.direct_request.is_none())
                || participant.invitation_provenance.is_none())
        {
            return Err(invalid("pending participant lacks invitation provenance"));
        }
        if let Some(provenance) = &participant.invitation_provenance {
            CanonicalUuid::parse(provenance.invitation_transition_id.as_str())
                .map_err(|_| invalid("invitation transition"))?;
            CanonicalUuid::parse(provenance.invited_by_device_id.as_str())
                .map_err(|_| invalid("inviter device"))?;
            BareDid::parse(provenance.invited_by_did.as_str())
                .map_err(|_| invalid("inviter DID"))?;
        }
    }
    if let Some(request) = &state.direct_request {
        if state.conversation_kind.as_str() != "direct"
            || participants.len() != 2
            || request.sender_did == request.recipient_did
            || !participants.contains(request.sender_did.as_str())
            || !participants.contains(request.recipient_did.as_str())
        {
            return Err(invalid(
                "request must bind exactly its sender and recipient",
            ));
        }
        let sender = state
            .participants
            .iter()
            .find(|p| p.user_did == request.sender_did)
            .ok_or_else(|| invalid("request sender"))?;
        let recipient = state
            .participants
            .iter()
            .find(|p| p.user_did == request.recipient_did)
            .ok_or_else(|| invalid("request recipient"))?;
        if sender.status.as_str() != "active"
            || sender.role.as_str() != "admin"
            || recipient.role.as_str() != "admin"
        {
            return Err(invalid("request participant authority"));
        }
        match request.consent.as_str() {
            "incomingPending" | "outgoingPending" => {
                let provenance = recipient
                    .invitation_provenance
                    .as_ref()
                    .ok_or_else(|| invalid("request invitation provenance"))?;
                if recipient.status.as_str() != "pending"
                    || provenance.invitation_transition_id != request.request_id
                    || provenance.invited_by_did != request.sender_did
                {
                    return Err(invalid("request pending consent provenance"));
                }
            }
            "accepted" => {
                if recipient.status.as_str() != "active" || request.acceptance_proof.is_none() {
                    return Err(invalid("request acceptance proof missing"));
                }
            }
            "closed" => {}
            _ => return Err(invalid("request consent")),
        }
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::super::canonical_transport::{
        decode_conversation_state, decode_conversations_inventory, encode_conversation_state,
    };
    use super::*;
    const SWIFT: &[u8] =
        include_bytes!("../../tests/fixtures/swift_pending_conversation_state.json");
    fn policy() -> CanonicalState {
        decode_conversation_state(SWIFT)
            .expect("actual Swift generated DTO must satisfy canonical schema")
    }

    #[test]
    fn actual_swift_policy_round_trips_through_canonical_codec() {
        let state = policy();
        assert_eq!(state.participants[1].status.as_str(), "pending");
        let encoded = encode_conversation_state(&state).unwrap();
        assert_eq!(decode_conversation_state(&encoded).unwrap(), state);
        // Export for the independent Swift generated-type decode proof.
        if let Ok(path) = std::env::var("CATBIRD_POLICY_ROUNDTRIP_OUTPUT") {
            std::fs::write(path, encoded).unwrap();
        }
        let mut wrong: serde_json::Value = serde_json::from_slice(SWIFT).unwrap();
        wrong["participants"][1]["$type"] =
            serde_json::json!("blue.catbird.chat.defs#deviceLeafView");
        assert!(decode_conversation_state(&serde_json::to_vec(&wrong).unwrap()).is_err());
    }

    #[test]
    fn inventory_codec_preserves_policy_and_all_snapshot_fields() {
        let state = policy();
        let wire: serde_json::Value = serde_json::from_slice(SWIFT).unwrap();
        let value = serde_json::json!({
            "items":[{"$type":"blue.catbird.chat.defs#conversationInventoryState","state":wire}],
            "hasMore":false,"inventorySessionId":"650e8400-e29b-41d4-a716-446655440000",
            "snapshotEventCursor":"opaque-event-cursor", "snapshotExpiresAt":"2026-09-05T12:00:00.000Z"
        });
        let output = decode_conversations_inventory(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(!output.has_more);
        assert_eq!(output.snapshot_event_cursor.as_str(), "opaque-event-cursor");
        let crate::atproto::chat::defs::ConversationInventoryItem::ConversationInventoryState(item) =
            &output.items[0]
        else {
            panic!("state variant changed");
        };
        assert_eq!(*item.state, state);
    }
}
