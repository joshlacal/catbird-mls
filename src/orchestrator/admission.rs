//! Authenticated admission policy is distinct from cryptographic MLS access.
use crate::atproto::chat::defs::ConversationState as CanonicalState;

use super::{ConversationView, OrchestratorError, Result};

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

pub fn validate_conversation_view(view: &ConversationView) -> Result<()> {
    if let Some(state) = &view.canonical_state {
        super::canonical_transport::encode_conversation_state(state)
            .map_err(|error| invalid(&error.to_string()))?;
        if state.coordinates.conversation_id.as_str() != view.conversation_id
            || hex::encode(&state.coordinates.group_id.0) != view.group_id
            || state.coordinates.epoch as u64 > view.epoch
        {
            return Err(invalid(
                "snapshot does not match conversation identity/epoch",
            ));
        }
    }
    Ok(())
}

pub(crate) fn conversation_view_from_state_json(
    state: &serde_json::Value,
) -> Option<ConversationView> {
    use base64::Engine as _;
    let coordinates = state.get("coordinates")?;
    let convo_id = coordinates.get("conversationId")?.as_str()?;
    let group_value = coordinates.get("groupId")?;
    let group_b64 = match group_value {
        serde_json::Value::String(encoded) => encoded.as_str(),
        serde_json::Value::Object(fields) if fields.len() == 1 => fields.get("$bytes")?.as_str()?,
        _ => return None,
    };
    let group_bytes = base64::engine::general_purpose::STANDARD
        .decode(group_b64)
        .ok()?;
    if base64::engine::general_purpose::STANDARD.encode(&group_bytes) != group_b64 {
        return None;
    }
    let group_id = hex::encode(group_bytes);
    let epoch = coordinates
        .get("epoch")
        .and_then(|e| e.as_u64())
        .unwrap_or(0);
    let members = state
        .get("participants")
        .and_then(|p| p.as_array())
        .map(|participants| {
            participants
                .iter()
                .filter_map(|p| {
                    Some(super::MemberView {
                        did: p.get("userDid")?.as_str()?.to_string(),
                        role: if p.get("role")?.as_str() == Some("admin") {
                            super::MemberRole::Admin
                        } else {
                            super::MemberRole::Member
                        },
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let metadata = state
        .get("metadataSnapshot")
        .map(|m| super::ConversationMetadata {
            name: m.get("name").and_then(|v| v.as_str()).map(String::from),
            description: m
                .get("description")
                .and_then(|v| v.as_str())
                .map(String::from),
            avatar_url: m
                .get("avatar")
                .or_else(|| m.get("avatarUrl"))
                .and_then(|v| v.as_str())
                .map(String::from),
        });
    let created_at = state
        .get("createdAt")
        .and_then(|v| v.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&chrono::Utc));
    let updated_at = state
        .get("updatedAt")
        .and_then(|v| v.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&chrono::Utc));
    let sequencer_did = state
        .get("sequencerDid")
        .or_else(|| coordinates.get("sequencerDid"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let canonical_state = super::canonical_transport::decode_conversation_state(
        &crate::atproto::json::to_vec(state).ok()?,
    )
    .ok();

    Some(ConversationView {
        group_id,
        conversation_id: convo_id.to_string(),
        epoch,
        members,
        metadata,
        created_at,
        updated_at,
        sequencer_did,
        canonical_state,
    })
}

/// Compare complete policies. Snapshot sequence alone can advance when an
/// application entry is appended without changing the policy coordinate.
fn incoming_is_newer(previous: &CanonicalState, incoming: &CanonicalState) -> Result<bool> {
    let old = &previous.coordinates;
    let new = &incoming.coordinates;
    if old.conversation_id != new.conversation_id {
        return Err(invalid("different conversation"));
    }
    let old_version = (old.generation, old.state_version);
    let new_version = (new.generation, new.state_version);
    if new_version < old_version {
        return Ok(false);
    }
    if new.generation == old.generation && new.group_id != old.group_id {
        return Err(invalid("group changed within a generation"));
    }
    if new_version == old_version {
        let mut comparable = incoming.clone();
        comparable.snapshot_seq = previous.snapshot_seq;
        let mut revoked_overlay = false;
        for (old_leaf, new_leaf) in previous.leaves.iter().zip(&mut comparable.leaves) {
            if old_leaf.device_status.as_str() == "active"
                && new_leaf.device_status.as_str() == "revoked"
            {
                new_leaf.device_status = old_leaf.device_status.clone();
                revoked_overlay = true;
            }
        }
        if &comparable != previous {
            return Err(invalid("conflicting policy at the same coordinate"));
        }
        return Ok(incoming.snapshot_seq > previous.snapshot_seq || revoked_overlay);
    }
    if new.generation == old.generation && new.epoch < old.epoch {
        return Err(invalid("epoch regressed within a generation"));
    }
    if incoming.snapshot_seq < previous.snapshot_seq {
        return Err(invalid("snapshot sequence regressed"));
    }
    Ok(true)
}

fn retain_revoked_leaf_status(previous: &CanonicalState, incoming: &mut CanonicalState) {
    for leaf in &mut incoming.leaves {
        if previous.leaves.iter().any(|old| {
            old.user_did == leaf.user_did
                && old.device_id == leaf.device_id
                && old.key_id == leaf.key_id
                && old.device_status.as_str() == "revoked"
        }) {
            leaf.device_status = crate::atproto::chat::defs::DeviceStatus::Revoked;
        }
    }
    if previous.coordinates == incoming.coordinates {
        incoming.snapshot_seq = incoming.snapshot_seq.max(previous.snapshot_seq);
    }
}

/// Validate and merge an authenticated policy before a platform's atomic
/// protected write. Native and browser providers use the same monotonic rules.
pub fn merge_protected_conversation_policy(
    previous: Option<&CanonicalState>,
    incoming: &CanonicalState,
) -> Result<Option<CanonicalState>> {
    let canonical = super::canonical_transport::encode_conversation_state(incoming)
        .map_err(|e| invalid(&e.to_string()))?;
    let mut next = super::canonical_transport::decode_conversation_state(&canonical)
        .map_err(|e| invalid(&e.to_string()))?;
    if let Some(previous) = previous {
        validate_conversation_policy(previous)?;
        retain_revoked_leaf_status(previous, &mut next);
        if !incoming_is_newer(previous, &next)? {
            return Ok(None);
        }
    }
    Ok(Some(next))
}

/// Compare authenticated departure coordinates without turning inventory
/// absence into removal authority. Call only after the departure was verified.
pub fn merge_protected_conversation_departure(
    previous: Option<&crate::atproto::chat::defs::ConversationCoordinates>,
    incoming: &crate::atproto::chat::defs::ConversationCoordinates,
) -> Result<Option<crate::atproto::chat::defs::ConversationCoordinates>> {
    let coordinate = super::canonical_transport::decode_conversation_coordinates(
        &crate::atproto::json::to_vec(incoming).map_err(|e| invalid(&e.to_string()))?,
    )
    .map_err(|e| invalid(&e.to_string()))?;
    if let Some(old) = previous {
        if old.conversation_id != coordinate.conversation_id {
            return Err(invalid("departure conversation changed"));
        }
        let old_version = (old.generation, old.state_version);
        let new_version = (coordinate.generation, coordinate.state_version);
        if new_version < old_version {
            return Ok(None);
        }
        if new_version == old_version {
            return if old == &coordinate {
                Ok(None)
            } else {
                Err(invalid("conflicting departure"))
            };
        }
        if old.lifecycle.as_str() == "superseded"
            || (old.generation == coordinate.generation
                && (old.group_id != coordinate.group_id || coordinate.epoch < old.epoch))
        {
            return Err(invalid("departure coordinate regressed"));
        }
    }
    Ok(Some(coordinate))
}

/// Merge policy-bearing rows without inventing admission for legacy None.
pub fn merge_conversation_view(
    previous: Option<&ConversationView>,
    mut incoming: ConversationView,
) -> Result<ConversationView> {
    validate_conversation_view(&incoming)?;
    let Some(previous) = previous else {
        return Ok(incoming);
    };
    validate_conversation_view(previous)?;
    if previous.conversation_id != incoming.conversation_id {
        return Err(invalid("different view identity"));
    }
    if let (Some(old), Some(new)) = (&previous.canonical_state, &mut incoming.canonical_state) {
        retain_revoked_leaf_status(old, new);
    }
    match (&previous.canonical_state, &incoming.canonical_state) {
        (Some(old), Some(new)) if !incoming_is_newer(old, new)? => {
            let mut retained = previous.clone();
            if incoming.group_id == retained.group_id {
                retained.epoch = retained.epoch.max(incoming.epoch);
            }
            Ok(retained)
        }
        (Some(old), None) => {
            if previous.group_id != incoming.group_id {
                return Ok(previous.clone());
            }
            incoming.canonical_state = Some(old.clone());
            incoming.epoch = incoming.epoch.max(previous.epoch);
            Ok(incoming)
        }
        _ => Ok(incoming),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::super::canonical_transport::{
        decode_conversation_state, decode_conversations_inventory, encode_conversation_state,
    };
    use super::*;
    const SWIFT: &[u8] =
        include_bytes!("../../tests/fixtures/swift_pending_conversation_state.json");
    struct Keys;
    #[async_trait::async_trait]
    impl crate::KeychainAccess for Keys {
        async fn read(&self, _: String) -> std::result::Result<Option<Vec<u8>>, crate::MLSError> {
            Ok(None)
        }
        async fn write(&self, _: String, _: Vec<u8>) -> std::result::Result<(), crate::MLSError> {
            Ok(())
        }
        async fn delete(&self, _: String) -> std::result::Result<(), crate::MLSError> {
            Ok(())
        }
    }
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
