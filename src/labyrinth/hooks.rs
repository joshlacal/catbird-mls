//! Shared helpers for Spaces-only Labyrinth history backup.

use serde_json::Value;

/// Active MLS member DIDs from `getConversationState` (`[CB-16]`).
pub(crate) fn roster_members(conversation_state: &Value) -> labyrinth::Result<Vec<String>> {
    let participants = conversation_state["state"]["participants"]
        .as_array()
        .ok_or(labyrinth::Error::Malformed(
            "conversation participants are missing",
        ))?;
    let mut active = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for participant in participants {
        let did = participant["userDid"]
            .as_str()
            .ok_or(labyrinth::Error::Malformed("participant DID is missing"))?;
        let status = participant["status"]
            .as_str()
            .ok_or(labyrinth::Error::Malformed("participant status is missing"))?;
        let leaves = participant["leafCount"]
            .as_u64()
            .ok_or(labyrinth::Error::Malformed(
                "participant leaf count is missing",
            ))?;
        if status == "active" && leaves > 0 {
            if !seen.insert(did) {
                return Err(labyrinth::Error::Malformed("duplicate active participant"));
            }
            active.push(did.to_owned());
        }
    }
    Ok(active)
}
