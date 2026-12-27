//! Conversation exit uses the server's account membership and coordinates.
//! It must remain usable after a device loses its local MLS group.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::error::{OrchestratorError, Result};

/// A durable group leave needs another account's current MLS leaf to commit
/// the removal. Callers must retain local state and show pending until then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaveOutcome {
    Left,
    Pending { leave_request_id: String },
}

fn invalid(message: &str) -> OrchestratorError {
    OrchestratorError::InvalidInput(message.to_owned())
}

/// Normalize wire bytes while requiring every coordinate field; never invent
/// epoch, generation, state version, or cryptographic values for an exit CAS.
pub(crate) fn lifecycle_coordinates(value: &Value, conversation_id: &str) -> Result<Value> {
    if value["conversationId"].as_str() != Some(conversation_id) {
        return Err(invalid(
            "Conversation state belongs to a different conversation.",
        ));
    }
    let mut coordinates = json!({"conversationId": conversation_id});
    for name in ["epoch", "generation", "stateVersion"] {
        let number = value[name]
            .as_u64()
            .filter(|number| *number <= 9_007_199_254_740_991)
            .ok_or_else(|| {
                invalid("Conversation state has invalid coordinates. Please refresh and try again.")
            })?;
        coordinates[name] = json!(number);
    }
    for name in ["groupId", "confirmationTag", "groupContextHash"] {
        let encoded = value[name]
            .as_str()
            .or_else(|| value[name]["$bytes"].as_str())
            .ok_or_else(|| invalid("Conversation state is missing cryptographic coordinates."))?;
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| invalid("Conversation coordinates contain invalid bytes."))?;
        if bytes.len() != 32 {
            return Err(invalid(
                "Conversation coordinates contain an invalid byte length.",
            ));
        }
        coordinates[name] = json!(STANDARD.encode(bytes));
    }
    let lifecycle = value["lifecycle"]
        .as_str()
        .filter(|l| matches!(*l, "active" | "superseded"))
        .ok_or_else(|| invalid("Conversation state has an invalid lifecycle."))?;
    coordinates["lifecycle"] = json!(lifecycle);
    Ok(coordinates)
}
