//! Exact Welcome acceptance and durable, entry-less acknowledgement retries.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{OrchestratorError, Result};

fn invalid(message: &str) -> OrchestratorError {
    OrchestratorError::InvalidInput(format!("Welcome delivery: {message}"))
}
pub(crate) fn bytes(value: &Value) -> Result<Vec<u8>> {
    let encoded = value
        .as_str()
        .or_else(|| value["$bytes"].as_str())
        .ok_or_else(|| invalid("missing bytes"))?;
    STANDARD
        .decode(encoded)
        .map_err(|_| invalid("invalid base64"))
}
fn uuid(value: &Value) -> Result<&str> {
    let value = value
        .as_str()
        .ok_or_else(|| invalid("missing identifier"))?;
    crate::chat_v2::ids::uuid::ConversationId::parse(value)
        .map_err(|_| invalid("invalid identifier"))?;
    Ok(value)
}

/// The original device-addressed inventory object, retained before any ACK.
/// Coordinates always refer to the Welcome's Add, never to a later head.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WelcomeDelivery {
    pub envelope: Value,
}
impl WelcomeDelivery {
    pub fn from_value(envelope: Value) -> Result<Self> {
        let result = Self { envelope };
        result.validate()?;
        Ok(result)
    }
    pub fn validate(&self) -> Result<()> {
        let e = &self.envelope;
        let cid = uuid(&e["conversationId"])?;
        uuid(&e["welcomeId"])?;
        uuid(&e["recipientDeviceId"])?;
        let did = e["recipientDid"]
            .as_str()
            .ok_or_else(|| invalid("missing recipient"))?;
        crate::chat_v2::ids::did::BareDid::parse(did).map_err(|_| invalid("invalid recipient"))?;
        if !e["transitionSeq"]
            .as_u64()
            .is_some_and(|seq| seq > 0 && seq <= 9_007_199_254_740_991)
            || e["status"] != "pending"
        {
            return Err(invalid("invalid transition or disposition"));
        }
        let coordinate = super::lifecycle::lifecycle_coordinates(&e["coordinates"], cid)?;
        if coordinate["lifecycle"] != "active" {
            return Err(invalid("Welcome coordinate is inactive"));
        }
        let opaque = bytes(&e["opaqueWelcome"])?;
        if !(8..=1_048_576).contains(&opaque.len())
            || bytes(&e["sha256"])? != Sha256::digest(&opaque)[..]
        {
            return Err(invalid("Welcome hash mismatch"));
        }
        uuid(&e["provenance"]["recoveryRequestId"])?;
        if bytes(&e["provenance"]["keyPackageRef"])?.len() != 32 {
            return Err(invalid("invalid KeyPackage provenance"));
        }
        let expiry = e["expiresAt"]
            .as_str()
            .ok_or_else(|| invalid("missing expiry"))?;
        let parsed =
            chrono::DateTime::parse_from_rfc3339(expiry).map_err(|_| invalid("invalid expiry"))?;
        if parsed.to_rfc3339_opts(chrono::SecondsFormat::Millis, true) != expiry {
            return Err(invalid("noncanonical expiry"));
        }
        Ok(())
    }
    pub fn welcome_id(&self) -> &str {
        self.envelope["welcomeId"].as_str().unwrap()
    }
    pub fn conversation_id(&self) -> &str {
        self.envelope["conversationId"].as_str().unwrap()
    }
    pub fn recipient_identity(&self) -> String {
        format!(
            "{}#{}",
            self.envelope["recipientDid"].as_str().unwrap(),
            self.envelope["recipientDeviceId"].as_str().unwrap()
        )
    }
    pub fn group_id(&self) -> Result<Vec<u8>> {
        bytes(&self.envelope["coordinates"]["groupId"])
    }
    pub fn epoch(&self) -> u64 {
        self.envelope["coordinates"]["epoch"].as_u64().unwrap()
    }
}

/// This row is created only by the native transaction that verifies/imports
/// the exact Welcome. Ordinary journal updates cannot create a receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WelcomeAcceptance {
    pub delivery: WelcomeDelivery,
    pub projection_completed: bool,
    pub request_body: Option<Vec<u8>>,
    pub terminal_response: Option<Value>,
}
impl WelcomeAcceptance {
    pub(crate) fn validate(&self) -> Result<()> {
        self.delivery.validate()?;
        if let Some(raw) = &self.request_body {
            let wrapper: Value =
                serde_json::from_slice(raw).map_err(|_| invalid("corrupt ACK journal"))?;
            let body = &wrapper["signedRequest"]["body"];
            let e = &self.delivery.envelope;
            if !self.projection_completed
                || body["welcomeId"] != e["welcomeId"]
                || body["transitionSeq"] != e["transitionSeq"]
                || super::lifecycle::lifecycle_coordinates(
                    &body["coordinates"],
                    self.delivery.conversation_id(),
                )? != super::lifecycle::lifecycle_coordinates(
                    &e["coordinates"],
                    self.delivery.conversation_id(),
                )?
                || body["actorDid"] != e["recipientDid"]
                || body["actorDeviceId"] != e["recipientDeviceId"]
                || body["$type"] != "blue.catbird.chat.defs#welcomeAcknowledgementBody"
                || body["signatureDomain"] != "CATBIRD-CHAT-WELCOME-ACK\0"
                || bytes(&wrapper["signedRequest"]["signature"])?.len() != 64
            {
                return Err(invalid("ACK no longer matches its native receipt"));
            }
            uuid(&body["idempotencyKey"])?;
        } else if self.terminal_response.is_some() {
            return Err(invalid("terminal ACK has no request"));
        }
        if let Some(response) = &self.terminal_response {
            let body = &response["body"];
            if !(response["status"] == 200
                && body["status"] == "acknowledged"
                && body["acknowledgedAt"]
                    .as_str()
                    .is_some_and(|value| chrono::DateTime::parse_from_rfc3339(value).is_ok()))
                && !(response["status"] == 400
                    && matches!(
                        body["error"].as_str(),
                        Some("WelcomeSuperseded" | "WelcomeExpired")
                    ))
            {
                return Err(invalid("unproven terminal acknowledgement"));
            }
        }
        Ok(())
    }
}
