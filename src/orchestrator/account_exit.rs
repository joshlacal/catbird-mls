//! Exact account-exit intent and accepted proof, independent of MLS Commit journals.
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{OrchestratorError, Result};

fn invalid(message: &str) -> OrchestratorError {
    OrchestratorError::InvalidInput(format!("Conversation exit: {message}"))
}
fn valid_id(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|id| crate::chat_v2::ids::uuid::ConversationId::parse(id).is_ok())
}
fn canonical_time(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        chrono::DateTime::parse_from_rfc3339(text)
            .is_ok_and(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true) == text)
    })
}
fn normalize_bytes(value: Value) -> Value {
    match value {
        Value::Object(mut map)
            if map.len() == 1 && map.get("$bytes").is_some_and(Value::is_string) =>
        {
            map.remove("$bytes").unwrap()
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, normalize_bytes(value)))
                .collect(),
        ),
        Value::Array(values) => Value::Array(values.into_iter().map(normalize_bytes).collect()),
        value => value,
    }
}

/// The signed wrapper is durable before transport. The accepted response is
/// durable before any terminal UI projection; neither field is regenerated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountExitResetEvidence {
    pub new_group_id: String,
    pub reset_generation: i32,
    pub notified_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountExitRecord {
    pub request_body: Vec<u8>,
    pub accepted_response: Option<Value>,
    pub local_completion: bool,
    pub replaces_operation: Option<String>,
    pub reset_evidence: Option<AccountExitResetEvidence>,
}

/// Validated routing for a durable account-exit record. Storage implementations
/// use this scope while holding their database transaction; it conveys no
/// authorization beyond the signed proof already checked by the orchestrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountExitStorageIdentity {
    pub transition_id: String,
    pub conversation_id: String,
    pub actor_did: String,
    pub actor_device_id: String,
}

impl AccountExitRecord {
    pub fn storage_identity(&self) -> Result<AccountExitStorageIdentity> {
        self.validate()?;
        let wrapper = self.wrapper()?;
        let body = &wrapper["signedRequest"]["body"];
        Ok(AccountExitStorageIdentity {
            transition_id: body["transitionId"].as_str().unwrap().to_owned(),
            conversation_id: body["prior"]["conversationId"].as_str().unwrap().to_owned(),
            actor_did: body["actorDid"].as_str().unwrap().to_owned(),
            actor_device_id: body["actorDeviceId"].as_str().unwrap().to_owned(),
        })
    }

    /// Validate immutable intent and monotonic proof/completion before storage.
    /// `latest_operation` must come from the latest inserted record in this
    /// exact account/device/conversation scope, in the same write transaction.
    pub fn validate_storage_update(
        &self,
        old: Option<&Self>,
        latest_operation: Option<&str>,
    ) -> Result<()> {
        self.validate()?;
        if let Some(old) = old {
            old.validate()?;
            if old.request_body != self.request_body
                || old.replaces_operation != self.replaces_operation
                || old
                    .reset_evidence
                    .as_ref()
                    .is_some_and(|reset| Some(reset) != self.reset_evidence.as_ref())
                || old.local_completion && old.reset_evidence != self.reset_evidence
                || old.local_completion && !self.local_completion
                || old
                    .accepted_response
                    .as_ref()
                    .is_some_and(|response| Some(response) != self.accepted_response.as_ref())
            {
                return Err(invalid("stored exit evidence is immutable"));
            }
        } else if self.accepted_response.is_some()
            || self.local_completion
            || self.replaces_operation.as_deref() != latest_operation
        {
            return Err(invalid(
                "new exit does not extend the durable operation lineage",
            ));
        }
        Ok(())
    }
    pub(crate) fn wrapper(&self) -> Result<Value> {
        serde_json::from_slice(&self.request_body).map_err(|_| invalid("invalid saved request"))
    }
    pub(crate) fn validate(&self) -> Result<()> {
        let wrapper = self.wrapper()?;
        if self.local_completion && self.accepted_response.is_none() {
            return Err(invalid("local completion has no accepted proof"));
        }
        let body = &wrapper["signedRequest"]["body"];
        if self
            .replaces_operation
            .as_ref()
            .is_some_and(|id| !valid_id(&Value::String(id.clone())) || body["transitionId"] == *id)
        {
            return Err(invalid("invalid replaced operation"));
        }
        let cid = body["prior"]["conversationId"]
            .as_str()
            .ok_or_else(|| invalid("missing conversation"))?;
        let prior = super::lifecycle::lifecycle_coordinates(&body["prior"], cid)?;
        if let Some(reset) = &self.reset_evidence {
            if self.accepted_response.is_none()
                || reset.reset_generation <= 0
                || prior["generation"].as_u64() != Some(reset.reset_generation as u64)
                || hex::encode(super::welcome_ack::bytes(&prior["groupId"])?) != reset.new_group_id
            {
                return Err(invalid(
                    "archived reset does not match the accepted terminal generation",
                ));
            }
        }
        let close = body["$type"] == "blue.catbird.chat.defs#conversationCloseBody";
        if (!close && body["$type"] != "blue.catbird.chat.defs#zeroLeafLeaveBody")
            || body["signatureDomain"]
                != if close {
                    "CATBIRD-CHAT-CLOSE\0"
                } else {
                    "CATBIRD-CHAT-LEAVE-ZERO-LEAF\0"
                }
            || !valid_id(&body["transitionId"])
            || !valid_id(&body["idempotencyKey"])
            || !valid_id(&body["actorDeviceId"])
            || !canonical_time(&body["signedAt"])
            || body["actorDid"].as_str().is_none()
            || prior["lifecycle"] != "active"
            || !body["authGeneration"].as_u64().is_some_and(|n| n > 0)
            || super::welcome_ack::bytes(&wrapper["signedRequest"]["signature"])?.len() != 64
        {
            return Err(invalid("saved request has an invalid binding"));
        }
        let next = super::lifecycle::lifecycle_coordinates(
            &body[if close { "retired" } else { "next" }],
            cid,
        )?;
        let mut expected = prior;
        expected["stateVersion"] = serde_json::json!(expected["stateVersion"]
            .as_u64()
            .unwrap()
            .checked_add(1)
            .ok_or_else(|| invalid("state version overflow"))?);
        if close {
            expected["lifecycle"] = serde_json::json!("superseded");
        }
        if next != expected {
            return Err(invalid("saved request changes unrelated coordinates"));
        }
        if let Some(response) = &self.accepted_response {
            let result = &response["result"];
            let entry = &result["entry"];
            let expected_kind = if close {
                "blue.catbird.chat.defs#conversationCloseEntry"
            } else {
                "blue.catbird.chat.defs#zeroLeafLeaveEntry"
            };
            if entry.get("$type").is_some_and(|kind| kind != expected_kind) {
                return Err(invalid("accepted entry has the wrong kind"));
            }
            let normalize_signed = |mut signed: Value| {
                if let Some(object) = signed.as_object_mut() {
                    object.remove("$type");
                }
                if signed["body"].get("$type").is_none() {
                    signed["body"]["$type"] = body["$type"].clone();
                }
                normalize_bytes(signed)
            };
            // An entry ID belongs to the server's immutable row, and need not
            // equal the transition ID inside the exact signed request.
            if entry["signedRequest"].is_null()
                || normalize_signed(entry["signedRequest"].clone())
                    != normalize_signed(wrapper["signedRequest"].clone())
                || entry["conversationId"].as_str() != Some(cid)
                || !valid_id(&entry["entryId"])
                || !entry["seq"]
                    .as_u64()
                    .is_some_and(|n| n > 0 && n <= 9_007_199_254_740_991)
                || !canonical_time(&entry["receivedAt"])
            {
                return Err(invalid(
                    "accepted entry does not match the saved signed request",
                ));
            }
            if close {
                let tombstone = &result["tombstone"];
                let normalize_tombstone = |mut value: Value| {
                    if let Some(object) = value.as_object_mut() {
                        object.remove("$type");
                    }
                    normalize_bytes(value)
                };
                if normalize_tombstone(entry["tombstone"].clone())
                    != normalize_tombstone(tombstone.clone())
                    || entry["tombstone"].get("$type").is_some_and(|kind| {
                        kind != "blue.catbird.chat.defs#conversationCloseTombstone"
                    })
                    || tombstone.get("$type").is_some_and(|kind| {
                        kind != "blue.catbird.chat.defs#conversationCloseTombstone"
                    })
                    || tombstone["conversationId"].as_str() != Some(cid)
                    || tombstone["closedByDid"] != body["actorDid"]
                    || tombstone["closedByDeviceId"] != body["actorDeviceId"]
                    || tombstone["conversationKind"] != body["conversationKind"]
                    || tombstone["terminalSeq"] != entry["seq"]
                    || tombstone["closedAt"] != entry["receivedAt"]
                    || super::lifecycle::lifecycle_coordinates(&tombstone["retired"], cid)? != next
                {
                    return Err(invalid("accepted close proof is inconsistent"));
                }
            } else if result["$type"] != "blue.catbird.chat.defs#zeroLeafLeaveResult"
                || super::lifecycle::lifecycle_coordinates(&result["coordinates"], cid)? != next
            {
                return Err(invalid("accepted account-leave proof is inconsistent"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod storage_contract_tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::json;

    fn pending(transition: &str) -> AccountExitRecord {
        let cid = "018f3f6a-7b2c-4d91-8a5e-0f123456789a";
        let prior = json!({"conversationId":cid,"groupId":STANDARD.encode([1;32]),"generation":1,"epoch":1,"stateVersion":3,"confirmationTag":STANDARD.encode([2;32]),"groupContextHash":STANDARD.encode([3;32]),"lifecycle":"active"});
        let mut retired = prior.clone();
        retired["lifecycle"] = json!("superseded");
        retired["stateVersion"] = json!(4);
        let body = json!({"$type":"blue.catbird.chat.defs#conversationCloseBody","signatureDomain":"CATBIRD-CHAT-CLOSE\0","transitionId":transition,"idempotencyKey":transition,"actorDid":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","actorDeviceId":"018f3f6a-7b2c-4d91-8a5e-0f123456789b","signedAt":"2026-09-19T12:00:00.000Z","authGeneration":7,"prior":prior,"retired":retired,"conversationKind":"direct"});
        AccountExitRecord {
            request_body: serde_json::to_vec(
                &json!({"signedRequest":{"body":body,"signature":STANDARD.encode([4;64])}}),
            )
            .unwrap(),
            accepted_response: None,
            local_completion: false,
            replaces_operation: None,
            reset_evidence: None,
        }
    }
    fn accepted(mut record: AccountExitRecord) -> AccountExitRecord {
        let wrapper = record.wrapper().unwrap();
        let body = &wrapper["signedRequest"]["body"];
        let tombstone = json!({"conversationId":body["prior"]["conversationId"],"conversationKind":"direct","retired":body["retired"],"closedByDid":body["actorDid"],"closedByDeviceId":body["actorDeviceId"],"terminalSeq":3,"closedAt":body["signedAt"]});
        record.accepted_response = Some(
            json!({"result":{"entry":{"entryId":"018f3f6a-7b2c-4d91-8a5e-0f123456789c","conversationId":body["prior"]["conversationId"],"seq":3,"signedRequest":wrapper["signedRequest"],"receivedAt":body["signedAt"],"tombstone":tombstone},"tombstone":tombstone}}),
        );
        record
    }
    #[test]
    fn exact_intent_and_accepted_evidence_advance_monotonically() {
        let initial = pending("018f3f6a-7b2c-4d91-8a5e-0f123456789d");
        assert!(initial.validate_storage_update(None, None).is_ok());
        let accepted = accepted(initial.clone());
        assert!(accepted
            .validate_storage_update(Some(&initial), None)
            .is_ok());
        assert!(accepted.validate_storage_update(None, None).is_err());
        assert!(initial
            .validate_storage_update(Some(&accepted), None)
            .is_err());
        let mut complete = accepted.clone();
        complete.local_completion = true;
        assert!(complete
            .validate_storage_update(Some(&accepted), None)
            .is_ok());
        assert!(accepted
            .validate_storage_update(Some(&complete), None)
            .is_err());
        let mut changed = initial.clone();
        changed.request_body.push(b' ');
        assert!(changed
            .validate_storage_update(Some(&initial), None)
            .is_err());
        let mut changed = accepted.clone();
        changed.accepted_response.as_mut().unwrap()["result"]["entry"]["entryId"] =
            json!("018f3f6a-7b2c-4d91-8a5e-0f123456789e");
        assert!(changed
            .validate_storage_update(Some(&accepted), None)
            .is_err());
    }
    #[test]
    fn new_operation_must_extend_exact_latest_scope_and_cannot_cycle() {
        let previous = pending("018f3f6a-7b2c-4d91-8a5e-0f123456789d")
            .storage_identity()
            .unwrap();
        let mut next = pending("018f3f6a-7b2c-4d91-8a5e-0f123456789e");
        assert!(next
            .validate_storage_update(None, Some(&previous.transition_id))
            .is_err());
        next.replaces_operation = Some(previous.transition_id.clone());
        assert!(next
            .validate_storage_update(None, Some(&previous.transition_id))
            .is_ok());
        assert!(next.validate_storage_update(None, None).is_err());
        next.replaces_operation = Some(next.storage_identity().unwrap().transition_id);
        assert!(next
            .validate_storage_update(None, next.replaces_operation.as_deref())
            .is_err());
    }
}
