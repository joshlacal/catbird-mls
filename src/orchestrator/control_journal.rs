//! Durable pairing of a staged MLS Commit and its exact signed request.
//!
//! A journal row means transmission may have happened. Neither a timeout nor a
//! later 4xx authorizes discarding its pending crypto. Confirmed replies are
//! persisted before merging, so restart can finish a partially applied Commit.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::canonical_transport::{CanonicalOperation, PreparedRequest};
use super::error::{OrchestratorError, Result};
use super::types::GroupState;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::manual_non_exhaustive)]
pub struct PreparedControlRecord {
    pub conversation_id: String,
    pub group_id: String,
    pub actor_did: String,
    pub actor_device_id: String,
    pub transition_id: String,
    pub prior: Value,
    pub prior_snapshot_seq: Option<u64>,
    pub next: Value,
    pub projection: GroupState,
    pub request_body: Vec<u8>,
    pub request_sha256: [u8; 32],
    pub commit_sha256: Vec<u8>,
    #[serde(deserialize_with = "read_expected_entry_type")]
    pub expected_entry_type: String,
    /// Exact validated HTTP response, persisted before local merge.
    pub confirmed_response: Option<Vec<u8>>,
    /// An actual canonical entry read from GetEntries, distinct from an HTTP ACK.
    pub confirmed_entry: Option<Vec<u8>>,
    /// Fresh state plus every contiguous entry since the original snapshot.
    pub nonacceptance_proof: Option<Value>,
    /// Set durably before the first transport call; restart must assume ambiguity.
    pub attempted: bool,
    /// Earlier v1 records stored a visible first 4xx here. A transport call may
    /// hide HTTP retries, so this field has no authority: accept and discard it
    /// while decoding, and omit it from canonical comparison and future writes.
    #[serde(
        default,
        rename = "definitive_rejection",
        skip_serializing,
        deserialize_with = "ignore_legacy_rejection"
    )]
    legacy_rejection: (),
    /// Applied records remain as durable own-Commit proof after pending removal.
    /// Retain until a durable server-cursor contract can prove echoes will never
    /// replay; a wall-clock TTL would erase restart authority prematurely.
    pub completed: bool,
}

fn ignore_legacy_rejection<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<(), D::Error> {
    let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
    Ok(())
}

fn read_expected_entry_type<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    // Correct only the old internal label. Retained signed requests and any
    // acceptance proofs remain byte-for-byte intact and are revalidated below.
    Ok(if value == "blue.catbird.chat.defs#commitTransitionEntry" {
        "blue.catbird.chat.defs#commitEntry".into()
    } else {
        value
    })
}

fn invalid(message: &str) -> OrchestratorError {
    OrchestratorError::Storage(format!("prepared control journal: {message}"))
}
fn text(value: &Value, name: &str) -> Result<String> {
    value[name]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid(&format!("missing {name}")))
}
fn bytes(value: &Value) -> Result<Vec<u8>> {
    value
        .as_str()
        .or_else(|| value["$bytes"].as_str())
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| invalid("invalid encoded bytes"))
}

impl PreparedControlRecord {
    pub fn new(prepared: PreparedRequest, projection: GroupState) -> Result<Self> {
        if prepared.operation != CanonicalOperation::SubmitTransition
            || prepared.method != "POST"
            || prepared.path != CanonicalOperation::SubmitTransition.path()
        {
            return Err(invalid("unsupported prepared control route"));
        }
        let request_body = prepared
            .body
            .ok_or_else(|| invalid("missing prepared body"))?;
        let request: Value = serde_json::from_slice(&request_body)
            .map_err(|_| invalid("malformed prepared request"))?;
        let body = &request["signedRequest"]["body"];
        // The pinned bytes retain the endpoint, signature, and idempotency key;
        // extracting coordinates here never serializes or signs a replacement.
        let expected_entry_type = match body["$type"].as_str() {
            Some("blue.catbird.chat.defs#leaveCommitFulfillmentBody") => {
                "blue.catbird.chat.defs#leaveCommitFulfillmentEntry"
            }
            Some("blue.catbird.chat.defs#leafRecoveryFulfillmentBody") => {
                "blue.catbird.chat.defs#leafRecoveryFulfillmentEntry"
            }
            Some("blue.catbird.chat.defs#commitTransitionBody")
                if body["manifest"]["participantChanges"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
                    && body["manifest"].get("welcomeBundle").is_none()
                    && body["manifest"]["leafChanges"]
                        .as_array()
                        .is_some_and(|changes| {
                            !changes.is_empty()
                                && changes.iter().all(|change| {
                                    change["$type"] == "blue.catbird.chat.defs#removeLeaf"
                                })
                        }) =>
            {
                "blue.catbird.chat.defs#commitEntry"
            }
            _ => return Err(invalid("unsupported control body")),
        }
        .to_owned();
        let conversation_id = text(&body["prior"], "conversationId")?;
        let prior = super::lifecycle::lifecycle_coordinates(&body["prior"], &conversation_id)?;
        let next = super::lifecycle::lifecycle_coordinates(&body["next"], &conversation_id)?;
        let group_id = hex::encode(bytes(&prior["groupId"])?);
        let transition_id = text(body, "transitionId")?;
        uuid::Uuid::parse_str(&transition_id).map_err(|_| invalid("invalid transition id"))?;
        if body["idempotencyKey"] != transition_id
            || prior["generation"] != next["generation"]
            || prior["groupId"] != next["groupId"]
            || prior["lifecycle"] != "active"
            || next["lifecycle"] != "active"
            || prior["epoch"].as_u64().and_then(|n| n.checked_add(1)) != next["epoch"].as_u64()
            || prior["stateVersion"]
                .as_u64()
                .and_then(|n| n.checked_add(1))
                != next["stateVersion"].as_u64()
            || projection.conversation_id != conversation_id
            || projection.group_id != group_id
            || Some(projection.epoch) != next["epoch"].as_u64()
        {
            return Err(invalid("projection does not bind the exact successor"));
        }
        let commit = bytes(&body["commit"]["bytes"])?;
        let commit_sha256 = bytes(&body["commit"]["sha256"])?;
        if Sha256::digest(&commit)[..] != commit_sha256
            || bytes(&request["signedRequest"]["signature"])?.len() != 64
        {
            return Err(invalid("commit or signature binding is invalid"));
        }
        Ok(Self {
            actor_did: text(body, "actorDid")?,
            actor_device_id: text(body, "actorDeviceId")?,
            conversation_id,
            group_id,
            transition_id,
            prior,
            prior_snapshot_seq: None,
            next,
            projection,
            request_sha256: Sha256::digest(&request_body).into(),
            request_body,
            commit_sha256,
            expected_entry_type,
            confirmed_response: None,
            confirmed_entry: None,
            nonacceptance_proof: None,
            attempted: false,
            legacy_rejection: (),
            completed: false,
        })
    }

    pub fn prepared_request(&self) -> PreparedRequest {
        PreparedRequest {
            operation: CanonicalOperation::SubmitTransition,
            method: "POST".into(),
            path: CanonicalOperation::SubmitTransition.path().into(),
            body: Some(self.request_body.clone()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let mut rebuilt = Self::new(self.prepared_request(), self.projection.clone())?;
        if self
            .prior_snapshot_seq
            .is_some_and(|seq| seq > 9_007_199_254_740_991)
        {
            return Err(invalid("invalid prior snapshot sequence"));
        }
        rebuilt.prior_snapshot_seq = self.prior_snapshot_seq;
        if self.immutable_bytes()? != rebuilt.immutable_bytes()? {
            return Err(invalid("stored request binding changed"));
        }
        if let Some(response) = &self.confirmed_response {
            self.validate_response(response)?;
        }
        if let Some(entry) = &self.confirmed_entry {
            self.validate_entry(entry)?;
        }
        if let Some(proof) = &self.nonacceptance_proof {
            self.validate_nonacceptance(proof)?;
        }
        if (self.has_acceptance() || self.nonacceptance_proof.is_some()) && !self.attempted {
            return Err(invalid("outcome without attempted marker"));
        }
        if self.nonacceptance_proof.is_some() && (self.has_acceptance() || self.completed) {
            return Err(invalid("invalid rejected phase"));
        }
        if self.completed && !self.has_acceptance() {
            return Err(invalid("completed without confirmed response"));
        }
        Ok(())
    }

    fn immutable_bytes(&self) -> Result<Vec<u8>> {
        let mut copy = self.clone();
        copy.confirmed_response = None;
        copy.confirmed_entry = None;
        copy.nonacceptance_proof = None;
        copy.completed = false;
        copy.attempted = false;
        serde_json::to_vec(&copy).map_err(|_| invalid("cannot serialize record"))
    }

    fn has_acceptance(&self) -> bool {
        self.confirmed_response.is_some() || self.confirmed_entry.is_some()
    }

    fn validate_entry(&self, entry: &[u8]) -> Result<Value> {
        let entry: Value = serde_json::from_slice(entry)
            .map_err(|_| invalid("malformed retained canonical entry"))?;
        let coordinates = super::lifecycle::lifecycle_coordinates(
            &entry["signedRequest"]["body"]["next"],
            &self.conversation_id,
        )?;
        let output = serde_json::json!({"coordinates":coordinates,"entry":entry});
        self.validate_response(
            &serde_json::to_vec(&output).map_err(|_| invalid("entry projection failed"))?,
        )
    }

    fn validate_nonacceptance(&self, proof: &Value) -> Result<()> {
        if let Some(terminal) = proof.get("terminalError") {
            let status = terminal["status"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| invalid("invalid terminal status"))?;
            let body: Vec<u8> = serde_json::from_value(terminal["body"].clone())
                .map_err(|_| invalid("invalid retained terminal response"))?;
            if !self.terminal_error_proves_nonacceptance(status, &body)
                || super::lifecycle::lifecycle_coordinates(
                    &proof["state"]["state"]["coordinates"],
                    &self.conversation_id,
                )? != self.prior
            {
                return Err(invalid(
                    "terminal response does not prove unchanged-coordinate nonacceptance",
                ));
            }
            return Ok(());
        }
        let after = self
            .prior_snapshot_seq
            .ok_or_else(|| invalid("missing original snapshot sequence"))?;
        let state = &proof["state"]["state"];
        let coordinate =
            super::lifecycle::lifecycle_coordinates(&state["coordinates"], &self.conversation_id)?;
        let snapshot = state["snapshotSeq"]
            .as_u64()
            .filter(|seq| *seq <= 9_007_199_254_740_991)
            .ok_or_else(|| invalid("invalid fresh snapshot sequence"))?;
        if coordinate["groupId"] != self.prior["groupId"]
            || coordinate["generation"] != self.prior["generation"]
            || coordinate["stateVersion"].as_u64() <= self.prior["stateVersion"].as_u64()
            || coordinate["epoch"].as_u64() < self.prior["epoch"].as_u64()
            || snapshot <= after
        {
            return Err(invalid(
                "fresh state does not make original coordinate obsolete",
            ));
        }
        let entries = proof["entries"]
            .as_array()
            .ok_or_else(|| invalid("missing contiguous entry proof"))?;
        if entries.len() > super::pagination::MAX_MESSAGE_ITEMS {
            return Err(invalid("entry proof exceeds bound"));
        }
        let mut seq = after;
        for entry in entries {
            seq = seq
                .checked_add(1)
                .ok_or_else(|| invalid("entry sequence overflow"))?;
            if entry["seq"].as_u64() != Some(seq)
                || entry["conversationId"] != self.conversation_id
                || entry["signedRequest"]["body"]["transitionId"] == self.transition_id
                || entry["signedRequest"]["body"]["idempotencyKey"] == self.transition_id
            {
                return Err(invalid(
                    "entry proof has a gap or includes the attempted transition",
                ));
            }
        }
        if seq != snapshot {
            return Err(invalid("entry proof does not reach fresh snapshot"));
        }
        Ok(())
    }

    fn terminal_error_proves_nonacceptance(&self, status: u16, body: &[u8]) -> bool {
        if !(400..500).contains(&status) {
            return false;
        }
        let Ok(error) = serde_json::from_slice::<Value>(body) else {
            return false;
        };
        // These codes can only originate after exact global operation
        // arbitration. Accepted replay returns its retained success before
        // work expiry checks. NotFound is intentionally excluded: missing
        // replay graph rows can produce it and do not prove nonacceptance.
        if error["error"].as_str() == Some("SignedOperationExpired") {
            return true;
        }
        matches!(
            (self.expected_entry_type.as_str(), error["error"].as_str()),
            (
                "blue.catbird.chat.defs#leafRecoveryFulfillmentEntry",
                Some("LeafRecoveryExpired" | "LeafRecoverySuperseded"),
            ) | (
                "blue.catbird.chat.defs#leaveCommitFulfillmentEntry",
                Some("LeaveRequestExpired"),
            )
        )
    }

    pub fn validate_response(&self, bytes: &[u8]) -> Result<Value> {
        let output: Value =
            serde_json::from_slice(bytes).map_err(|_| invalid("malformed control ACK"))?;
        if super::lifecycle::lifecycle_coordinates(&output["coordinates"], &self.conversation_id)?
            != self.next
            || output["entry"]["conversationId"] != self.conversation_id
            || output["entry"]["$type"] != self.expected_entry_type
        {
            return Err(invalid("ACK does not confirm the exact transition"));
        }
        // The row identity is independent of the signed operation identity.
        // Exact signed-request equality below supplies operation correlation.
        let entry_id = text(&output["entry"], "entryId")?;
        super::canonical_transport::validate_uuid(&entry_id, "entryId")
            .map_err(|_| invalid("invalid canonical entry id"))?;
        if !output["entry"]["seq"]
            .as_u64()
            .is_some_and(|seq| (1..=9_007_199_254_740_991).contains(&seq))
        {
            return Err(invalid("invalid canonical entry sequence"));
        }
        let submitted: Value = serde_json::from_slice(&self.request_body)
            .map_err(|_| invalid("malformed retained request"))?;
        let normalize = |mut signed: Value| -> Value {
            if let Some(object) = signed.as_object_mut() {
                object.remove("$type");
            }
            // Simple-ref generated DTOs omit a redundant body type; the signed
            // body schema is already fixed by the retained entry kind.
            if signed["body"]["$type"].is_null() {
                signed["body"]["$type"] = submitted["signedRequest"]["body"]["$type"].clone();
            }
            normalize_bytes(signed)
        };
        if output["entry"]["signedRequest"].is_null()
            || normalize(output["entry"]["signedRequest"].clone())
                != normalize(submitted["signedRequest"].clone())
        {
            return Err(invalid("ACK signed request differs from retained envelope"));
        }
        Ok(output)
    }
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{KeychainAccess, MLSError};
    use serde_json::json;
    struct Keys;
    #[async_trait::async_trait]
    impl KeychainAccess for Keys {
        async fn read(&self, _: String) -> std::result::Result<Option<Vec<u8>>, MLSError> {
            Ok(None)
        }
        async fn write(&self, _: String, _: Vec<u8>) -> std::result::Result<(), MLSError> {
            Ok(())
        }
        async fn delete(&self, _: String) -> std::result::Result<(), MLSError> {
            Ok(())
        }
    }
    fn fixture() -> PreparedControlRecord {
        let cid = uuid::Uuid::new_v4().to_string();
        let transition = uuid::Uuid::new_v4().to_string();
        let group = vec![4u8; 32];
        let prior = json!({"conversationId":cid,"generation":0,"groupId":STANDARD.encode(&group),"epoch":0,"stateVersion":0,"groupContextHash":STANDARD.encode([1;32]),"confirmationTag":STANDARD.encode([2;32]),"lifecycle":"active"});
        let mut next = prior.clone();
        next["epoch"] = json!(1);
        next["stateVersion"] = json!(1);
        let commit = vec![1, 2, 3];
        let request = json!({"signedRequest":{"signature":STANDARD.encode([5;64]),"body":{
            "$type":"blue.catbird.chat.defs#leaveCommitFulfillmentBody", "prior":prior,"next":next,
            "actorDid":"did:plc:journaltest", "actorDeviceId":uuid::Uuid::new_v4().to_string(),
            "transitionId":transition,"idempotencyKey":transition,
            "commit":{"bytes":STANDARD.encode(&commit),"sha256":STANDARD.encode(Sha256::digest(&commit))}
        }}});
        PreparedControlRecord::new(
            PreparedRequest {
                operation: CanonicalOperation::SubmitTransition,
                method: "POST".into(),
                path: CanonicalOperation::SubmitTransition.path().into(),
                body: Some(serde_json::to_vec(&request).unwrap()),
            },
            GroupState {
                conversation_id: cid,
                group_id: hex::encode(group),
                epoch: 1,
                members: vec![],
            },
        )
        .unwrap()
    }
    #[test]
    fn generic_removal_constructor_accepts_only_device_removals() {
        let base = fixture();
        let remove = json!({"$type":"blue.catbird.chat.defs#removeLeaf","userDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","deviceId":uuid::Uuid::new_v4().to_string()});
        let valid = json!({"participantChanges":[],"leafChanges":[remove.clone()]});
        let build = |manifest: Value| {
            let mut prepared = base.prepared_request();
            let mut request: Value =
                serde_json::from_slice(prepared.body.as_ref().unwrap()).unwrap();
            request["signedRequest"]["body"]["$type"] =
                json!("blue.catbird.chat.defs#commitTransitionBody");
            request["signedRequest"]["body"]["manifest"] = manifest;
            prepared.body = Some(serde_json::to_vec(&request).unwrap());
            PreparedControlRecord::new(prepared, base.projection.clone())
        };
        let accepted = build(valid.clone()).unwrap();
        assert_eq!(
            accepted.expected_entry_type,
            "blue.catbird.chat.defs#commitEntry"
        );
        accepted.validate().unwrap();
        let mut empty = valid.clone();
        empty["leafChanges"] = json!([]);
        let mut mixed = valid.clone();
        mixed["leafChanges"].as_array_mut().unwrap().push(json!({"$type":"blue.catbird.chat.defs#addLeafByRecovery","userDid":"did:plc:cccccccccccccccccccccccc"}));
        let mut participant = valid.clone();
        participant["participantChanges"] = json!([{"$type":"blue.catbird.chat.defs#removeParticipant","userDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}]);
        let mut welcome = valid.clone();
        welcome["welcomeBundle"] = json!({"opaqueWelcome":"AA=="});
        let mut null_welcome = valid;
        null_welcome["welcomeBundle"] = Value::Null;
        for (label, manifest) in [
            ("empty", empty),
            ("mixed Add", mixed),
            ("account change", participant),
            ("Welcome", welcome),
            ("null Welcome", null_welcome),
        ] {
            assert!(
                build(manifest).is_err(),
                "generic journal must reject {label}"
            );
        }
    }

    #[test]
    fn nonacceptance_requires_complete_same_generation_interval_without_own_transition() {
        let mut record = fixture();
        record.prior_snapshot_seq = Some(10);
        let make_entry = |seq| json!({"conversationId":record.conversation_id,"entryId":uuid::Uuid::new_v4().to_string(),"seq":seq});
        let proof = json!({"state":{"state":{"coordinates":record.next,"snapshotSeq":12}},"entries":[make_entry(11),make_entry(12)]});
        record.validate_nonacceptance(&proof).unwrap();
        let mut gap = proof.clone();
        gap["entries"][0]["seq"] = json!(12);
        assert!(record.validate_nonacceptance(&gap).is_err());
        let mut truncated = proof.clone();
        truncated["entries"].as_array_mut().unwrap().pop();
        assert!(record.validate_nonacceptance(&truncated).is_err());
        let mut own = proof.clone();
        own["entries"][0]["signedRequest"] = json!({"body":{"transitionId":record.transition_id}});
        assert!(record.validate_nonacceptance(&own).is_err());
        let mut reset = proof.clone();
        reset["state"]["state"]["coordinates"]["generation"] = json!(1);
        assert!(record.validate_nonacceptance(&reset).is_err());
        let mut unchanged = proof;
        unchanged["state"]["state"]["coordinates"] = record.prior.clone();
        assert!(record.validate_nonacceptance(&unchanged).is_err());
    }

    #[test]
    fn resumed_terminal_response_must_be_post_arbitration_and_exact_prior() {
        let record = fixture();
        for code in ["LeaveRequestExpired", "SignedOperationExpired"] {
            let body = serde_json::to_vec(&json!({"error":code})).unwrap();
            let proof = json!({"state":{"state":{"coordinates":record.prior}},"terminalError":{"status":400,"body":body}});
            record.validate_nonacceptance(&proof).unwrap();
            let mut advanced = proof;
            advanced["state"]["state"]["coordinates"] = record.next.clone();
            assert!(record.validate_nonacceptance(&advanced).is_err());
        }
        for code in [
            "InvalidSignature",
            "LeafRecoveryNotFound",
            "LeaveRequestNotFound",
            "InvalidRequest",
            "NotAuthorized",
            "LeafRecoveryExpired",
        ] {
            assert!(!record.terminal_error_proves_nonacceptance(
                400,
                &serde_json::to_vec(&json!({"error":code})).unwrap()
            ));
        }
    }

    #[test]
    fn acceptance_proof_requires_the_exact_retained_signature_and_body() {
        let record = fixture();
        let signed =
            serde_json::from_slice::<Value>(&record.request_body).unwrap()["signedRequest"].clone();
        let output = json!({"coordinates":record.next,"entry":{"conversationId":record.conversation_id,"entryId":uuid::Uuid::new_v4().to_string(),"seq":1,"$type":record.expected_entry_type,"signedRequest":signed}});
        record
            .validate_response(&serde_json::to_vec(&output).unwrap())
            .unwrap();
        let mut substituted = output.clone();
        substituted["entry"]["signedRequest"]["signature"] = json!(STANDARD.encode([6; 64]));
        assert!(record
            .validate_response(&serde_json::to_vec(&substituted).unwrap())
            .is_err());
        let mut body = output;
        body["entry"]["signedRequest"]["body"]["actorDid"] = json!("did:plc:another");
        assert!(record
            .validate_response(&serde_json::to_vec(&body).unwrap())
            .is_err());
    }

    #[test]
    fn accepted_entry_identity_is_independent_but_must_be_well_formed() {
        let record = fixture();
        let signed =
            serde_json::from_slice::<Value>(&record.request_body).unwrap()["signedRequest"].clone();
        let entry = json!({"conversationId":record.conversation_id,"entryId":uuid::Uuid::new_v4().to_string(),"seq":1,"$type":record.expected_entry_type,"signedRequest":signed});
        assert_ne!(
            entry["entryId"],
            entry["signedRequest"]["body"]["transitionId"]
        );
        record
            .validate_entry(&serde_json::to_vec(&entry).unwrap())
            .unwrap();
        for (field, value) in [
            ("entryId", json!("not-a-uuid")),
            ("entryId", json!(uuid::Uuid::nil().to_string())),
            ("seq", json!(0)),
            ("seq", json!(9_007_199_254_740_992u64)),
        ] {
            let mut invalid = entry.clone();
            invalid[field] = value;
            assert!(record
                .validate_entry(&serde_json::to_vec(&invalid).unwrap())
                .is_err());
        }
        let mut wrong_signed_id = entry.clone();
        wrong_signed_id["signedRequest"]["body"]["transitionId"] =
            json!(uuid::Uuid::new_v4().to_string());
        assert!(record
            .validate_entry(&serde_json::to_vec(&wrong_signed_id).unwrap())
            .is_err());
    }
}
