//! Request-only durable ownership. Unknown outcomes never release crypto state.
use super::direct_request_bootstrap::{DirectRequestBootstrap, DirectRequestBootstrapInput};
use crate::error::MLSError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DirectRequestJournalPhase {
    PreparedCrypto,
    OutcomeUnknown,
    PublishedAwaitingProjection,
    RequestSent,
    /// Published proof retained after authorized local group cleanup.
    RetiredPublished,
    TerminalNotPublished,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectRequestJournal {
    pub request_id: String,
    pub draft_id: String,
    pub actor_did: String,
    pub actor_device_id: String,
    pub first_message_id: String,
    pub conversation_id: String,
    pub input_sha256: [u8; 32],
    pub preparation_request_digest: [u8; 32],
    pub receipt_authority_key: Vec<u8>,
    pub sequencer_did: String,
    pub sequencer_receipt_authority_key: Vec<u8>,
    pub bootstrap: DirectRequestBootstrap,
    pub phase: DirectRequestJournalPhase,
    /// Exact signed wire bytes, immutable once recorded and before transport.
    pub publish_request: Option<Vec<u8>>,
    pub publish_request_sha256: Option<[u8; 32]>,
    pub publication_digest: Option<[u8; 32]>,
    pub terminal_receipt: Option<Vec<u8>>,
    pub terminal_authority_key: Option<Vec<u8>>,
}
impl DirectRequestJournal {
    pub fn from_prepared(
        input: &DirectRequestBootstrapInput,
        bootstrap: DirectRequestBootstrap,
    ) -> Result<Self, MLSError> {
        let (ctx, _) = super::direct_request_bootstrap::context(&input.context_json)?;
        Ok(Self {
            request_id: ctx["requestId"].as_str().unwrap().into(),
            draft_id: input.draft_id.clone(),
            actor_did: ctx["actorDid"].as_str().unwrap().into(),
            actor_device_id: ctx["actorDeviceId"].as_str().unwrap().into(),
            first_message_id: ctx["firstMessageId"].as_str().unwrap().into(),
            conversation_id: ctx["conversationId"].as_str().unwrap().into(),
            input_sha256: Self::input_digest(input)?,
            preparation_request_digest: input.preparation_request_digest,
            receipt_authority_key: input.receipt_authority_key.clone(),
            sequencer_did: input.sequencer_did.clone(),
            sequencer_receipt_authority_key: input.sequencer_receipt_authority_key.clone(),
            bootstrap,
            phase: DirectRequestJournalPhase::PreparedCrypto,
            publish_request: None,
            publish_request_sha256: None,
            publication_digest: None,
            terminal_receipt: None,
            terminal_authority_key: None,
        })
    }
    pub fn input_digest(input: &DirectRequestBootstrapInput) -> Result<[u8; 32], MLSError> {
        Ok(
            Sha256::digest(serde_json::to_vec(input).map_err(|_| MLSError::SerializationError)?)
                .into(),
        )
    }
    pub fn validate(&self) -> Result<(), MLSError> {
        let (ctx, hash) = super::direct_request_bootstrap::context(&self.bootstrap.context_json)?;
        if hash != self.bootstrap.context_hash
            || ctx["requestId"] != self.request_id
            || ctx["actorDid"] != self.actor_did
            || ctx["actorDeviceId"] != self.actor_device_id
            || ctx["firstMessageId"] != self.first_message_id
            || ctx["conversationId"] != self.conversation_id
            || uuid::Uuid::parse_str(&self.draft_id).is_err()
        {
            return Err(MLSError::StorageFailed);
        }
        self.bootstrap
            .opening
            .as_ref()
            .ok_or(MLSError::StorageFailed)?
            .verify(&self.bootstrap.archive_commitment)
            .map_err(|_| MLSError::StorageFailed)?;
        if self
            .publish_request
            .as_ref()
            .map(|b| <[u8; 32]>::from(Sha256::digest(b)))
            != self.publish_request_sha256
        {
            return Err(MLSError::StorageFailed);
        }
        if self.publish_request.is_some() != self.publication_digest.is_some()
            || (self.phase == DirectRequestJournalPhase::PreparedCrypto
                && self.publish_request.is_some())
        {
            return Err(MLSError::StorageFailed);
        }
        let terminal = matches!(
            self.phase,
            DirectRequestJournalPhase::PublishedAwaitingProjection
                | DirectRequestJournalPhase::RequestSent
                | DirectRequestJournalPhase::RetiredPublished
                | DirectRequestJournalPhase::TerminalNotPublished
        );
        if terminal != self.terminal_receipt.is_some()
            || terminal != self.terminal_authority_key.is_some()
            || (matches!(
                self.phase,
                DirectRequestJournalPhase::OutcomeUnknown
                    | DirectRequestJournalPhase::PublishedAwaitingProjection
                    | DirectRequestJournalPhase::RequestSent
                    | DirectRequestJournalPhase::RetiredPublished
            ) && self.publish_request.is_none())
        {
            return Err(MLSError::StorageFailed);
        }
        if let (Some(receipt), Some(key)) = (&self.terminal_receipt, &self.terminal_authority_key) {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let verified =
                super::direct_request_shared_crypto::verify_pinned_terminal_receipt(receipt, key)
                    .map_err(|_| MLSError::StorageFailed)?;
            let proof = &verified.body()["receipt"];
            let published = matches!(
                self.phase,
                DirectRequestJournalPhase::PublishedAwaitingProjection
                    | DirectRequestJournalPhase::RequestSent
                    | DirectRequestJournalPhase::RetiredPublished
            );
            if proof["requestId"] != self.request_id
                || verified.body()["authorityDid"] != self.sequencer_did
                || proof["preparationRequestDigest"].as_str()
                    != Some(STANDARD.encode(self.preparation_request_digest).as_str())
                || published
                    != (proof["$type"] == "blue.catbird.chat.defs#directRequestPublishedReceipt")
                || (published
                    && (proof["coordinates"] != self.bootstrap.coordinates
                        || proof["requestDigest"].as_str()
                            != self
                                .publication_digest
                                .map(|d| STANDARD.encode(d))
                                .as_deref()))
            {
                return Err(MLSError::StorageFailed);
            }
            if published {
                super::direct_request_bootstrap::verify_opening_receipt(
                    &self.bootstrap,
                    &proof["sequencerReceipt"],
                    &self.sequencer_did,
                    &self.sequencer_receipt_authority_key,
                )
                .map_err(|_| MLSError::StorageFailed)?;
            }
        }
        Ok(())
    }
}

impl DirectRequestJournal {
    /// Validates exact publication bytes against this immutable crypto record.
    /// `signer_public_key` must be the actor's authenticated historical device key.
    pub fn verify_publication(
        &self,
        bytes: &[u8],
        signer_public_key: &[u8],
    ) -> Result<[u8; 32], MLSError> {
        use crate::chat_v2::transcript::direct_request::{
            verify_signed_request, DirectRequestKind,
        };
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        fn error(_: impl std::fmt::Debug) -> MLSError {
            MLSError::StorageFailed
        }
        let record = self;
        crate::chat_v2::transcript::decode_strict_json(bytes).map_err(error)?;
        let parsed: serde_json::Value = serde_json::from_slice(bytes).map_err(error)?;
        if parsed.get("signedRequest").is_some() && parsed.as_object().is_none_or(|o| o.len() != 1)
        {
            return Err(MLSError::invalid_input(
                "Unexpected publication wrapper fields",
            ));
        }
        let wrapper = parsed.get("signedRequest").unwrap_or(&parsed);
        let verified = verify_signed_request(
            DirectRequestKind::Publish,
            &serde_json::to_vec(wrapper).map_err(error)?,
            signer_public_key,
        )
        .map_err(error)?;
        let body = verified.body();
        let b = &record.bootstrap;
        let eq_bytes = |v: &serde_json::Value, expected: &[u8]| {
            v.as_str()
                .or_else(|| v["$bytes"].as_str())
                .and_then(|s| STANDARD.decode(s).ok())
                .is_some_and(|bytes| bytes == expected)
        };
        let original_sender_attestation =
            crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope::from_aad_json(
                body.get("originalSenderAttestation")
                    .ok_or(MLSError::StorageFailed)?,
            )?;
        if body["requestId"] != record.request_id
            || body["firstMessageId"] != record.first_message_id
            || body["conversationId"] != record.conversation_id
            || body["next"] != b.coordinates
            || !eq_bytes(&body["contextHash"], &b.context_hash)
            || !eq_bytes(&body["archiveCommitment"], &b.archive_commitment)
            || original_sender_attestation != b.original_sender_attestation
        {
            return Err(MLSError::invalid_input(
                "Publication differs from prepared request",
            ));
        }
        let (ctx, _) = super::direct_request_bootstrap::context(&b.context_json)?;
        for field in [
            "actorDid",
            "actorDeviceId",
            "recipientDid",
            "origin",
            "preparationDigest",
        ] {
            if body[field] != ctx[field] {
                return Err(MLSError::invalid_input(
                    "Publication request context mismatch",
                ));
            }
        }
        if body["keyId"] != ctx["actorKeyId"] {
            return Err(MLSError::invalid_input("Publication signer mismatch"));
        }
        let import_until = chrono::DateTime::parse_from_rfc3339(
            body["importUntil"]
                .as_str()
                .ok_or(MLSError::StorageFailed)?,
        )
        .map_err(error)?;
        if import_until.timestamp() < 0
            || import_until.timestamp() as u64 != b.import_until
            || import_until.timestamp_subsec_nanos() != 0
        {
            return Err(MLSError::invalid_input(
                "Publication import deadline mismatch",
            ));
        }
        if !eq_bytes(
            &body["preparationRequestDigest"],
            &record.preparation_request_digest,
        ) {
            return Err(MLSError::invalid_input(
                "Publication preparation request digest mismatch",
            ));
        }
        let artifacts = &body["artifacts"];
        // The signed manifest must carry the precise crypto bytes, never fresh encryption.
        for (value, expected) in [
            (
                &artifacts["genesisGroupInfo"]["bytes"],
                &b.genesis_group_info,
            ),
            (&artifacts["addCommit"]["bytes"], &b.add_commit),
            (&artifacts["finalGroupInfo"]["bytes"], &b.final_group_info),
            (&artifacts["welcome"]["opaqueWelcome"], &b.welcome),
            (&artifacts["initialCiphertext"], &b.initial_ciphertext),
        ] {
            if !eq_bytes(value, expected) {
                return Err(MLSError::invalid_input(
                    "Publication artifact differs from prepared request",
                ));
            }
        }
        for (value, expected) in [
            (&artifacts["genesisGroupInfo"], &b.genesis_group_info),
            (&artifacts["addCommit"], &b.add_commit),
            (&artifacts["finalGroupInfo"], &b.final_group_info),
            (&artifacts["welcome"], &b.welcome),
        ] {
            if !eq_bytes(&value["sha256"], &Sha256::digest(expected)) {
                return Err(MLSError::invalid_input(
                    "Publication artifact digest mismatch",
                ));
            }
        }
        let metadata = &artifacts["metadataSnapshot"];
        if !eq_bytes(&metadata["nonce"], &b.metadata_nonce)
            || !eq_bytes(&metadata["ciphertext"], &b.metadata_ciphertext)
            || !eq_bytes(
                &metadata["ciphertextSha256"],
                &Sha256::digest(&b.metadata_ciphertext),
            )
            || metadata["ciphertextSize"].as_u64() != Some(b.metadata_ciphertext.len() as u64)
            || metadata["metadataVersion"] != 1
            || metadata["originTransitionId"] != record.request_id
            || metadata["coordinate"]
                != super::direct_request_bootstrap::metadata_coordinate(&b.coordinates)?
        {
            return Err(MLSError::invalid_input(
                "Publication metadata differs from prepared snapshot",
            ));
        }
        let deliveries = artifacts["welcome"]["deliveries"]
            .as_array()
            .ok_or(MLSError::StorageFailed)?;
        let expected_refs: std::collections::BTreeSet<_> =
            b.expected_package_refs.iter().cloned().collect();
        let mut found = std::collections::BTreeSet::new();
        for delivery in deliveries {
            let provenance = &delivery["provenance"];
            let reference = provenance["keyPackageRef"]
                .as_str()
                .and_then(|s| STANDARD.decode(s).ok())
                .ok_or(MLSError::StorageFailed)?;
            if !found.insert(reference)
                || provenance["requestId"] != record.request_id
                || provenance["preparationDigest"] != ctx["preparationDigest"]
                || !eq_bytes(&provenance["contextHash"], &b.context_hash)
                || provenance["importUntil"] != body["importUntil"]
            {
                return Err(MLSError::invalid_input(
                    "Publication Welcome provenance mismatch",
                ));
            }
        }
        if found != expected_refs {
            return Err(MLSError::invalid_input(
                "Publication dropped or added a Welcome device",
            ));
        }
        Ok(*verified.request_digest())
    }
}
