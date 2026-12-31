//! Isolated request bootstrap. No live-group mapping is created during preparation.
pub use crate::chat_v2::transcript::direct_request::DirectRequestOpening;
use crate::error::MLSError;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use openmls::prelude::*;
use openmls::treesync::LeafNodeSource;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{
    random::OpenMlsRand, signatures::Signer as _, storage::StorageProvider, OpenMlsProvider,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};

pub const MIN_IMPORT_HORIZON: u64 = 604800;
pub const IMPORT_CLOCK_MARGIN: u64 = 300;
pub const MAX_LEAVES: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectRequestBootstrapInput {
    pub draft_id: String,
    /// Strict T01 context JSON, retained exactly; its canonical digest binds AAD.
    pub context_json: Vec<u8>,
    pub group_id: Vec<u8>,
    pub generation: u64,
    pub state_version: u64,
    pub key_packages: Vec<Vec<u8>>,
    pub expected_package_refs: Vec<Vec<u8>>,
    /// Minimum deadline from the validated grants in the immutable preparation.
    pub authority_import_until: u64,
    pub preparation_request_digest: [u8; 32],
    /// Independently pinned dedicated server receipt key (compressed P256 SEC1).
    pub receipt_authority_key: Vec<u8>,
    pub sequencer_did: String,
    /// Independently pinned `{sequencer_did}#mls-receipt-1` P256 SEC1 key.
    pub sequencer_receipt_authority_key: Vec<u8>,
    pub text: String,
    pub invitation: Option<super::direct_request_types::GroupInvitationReference>,
    pub metadata: crate::metadata::GroupMetadataV1,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectRequestBootstrap {
    pub context_json: Vec<u8>,
    pub context_hash: [u8; 32],
    pub coordinates: Value,
    pub import_until: u64,
    pub expected_package_refs: Vec<Vec<u8>>,
    pub genesis_group_info: Vec<u8>,
    pub add_commit: Vec<u8>,
    pub final_group_info: Vec<u8>,
    pub welcome: Vec<u8>,
    pub metadata_nonce: Vec<u8>,
    pub metadata_ciphertext: Vec<u8>,
    pub initial_ciphertext: Vec<u8>,
    pub archive_commitment: [u8; 32],
    pub original_sender_attestation:
        crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope,
    /// Sender capture; incoming bootstraps acquire this only after MLS decrypt.
    pub opening: Option<DirectRequestOpening>,
}
fn invalid(reason: &str) -> MLSError {
    MLSError::invalid_input(reason)
}
fn crypto_error(error: impl std::fmt::Debug) -> MLSError {
    MLSError::OpenMLS(format!("direct request bootstrap: {error:?}"))
}

/// The final tree is authoritative: a creator leaf can change source during Add.
pub fn final_tree_import_until(group: &MlsGroup, authority_deadline: u64) -> Result<u64, MLSError> {
    if group.members().count() < 2 || group.members().count() > MAX_LEAVES {
        return Err(invalid("Invalid request tree size"));
    }
    Ok(group
        .export_ratchet_tree()
        .leaves()
        .filter_map(|leaf| match leaf.leaf_node_source() {
            LeafNodeSource::KeyPackage(lifetime) => Some(lifetime.not_after()),
            _ => None,
        })
        .fold(authority_deadline, u64::min))
}
pub fn require_import_horizon(import_until: u64, now: u64) -> Result<(), MLSError> {
    if now
        .checked_add(MIN_IMPORT_HORIZON + IMPORT_CLOCK_MARGIN)
        .is_none_or(|deadline| deadline > import_until)
    {
        return Err(invalid(
            "Request final tree does not satisfy import horizon",
        ));
    }
    Ok(())
}
/// Strict exact-set validation; never slice or rewrite an MLS Welcome.
pub fn validate_full_welcome(welcome: &Welcome, expected: &[Vec<u8>]) -> Result<(), MLSError> {
    use std::collections::BTreeSet;
    let expected_set: BTreeSet<_> = expected.iter().cloned().collect();
    let actual: BTreeSet<_> = welcome
        .secrets()
        .iter()
        .map(|s| s.new_member().as_slice().to_vec())
        .collect();
    if expected.is_empty()
        || expected.len() >= MAX_LEAVES
        || expected_set.len() != expected.len()
        || welcome.secrets().len() != expected.len()
        || actual.len() != welcome.secrets().len()
        || expected_set != actual
    {
        return Err(invalid(
            "Request Welcome does not cover the exact selected packages",
        ));
    }
    Ok(())
}
pub fn context(input: &[u8]) -> Result<(Value, [u8; 32]), MLSError> {
    let hash = crate::chat_v2::transcript::direct_request::direct_request_context_hash(input)
        .map_err(crypto_error)?;
    let value = serde_json::from_slice(input).map_err(crypto_error)?;
    Ok((value, hash))
}
/// Production AAD emitter: accepts only a canonical validated request binding,
/// derives the application AAD from the actual group, and clears it on failure.
pub fn encrypt_bound_introduction<P: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &P,
    signer: &SignatureKeyPair,
    context_hash: &[u8; 32],
    coordinates: &Value,
    message_id: &str,
    plaintext: &[u8],
    archive_commitment: &[u8; 32],
) -> Result<Vec<u8>, MLSError> {
    let expected = group_coordinates(
        group,
        provider,
        coordinates["conversationId"]
            .as_str()
            .ok_or_else(|| invalid("Missing conversation"))?,
        coordinates["generation"]
            .as_u64()
            .ok_or_else(|| invalid("Missing generation"))?,
        coordinates["stateVersion"]
            .as_u64()
            .ok_or_else(|| invalid("Missing state version"))?,
    )?;
    if expected != *coordinates
        || plaintext.is_empty()
        || plaintext.len()
            > crate::chat_v2::transcript::direct_request::MAX_INITIAL_APPLICATION_CIPHERTEXT_BYTES
    {
        return Err(invalid("Invalid request application binding"));
    }
    crate::chat_v2::transcript::direct_request::decode_direct_request_opening(plaintext)
        .and_then(|opening| opening.verify(archive_commitment))
        .map_err(crypto_error)?;
    let aad = crate::chat_v2::transcript::direct_request::direct_request_application_aad(
        context_hash,
        &serde_json::to_vec(coordinates).map_err(crypto_error)?,
        message_id,
        archive_commitment,
    )
    .map_err(crypto_error)?;
    group.set_aad(aad);
    let result = group
        .create_message(provider, signer, plaintext)
        .map_err(crypto_error)
        .and_then(|m| m.tls_serialize_detached().map_err(crypto_error));
    group.set_aad(Vec::new());
    result.and_then(|bytes| {
        if bytes.len()
            > crate::chat_v2::transcript::direct_request::MAX_INITIAL_APPLICATION_CIPHERTEXT_BYTES
        {
            Err(invalid("Initial ciphertext exceeds request resource bound"))
        } else {
            Ok(bytes)
        }
    })
}
pub fn group_coordinates<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    conversation_id: &str,
    generation: u64,
    state_version: u64,
) -> Result<Value, MLSError> {
    let context: GroupContext = provider
        .storage()
        .group_context(group.group_id())
        .map_err(crypto_error)?
        .ok_or(MLSError::StorageFailed)?;
    let context = context.tls_serialize_detached().map_err(crypto_error)?;
    let tag = group
        .confirmation_tag()
        .tls_serialize_detached()
        .map_err(crypto_error)?;
    let tag = if tag.len() == 33 && tag[0] == 32 {
        &tag[1..]
    } else {
        &tag
    };
    Ok(
        serde_json::json!({"conversationId":conversation_id,"groupId":STANDARD.encode(group.group_id().as_slice()),"generation":generation,"stateVersion":state_version,"epoch":group.epoch().as_u64(),"lifecycle":"active","groupContextHash":STANDARD.encode(Sha256::digest(context)),"confirmationTag":STANDARD.encode(tag)}),
    )
}

pub fn prepare_with_provider<P: OpenMlsProvider>(
    provider: &P,
    signer: &SignatureKeyPair,
    input: &DirectRequestBootstrapInput,
    now: u64,
) -> Result<(MlsGroup, DirectRequestBootstrap), MLSError> {
    prepare_with_provider_and_partridge_ext(provider, signer, input, now, None)
}

/// Like [`prepare_with_provider`], optionally attaching the creator's `0xFF02`
/// `partridge_epoch_floor` LeafNode extension (`Workstream D §1a`).
pub fn prepare_with_provider_and_partridge_ext<P: OpenMlsProvider>(
    provider: &P,
    signer: &SignatureKeyPair,
    input: &DirectRequestBootstrapInput,
    now: u64,
    partridge_ext: Option<&crate::client::PartridgeEpochFloorExt>,
) -> Result<(MlsGroup, DirectRequestBootstrap), MLSError> {
    let (ctx, context_hash) = context(&input.context_json)?;
    if uuid::Uuid::parse_str(&input.draft_id).is_err()
        || input.group_id.len() != 32
        || input.key_packages.is_empty()
        || input.key_packages.len() >= MAX_LEAVES
        || input.key_packages.len() != input.expected_package_refs.len()
    {
        return Err(invalid("Invalid request bootstrap input"));
    }
    if ctx["actorDid"] == ctx["recipientDid"]
        || ctx["actorKeyId"].as_str()
            != Some(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(Sha256::digest(signer.public()))
                    .as_str(),
            )
    {
        return Err(invalid("Request actor signer mismatch"));
    }
    let identity = format!(
        "{}#{}",
        ctx["actorDid"].as_str().unwrap(),
        ctx["actorDeviceId"].as_str().unwrap()
    );
    let mut packages = Vec::new();
    for (bytes, expected) in input.key_packages.iter().zip(&input.expected_package_refs) {
        let MlsMessageBodyIn::KeyPackage(kp) = MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(crypto_error)?
            .extract()
        else {
            return Err(invalid("Expected MLS KeyPackage"));
        };
        let kp = crate::sim_hooks::validate_key_package_at(
            kp,
            provider.crypto(),
            ProtocolVersion::Mls10,
            now,
        )
        .map_err(crypto_error)?;
        if kp.last_resort()
            || kp.ciphersuite() != crate::CLEAN_CHAT_CIPHERSUITE
            || kp
                .hash_ref(provider.crypto())
                .map_err(crypto_error)?
                .as_slice()
                != expected
        {
            return Err(invalid("Selected request package mismatch"));
        }
        let credential = std::str::from_utf8(kp.leaf_node().credential().serialized_content())
            .map_err(crypto_error)?;
        let (did, device) = credential
            .split_once('#')
            .ok_or_else(|| invalid("Unscoped request package"))?;
        if (did != ctx["actorDid"].as_str().unwrap()
            && did != ctx["recipientDid"].as_str().unwrap())
            || uuid::Uuid::parse_str(device).is_err()
            || credential == identity
        {
            return Err(invalid("Request package outside prepared account pair"));
        }
        packages.push(kp);
    }
    if !packages.iter().any(|kp| {
        std::str::from_utf8(kp.leaf_node().credential().serialized_content()).is_ok_and(
            |identity| identity.starts_with(&format!("{}#", ctx["recipientDid"].as_str().unwrap())),
        )
    }) {
        return Err(invalid("Request has no recipient device"));
    }
    let config = crate::client::apply_partridge_leaf_ext_to_group_config_builder(
        MlsGroupCreateConfig::builder()
            .ciphersuite(crate::CLEAN_CHAT_CIPHERSUITE)
            .lifetime(Lifetime::init(now.saturating_sub(60), now + 29 * 86400))
            .use_ratchet_tree_extension(true)
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(crate::messaging::receive::LIVE_MLS_PADDING_SIZE)
            .max_past_epochs(5)
            .sender_ratchet_configuration(
                crate::types::GroupConfig::default().sender_ratchet_configuration(),
            ),
        partridge_ext,
    )?
    .build();
    let mut group = MlsGroup::new_with_group_id(
        provider,
        signer,
        &config,
        GroupId::from_slice(&input.group_id),
        CredentialWithKey {
            credential: BasicCredential::new(identity.into_bytes()).into(),
            signature_key: signer.to_public_vec().into(),
        },
    )
    .map_err(crypto_error)?;
    let genesis_group_info = group
        .export_group_info(provider.crypto(), signer, true)
        .map_err(crypto_error)?
        .tls_serialize_detached()
        .map_err(crypto_error)?;
    group.set_aad(
        crate::chat_v2::transcript::direct_request::direct_request_commit_aad(&context_hash)
            .map_err(crypto_error)?,
    );
    let bundle = group
        .commit_builder()
        .propose_adds(packages.iter().cloned())
        .force_self_update(true)
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now))
        .load_psks(provider.storage())
        .map_err(crypto_error)?
        .build(provider.rand(), provider.crypto(), signer, |_| true)
        .map_err(crypto_error)?
        .stage_commit(provider)
        .map_err(crypto_error)?;
    let welcome = bundle
        .to_welcome_msg()
        .ok_or_else(|| crypto_error("No secrets to generate commit message."))?;
    let (commit, _, _) = bundle.into_contents();
    group.set_aad(Vec::new());
    let welcome = welcome.tls_serialize_detached().map_err(crypto_error)?;
    let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(&welcome)
        .map_err(crypto_error)?
        .extract()
    else {
        return Err(invalid("Expected Welcome"));
    };
    validate_full_welcome(&w, &input.expected_package_refs)?;
    group.merge_pending_commit(provider).map_err(crypto_error)?;
    group.set_aad(Vec::new());
    let import_until = final_tree_import_until(&group, input.authority_import_until)?;
    require_import_horizon(import_until, now)?;
    let coordinates = group_coordinates(
        &group,
        provider,
        ctx["conversationId"].as_str().unwrap(),
        input.generation,
        input.state_version,
    )?;
    let final_group_info = group
        .export_group_info(provider.crypto(), signer, true)
        .map_err(crypto_error)?
        .tls_serialize_detached()
        .map_err(crypto_error)?;
    let frame_nonce = provider.rand().random_array().map_err(crypto_error)?;
    let (plaintext, opening) = introduction_plaintext(input, &frame_nonce)?;
    let actor_did = ctx["actorDid"]
        .as_str()
        .ok_or_else(|| invalid("Missing actor"))?;
    let actor_device_id = ctx["actorDeviceId"]
        .as_str()
        .ok_or_else(|| invalid("Missing actor device"))?;
    let sender_pk: [u8; 32] = signer
        .public()
        .try_into()
        .map_err(|_| invalid("Signer public key is not 32 bytes"))?;
    let attestation_transcript =
        labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            actor_did,
            actor_device_id,
            &sender_pk,
            ctx["conversationId"]
                .as_str()
                .ok_or_else(|| invalid("Missing conversation"))?,
            ctx["firstMessageId"]
                .as_str()
                .ok_or_else(|| invalid("Missing first message"))?,
            &opening.archive_commitment,
        );
    let original_sender_attestation =
        crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope {
            sender_did: actor_did.to_owned(),
            sender_device_id: actor_device_id.to_owned(),
            sender_transport_public_key: signer.public().to_vec(),
            signature: signer.sign(&attestation_transcript).map_err(crypto_error)?,
        };
    original_sender_attestation.verify(
        ctx["conversationId"].as_str().unwrap_or_default(),
        ctx["firstMessageId"].as_str().unwrap_or_default(),
        &opening.archive_commitment,
    )?;
    let initial_ciphertext = encrypt_bound_introduction(
        &mut group,
        provider,
        signer,
        &context_hash,
        &coordinates,
        ctx["firstMessageId"].as_str().unwrap(),
        &plaintext,
        &opening.archive_commitment,
    )?;
    let metadata_nonce: [u8; 12] = provider.rand().random_array().map_err(crypto_error)?;
    let metadata_ciphertext = encrypt_request_metadata(
        &group,
        provider,
        signer,
        &ctx,
        &coordinates,
        &input.metadata,
        &metadata_nonce,
    )?;
    let bundle = DirectRequestBootstrap {
        context_json: input.context_json.clone(),
        context_hash,
        coordinates,
        import_until,
        expected_package_refs: input.expected_package_refs.clone(),
        genesis_group_info,
        add_commit: commit.tls_serialize_detached().map_err(crypto_error)?,
        final_group_info,
        welcome,
        metadata_nonce: metadata_nonce.to_vec(),
        metadata_ciphertext,
        initial_ciphertext,
        archive_commitment: opening.archive_commitment,
        original_sender_attestation,
        opening: Some(opening),
    };
    if bundle.decoded_size() > 8388608
        || bundle.initial_ciphertext.len()
            > crate::chat_v2::transcript::direct_request::MAX_INITIAL_APPLICATION_CIPHERTEXT_BYTES
    {
        return Err(invalid("Request artifact size exceeds contract"));
    }
    Ok((group, bundle))
}
impl DirectRequestBootstrap {
    pub fn decoded_size(&self) -> usize {
        self.genesis_group_info.len()
            + self.add_commit.len()
            + self.final_group_info.len()
            + self.welcome.len()
            + self.metadata_ciphertext.len()
            + self.metadata_nonce.len()
            + self.initial_ciphertext.len()
    }
}

/// Verify authoritative I13 evidence against the signed opening's exact identity.
/// Sequence comes from the authenticated receipt (legacy reopening need not be 1).
pub fn verify_opening_receipt(
    bootstrap: &DirectRequestBootstrap,
    receipt: &Value,
    sequencer_did: &str,
    sequencer_receipt_authority_key: &[u8],
) -> Result<(u64, u64, String), MLSError> {
    let (ctx, hash) = context(&bootstrap.context_json)?;
    if hash != bootstrap.context_hash {
        return Err(invalid("Opening receipt context mismatch"));
    }
    if let Some(opening) = &bootstrap.opening {
        opening
            .verify(&bootstrap.archive_commitment)
            .map_err(crypto_error)?;
    }
    verify_opening_receipt_binding(
        &ctx,
        &bootstrap.coordinates,
        &bootstrap.archive_commitment,
        Some(&bootstrap.original_sender_attestation),
        receipt,
        sequencer_did,
        sequencer_receipt_authority_key,
    )
}

pub(crate) fn verify_opening_receipt_binding(
    ctx: &Value,
    coordinates: &Value,
    archive_commitment: &[u8; 32],
    original_sender_attestation: Option<
        &crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope,
    >,
    receipt: &Value,
    sequencer_did: &str,
    sequencer_receipt_authority_key: &[u8],
) -> Result<(u64, u64, String), MLSError> {
    let generation = coordinates["generation"]
        .as_u64()
        .ok_or_else(|| invalid("Missing generation"))?;
    if receipt["generation"].as_u64() != Some(generation)
        || receipt["senderDid"] != ctx["actorDid"]
        || receipt["senderDeviceId"] != ctx["actorDeviceId"]
    {
        return Err(invalid("Opening receipt sender or generation mismatch"));
    }
    let group_id = STANDARD
        .decode(
            coordinates["groupId"]
                .as_str()
                .ok_or_else(|| invalid("Missing group"))?,
        )
        .map_err(crypto_error)?;
    let verified = crate::client::chat_wire::parse_and_verify_i13_sequencer_receipt(
        receipt,
        sequencer_receipt_authority_key,
        sequencer_did,
        ctx["conversationId"]
            .as_str()
            .ok_or_else(|| invalid("Missing conversation"))?,
        &group_id,
        coordinates["epoch"]
            .as_u64()
            .ok_or_else(|| invalid("Missing epoch"))?,
        ctx["firstMessageId"]
            .as_str()
            .ok_or_else(|| invalid("Missing first message"))?,
        ctx["firstMessageId"]
            .as_str()
            .ok_or_else(|| invalid("Missing first message"))?,
        archive_commitment,
        original_sender_attestation,
    )?;
    if ctx["origin"]["$type"] == "blue.catbird.chat.defs#freshDirectOrigin" && verified.0 != 1 {
        return Err(invalid("Fresh opening receipt sequence mismatch"));
    }
    Ok(verified)
}

/// Client-store request consent for an opening pruned before this device imported it. It is
/// terminal: never re-fetched or accepted; the conversation's history is reachable only via Spaces.
pub const C33_OPENING_UNAVAILABLE: &str = "openingUnavailable";

/// True for a `directRequestEntry` row presented in its pruned shape.
pub fn is_pruned_opening_entry(entry: &Value) -> bool {
    entry.get("signedRequest").is_none()
}

/// A pruned `directRequestEntry` keeps only immutable evidence: its ES256
/// publication outcome and I13 sequencer receipt. Both must verify under the
/// coordinator and bind this exact row. The result authorizes no Welcome
/// import, preview, acceptance or other effect that needs the signed body.
/// Returns the verified `directRequestPublishedReceipt`.
pub fn verify_pruned_opening_entry(
    raw_entry: &Value,
    expected_conversation_id: &str,
    authority_did: &str,
    authority_document: &[u8],
) -> Result<Value, MLSError> {
    use crate::chat_v2::transcript::direct_request as dr;
    if !is_pruned_opening_entry(raw_entry) || raw_entry["payloadPruned"] != true {
        return Err(invalid("payloadPruned must accompany an omitted opening"));
    }
    let entry = dr::normalize_read_presentation(
        &serde_json::to_vec(raw_entry).map_err(crypto_error)?,
        "directRequestEntry",
        raw_entry.get("$type").is_some(),
    )
    .map_err(crypto_error)?;
    let mut outcome = entry["publicationReceipt"].clone();
    outcome
        .as_object_mut()
        .ok_or_else(|| invalid("Pruned opening receipt"))?
        .remove("$type");
    let key = dr::resolve_direct_request_receipt_key_for_authority(
        authority_did,
        authority_document,
        outcome["body"]["keyId"]
            .as_str()
            .ok_or_else(|| invalid("Pruned opening receipt key"))?,
    )
    .map_err(crypto_error)?;
    let verified = dr::verify_signed_request_for_authority(
        authority_did,
        dr::DirectRequestKind::Outcome,
        &serde_json::to_vec(&outcome).map_err(crypto_error)?,
        &key,
    )
    .map_err(crypto_error)?;
    let receipt = &verified.body()["receipt"];
    let sequencer = &entry["sequencerReceipt"];
    if receipt["$type"] != "blue.catbird.chat.defs#directRequestPublishedReceipt"
        || receipt["requestKind"] != "publish"
        || receipt["conversationId"] != expected_conversation_id
        || entry["conversationId"] != expected_conversation_id
        || receipt["coordinates"]["conversationId"] != expected_conversation_id
        || receipt["firstMessageId"] != entry["entryId"]
        || receipt["recordedAt"] != entry["receivedAt"]
        || receipt["sequencerReceipt"] != *sequencer
        || sequencer["seq"] != entry["seq"]
    {
        return Err(invalid("Pruned opening entry and receipts mismatch"));
    }
    let commitment: [u8; 32] = STANDARD
        .decode(
            sequencer["archiveCommitment"]
                .as_str()
                .ok_or_else(|| invalid("Pruned opening commitment"))?,
        )
        .map_err(crypto_error)?
        .try_into()
        .map_err(|_| invalid("Pruned opening commitment"))?;
    let sequencer_key = crate::client::chat_wire::decode_p256_sec1_from_did_doc(
        authority_document,
        authority_did,
        crate::client::chat_wire::sequencer_receipt_kid(authority_did, sequencer)?,
    )?;
    verify_opening_receipt_binding(
        &serde_json::json!({
            "actorDid": receipt["actorDid"],
            "actorDeviceId": receipt["actorDeviceId"],
            "conversationId": receipt["conversationId"],
            "firstMessageId": receipt["firstMessageId"],
        }),
        &receipt["coordinates"],
        &commitment,
        None,
        sequencer,
        authority_did,
        &sequencer_key,
    )?;
    Ok(receipt.clone())
}

/// Request-only multi-secret importer. Caller must wrap this operation and its
/// accepted provenance record in one durable transaction; recovery is unchanged.
pub fn import_with_provider<P: OpenMlsProvider>(
    provider: &P,
    bootstrap: &DirectRequestBootstrap,
    local_identity: &[u8],
    local_package_ref: &[u8],
    now: u64,
) -> Result<MlsGroup, MLSError> {
    let (_, hash) = context(&bootstrap.context_json)?;
    if hash != bootstrap.context_hash {
        return Err(invalid("Request Welcome binding mismatched"));
    }
    if now >= bootstrap.import_until {
        return Err(MLSError::RequestImportExpired);
    }
    let MlsMessageBodyIn::Welcome(welcome) =
        MlsMessageIn::tls_deserialize_exact(&bootstrap.welcome)
            .map_err(crypto_error)?
            .extract()
    else {
        return Err(invalid("Expected request Welcome"));
    };
    validate_full_welcome(&welcome, &bootstrap.expected_package_refs)?;
    let mut local_matches = Vec::new();
    for secret in welcome.secrets() {
        let bundle: Option<KeyPackageBundle> = provider
            .storage()
            .key_package(&secret.new_member())
            .map_err(crypto_error)?;
        if let Some(bundle) = bundle {
            local_matches.push((secret.new_member().as_slice().to_vec(), bundle));
        }
    }
    if local_matches.len() != 1
        || local_matches[0].1.key_package().last_resort()
        || local_matches[0].0 != local_package_ref
        || local_matches[0]
            .1
            .key_package()
            .leaf_node()
            .credential()
            .serialized_content()
            != local_identity
        || bootstrap.import_until > local_matches[0].1.key_package().life_time().not_after()
    {
        return Err(invalid(
            "Request Welcome must match exactly one local authorized package",
        ));
    }
    let config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(crate::messaging::receive::LIVE_MLS_PADDING_SIZE)
        .max_past_epochs(5)
        .sender_ratchet_configuration(
            crate::types::GroupConfig::default().sender_ratchet_configuration(),
        )
        .build();
    let group = crate::sim_hooks::build_staged_welcome_at(provider, &config, welcome, None, now)
        .map_err(crypto_error)?
        .into_group(provider)
        .map_err(crypto_error)?;
    let expected = group_coordinates(
        &group,
        provider,
        bootstrap.coordinates["conversationId"]
            .as_str()
            .ok_or_else(|| invalid("Missing conversation"))?,
        bootstrap.coordinates["generation"]
            .as_u64()
            .ok_or_else(|| invalid("Missing generation"))?,
        bootstrap.coordinates["stateVersion"]
            .as_u64()
            .ok_or_else(|| invalid("Missing version"))?,
    )?;
    if expected != bootstrap.coordinates
        || group
            .own_leaf_node()
            .is_none_or(|leaf| leaf.credential().serialized_content() != local_identity)
        || final_tree_import_until(&group, bootstrap.import_until)? != bootstrap.import_until
    {
        return Err(invalid("Request Welcome final tree or coordinate mismatch"));
    }
    Ok(group)
}

fn metadata_cbor(schema: &str, value: &Value) -> Result<Vec<u8>, MLSError> {
    use crate::chat_v2::transcript::{decode_strict_json, project_ref};
    let strict = decode_strict_json(&serde_json::to_vec(value).map_err(crypto_error)?)
        .map_err(crypto_error)?;
    serde_ipld_dagcbor::to_vec(&project_ref(schema, &strict, false).map_err(crypto_error)?)
        .map_err(crypto_error)
}
pub fn metadata_coordinate(coordinates: &Value) -> Result<Value, MLSError> {
    let mut coordinate = coordinates.clone();
    let map = coordinate
        .as_object_mut()
        .ok_or_else(|| invalid("Invalid metadata coordinate"))?;
    map.remove("stateVersion");
    map.remove("lifecycle");
    let uuid = uuid::Uuid::parse_str(
        coordinates["conversationId"]
            .as_str()
            .ok_or_else(|| invalid("Missing conversation"))?,
    )
    .map_err(crypto_error)?;
    map.insert(
        "conversationId".into(),
        Value::String(STANDARD.encode(uuid.as_bytes())),
    );
    Ok(coordinate)
}
/// A canonical metadata coordinate in the bootstrap's JSON shape, from typed
/// parts. Later transitions build their successor coordinate with this so the
/// exporter context and AAD are byte-identical to what readers derive.
pub fn canonical_metadata_coordinates(
    conversation_id: &str,
    group_id: &[u8],
    generation: u64,
    epoch: u64,
    group_context_hash: &[u8],
    confirmation_tag: &[u8],
) -> Value {
    serde_json::json!({"conversationId":conversation_id,"groupId":STANDARD.encode(group_id),"generation":generation,"epoch":epoch,"groupContextHash":STANDARD.encode(group_context_hash),"confirmationTag":STANDARD.encode(confirmation_tag)})
}
fn request_metadata_exporter_context(coordinates: &Value) -> Result<Vec<u8>, MLSError> {
    let coordinate = metadata_coordinate(coordinates)?;
    let exporter = serde_json::json!({"protocol":"blue.catbird.chat.metadata","version":1,"conversationId":coordinate["conversationId"],"generation":coordinate["generation"],"epoch":coordinate["epoch"],"groupContextHash":coordinate["groupContextHash"],"metadataVersion":1});
    metadata_cbor("metadataExporterContext", &exporter)
}
const REQUEST_METADATA_EXPORTER_LABEL: &str = "blue.catbird.chat.metadata.v1";
pub fn request_metadata_key<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    coordinates: &Value,
) -> Result<[u8; 32], MLSError> {
    group
        .export_secret(
            provider.crypto(),
            REQUEST_METADATA_EXPORTER_LABEL,
            &request_metadata_exporter_context(coordinates)?,
            32,
        )
        .map_err(crypto_error)?
        .as_slice()
        .try_into()
        .map_err(|_| invalid("Invalid metadata key"))
}
/// The canonical metadata key of the successor epoch a pending commit creates.
pub fn request_metadata_key_from_staged(
    staged: &StagedCommit,
    crypto: &impl openmls_traits::crypto::OpenMlsCrypto,
    coordinates: &Value,
) -> Result<[u8; 32], MLSError> {
    staged
        .export_secret(
            crypto,
            REQUEST_METADATA_EXPORTER_LABEL,
            &request_metadata_exporter_context(coordinates)?,
            32,
        )
        .map_err(crypto_error)?
        .as_slice()
        .try_into()
        .map_err(|_| invalid("Invalid metadata key"))
}
pub fn request_metadata_aad(
    coordinates: &Value,
    request_id: &str,
    ciphertext_size: usize,
) -> Result<Vec<u8>, MLSError> {
    let origin = uuid::Uuid::parse_str(request_id).map_err(crypto_error)?;
    let value = serde_json::json!({"protocol":"blue.catbird.chat.metadata","version":1,"coordinate":metadata_coordinate(coordinates)?,"metadataVersion":1,"originTransitionId":STANDARD.encode(origin.as_bytes()),"ciphertextSize":ciphertext_size});
    let mut aad = b"CATBIRD-CHAT-METADATA\0".to_vec();
    aad.extend(metadata_cbor("metadataAad", &value)?);
    Ok(aad)
}
/// Seal a signed canonical metadata plaintext at `coordinates`.
pub fn seal_request_metadata(
    key: &[u8; 32],
    coordinates: &Value,
    origin_transition_id: &str,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, MLSError> {
    use aes_gcm::{
        aead::{Aead, Payload},
        Aes256Gcm, KeyInit,
    };
    let aad = request_metadata_aad(coordinates, origin_transition_id, plaintext.len() + 16)?;
    Aes256Gcm::new_from_slice(key)
        .map_err(crypto_error)?
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(crypto_error)
}
/// Open a canonical metadata ciphertext sealed at `coordinates`, returning the
/// exact signed plaintext so re-seals can carry it unchanged.
pub fn open_request_metadata(
    key: &[u8; 32],
    coordinates: &Value,
    origin_transition_id: &str,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, MLSError> {
    use aes_gcm::{
        aead::{Aead, Payload},
        Aes256Gcm, KeyInit,
    };
    let aad = request_metadata_aad(coordinates, origin_transition_id, ciphertext.len())?;
    Aes256Gcm::new_from_slice(key)
        .map_err(crypto_error)?
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(crypto_error)
}
/// Display fields of a signed canonical metadata plaintext.
pub fn decode_request_metadata(
    plaintext: &[u8],
) -> Result<crate::metadata::GroupMetadataV1, MLSError> {
    #[derive(Deserialize)]
    struct Content {
        title: String,
        #[serde(default)]
        description: Option<String>,
    }
    #[derive(Deserialize)]
    struct Signed {
        content: Content,
    }
    let signed: Signed = serde_ipld_dagcbor::from_slice(plaintext).map_err(crypto_error)?;
    Ok(crate::metadata::GroupMetadataV1 {
        version: 1,
        title: signed.content.title,
        description: signed.content.description.unwrap_or_default(),
        avatar_blob_locator: None,
        avatar_content_type: None,
        workspace_binding: None,
        extra: Default::default(),
        space_avatar: None,
    })
}
pub fn encrypt_request_metadata<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    signer: &SignatureKeyPair,
    ctx: &Value,
    coordinates: &Value,
    metadata: &crate::metadata::GroupMetadataV1,
    nonce: &[u8; 12],
) -> Result<Vec<u8>, MLSError> {
    use openmls_traits::signatures::Signer;
    if metadata.avatar_blob_locator.is_some()
        || metadata.avatar_content_type.is_some()
        || metadata.space_avatar.is_some()
        || metadata.workspace_binding.is_some()
    {
        return Err(invalid("Request bootstrap has no avatar binding"));
    }
    let request_id = ctx["requestId"]
        .as_str()
        .ok_or_else(|| invalid("Missing request"))?;
    let origin = uuid::Uuid::parse_str(request_id).map_err(crypto_error)?;
    let device =
        uuid::Uuid::parse_str(ctx["actorDeviceId"].as_str().unwrap()).map_err(crypto_error)?;
    let mut content = serde_json::json!({"protocol":"blue.catbird.chat.metadata","version":1,"originTransitionId":STANDARD.encode(origin.as_bytes()),"metadataVersion":1,"authorDid":ctx["actorDid"],"authorDeviceId":STANDARD.encode(device.as_bytes()),"authorKeyId":ctx["actorKeyId"],"title":metadata.title});
    if !metadata.description.is_empty() {
        content["description"] = Value::String(metadata.description.clone());
    }
    let mut signing = b"CATBIRD-CHAT-METADATA-CONTENT\0".to_vec();
    signing.extend(metadata_cbor("metadataContentProjection", &content)?);
    let signed = serde_json::json!({"content":content,"contentSignature":STANDARD.encode(signer.sign(&signing).map_err(crypto_error)?)});
    let plaintext = metadata_cbor("metadataPlaintext", &signed)?;
    let key = request_metadata_key(group, provider, coordinates)?;
    seal_request_metadata(&key, coordinates, request_id, nonce, &plaintext)
}

pub fn introduction_plaintext(
    input: &DirectRequestBootstrapInput,
    frame_nonce: &[u8; 32],
) -> Result<(Vec<u8>, DirectRequestOpening), MLSError> {
    if input.text.is_empty() || input.text.len() > 16384 {
        return Err(invalid("Introduction text exceeds limit"));
    }
    let (ctx, _) = context(&input.context_json)?;
    if input
        .invitation
        .as_ref()
        .is_some_and(|i| ctx["recipientDid"] != i.recipient_did)
    {
        return Err(invalid("Invitation recipient mismatch"));
    }
    let mut value = serde_json::json!({"text":input.text});
    if let Some(invitation) = &input.invitation {
        value["invitation"] = serde_json::to_value(invitation).map_err(crypto_error)?;
    }
    let bytes = serde_json::to_vec(&value).map_err(crypto_error)?;
    crate::chat_v2::transcript::direct_request::encode_direct_request_introduction(
        &bytes,
        frame_nonce,
    )
    .map_err(crypto_error)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectRequestWelcomeInput {
    pub bootstrap: DirectRequestBootstrap,
    pub local_identity: Vec<u8>,
    pub local_package_ref: Vec<u8>,
    pub publication_request: Vec<u8>,
    pub actor_signature_public_key: Vec<u8>,
    pub published_receipt: Vec<u8>,
    /// Independently resolved coordinator DID for the pinned receipt key.
    pub receipt_authority_did: String,
    /// Resolved independently through the trusted service DID by the caller.
    pub receipt_authority_key: Vec<u8>,
    pub sequencer_receipt_authority_key: Vec<u8>,
    pub preparation_request_digest: [u8; 32],
}

#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
pub(crate) fn adopt_request_welcome(
    inner: &mut crate::mls_context::MLSContext,
    input: &DirectRequestWelcomeInput,
) -> Result<crate::types::WelcomeResult, MLSError> {
    use super::direct_request_journal::native::{error, Provider};
    use crate::storage::{driver_native::RusqliteKvBackend, openmls_kv::OpenMlsKvStorage};
    use rusqlite::OptionalExtension;
    let (ctx, _) = context(&input.bootstrap.context_json)?;
    let request_id = ctx["requestId"].as_str().unwrap();
    let local = std::str::from_utf8(&input.local_identity).map_err(crypto_error)?;
    let signer = inner
        .get_signer_for_identity(local)
        .ok_or(MLSError::StorageFailed)?;
    super::direct_request_shared_crypto::validate_request_welcome_receipt(input)?;
    let group_id = STANDARD
        .decode(
            input.bootstrap.coordinates["groupId"]
                .as_str()
                .ok_or(MLSError::StorageFailed)?,
        )
        .map_err(crypto_error)?;
    let key = format!(
        "direct_request_import_v2:{request_id}:{}",
        hex::encode(&input.local_package_ref)
    );
    let input_bytes = serde_json::to_vec(input).map_err(error)?;
    let input_digest = hex::encode(Sha256::digest(&input_bytes));
    let has_group_in_mem = inner.groups.contains_key(&group_id);
    let crypto = inner.provider.crypto();
    let imported = inner.manifest_storage.with_connection(|conn| {
        let tx = conn.unchecked_transaction().map_err(error)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT value_json FROM account_meta WHERE key=?1",
                [&key],
                |r| r.get(0),
            )
            .optional()
            .map_err(error)?;
        if let Some(old) = old {
            if old != input_digest || !has_group_in_mem {
                return Err(MLSError::StorageFailed);
            }
            return Ok(None);
        }
        let provider = Provider {
            storage: OpenMlsKvStorage::new(RusqliteKvBackend(&tx)),
            crypto,
        };
        if MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
            .map_err(error)?
            .is_some()
        {
            return Err(invalid("Request Welcome cannot replace an existing group"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(error)?
            .as_secs();
        let group = import_with_provider(
            &provider,
            &input.bootstrap,
            &input.local_identity,
            &input.local_package_ref,
            now,
        )?;
        if group
            .own_leaf_node()
            .is_none_or(|leaf| leaf.signature_key().as_slice() != signer.public())
        {
            return Err(invalid("Request Welcome local signer mismatch"));
        }
        let raw: Option<String> = tx
            .query_row(
                "SELECT value_json FROM account_meta WHERE key='group_ids'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(error)?;
        let mut ids: Vec<String> = raw
            .map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(error)?
            .unwrap_or_default();
        let hex_id = hex::encode(&group_id);
        if !ids.contains(&hex_id) {
            ids.push(hex_id);
        }
        tx.execute(
            "INSERT OR REPLACE INTO account_meta(key, value_json) VALUES('group_ids', ?1)",
            [serde_json::to_string(&ids).map_err(error)?],
        )
        .map_err(error)?;
        tx.execute(
            "INSERT INTO account_meta(key, value_json) VALUES(?1, ?2)",
            [key, input_digest],
        )
        .map_err(error)?;
        tx.execute(
            "INSERT INTO account_meta(key, value_json) VALUES(?1, ?2)",
            rusqlite::params![
                format!(
                    "direct_request_import_proof_v2:{request_id}:{}",
                    hex::encode(&input.local_package_ref)
                ),
                input_bytes
            ],
        )
        .map_err(error)?;
        tx.execute(
            "DELETE FROM pending_ops WHERE op_kind = 'kp_bundle' AND op_key = ?1",
            [hex::encode(&input.local_package_ref)],
        )
        .map_err(error)?;
        tx.commit().map_err(error)?;
        Ok(Some(group))
    })?;
    let Some(group) = imported else {
        return Ok(crate::types::WelcomeResult { group_id });
    };
    inner.publish_welcome_group(group, signer.public().to_vec());
    inner.key_package_bundles.remove(&input.local_package_ref);
    inner.manifest_storage.flush_database()?;
    Ok(crate::types::WelcomeResult { group_id })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DirectRequestIntroductionResult {
    Ready {
        plaintext: Vec<u8>,
        opening: DirectRequestOpening,
    },
    Unavailable {
        code: String,
    },
}

#[cfg(all(feature = "legacy-orchestrator", not(target_arch = "wasm32")))]
pub(crate) fn decrypt_introduction(
    inner: &mut crate::mls_context::MLSContext,
    input: &DirectRequestWelcomeInput,
) -> Result<DirectRequestIntroductionResult, MLSError> {
    use super::direct_request_journal::native::{error, Provider};
    use crate::storage::{driver_native::RusqliteKvBackend, openmls_kv::OpenMlsKvStorage};
    use rusqlite::OptionalExtension;
    let (ctx, hash) = context(&input.bootstrap.context_json)?;
    if hash != input.bootstrap.context_hash {
        return Err(invalid("Introduction context mismatch"));
    }
    let request_id = ctx["requestId"].as_str().unwrap();
    let import_key = format!(
        "direct_request_import_v2:{request_id}:{}",
        hex::encode(&input.local_package_ref)
    );
    let cache_key = format!(
        "direct_request_plaintext_v2:{request_id}:{}",
        hex::encode(Sha256::digest(&input.bootstrap.initial_ciphertext))
    );
    let input_digest = hex::encode(Sha256::digest(serde_json::to_vec(input).map_err(error)?));
    let crypto = inner.provider.crypto();
    let (outcome, updated_group) = inner.manifest_storage.with_connection(|conn| {
        let tx = conn.unchecked_transaction().map_err(error)?;
        let proof: Option<String> = tx
            .query_row(
                "SELECT value_json FROM account_meta WHERE key=?1",
                [&import_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(error)?;
        if proof.as_deref() != Some(&input_digest) {
            return Err(invalid(
                "Introduction requires its exact accepted Welcome provenance",
            ));
        }
        let old: Option<String> = tx
            .query_row(
                "SELECT value_json FROM account_meta WHERE key=?1",
                [&cache_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(error)?;
        if let Some(old) = old {
            return Ok((serde_json::from_str(&old).map_err(error)?, None));
        }
        let group_id = STANDARD
            .decode(
                input.bootstrap.coordinates["groupId"]
                    .as_str()
                    .ok_or(MLSError::StorageFailed)?,
            )
            .map_err(error)?;
        let provider = Provider {
            storage: OpenMlsKvStorage::new(RusqliteKvBackend(&tx)),
            crypto,
        };
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
            .map_err(error)?
            .ok_or(MLSError::StorageFailed)?;
        let signer_public = group
            .own_leaf_node()
            .ok_or(MLSError::StorageFailed)?
            .signature_key()
            .as_slice()
            .to_vec();
        let outcome = super::direct_request_shared_crypto::decrypt_introduction_with_provider(
            &provider, &mut group, input,
        )?;
        tx.execute(
            "INSERT INTO account_meta(key, value_json) VALUES(?1, ?2)",
            [cache_key, serde_json::to_string(&outcome).map_err(error)?],
        )
        .map_err(error)?;
        tx.commit().map_err(error)?;
        Ok((outcome, Some((group, signer_public))))
    })?;
    if let Some((group, signer_public)) = updated_group {
        inner.publish_welcome_group(group, signer_public);
        inner.manifest_storage.flush_database()?;
    }
    Ok(outcome)
}

#[cfg(test)]
mod opening_vector_tests {
    use super::*;
    use crate::chat_v2::transcript::direct_request::encode_direct_request_introduction;
    use crate::orchestrator::{MLSEmbedData, MLSMessagePayload};
    use serde_json::json;

    /// chat_v2 mirrors the v1 text frame; these bytes pin it to `MLSMessagePayload` and
    /// to the shared opening/I13 vectors.
    #[test]
    fn chat_v2_opening_frame_is_the_v1_payload_and_binds_the_i13_vector() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../chat_v2/transcript/vectors/direct_request_vectors.json"
        ))
        .unwrap();
        let oracle = &vectors["openingArchiveFixture"];
        let nonce: [u8; 32] = STANDARD
            .decode(oracle["frameNonceBase64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let text = serde_json::from_str::<Value>(oracle["canonicalPayloadUtf8"].as_str().unwrap())
            .unwrap()["text"]
            .as_str()
            .unwrap()
            .to_owned();
        let invitation = json!({"authorityDid":"did:web:chat.catbird.blue","conversationId":"12345678-1234-4234-8234-123456789abc","invitationTransitionId":"22345678-1234-4234-8234-123456789abc","invitedByDid":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","invitedByDeviceId":"32345678-1234-4234-8234-123456789abc","recipientDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"});
        for embed in [None, Some(invitation)] {
            let mut host = json!({ "text": text });
            let mut payload = MLSMessagePayload::text(&text);
            if let Some(data) = embed {
                host["invitation"] = data.clone();
                payload.embed = Some(MLSEmbedData {
                    kind: "groupInvitation".into(),
                    data,
                });
            }
            let (_, opening) =
                encode_direct_request_introduction(&serde_json::to_vec(&host).unwrap(), &nonce)
                    .unwrap();
            let v1 = serde_json::to_vec(&serde_json::to_value(&payload).unwrap()).unwrap();
            assert_eq!(opening.canonical_payload_bytes, v1);
        }
        let (_, opening) = encode_direct_request_introduction(
            &serde_json::to_vec(&json!({ "text": text })).unwrap(),
            &nonce,
        )
        .unwrap();
        let rows = vectors["signed"].as_array().unwrap();
        let publication = &rows.iter().find(|row| row["kind"] == "Publish").unwrap()["body"];
        let published = &rows
            .iter()
            .find(|row| {
                row["kind"] == "Outcome"
                    && row["body"]["receipt"]["$type"]
                        == "blue.catbird.chat.defs#directRequestPublishedReceipt"
            })
            .unwrap()["body"];
        let key = STANDARD
            .decode(oracle["sequencerPublicKeyBase64"].as_str().unwrap())
            .unwrap();
        let original_sender_attestation =
            crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope::from_aad_json(
                publication.get("originalSenderAttestation").unwrap(),
            )
            .unwrap();
        // Clean-slate Partridge cutover enforces v2-only OriginalSenderArchiveAttestation:
        // legacy pre-cutover v1 fixture attestation fails closed, while the receipt itself
        // verifies cleanly without a v1 attestation and with a freshly signed v2 attestation.
        assert!(verify_opening_receipt_binding(
            publication,
            &publication["next"],
            &opening.archive_commitment,
            Some(&original_sender_attestation),
            &published["receipt"]["sequencerReceipt"],
            "did:web:chat.catbird.blue",
            &key,
        )
        .is_err());
        let v2_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let v2_pk: [u8; 32] = v2_signer.public().try_into().unwrap();
        let v2_transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            publication["actorDid"].as_str().unwrap(),
            publication["actorDeviceId"].as_str().unwrap(),
            &v2_pk,
            publication["conversationId"].as_str().unwrap(),
            publication["firstMessageId"].as_str().unwrap(),
            &opening.archive_commitment,
        );
        let v2_attestation = crate::messaging::receive::OriginalSenderArchiveAttestationEnvelope {
            sender_did: publication["actorDid"].as_str().unwrap().to_owned(),
            sender_device_id: publication["actorDeviceId"].as_str().unwrap().to_owned(),
            sender_transport_public_key: v2_pk.to_vec(),
            signature: v2_signer.sign(&v2_transcript).unwrap(),
        };
        verify_opening_receipt_binding(
            publication,
            &publication["next"],
            &opening.archive_commitment,
            Some(&v2_attestation),
            &published["receipt"]["sequencerReceipt"],
            "did:web:chat.catbird.blue",
            &key,
        )
        .unwrap();
    }

    /// P1-4(b): C33 1:1 initiator and recipient group builders configure `.max_past_epochs(5)` so
    /// delayed in-flight application messages from an earlier epoch decrypt cleanly after commits.
    #[test]
    fn c33_1to1_groups_retain_past_epochs_for_delayed_application_messages() {
        use openmls_rust_crypto::OpenMlsRustCrypto;

        let alice_provider = OpenMlsRustCrypto::default();
        let bob_provider = OpenMlsRustCrypto::default();
        let suite = crate::CLEAN_CHAT_CIPHERSUITE;
        let alice_did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
        let bob_did = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let alice_dev = "11111111-1111-4111-8111-111111111111";
        let bob_dev = "22222222-2222-4222-8222-222222222222";
        let bob_id = format!("{bob_did}#{bob_dev}");

        let alice_signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        alice_signer.store(alice_provider.storage()).unwrap();
        let bob_signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        bob_signer.store(bob_provider.storage()).unwrap();

        let now = 1_763_000_000u64;
        let bob_kp_bundle = KeyPackage::builder()
            .leaf_node_capabilities(Capabilities::new(
                Some(&[ProtocolVersion::Mls10]),
                Some(&[suite]),
                Some(&[]),
                Some(&[]),
                Some(&[CredentialType::Basic]),
            ))
            .key_package_lifetime(Lifetime::init(now - 60, now + 29 * 86_400))
            .build(
                suite,
                &bob_provider,
                &bob_signer,
                CredentialWithKey {
                    credential: BasicCredential::new(bob_id.as_bytes().to_vec()).into(),
                    signature_key: bob_signer.to_public_vec().into(),
                },
            )
            .unwrap();
        let bob_kp_ref = bob_kp_bundle
            .key_package()
            .hash_ref(bob_provider.crypto())
            .unwrap()
            .as_slice()
            .to_vec();
        let bob_kp_bytes = MlsMessageOut::from(bob_kp_bundle.key_package().clone())
            .tls_serialize_detached()
            .unwrap();

        let request_id = "33333333-3333-4333-8333-333333333333";
        let first_message_id = "44444444-4444-4444-8444-444444444444";
        let convo_id = "55555555-5555-4555-8555-555555555555";
        let actor_key_id = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(alice_signer.public()));
        let context_json = serde_json::to_vec(&json!({
            "protocolVersion": "2",
            "requestId": request_id,
            "firstMessageId": first_message_id,
            "conversationId": convo_id,
            "origin": { "$type": "blue.catbird.chat.defs#freshDirectOrigin" },
            "actorDid": alice_did,
            "actorDeviceId": alice_dev,
            "actorKeyId": actor_key_id,
            "recipientDid": bob_did,
            "preparationDigest": STANDARD.encode([0x11u8; 32]),
        }))
        .unwrap();

        let (mut alice_group, bootstrap) = prepare_with_provider(
            &alice_provider,
            &alice_signer,
            &DirectRequestBootstrapInput {
                draft_id: request_id.into(),
                context_json,
                group_id: vec![0x42u8; 32],
                generation: 0,
                state_version: 1,
                key_packages: vec![bob_kp_bytes],
                expected_package_refs: vec![bob_kp_ref.clone()],
                authority_import_until: now + 14 * 86_400,
                preparation_request_digest: [0x22u8; 32],
                receipt_authority_key: vec![0x04; 65],
                sequencer_did: "did:web:chat.catbird.blue".into(),
                sequencer_receipt_authority_key: vec![0x04; 65],
                text: "opening intro".into(),
                invitation: None,
                metadata: crate::metadata::GroupMetadataV1 {
                    version: 1,
                    title: String::new(),
                    description: String::new(),
                    avatar_blob_locator: None,
                    avatar_content_type: None,
                    workspace_binding: None,
                    extra: Default::default(),
                    space_avatar: None,
                },
            },
            now,
        )
        .unwrap();
        let mut bob_group = import_with_provider(
            &bob_provider,
            &bootstrap,
            bob_id.as_bytes(),
            &bob_kp_ref,
            now,
        )
        .unwrap();
        assert_eq!(alice_group.epoch().as_u64(), 1);
        assert_eq!(bob_group.epoch().as_u64(), 1);

        // Encrypt application messages at epoch 1 before advancing epochs.
        let alice_delayed_bytes = alice_group
            .create_message(
                &alice_provider,
                &alice_signer,
                b"delayed from alice epoch 1",
            )
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        let bob_delayed_bytes = bob_group
            .create_message(&bob_provider, &bob_signer, b"delayed from bob epoch 1")
            .unwrap()
            .tls_serialize_detached()
            .unwrap();

        // Advance both sides by 3 epochs (epoch 1 -> epoch 4, well within max_past_epochs(5)).
        for _ in 0..3 {
            let commit_bytes = alice_group
                .self_update(
                    &alice_provider,
                    &alice_signer,
                    LeafNodeParameters::default(),
                )
                .unwrap()
                .into_commit()
                .tls_serialize_detached()
                .unwrap();
            alice_group.merge_pending_commit(&alice_provider).unwrap();
            let msg_in = MlsMessageIn::tls_deserialize_exact(&commit_bytes)
                .unwrap()
                .try_into_protocol_message()
                .unwrap();
            let processed = bob_group.process_message(&bob_provider, msg_in).unwrap();
            let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content()
            else {
                panic!("expected staged commit");
            };
            bob_group
                .merge_staged_commit(&bob_provider, *staged)
                .unwrap();
        }
        assert_eq!(alice_group.epoch().as_u64(), 4);
        assert_eq!(bob_group.epoch().as_u64(), 4);

        // Both C33 initiator and recipient must decrypt the delayed epoch-1 application messages.
        let bob_proc = bob_group
            .process_message(
                &bob_provider,
                MlsMessageIn::tls_deserialize_exact(&alice_delayed_bytes)
                    .unwrap()
                    .try_into_protocol_message()
                    .unwrap(),
            )
            .expect("C33 recipient group must retain past epochs (max_past_epochs=5)");
        let ProcessedMessageContent::ApplicationMessage(app) = bob_proc.into_content() else {
            panic!("expected application message");
        };
        assert_eq!(app.into_bytes(), b"delayed from alice epoch 1");

        let alice_proc = alice_group
            .process_message(
                &alice_provider,
                MlsMessageIn::tls_deserialize_exact(&bob_delayed_bytes)
                    .unwrap()
                    .try_into_protocol_message()
                    .unwrap(),
            )
            .expect("C33 initiator group must retain past epochs (max_past_epochs=5)");
        let ProcessedMessageContent::ApplicationMessage(app) = alice_proc.into_content() else {
            panic!("expected application message");
        };
        assert_eq!(app.into_bytes(), b"delayed from bob epoch 1");
    }
}
