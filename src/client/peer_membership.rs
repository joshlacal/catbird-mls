//! Match a receipted peer transition to the actual MLS membership changes before merge.

use std::collections::{BTreeMap, BTreeSet};

use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use rusqlite::OptionalExtension as _;
use serde_json::Value;
use tls_codec::Deserialize as _;

use super::{
    canonicalize_wire_coordinate, conversation_roster_key, derive_key_id, fulfillment_welcome_next,
    json_bytes, leaf_recovery_authorization_key, parse_scoped_credential_did_device,
    recovery_request_entitled, require_coordinate_names_group, roster_active,
    verified_participant_admission_key,
};
use crate::{chat_v2::transcript::SignedMutationKind, error::MLSError, storage::SqlTx};

type Device = (String, String);

fn refused(reason: &str) -> MLSError {
    MLSError::Cryptography(format!("peer Commit membership: {reason}"))
}

fn identity(bytes: &[u8]) -> Result<Device, MLSError> {
    let (did, device) = parse_scoped_credential_did_device(bytes)?;
    if device.is_empty() || format!("{did}#{device}").as_bytes() != bytes {
        return Err(refused("leaf has no exact device credential"));
    }
    Ok((did, device))
}

fn meta(tx: &SqlTx<'_>, key: &str) -> Result<Option<Value>, MLSError> {
    tx.get_account_meta(key)?
        .map(|raw| serde_json::from_str(&raw).map_err(MLSError::from))
        .transpose()
}

// The original direct conversation clients retain the authenticated direct request and
// its acceptance. Both fixed participants are active administrators after acceptance.
fn accepted_direct_pair(tx: &SqlTx<'_>, cid: &str) -> Result<Option<(String, String)>, MLSError> {
    tx.conn().query_row(
        "SELECT sender_did, recipient_did FROM requests WHERE conversation_id = ?1 AND consent = 'accepted' LIMIT 1",
        [cid], |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(|e| crate::storage::driver_native::map_rusqlite_err("read accepted direct request", &e))
}

/// Match a historical entry to the verified application receipt this device previously
/// persisted. Receipt signature equality binds its sequence, actor and commitment, and the
/// retained original sender signature binds the message ID under the application domain.
pub(crate) fn retained_application_at(
    tx: &crate::storage::SqlReadTx<'_>,
    cid: &str,
    sequencer: &str,
    seq: i64,
    entry: &Value,
) -> Result<bool, MLSError> {
    let Some(mid) = entry
        .pointer("/signedRequest/body/messageId")
        .or_else(|| entry.get("messageId"))
        .and_then(Value::as_str)
    else {
        return Ok(false);
    };
    let Some(raw) = tx.get_labyrinth_state(&format!("native.message:{cid}:{mid}"))? else {
        return Ok(false);
    };
    let archive: Value = serde_json::from_slice(&raw)?;
    let Some(raw_receipt) = archive["sequencer_receipt_json"].as_str() else {
        return Ok(false);
    };
    let receipt: super::StoredArchivedReceipt = serde_json::from_str(raw_receipt)?;
    let Some(attestation) = &receipt.original_sender_attestation else {
        return Ok(false);
    };
    let Ok(commitment) = receipt.archive_commitment.as_slice().try_into() else {
        return Ok(false);
    };
    Ok(receipt.conversation_id == cid
        && receipt.sequencer_did == sequencer
        && i64::try_from(receipt.seq).ok() == Some(seq)
        && entry["entryId"] == receipt.entry_id
        && entry["sequencerReceipt"]["kid"] == receipt.key_id
        && json_bytes(&entry["sequencerReceipt"]["signature"])
            .is_ok_and(|sig| sig == receipt.signature)
        && attestation.verify(cid, mid, commitment).is_ok())
}

pub(crate) fn leave_key(cid: &str, did: &str) -> String {
    format!("verified_leave_request:{cid}:{did}")
}

pub(crate) fn observed_recovery_key(cid: &str) -> String {
    format!("verified_recovery_request:{cid}")
}

/// A recovery Welcome has one recipient in single recovery (`LeafRecoveryFulfillment`), or
/// `1..=64` recipients in `BatchMembershipFulfillment`. Its MLS recipient reference, signed
/// delivery provenance and declared Add must all name the identical KeyPackage.
pub(crate) fn require_welcome_recipient(
    body: &Value,
    did: &str,
    device: &str,
    recipient_ref: &[u8],
) -> Result<(), MLSError> {
    let manifest = &body["manifest"];
    let target = (did.to_owned(), device.to_owned());
    let changes = LeafChanges::from_manifest(manifest, body["recoveryRequestId"].as_str())?;
    if !matches!(manifest["participantChanges"].as_array(), Some(rows) if rows.is_empty())
        || changes.adds.len() != 1
        || changes.adds.get(&target).map(Vec::as_slice) != Some(recipient_ref)
        || (!changes.removes.is_empty()
            && (changes.removes.len() != 1 || !changes.removes.contains(&target)))
        || json_bytes(&manifest["welcomeBundle"]["deliveries"][0]["provenance"]["keyPackageRef"])?
            != recipient_ref
    {
        return Err(refused(
            "Welcome recipient and signed recovery effects differ",
        ));
    }
    Ok(())
}

/// Verify a batch recovery Welcome recipient against `batchMembershipFulfillmentBody`: the
/// manifest must add `(did, device)` with `recipient_ref`, under one of `manifest.recoveryRequestIds`.
pub(crate) fn require_batch_welcome_recipient(
    body: &Value,
    did: &str,
    device: &str,
    recipient_ref: &[u8],
) -> Result<String, MLSError> {
    let manifest = &body["manifest"];
    let req_ids: BTreeSet<String> = manifest["recoveryRequestIds"]
        .as_array()
        .ok_or_else(|| refused("batch manifest missing recoveryRequestIds"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| refused("batch recoveryRequestIds entry must be string"))
        })
        .collect::<Result<_, _>>()?;
    let target = (did.to_owned(), device.to_owned());
    let changes = LeafChanges::from_manifest_with_requests(manifest, &req_ids)?;
    if changes.adds.get(&target).map(Vec::as_slice) != Some(recipient_ref) {
        return Err(refused(
            "batch Welcome recipient and signed recovery effects differ",
        ));
    }
    let delivery = manifest["welcomeBundle"]["deliveries"]
        .as_array()
        .ok_or_else(|| refused("batch welcomeBundle missing deliveries"))?
        .iter()
        .find(|d| d["recipientDid"] == did && d["recipientDeviceId"] == device)
        .ok_or_else(|| refused("batch welcomeBundle has no delivery for recipient"))?;
    if json_bytes(&delivery["keyPackageRef"])? != recipient_ref {
        return Err(refused("batch Welcome delivery keyPackageRef mismatch"));
    }
    let req_id = delivery["recoveryRequestId"]
        .as_str()
        .filter(|id| req_ids.contains(*id))
        .ok_or_else(|| refused("batch delivery recoveryRequestId not in manifest"))?;
    Ok(req_id.to_owned())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct LeafChanges {
    removes: BTreeSet<Device>,
    // The KeyPackageRef identifies the entire signed Add KeyPackage.
    adds: BTreeMap<Device, Vec<u8>>,
}

impl LeafChanges {
    fn require_manifest(&self, manifest: &Value, request: Option<&str>) -> Result<(), MLSError> {
        if *self != Self::from_manifest(manifest, request)? {
            return Err(refused("MLS proposals differ from the signed manifest"));
        }
        Ok(())
    }

    fn require_manifest_with_requests(
        &self,
        manifest: &Value,
        requests: &BTreeSet<String>,
    ) -> Result<(), MLSError> {
        if *self != Self::from_manifest_with_requests(manifest, requests)? {
            return Err(refused(
                "MLS proposals differ from the signed batch manifest",
            ));
        }
        Ok(())
    }

    fn from_manifest(manifest: &Value, request: Option<&str>) -> Result<Self, MLSError> {
        let requests: BTreeSet<String> = request.into_iter().map(str::to_owned).collect();
        Self::from_manifest_with_requests(manifest, &requests)
    }

    fn from_manifest_with_requests(
        manifest: &Value,
        requests: &BTreeSet<String>,
    ) -> Result<Self, MLSError> {
        let rows = manifest["leafChanges"]
            .as_array()
            .ok_or_else(|| refused("missing leafChanges"))?;
        let mut result = Self::default();
        let mut previous = None;
        for row in rows {
            let did = row["userDid"]
                .as_str()
                .ok_or_else(|| refused("missing leaf DID"))?;
            let device = row["deviceId"]
                .as_str()
                .ok_or_else(|| refused("missing leaf device"))?;
            let target = (did.to_owned(), device.to_owned());
            let rank = match row["$type"].as_str() {
                Some("blue.catbird.chat.defs#removeLeaf") => {
                    result.removes.insert(target);
                    0
                }
                Some("blue.catbird.chat.defs#addLeafByRecovery") => {
                    let row_req = row["recoveryRequestId"]
                        .as_str()
                        .ok_or_else(|| refused("Add missing recoveryRequestId"))?;
                    if !requests.contains(row_req) {
                        return Err(refused("Add does not name an authorized recovery request"));
                    }
                    result
                        .adds
                        .insert(target, json_bytes(&row["keyPackageRef"])?);
                    1
                }
                _ => return Err(refused("unknown leaf change")),
            };
            let order = (did, device, rank);
            if previous.is_some_and(|prev| prev >= order) {
                return Err(refused("duplicate or unordered leaf change"));
            }
            previous = Some(order);
        }
        Ok(result)
    }
}

/// Called only after authenticating the prior member's signature, the sequencer receipt and
/// the staged leaves' PDS bindings. All local authorization is read in the merge transaction.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_staged_membership<P: OpenMlsProvider>(
    tx: &SqlTx<'_>,
    cid: &str,
    kind: SignedMutationKind,
    body: &Value,
    group: &MlsGroup,
    staged: &StagedCommit,
    provider: &P,
    sequenced_at_ms: i64,
) -> Result<(), MLSError> {
    let prior = canonicalize_wire_coordinate(&body["prior"], None)?;
    if prior["conversationId"] != cid
        || prior["lifecycle"] != "active"
        || body["next"]["conversationId"] != cid
        || body["next"]["lifecycle"] != "active"
        || prior["generation"] != body["next"]["generation"]
    {
        return Err(refused("not an active transition of this conversation"));
    }
    require_coordinate_names_group(&prior, group, provider)?;
    if let Some(local) = meta(tx, &format!("conversation_coords:{cid}"))? {
        if canonicalize_wire_coordinate(&local, None)? != prior {
            return Err(refused("signed prior differs from local coordinate"));
        }
    }
    let actor = (
        body["actorDid"]
            .as_str()
            .ok_or_else(|| refused("missing actor"))?
            .to_owned(),
        body["actorDeviceId"]
            .as_str()
            .ok_or_else(|| refused("missing actor device"))?
            .to_owned(),
    );
    let prior_members: BTreeMap<_, _> = group
        .members()
        .map(|member| (member.index, member))
        .collect();
    let actor_identity = format!("{}#{}", actor.0, actor.1);
    let actor_member = prior_members
        .values()
        .find(|m| m.credential.serialized_content() == actor_identity.as_bytes())
        .ok_or_else(|| refused("actor has no prior leaf"))?;
    if let Some(path) = staged.update_path_leaf_node() {
        if path.credential() != &actor_member.credential
            || path.signature_key().as_slice() != actor_member.signature_key
        {
            return Err(refused("Commit path changes the actor identity or key"));
        }
    }
    let mut changes = LeafChanges::default();
    let mut added_keys: BTreeMap<Device, Vec<u8>> = BTreeMap::new();
    let is_batch = kind == SignedMutationKind::BatchMembershipFulfillment;
    for queued in staged.queued_proposals() {
        if queued.sender() != &Sender::Member(actor_member.index)
            || queued.proposal_or_ref_type() != ProposalOrRefType::Proposal
        {
            return Err(refused("proposal is not inline from the signed actor"));
        }
        match queued.proposal() {
            Proposal::Remove(remove) => {
                let member = prior_members
                    .get(&remove.removed())
                    .ok_or_else(|| refused("removed leaf absent from prior"))?;
                let target = identity(member.credential.serialized_content())?;
                if target == actor || !changes.removes.insert(target) {
                    return Err(refused("duplicate or self removal"));
                }
            }
            Proposal::Add(add) => {
                let kp = add.key_package();
                let target = identity(kp.leaf_node().credential().serialized_content())?;
                if !is_batch && !changes.adds.is_empty() {
                    return Err(refused("multiple Add proposals"));
                }
                if is_batch
                    && changes.adds.len()
                        >= crate::client::channel_scaling::MAX_BATCH_MEMBERSHIP_ITEMS
                {
                    return Err(refused("batch Commit exceeds 64 Add proposals"));
                }
                if changes.adds.contains_key(&target) {
                    return Err(refused("duplicate Add target in Commit"));
                }
                let reference = kp
                    .hash_ref(provider.crypto())
                    .map_err(|_| refused("KeyPackage reference"))?;
                changes
                    .adds
                    .insert(target.clone(), reference.as_slice().to_vec());
                added_keys.insert(target, kp.leaf_node().signature_key().as_slice().to_vec());
            }
            _ => return Err(refused("unsupported proposal in conversation Commit")),
        }
    }
    let manifest = &body["manifest"];
    let request = body["recoveryRequestId"].as_str();
    let batch_req_ids: BTreeSet<String> = if is_batch {
        manifest
            .get("recoveryRequestIds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| refused("batch recoveryRequestIds must be strings"))
            })
            .collect::<Result<_, _>>()?
    } else {
        BTreeSet::new()
    };
    if is_batch {
        changes.require_manifest_with_requests(manifest, &batch_req_ids)?;
    } else {
        changes.require_manifest(manifest, request)?;
    }
    let participants = manifest["participantChanges"]
        .as_array()
        .ok_or_else(|| refused("missing participantChanges"))?;
    let mut roster = meta(tx, &conversation_roster_key(cid))?;
    let conversation_kind = tx.get_account_meta(&format!("conversation_kind:{cid}"))?;
    let is_channel = conversation_kind.as_deref() == Some("channel");
    let direct = if roster.is_none() || kind == SignedMutationKind::LeaveCommitFulfillment {
        accepted_direct_pair(tx, cid)?
    } else {
        None
    };
    if roster.is_none() {
        if let Some((sender, recipient)) = &direct {
            let active_admin = serde_json::json!({"status":"active", "role":"admin"});
            roster = Some(serde_json::json!({(sender): active_admin, (recipient): active_admin}));
        }
    }
    if roster
        .as_ref()
        .is_some_and(|r| !roster_active(Some(r), &actor.0))
    {
        return Err(refused("actor is not active in the prior roster"));
    }
    if kind != SignedMutationKind::LeafRecoveryFulfillment
        && kind != SignedMutationKind::BatchMembershipFulfillment
        && (!changes.adds.is_empty()
            || manifest.get("welcomeBundle").is_some()
            || manifest.get("leafRecoveryRequestId").is_some())
    {
        return Err(refused("only recovery can add a leaf or deliver a Welcome"));
    }
    match kind {
        SignedMutationKind::CommitTransition if participants.is_empty() => {
            if changes.removes.iter().any(|(did, _)| did != &actor.0) {
                crate::client::chat_wire::require_active_admin_or_channel_moderator(
                    roster.as_ref(),
                    conversation_kind.as_deref(),
                    &actor.0,
                    cid,
                )?;
                if crate::client::chat_wire::active_roster_role(roster.as_ref(), &actor.0)
                    == Some(crate::groups::lifecycle::MemberRole::Moderator)
                {
                    for (target_did, _) in &changes.removes {
                        if target_did != &actor.0
                            && crate::client::chat_wire::active_roster_role(
                                roster.as_ref(),
                                target_did,
                            ) == Some(crate::groups::lifecycle::MemberRole::Admin)
                        {
                            return Err(MLSError::NotAuthorized {
                                reason: format!(
                                    "ChannelModeratorCannotRemoveAdmin: moderator {} cannot remove admin {} in {cid}",
                                    actor.0, target_did
                                ),
                            });
                        }
                    }
                }
            }
        }
        SignedMutationKind::LeafRecoveryFulfillment if participants.is_empty() => {
            let ((did, device), reference) = changes
                .adds
                .first_key_value()
                .ok_or_else(|| refused("missing recovery Add"))?;
            let added_key = added_keys
                .get(&(did.clone(), device.clone()))
                .map(Vec::as_slice);
            let req = request.ok_or_else(|| refused("missing recovery request ID"))?;
            let replace = !changes.removes.is_empty();
            if replace
                && (changes.removes.len() != 1
                    || !changes.removes.contains(&(did.clone(), device.clone())))
            {
                return Err(refused("replacement removes a different device"));
            }
            let prior_leaves = prior_members
                .values()
                .map(|m| identity(m.credential.serialized_content()))
                .collect::<Result<Vec<_>, _>>()?;
            let request_kind = if replace { "replace" } else { "add" };
            let authorization = serde_json::json!({"requesterDid": did, "requesterDeviceId": device, "recoveryKind": request_kind});
            if !recovery_request_entitled(
                &authorization,
                &prior_leaves,
                roster.as_ref(),
                tx.get_account_meta(&verified_participant_admission_key(cid, did))?
                    .is_some()
                    || direct.as_ref().is_some_and(|(a, b)| a == did || b == did),
                true,
                &actor.0,
                &actor.1,
            ) || roster
                .as_ref()
                .is_some_and(|r| !roster_active(Some(r), did))
            {
                return Err(refused("requester is not entitled at the prior coordinate"));
            }
            for auth in [
                meta(tx, &leaf_recovery_authorization_key(cid))?,
                meta(tx, &observed_recovery_key(cid))?,
            ]
            .into_iter()
            .flatten()
            {
                let target_matches =
                    auth["requesterDid"] == *did && auth["requesterDeviceId"] == *device;
                let coord_matches = if is_channel {
                    auth["boundCoordinate"]["generation"] == prior["generation"]
                } else {
                    auth["boundCoordinate"] == prior
                };
                if (auth["recoveryRequestId"] == req || (target_matches && coord_matches))
                    && (auth["recoveryRequestId"] != req
                        || auth["requesterDid"] != *did
                        || auth["requesterDeviceId"] != *device
                        || !coord_matches
                        || auth["recoveryKind"] != request_kind
                        || auth.get("keyPackageRef").is_some_and(|raw| {
                            !json_bytes(raw).is_ok_and(|expected| expected == *reference)
                        })
                        || auth["keyId"]
                            != derive_key_id(added_key.ok_or_else(|| refused("missing Add key"))?))
                {
                    return Err(refused("recovery differs from verified device request"));
                }
            }
            let bundle = &manifest["welcomeBundle"];
            let bytes = json_bytes(&bundle["opaqueWelcome"])?;
            fulfillment_welcome_next(body, cid, &bytes, did, device)?;
            if json_bytes(&bundle["deliveries"][0]["provenance"]["keyPackageRef"])? != *reference {
                return Err(refused("Welcome delivery names another KeyPackage"));
            }
            let msg = MlsMessageIn::tls_deserialize_exact(&bytes)
                .map_err(|_| refused("malformed recovery Welcome"))?;
            let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
                return Err(refused("invalid recovery Welcome"));
            };
            if !matches!(welcome.secrets(), [recipient] if recipient.new_member().as_slice() == reference)
            {
                return Err(refused("Welcome does not address the Add KeyPackage"));
            }
        }
        SignedMutationKind::BatchMembershipFulfillment => {
            let prior_leaves = prior_members
                .values()
                .map(|m| identity(m.credential.serialized_content()))
                .collect::<Result<Vec<_>, _>>()?;
            let batch_leave_ids: BTreeSet<String> = manifest
                .get("leaveRequestIds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| refused("batch leaveRequestIds must be strings"))
                })
                .collect::<Result<_, _>>()?;
            if changes.adds.is_empty() && changes.removes.is_empty() && participants.is_empty() {
                return Err(refused("empty batch membership fulfillment"));
            }
            if changes.adds.len() + participants.len()
                > crate::client::channel_scaling::MAX_BATCH_MEMBERSHIP_ITEMS
            {
                return Err(refused("batch fulfillment exceeds 64 items"));
            }

            // Validate Adds + batch Welcome bundle (`Spec §6.3 #1`).
            if changes.adds.is_empty() {
                if manifest.get("welcomeBundle").is_some_and(|v| !v.is_null()) {
                    return Err(refused("batch without Adds must omit welcomeBundle"));
                }
            } else {
                let bundle = manifest
                    .get("welcomeBundle")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| refused("batch with Adds missing welcomeBundle"))?;
                let bytes = json_bytes(&bundle["opaqueWelcome"])?;
                let components =
                    crate::client::channel_scaling::parse_welcome_wire_components(&bytes)?;
                let expected_gi_sha = json_bytes(&bundle["sharedEncryptedGroupInfoSha256"])?;
                if expected_gi_sha.as_slice() != components.shared_encrypted_group_info_sha256 {
                    return Err(refused(
                        "batch welcomeBundle sharedEncryptedGroupInfoSha256 mismatch",
                    ));
                }
                let deliveries = bundle["deliveries"]
                    .as_array()
                    .ok_or_else(|| refused("batch welcomeBundle missing deliveries"))?;
                if deliveries.len() != changes.adds.len()
                    || components.secrets.len() != changes.adds.len()
                {
                    return Err(refused(
                        "batch Welcome secrets/deliveries count differs from staged Adds",
                    ));
                }
                let secret_by_ref: BTreeMap<&[u8], [u8; 32]> = components
                    .secrets
                    .iter()
                    .map(|s| (s.key_package_ref.as_slice(), s.sha256))
                    .collect();
                let mut seen_deliveries = BTreeSet::new();
                for delivery in deliveries {
                    let did = delivery["recipientDid"]
                        .as_str()
                        .ok_or_else(|| refused("batch delivery missing recipientDid"))?;
                    let device = delivery["recipientDeviceId"]
                        .as_str()
                        .ok_or_else(|| refused("batch delivery missing recipientDeviceId"))?;
                    let req_id = delivery["recoveryRequestId"]
                        .as_str()
                        .ok_or_else(|| refused("batch delivery missing recoveryRequestId"))?;
                    if !batch_req_ids.contains(req_id) {
                        return Err(refused("batch delivery recoveryRequestId not in manifest"));
                    }
                    let target = (did.to_owned(), device.to_owned());
                    if !seen_deliveries.insert(target.clone()) {
                        return Err(refused("duplicate batch Welcome delivery"));
                    }
                    let expected_ref = changes
                        .adds
                        .get(&target)
                        .ok_or_else(|| refused("batch delivery names non-added device"))?;
                    let del_ref = json_bytes(&delivery["keyPackageRef"])?;
                    if del_ref != *expected_ref {
                        return Err(refused("batch delivery keyPackageRef mismatch"));
                    }
                    let del_egs_sha = json_bytes(&delivery["encryptedGroupSecretsSha256"])?;
                    let Some(actual_egs_sha) = secret_by_ref.get(expected_ref.as_slice()) else {
                        return Err(refused(
                            "batch Welcome missing EncryptedGroupSecrets for Add",
                        ));
                    };
                    if del_egs_sha.as_slice() != actual_egs_sha {
                        return Err(refused(
                            "batch delivery encryptedGroupSecretsSha256 mismatch",
                        ));
                    }
                }
                // Check each added device's entitlement against local verified roster & D-2 split.
                let invite_table: Option<crate::client::invite_link::VerifiedInviteLinkTable> = tx
                    .get_account_meta(&crate::client::invite_link::verified_invite_links_key(cid))?
                    .and_then(|raw| serde_json::from_str(&raw).ok());
                let mut observed_kinds = Vec::with_capacity(changes.adds.len());
                for (did, device) in changes.adds.keys() {
                    if roster
                        .as_ref()
                        .is_some_and(|r| !roster_active(Some(r), did))
                    {
                        return Err(refused("batch added participant is not active in roster"));
                    }
                    let is_replace = changes.removes.contains(&(did.clone(), device.clone()));
                    let is_join_add = invite_table.as_ref().is_some_and(|tbl| {
                        tbl.pending_join_adds.values().any(|auth| {
                            auth.requester_did == *did
                                && auth.requester_device_id == *device
                                && batch_req_ids.contains(&auth.recovery_request_id)
                        })
                    });
                    if is_join_add {
                        observed_kinds
                            .push(crate::client::channel_scaling::BatchRecoveryKind::JoinAdd);
                    } else if is_replace {
                        observed_kinds
                            .push(crate::client::channel_scaling::BatchRecoveryKind::Replace);
                    } else {
                        observed_kinds.push(crate::client::channel_scaling::BatchRecoveryKind::Add);
                    }
                    let req_kind = if is_join_add {
                        "joinAdd"
                    } else if is_replace {
                        "replace"
                    } else {
                        "add"
                    };
                    let authorization = serde_json::json!({
                        "requesterDid": did,
                        "requesterDeviceId": device,
                        "recoveryKind": req_kind,
                    });
                    if !is_join_add
                        && !recovery_request_entitled(
                            &authorization,
                            &prior_leaves,
                            roster.as_ref(),
                            tx.get_account_meta(&verified_participant_admission_key(cid, did))?
                                .is_some()
                                || direct.as_ref().is_some_and(|(a, b)| a == did || b == did),
                            true,
                            &actor.0,
                            &actor.1,
                        )
                    {
                        return Err(refused(
                            "batch requester is not entitled at prior coordinate",
                        ));
                    }
                }
                crate::client::channel_scaling::validate_batch_composition(&observed_kinds)?;
            }

            // Validate participant removals (voluntary leaves or admin/moderator removals).
            let mut voluntary_leave_dids = BTreeSet::new();
            let mut admin_removed_dids = BTreeSet::new();
            for row in participants {
                if row["$type"] != "blue.catbird.chat.defs#removeParticipant" {
                    return Err(refused(
                        "batch participantChanges only supports removeParticipant",
                    ));
                }
                let did = row["userDid"]
                    .as_str()
                    .ok_or_else(|| refused("batch removeParticipant missing userDid"))?;
                if did == actor.0 {
                    return Err(refused("actor cannot remove self in batch fulfillment"));
                }
                if let Some(consent) = meta(tx, &leave_key(cid, did))? {
                    let req_id_matches = consent["leaveRequestId"]
                        .as_str()
                        .is_some_and(|id| batch_leave_ids.contains(id));
                    let coord_matches = if is_channel {
                        consent["prior"]["generation"] == prior["generation"]
                    } else {
                        canonicalize_wire_coordinate(&consent["prior"], None)
                            .is_ok_and(|c| c == prior)
                    };
                    if req_id_matches && consent["actorDid"] == did && coord_matches {
                        voluntary_leave_dids.insert(did.to_owned());
                        continue;
                    }
                }
                admin_removed_dids.insert(did.to_owned());
            }

            // Any non-replace, non-voluntary-leave leaf removal requires admin or channel moderator
            // authority (or own sibling device removal), and moderators can never remove admins.
            let extra_removes: Vec<&Device> = changes
                .removes
                .iter()
                .filter(|dev| {
                    !changes.adds.contains_key(*dev) && !voluntary_leave_dids.contains(&dev.0)
                })
                .collect();
            let needs_mod_or_admin = !admin_removed_dids.is_empty()
                || extra_removes.iter().any(|(did, _)| did != &actor.0);
            if needs_mod_or_admin {
                let role = crate::client::chat_wire::require_active_admin_or_channel_moderator(
                    roster.as_ref(),
                    conversation_kind.as_deref(),
                    &actor.0,
                    cid,
                )?;
                if role == crate::groups::lifecycle::MemberRole::Moderator {
                    for target_did in admin_removed_dids
                        .iter()
                        .chain(extra_removes.iter().map(|(did, _)| did))
                    {
                        if target_did != &actor.0
                            && crate::client::chat_wire::active_roster_role(
                                roster.as_ref(),
                                target_did,
                            ) == Some(crate::groups::lifecycle::MemberRole::Admin)
                        {
                            return Err(MLSError::NotAuthorized {
                                reason: format!(
                                    "ChannelModeratorCannotRemoveAdmin: moderator {} cannot remove admin {} in {cid}",
                                    actor.0, target_did
                                ),
                            });
                        }
                    }
                }
            }
        }
        SignedMutationKind::LeaveCommitFulfillment if participants.len() == 1 => {
            let row = &participants[0];
            let did = row["userDid"]
                .as_str()
                .ok_or_else(|| refused("missing leaving participant"))?;
            let roster = roster
                .as_ref()
                .ok_or_else(|| refused("missing prior leave roster"))?;
            if direct.is_some()
                || row["$type"] != "blue.catbird.chat.defs#removeParticipant"
                || did == actor.0
                || !roster_active(Some(roster), did)
            {
                return Err(refused("invalid participant departure"));
            }
            if roster[did]["role"] == "admin"
                && !roster
                    .as_object()
                    .into_iter()
                    .flatten()
                    .any(|(other, row)| {
                        other != did && row["status"] == "active" && row["role"] == "admin"
                    })
            {
                return Err(refused("last active administrator cannot leave"));
            }
            let targets = prior_members
                .values()
                .map(|m| identity(m.credential.serialized_content()))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|(target, _)| target == did)
                .collect::<BTreeSet<_>>();
            if targets.is_empty() || changes.removes != targets {
                return Err(refused("leave must remove every and only requester leaf"));
            }
            let consent = meta(tx, &leave_key(cid, did))?
                .ok_or_else(|| refused("missing verified leave request"))?;
            let age_ms = consent["issuedAtMs"]
                .as_i64()
                .and_then(|issued| sequenced_at_ms.checked_sub(issued));
            let coord_matches = if is_channel {
                consent["prior"]["generation"] == prior["generation"]
            } else {
                canonicalize_wire_coordinate(&consent["prior"], None)? == prior
            };
            if !age_ms.is_some_and(|age| (0..86_400_000).contains(&age))
                || consent["leaveRequestId"] != body["leaveRequestId"]
                || consent["actorDid"] != did
                || !coord_matches
            {
                return Err(refused("leave does not fulfill the verified request"));
            }
        }
        _ => {
            return Err(refused(
                "unexpected participant changes for this Commit kind",
            ))
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn staged_membership_requires_exact_removals_additions_and_key_package() {
        let target = ("did:plc:member".to_owned(), "target-device".to_owned());
        let staged = LeafChanges {
            removes: BTreeSet::from([target.clone()]),
            adds: BTreeMap::from([(target.clone(), vec![1, 2, 3])]),
        };
        let remove = json!({"$type":"blue.catbird.chat.defs#removeLeaf","userDid":target.0,"deviceId":target.1});
        let add = json!({"$type":"blue.catbird.chat.defs#addLeafByRecovery","userDid":target.0,"deviceId":target.1,"recoveryRequestId":"request","keyPackageRef":{"$bytes":"AQID"}});
        let manifest = |rows: Vec<Value>| json!({"leafChanges": rows});
        staged
            .require_manifest(
                &manifest(vec![remove.clone(), add.clone()]),
                Some("request"),
            )
            .unwrap();
        let mut other_package = add.clone();
        other_package["keyPackageRef"] = json!({"$bytes":"BAUG"});
        let mut other_device = remove.clone();
        other_device["deviceId"] = json!("second-device");
        for rows in [
            vec![add.clone()],
            vec![remove.clone()],
            vec![remove.clone(), other_package],
            vec![other_device, add.clone()],
            vec![remove.clone(), remove.clone(), add.clone()],
            vec![add.clone(), remove.clone()],
        ] {
            assert!(staged
                .require_manifest(&manifest(rows), Some("request"))
                .is_err());
        }
        assert!(staged
            .require_manifest(&manifest(vec![remove, add]), Some("other-request"))
            .is_err());
        LeafChanges::default()
            .require_manifest(&manifest(vec![]), None)
            .unwrap();
    }
}
