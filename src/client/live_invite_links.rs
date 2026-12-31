//! First-class zero-trust group invite link & join-request client operations (`D1`, `I14`, `O8`, `O13`, `CHAT_PROTOCOL §12`).
//!
//! All authenticated operations submit strictly to the caller's home delivery service (`D1`);
//! cross-home groups are relayed S2S by the home DS.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use crate::chat_v2::ids::{BareDid, CanonicalTimestamp, CanonicalUuid};
use crate::chat_v2::transcript::SignedMutationKind;
use crate::chat_v2::wire::{
    INVITE_LINK_CREATED_ENTRY_KIND, INVITE_LINK_REDEMPTION_ENTRY_KIND,
    INVITE_LINK_REVOKED_ENTRY_KIND, JOIN_REQUEST_APPROVED_ENTRY_KIND,
};
use crate::client::chat_wire;
use crate::client::invite_link::{
    self, AdminInviteLinkSecretRecord, InviteLinkMode, InviteLinkPreviewPlaintext,
    InviteLinkProofInput, InviteLinkUrlPayload, VerifiedActiveInviteLink,
};
use crate::client::live_plane::{chat_response_error, verify_own_answer};
use crate::client::live_sync::{
    apply_verified_invite_admission, store_invite_links, stored_coordinate, stored_invite_links,
    stored_roster,
};
use crate::client::native_client::CatbirdMlsClient;
use crate::client::traits::{PlatformChangeEvent, PlatformHttpHeader, PlatformHttpRequest};
use crate::client::{
    CreateInviteLinkInput, InviteLinkInfo, InviteLinkModeDto, InviteLinkPreviewInfo,
    JoinRequestInfo, OwnJoinRequestInfo, RedeemInviteLinkOutcomeDto, RedeemInviteLinkResult,
    ResolveJoinRequestResult,
};
use crate::error::MLSError;
use crate::orchestrator::canonical_transport::{derive_key_id, encode_query, CanonicalOperation};
use crate::storage::{ConversationRow, OpenMlsKvStorage, RusqliteKvBackend, SqlTx};

const CIPHERSUITE: Ciphersuite = crate::CLEAN_CHAT_CIPHERSUITE;
const INVITE_JOIN_KP_LIFETIME_SECS: u64 = 29 * 86_400;
const INVITE_SECRET_UPLOAD_PREFIX: &str = "invite-secret-upload:";

pub(super) fn invite_secret_upload_key(invite_link_id: &str) -> String {
    format!("{INVITE_SECRET_UPLOAD_PREFIX}{invite_link_id}")
}

pub(super) fn queue_invite_secret_upload(
    tx: &crate::storage::SqlTx<'_>,
    invite_link_id: &str,
    now_ms: i64,
) -> Result<(), MLSError> {
    if cfg!(feature = "labyrinth") {
        tx.put_account_meta(&invite_secret_upload_key(invite_link_id), "true", now_ms)?;
    }
    Ok(())
}

pub(super) fn forget_local_invite_secret(
    tx: &crate::storage::SqlTx<'_>,
    invite_link_id: &str,
) -> Result<(), MLSError> {
    tx.delete_account_meta(&invite_link::local_invite_link_secret_key(invite_link_id))?;
    tx.delete_account_meta(&invite_secret_upload_key(invite_link_id))
}

/// Read the cursor and coordinate under the same write transaction as the response effects.
/// Sync may have applied the verified entry and further changes while the response was in flight.
fn invite_answer_conversation(
    tx: &SqlTx<'_>,
    cid: &str,
    seq: i64,
    prior: &Value,
    next: &Value,
) -> Result<Option<ConversationRow>, MLSError> {
    let Some(conversation) = tx.get_conversation(cid)? else {
        return Ok(None);
    };
    if seq <= conversation.last_seq {
        return Ok(None);
    }
    let local = stored_coordinate(tx, cid)?.ok_or_else(|| {
        MLSError::Cryptography("invite answer missing local conversation coordinate".into())
    })?;
    let applies = chat_wire::steps_from_local(prior, next, Some(&local), true, cid)?;
    Ok(applies.then_some(conversation))
}

fn record_invite_answer_cursor(
    tx: &SqlTx<'_>,
    mut conversation: ConversationRow,
    seq: i64,
    now_ms: i64,
) -> Result<Option<ConversationRow>, MLSError> {
    let next_seq = conversation.last_seq.saturating_add(1);
    let gap = (seq > next_seq).then(|| conversation.clone());
    if seq == next_seq {
        conversation.last_seq = seq;
    }
    conversation.updated_at_ms = now_ms;
    tx.upsert_conversation(&conversation)?;
    Ok(gap)
}

fn parse_url_or_fragment(raw: &str) -> Result<InviteLinkUrlPayload, MLSError> {
    let trimmed = raw.trim();
    if invite_link::strip_invite_url_wrapper(trimmed).contains("://") {
        invite_link::decode_invite_link_url(trimmed)
    } else {
        invite_link::decode_invite_link_fragment(trimmed)
    }
}

fn parse_invite_link_view(
    view: &Value,
    sequencer_did: &str,
    invite_url: Option<String>,
) -> Result<InviteLinkInfo, MLSError> {
    let invite_link_id = view["inviteLinkId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing inviteLinkId".into()))?
        .to_owned();
    let conversation_id = view["conversationId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing conversationId".into()))?
        .to_owned();
    let generation = view["generation"]
        .as_i64()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing generation".into()))?;
    let created_seq = view["createdSeq"]
        .as_i64()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdSeq".into()))?;
    let created_by_did = view["createdByDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdByDid".into()))?
        .to_owned();
    let created_by_device_id = view["createdByDeviceId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdByDeviceId".into()))?
        .to_owned();
    let invite_key_id = view["inviteKeyId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing inviteKeyId".into()))?
        .to_owned();
    let mode = view["mode"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing mode".into()))
        .and_then(InviteLinkMode::from_wire_str)?
        .into();
    let allowed_dids = view
        .get("allowedDids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    let max_uses = view
        .get("maxUses")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let use_count = view["useCount"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing useCount".into()))?;
    let expires_at = view
        .get("expiresAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let status = view["status"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing status".into()))?
        .to_owned();
    let created_at = view["createdAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdAt".into()))?
        .to_owned();
    let revoked_at = view
        .get("revokedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let revoked_by_did = view
        .get("revokedByDid")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let replaced_by_invite_link_id = view
        .get("replacedByInviteLinkId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(InviteLinkInfo {
        invite_link_id,
        conversation_id,
        sequencer_did: sequencer_did.to_owned(),
        generation,
        created_seq,
        created_by_did,
        created_by_device_id,
        invite_key_id,
        mode,
        allowed_dids,
        max_uses,
        use_count,
        expires_at,
        status,
        created_at,
        revoked_at,
        revoked_by_did,
        replaced_by_invite_link_id,
        invite_url,
    })
}

fn parse_join_request_view(
    view: &Value,
    verified_redemption: bool,
) -> Result<JoinRequestInfo, MLSError> {
    let join_request_id = view["joinRequestId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing joinRequestId".into()))?
        .to_owned();
    let conversation_id = view["conversationId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing conversationId".into()))?
        .to_owned();
    let invite_link_id = view
        .get("inviteLinkId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let requester_did = view["requesterDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing requesterDid".into()))?
        .to_owned();
    let requester_device_id = view["requesterDeviceId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing requesterDeviceId".into()))?
        .to_owned();
    let recovery_request_id = view["recoveryRequestId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing recoveryRequestId".into()))?
        .to_owned();
    let status = view["status"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing status".into()))?
        .to_owned();
    let requested_at = view["requestedAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing requestedAt".into()))?
        .to_owned();
    let expires_at = view["expiresAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing expiresAt".into()))?
        .to_owned();
    let resolved_at = view
        .get("resolvedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let resolved_by_did = view
        .get("resolvedByDid")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(JoinRequestInfo {
        join_request_id,
        conversation_id,
        invite_link_id,
        requester_did,
        requester_device_id,
        recovery_request_id,
        status,
        requested_at,
        expires_at,
        resolved_at,
        resolved_by_did,
        verified_redemption,
    })
}

fn parse_own_join_request_view(view: &Value) -> Result<OwnJoinRequestInfo, MLSError> {
    let join_request_id = view["joinRequestId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing joinRequestId".into()))?
        .to_owned();
    let conversation_id = view["conversationId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing conversationId".into()))?
        .to_owned();
    let sequencer_did = view["sequencerDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing sequencerDid".into()))?
        .to_owned();
    let invite_link_id = view
        .get("inviteLinkId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let status = view["status"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing status".into()))?
        .to_owned();
    let requested_at = view["requestedAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing requestedAt".into()))?
        .to_owned();
    let resolved_at = view
        .get("resolvedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(OwnJoinRequestInfo {
        join_request_id,
        conversation_id,
        sequencer_did,
        invite_link_id,
        status,
        requested_at,
        resolved_at,
    })
}

fn inactive_reason_to_error(reason: Option<&str>) -> MLSError {
    match reason {
        Some("revoked") => MLSError::InvalidState("InviteLinkRevoked".into()),
        Some("expired") => MLSError::InvalidState("InviteLinkExpired".into()),
        Some("exhausted") => MLSError::InvalidState("InviteLinkExhausted".into()),
        Some("closed") => MLSError::InvalidState("ConversationClosed".into()),
        _ => MLSError::InvalidState("InviteLinkNotFound".into()),
    }
}

impl CatbirdMlsClient {
    pub(super) fn retry_pending_invite_secret_uploads(&self) -> Result<(), MLSError> {
        let pending = self
            .db
            .read_tx(|tx| tx.list_account_meta_prefix(INVITE_SECRET_UPLOAD_PREFIX))?;
        for (key, _) in pending {
            if let Some(id) = key.strip_prefix(INVITE_SECRET_UPLOAD_PREFIX) {
                if let Err(error) = self.upload_pending_owner_mailbox_invite_link_secret(id) {
                    tracing::warn!(%error, "OwnerMailbox invite secret upload remains pending");
                }
            }
        }
        Ok(())
    }

    fn require_active_enrolled_device(
        &self,
    ) -> Result<(String, openmls_basic_credential::SignatureKeyPair, i64), MLSError> {
        if self.is_device_pending_approval()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".into(),
            });
        }
        let canonical_dev_id = self.live_device_id()?;
        let (signer, auth_generation) = self.load_enrolled_signer_and_auth_gen()?;
        Ok((canonical_dev_id, signer, auth_generation))
    }

    fn require_active_group_for_invite_admin(
        &self,
        cid: &str,
    ) -> Result<
        (
            String,
            Value,
            Option<String>,
            Option<String>,
            Option<String>,
        ),
        MLSError,
    > {
        self.require_personal_session_for_mls_ops()?;
        CanonicalUuid::parse(cid)
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?;
        let (convo, kind_meta, group_meta, stored_roster) = self.db.read_tx(|tx| {
            let convo = tx.get_conversation(cid)?;
            let kind = tx.get_account_meta(&format!("conversation_kind:{cid}"))?;
            let meta = tx.get_group_metadata(cid)?;
            let roster = stored_roster(tx, cid)?;
            Ok((convo, kind, meta, roster))
        })?;
        let convo = convo.ok_or_else(|| MLSError::InvalidState("ConversationNotFound".into()))?;
        if kind_meta.as_deref() == Some("direct") {
            return Err(MLSError::InvalidState(
                "DirectParticipantMutationForbidden".into(),
            ));
        }
        if stored_roster.is_some() {
            chat_wire::require_active_admin_or_channel_moderator(
                stored_roster.as_ref(),
                kind_meta.as_deref(),
                &self.normalized_did,
                cid,
            )?;
        }
        let prior = self
            .local_coordinates(cid)?
            .ok_or_else(|| MLSError::InvalidState("ConversationNotFound".into()))?;
        if prior["lifecycle"].as_str() != Some("active") {
            return Err(MLSError::InvalidState("conversation is not active".into()));
        }
        let sequencer_did = if convo.sequencer_did.is_empty() {
            self.config.home_ds_did.clone()
        } else {
            convo.sequencer_did
        };
        let default_title = group_meta
            .as_ref()
            .and_then(|m| m.title.clone())
            .or(convo.title)
            .filter(|s| !s.trim().is_empty());
        let default_desc = group_meta
            .and_then(|m| m.description)
            .filter(|s| !s.trim().is_empty());
        Ok((sequencer_did, prior, default_title, default_desc, kind_meta))
    }

    /// Create a zero-trust cryptographic invite link for a group or channel conversation (`Spec §5.2`, `§5.4`).
    ///
    /// Generates a fresh 32-byte `inviteSecret` client-side, derives `pk_inv` and
    /// `invitePreviewKey`, encrypts the group preview under AES-256-GCM, commits only `pk_inv`,
    /// policy, and `previewSha256`/`previewNonce` onto the signed control log, persists the admin
    /// secret in local SQLCipher and `OwnerMailbox` (`blue.catbird.partridge.inviteLinkSecret`),
    /// and returns the canonical `https://catbird.blue/join#...` URL.
    pub fn create_invite_link(
        &self,
        input: CreateInviteLinkInput,
    ) -> Result<InviteLinkInfo, MLSError> {
        let (info, _) = self.create_invite_link_internal(input)?;
        Ok(info)
    }

    /// Create a channel invite link (`maxUses` omitted/unbounded) and return both the
    /// [`InviteLinkInfo`] and the raw base64url 32-byte `inviteSecret` for embedding directly
    /// in `blue.catbird.chat.channel#inviteLinkAccess` (`Spec §5.2`).
    pub(crate) fn create_channel_invite_link_raw(
        &self,
        conversation_id: &str,
        mode: InviteLinkModeDto,
        replace_invite_link_id: Option<String>,
        preview_title: Option<String>,
        preview_description: Option<String>,
    ) -> Result<(InviteLinkInfo, String), MLSError> {
        self.create_invite_link_internal(CreateInviteLinkInput {
            conversation_id: conversation_id.to_owned(),
            mode,
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_invite_link_id,
            preview_title,
            preview_description,
            inviter_handle: None,
        })
    }

    fn create_invite_link_internal(
        &self,
        input: CreateInviteLinkInput,
    ) -> Result<(InviteLinkInfo, String), MLSError> {
        let (canonical_dev_id, signer, auth_generation) = self.require_active_enrolled_device()?;
        let cid = input.conversation_id.trim();
        let (sequencer_did, prior, default_title, default_desc, kind_meta) =
            self.require_active_group_for_invite_admin(cid)?;

        let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("prior coordinate missing stateVersion".into())
        })?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior_sv + 1);

        let allowed_dids = match input.allowed_dids {
            None => None,
            Some(dids) if dids.is_empty() => None,
            Some(dids) => {
                let mut canonical: Vec<String> = dids
                    .iter()
                    .map(|d| {
                        BareDid::parse(d.trim())
                            .map(|b| b.to_string())
                            .map_err(|e| {
                                MLSError::invalid_input(format!("invalid allowedDid: {e}"))
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                canonical.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                canonical.dedup();
                if canonical.len() > invite_link::MAX_INVITE_ALLOWED_DIDS {
                    return Err(MLSError::invalid_input(
                        "allowedDids exceeds maximum of 99 entries",
                    ));
                }
                Some(canonical)
            }
        };

        if let Some(max_uses) = input.max_uses {
            let cap = if kind_meta.as_deref() == Some("channel") {
                2_000u32
            } else {
                invite_link::MAX_INVITE_LINK_USES as u32
            };
            if !(1..=cap).contains(&max_uses) {
                return Err(MLSError::invalid_input(format!(
                    "maxUses must be in 1..={cap}"
                )));
            }
        }
        if let Some(ref exp) = input.expires_at {
            CanonicalTimestamp::parse(exp)
                .map_err(|e| MLSError::invalid_input(format!("invalid expiresAt: {e}")))?;
        }
        let replace_id = match input.replace_invite_link_id.as_deref() {
            Some(id) if !id.trim().is_empty() => {
                let parsed = CanonicalUuid::parse(id.trim()).map_err(|e| {
                    MLSError::invalid_input(format!("invalid replaceInviteLinkId: {e}"))
                })?;
                Some(parsed.to_string())
            }
            _ => None,
        };

        let title = input
            .preview_title
            .filter(|s| !s.trim().is_empty())
            .or(default_title)
            .unwrap_or_else(|| "Group Chat".to_owned());
        let description = input
            .preview_description
            .filter(|s| !s.trim().is_empty())
            .or(default_desc);
        let inviter_handle = input.inviter_handle.filter(|s| !s.trim().is_empty());

        let mode: InviteLinkMode = input.mode.into();
        let mode_str = mode.as_wire_str();
        let signer_key_id = derive_key_id(signer.public());
        let pending_key = invite_link::pending_invite_link_create_key(cid);

        let existing_pending = self
            .db
            .read_tx(|tx| tx.get_account_meta(&pending_key))?
            .and_then(|raw| serde_json::from_str::<invite_link::PendingInviteLinkCreate>(&raw).ok())
            .filter(|p| {
                p.matches_request(
                    &prior,
                    &self.normalized_did,
                    &canonical_dev_id,
                    auth_generation,
                    &signer_key_id,
                    mode_str,
                    &allowed_dids,
                    input.max_uses,
                    &input.expires_at,
                    &replace_id,
                    &title,
                    &description,
                    &inviter_handle,
                )
            });

        let (invite_link_id, secret_record, submitted) = if let Some(pending) = existing_pending {
            (
                pending.invite_link_id,
                pending.secret_record,
                pending.submitted,
            )
        } else {
            let invite_secret: [u8; 32] = self.hooks.random_array::<32>();
            let preview_nonce: [u8; 12] = self.hooks.random_array::<12>();
            let invite_link_id = self.hooks.uuid_v4().to_string();
            let transition_id = self.hooks.uuid_v4().to_string();
            let signed_at = self.hooks.now_rfc3339_millis();

            let keys = invite_link::derive_invite_link_keys(&invite_secret);
            let preview_plaintext = InviteLinkPreviewPlaintext {
                conversation_id: cid.to_owned(),
                title: title.clone(),
                description: description.clone(),
                inviter_handle: inviter_handle.clone(),
            };
            let encrypted_preview = invite_link::encrypt_invite_preview(
                &keys.preview_key,
                &preview_nonce,
                &invite_link_id,
                &sequencer_did,
                &preview_plaintext,
            )?;

            let mut body = json!({
                "$type": "blue.catbird.chat.defs#inviteLinkCreateBody",
                "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-CREATE\0",
                "conversationId": cid,
                "transitionId": transition_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": signer_key_id,
                "authGeneration": auth_generation,
                "prior": prior,
                "next": next,
                "inviteLinkId": invite_link_id,
                "invitePublicKey": STANDARD.encode(keys.public_key),
                "inviteKeyId": keys.key_id,
                "mode": mode_str,
                "previewSha256": STANDARD.encode(encrypted_preview.sha256),
                "previewNonce": STANDARD.encode(encrypted_preview.nonce),
                "idempotencyKey": transition_id,
                "signedAt": signed_at,
            });
            if let Some(ref dids) = allowed_dids {
                body["allowedDids"] = json!(dids);
            }
            if let Some(max_uses) = input.max_uses {
                body["maxUses"] = json!(max_uses);
            }
            if let Some(ref exp) = input.expires_at {
                body["expiresAt"] = json!(exp);
            }
            if let Some(ref replace) = replace_id {
                body["replaceInviteLinkId"] = json!(replace);
            }

            let signed_request = chat_wire::sign_clean_chat_wrapper(
                &self.normalized_did,
                &canonical_dev_id,
                Some(auth_generation),
                CanonicalOperation::CreateInviteLink,
                &body,
                &signer,
            )?;
            let submitted = json!({
                "signedRequest": signed_request,
                "encryptedPreview": { "$bytes": STANDARD.encode(&encrypted_preview.ciphertext) },
            });
            let secret_record = AdminInviteLinkSecretRecord::new(
                invite_link_id.clone(),
                cid.to_owned(),
                sequencer_did.clone(),
                &invite_secret,
                signed_at,
            )?;
            let pending = invite_link::PendingInviteLinkCreate {
                prior: prior.clone(),
                next: next.clone(),
                actor_did: self.normalized_did.clone(),
                actor_device_id: canonical_dev_id.clone(),
                auth_generation,
                key_id: signer_key_id,
                mode: mode_str.to_owned(),
                allowed_dids: allowed_dids.clone(),
                max_uses: input.max_uses,
                expires_at: input.expires_at.clone(),
                replace_id: replace_id.clone(),
                title,
                description,
                inviter_handle,
                invite_link_id: invite_link_id.clone(),
                secret_record: secret_record.clone(),
                submitted: submitted.clone(),
            };
            let stage_ms = self.hooks.now_ms();
            let secret_json = serde_json::to_string(&secret_record)?;
            let pending_json = serde_json::to_string(&pending)?;
            self.db.write_tx(|tx| {
                tx.put_account_meta(
                    &invite_link::local_invite_link_secret_key(&invite_link_id),
                    &secret_json,
                    stage_ms,
                )?;
                tx.put_account_meta(&pending_key, &pending_json, stage_ms)
            })?;
            (invite_link_id, secret_record, submitted)
        };

        let signed_request = &submitted["signedRequest"];
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed_request,
            SignedMutationKind::InviteLinkCreate,
            signer.public(),
        )?;
        let wire_body = serde_json::to_vec(&submitted)
            .map_err(|e| MLSError::Internal(format!("serialize createInviteLink body: {e}")))?;

        let url = format!("{}/xrpc/blue.catbird.chat.createInviteLink", self.ds_base());
        let resp = self.post_json_raw(&url, wire_body)?;
        if resp.status >= 400 {
            let error = chat_response_error(format_args!("POST {url}"), &resp);
            // The delivery service checks for completed replays before reporting expiry.
            if resp.status == 400
                && matches!(&error, MLSError::InvalidState(code) if code == "SignedOperationExpired")
            {
                self.db.write_tx(|tx| {
                    let pending = tx.get_account_meta(&pending_key)?.and_then(|raw| {
                        serde_json::from_str::<invite_link::PendingInviteLinkCreate>(&raw).ok()
                    });
                    if pending.is_some_and(|pending| pending.invite_link_id == invite_link_id) {
                        tx.delete_account_meta(&pending_key)?;
                        // A verified Welcome can install the link independently of its create echo.
                        if !stored_invite_links(tx, cid)?
                            .active
                            .contains_key(&invite_link_id)
                        {
                            forget_local_invite_secret(tx, &invite_link_id)?;
                        }
                    }
                    Ok(())
                })?;
            }
            return Err(error);
        }
        let answer: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse createInviteLink response: {e}")))?;

        let seq = verify_own_answer(&answer, signed_request, cid, INVITE_LINK_CREATED_ENTRY_KIND)?;
        self.verify_control_entry_receipt(
            &sequencer_did,
            cid,
            &answer["entry"],
            seq,
            &verified_body,
            &request_digest,
        )?;

        let secret_bytes = secret_record.invite_secret_bytes()?;
        let invite_url =
            invite_link::encode_invite_link_url(&invite_link_id, &secret_bytes, &sequencer_did)?;
        let next_str = serde_json::to_string(&next)?;
        let verified_link =
            VerifiedActiveInviteLink::from_create_body(&verified_body, seq.max(0) as u64)?;
        let received_at = invite_link::invite_entry_received_at(&answer["entry"])?;
        let now_ms = self.hooks.now_ms();
        let secret_json = serde_json::to_string(&secret_record)?;
        let gap_convo = self.db.write_tx(|tx| {
            let Some(conversation) = invite_answer_conversation(tx, cid, seq, &prior, &next)?
            else {
                return Ok(None);
            };
            let mut table = stored_invite_links(tx, cid)?;
            table.apply_link_created_at(verified_link, replace_id.as_deref(), Some(received_at))?;
            store_invite_links(tx, cid, &table, now_ms)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, now_ms)?;
            tx.put_account_meta(
                &invite_link::local_invite_link_secret_key(&invite_link_id),
                &secret_json,
                now_ms,
            )?;
            queue_invite_secret_upload(tx, &invite_link_id, now_ms)?;
            let pending = tx.get_account_meta(&pending_key)?.and_then(|raw| {
                serde_json::from_str::<invite_link::PendingInviteLinkCreate>(&raw).ok()
            });
            if pending.is_some_and(|pending| pending.invite_link_id == invite_link_id) {
                tx.delete_account_meta(&pending_key)?;
            }
            if let Some(ref old_id) = replace_id {
                forget_local_invite_secret(tx, old_id)?;
            }
            record_invite_answer_cursor(tx, conversation, seq, now_ms)
        })?;
        if let Some(convo) = gap_convo {
            let _ = self.sync_conversation_entries(&canonical_dev_id, &signer, &convo);
        }

        if let Err(err) = self.upload_pending_owner_mailbox_invite_link_secret(&invite_link_id) {
            tracing::warn!(
                %err,
                invite_link_id = %invite_link_id,
                "OwnerMailbox inviteLinkSecret write skipped/deferred; local secret retained"
            );
        }
        if let Some(ref old_id) = replace_id {
            if let Err(err) = self.delete_owner_mailbox_invite_link_secret(old_id) {
                tracing::warn!(
                    %err,
                    replaced_invite_link_id = %old_id,
                    "OwnerMailbox inviteLinkSecret delete for replaced link skipped"
                );
            }
        }

        self.notify_change(PlatformChangeEvent::InviteLinksUpdated {
            conversation_id: cid.to_owned(),
        });
        let raw_secret_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
        let info = parse_invite_link_view(&answer["inviteLink"], &sequencer_did, Some(invite_url))?;
        Ok((info, raw_secret_b64))
    }

    /// Revoke an active group invite link (`Spec §5.4`, `I14`).
    pub fn revoke_invite_link(
        &self,
        conversation_id: &str,
        invite_link_id: &str,
    ) -> Result<(), MLSError> {
        let (canonical_dev_id, signer, auth_generation) = self.require_active_enrolled_device()?;
        let cid = conversation_id.trim();
        let link_id = CanonicalUuid::parse(invite_link_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid inviteLinkId: {e}")))?
            .to_string();
        let (sequencer_did, prior, _, _, _) = self.require_active_group_for_invite_admin(cid)?;
        let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("prior coordinate missing stateVersion".into())
        })?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior_sv + 1);

        let transition_id = self.hooks.uuid_v4().to_string();
        let body = json!({
            "$type": "blue.catbird.chat.defs#inviteLinkRevokeBody",
            "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REVOKE\0",
            "conversationId": cid,
            "inviteLinkId": link_id,
            "transitionId": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "prior": prior,
            "next": next,
            "idempotencyKey": transition_id,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });

        let (answer, sent) = self.submit_own_control_for_authority(
            &canonical_dev_id,
            auth_generation,
            CanonicalOperation::RevokeInviteLink,
            &body,
            &signer,
            Some(&sequencer_did),
        )?;
        let seq = verify_own_answer(&answer, &sent, cid, INVITE_LINK_REVOKED_ENTRY_KIND)?;
        let next_str = serde_json::to_string(&next)?;
        let now_ms = self.hooks.now_ms();
        let gap_convo = self.db.write_tx(|tx| {
            let Some(conversation) = invite_answer_conversation(tx, cid, seq, &prior, &next)?
            else {
                return Ok(None);
            };
            let mut table = stored_invite_links(tx, cid)?;
            table.apply_link_revoked(&link_id);
            store_invite_links(tx, cid, &table, now_ms)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, now_ms)?;
            forget_local_invite_secret(tx, &link_id)?;
            record_invite_answer_cursor(tx, conversation, seq, now_ms)
        })?;
        if let Some(convo) = gap_convo {
            let _ = self.sync_conversation_entries(&canonical_dev_id, &signer, &convo);
        }

        if let Err(err) = self.delete_owner_mailbox_invite_link_secret(&link_id) {
            tracing::warn!(%err, invite_link_id = %link_id, "OwnerMailbox inviteLinkSecret delete skipped");
        }
        self.notify_change(PlatformChangeEvent::InviteLinksUpdated {
            conversation_id: cid.to_owned(),
        });
        Ok(())
    }

    /// Fetch and locally decrypt an invite link's public preview (`Spec §5.2`, `I14`).
    ///
    /// Never leaks `inviteSecret` over the wire: only `inviteLinkId` and `sequencerDid` are sent
    /// to `GET /xrpc/blue.catbird.chat.getInviteLinkPreview`, and `encryptedPreview` is decrypted
    /// locally with `invitePreviewKey`.
    pub fn preview_invite_link(
        &self,
        raw_url_or_fragment: &str,
    ) -> Result<InviteLinkPreviewInfo, MLSError> {
        let parsed = parse_url_or_fragment(raw_url_or_fragment)?;
        let keys = invite_link::derive_invite_link_keys(&parsed.invite_secret);

        let base = self.ds_base();
        let url = if !base.is_empty() {
            format!(
                "{base}/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}&sequencerDid={}",
                encode_query(&parsed.invite_link_id),
                encode_query(&parsed.sequencer_did),
            )
        } else if let Some(host) = parsed.sequencer_did.strip_prefix("did:web:") {
            let host_decoded = host.replace("%3A", ":").replace("%3a", ":");
            format!(
                "https://{host_decoded}/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                encode_query(&parsed.invite_link_id),
            )
        } else {
            return Err(MLSError::invalid_input(
                "home_ds_endpoint is required to preview a did:plc sequencer invite link",
            ));
        };

        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".to_owned(),
            url: url.clone(),
            headers: vec![PlatformHttpHeader {
                name: "accept".to_owned(),
                value: "application/json".to_owned(),
            }],
            body: None,
        })?;
        if resp.status >= 400 {
            return Err(chat_response_error(format_args!("GET {url}"), &resp));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse getInviteLinkPreview response: {e}")))?;
        let active = val["active"].as_bool().ok_or_else(|| {
            MLSError::Cryptography("getInviteLinkPreview missing active boolean".into())
        })?;
        if !active {
            let inactive_reason = val
                .get("inactiveReason")
                .and_then(Value::as_str)
                .map(str::to_owned);
            return Ok(InviteLinkPreviewInfo {
                invite_link_id: parsed.invite_link_id,
                sequencer_did: parsed.sequencer_did,
                active: false,
                inactive_reason,
                mode: None,
                conversation_id: None,
                title: None,
                description: None,
                inviter_handle: None,
                member_count: None,
                expires_at: None,
                restricted_by_allowlist: false,
            });
        }

        let ct = chat_wire::json_bytes(val.get("encryptedPreview").ok_or_else(|| {
            MLSError::Cryptography("active preview missing encryptedPreview".into())
        })?)?;
        let nonce = chat_wire::json_bytes(val.get("previewNonce").ok_or_else(|| {
            MLSError::Cryptography("active preview missing previewNonce".into())
        })?)?;
        let decrypted = invite_link::decrypt_invite_preview(
            &keys.preview_key,
            &nonce,
            &parsed.invite_link_id,
            &parsed.sequencer_did,
            &ct,
        )?;
        let mode = val
            .get("mode")
            .and_then(Value::as_str)
            .map(InviteLinkMode::from_wire_str)
            .transpose()?
            .map(InviteLinkModeDto::from);
        let member_count = val
            .get("memberCount")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let expires_at = val
            .get("expiresAt")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let restricted_by_allowlist = val
            .get("restrictedByAllowlist")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(InviteLinkPreviewInfo {
            invite_link_id: parsed.invite_link_id,
            sequencer_did: parsed.sequencer_did,
            active: true,
            inactive_reason: None,
            mode,
            conversation_id: Some(decrypted.conversation_id),
            title: Some(decrypted.title),
            description: decrypted.description,
            inviter_handle: decrypted.inviter_handle,
            member_count,
            expires_at,
            restricted_by_allowlist,
        })
    }

    /// List group invite links as an active admin, reconstructing shareable `invite_url` values
    /// from local SQLCipher and `OwnerMailbox` (`blue.catbird.partridge.inviteLinkSecret`) for
    /// links owned by this account (`Spec §5.3`).
    pub fn list_invite_links(
        &self,
        conversation_id: &str,
        include_revoked: bool,
    ) -> Result<Vec<InviteLinkInfo>, MLSError> {
        let (canonical_dev_id, signer, _) = self.require_active_enrolled_device()?;
        let cid = conversation_id.trim();
        CanonicalUuid::parse(cid)
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?;

        let sequencer_did = self
            .db
            .read_tx(|tx| tx.get_conversation(cid))?
            .map(|c| c.sequencer_did)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.home_ds_did.clone());

        let mut params = vec![
            ("actorDeviceId", canonical_dev_id.as_str()),
            ("conversationId", cid),
        ];
        if include_revoked {
            params.push(("includeRevoked", "true"));
        }
        let resp = self.query_signed_chat_ds(
            "blue.catbird.chat.listInviteLinks",
            &params,
            &canonical_dev_id,
            &signer,
        )?;
        let links = resp["links"]
            .as_array()
            .ok_or_else(|| MLSError::Cryptography("listInviteLinks missing links array".into()))?;

        // Load locally cached secrets first; query OwnerMailbox once only if an active link is missing locally.
        let mut secret_by_id: BTreeMap<String, AdminInviteLinkSecretRecord> = BTreeMap::new();
        let mut missing_active_secret = false;
        self.db.read_tx(|tx| {
            for view in links {
                let Some(id) = view["inviteLinkId"].as_str() else {
                    continue;
                };
                if let Some(raw) =
                    tx.get_account_meta(&invite_link::local_invite_link_secret_key(id))?
                {
                    if let Ok(rec) = serde_json::from_str::<AdminInviteLinkSecretRecord>(&raw) {
                        secret_by_id.insert(id.to_owned(), rec);
                        continue;
                    }
                }
                if view["status"].as_str() == Some("active")
                    && view["createdByDid"].as_str() == Some(self.normalized_did.as_str())
                {
                    missing_active_secret = true;
                }
            }
            Ok(())
        })?;

        if missing_active_secret {
            if let Ok(mailbox_records) = self.list_owner_mailbox_invite_link_secrets() {
                let now_ms = self.hooks.now_ms();
                let mut to_cache = Vec::new();
                for rec in mailbox_records {
                    if rec.conversation_id == cid {
                        if !secret_by_id.contains_key(&rec.invite_link_id) {
                            to_cache.push(rec.clone());
                        }
                        secret_by_id.insert(rec.invite_link_id.clone(), rec);
                    }
                }
                if !to_cache.is_empty() {
                    let _ = self.db.write_tx(|tx| {
                        for rec in &to_cache {
                            tx.put_account_meta(
                                &invite_link::local_invite_link_secret_key(&rec.invite_link_id),
                                &serde_json::to_string(rec)?,
                                now_ms,
                            )?;
                        }
                        Ok(())
                    });
                }
            }
        }

        let mut out = Vec::with_capacity(links.len());
        for view in links {
            let invite_url = view["inviteLinkId"]
                .as_str()
                .and_then(|id| secret_by_id.get(id))
                .and_then(|rec| {
                    let expected_pk = chat_wire::json_bytes(&view["invitePublicKey"]).ok()?;
                    let secret = rec.invite_secret_bytes().ok()?;
                    let derived = invite_link::derive_invite_link_keys(&secret);
                    if derived.public_key.as_slice() != expected_pk.as_slice() {
                        return None;
                    }
                    rec.invite_url().ok()
                });
            out.push(parse_invite_link_view(view, &sequencer_did, invite_url)?);
        }
        Ok(out)
    }

    /// Redeem a group invite link on the caller's home delivery service (`D1`, `O13`, `Spec §5.4`).
    ///
    /// Rejects `pending_approval` devices with `DevicePendingApproval`, fetches & decrypts the
    /// preview to learn `conversationId`, mints a fresh dedicated KeyPackage persisted in local
    /// SQLCipher, signs both `sk_inv` `linkProofSignature` and the device-signed
    /// `#inviteLinkRedemptionBody`, and handles `joinedAwaitingLeaf`, `joinRequested`, and
    /// `alreadyParticipant`.
    /// Redeem a channel invite using raw `{ inviteLinkId, inviteSecret }` read directly from a
    /// `blue.catbird.chat.channel` Space record (no `#fragment` URL required, `Spec §5.2`),
    /// threading `(group_did, channel_space_uri)` so OD-1C transitions attach a fresh single-use
    /// `delegationToken` proactively and reactively retry once on `ChannelAuthorizationRequired`.
    pub(crate) fn redeem_channel_invite_secret(
        &self,
        invite_link_id: &str,
        invite_secret_b64: &str,
        sequencer_did: &str,
        channel_space: Option<(&str, &str)>,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let raw_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(invite_secret_b64.trim())
            .or_else(|_| STANDARD.decode(invite_secret_b64.trim()))
            .map_err(|e| MLSError::invalid_input(format!("invalid channel inviteSecret: {e}")))?;
        let secret: [u8; invite_link::INVITE_SECRET_LEN] = raw_bytes
            .try_into()
            .map_err(|_| MLSError::invalid_input("channel inviteSecret must decode to 32 bytes"))?;
        let bare_seq = chat_wire::bare_sequencer_did(sequencer_did);
        let url = invite_link::encode_invite_link_url(invite_link_id.trim(), &secret, bare_seq)?;
        self.redeem_invite_link_with_channel_space(&url, channel_space)
    }

    /// Join an OD-1C workspace channel (or submit an `approvalRequired` knock keyed by
    /// `(conversationId, requesterDid)` without requiring `inviteLinkId` or `inviteSecret`,
    /// `Spec §5.2`, `§11 Phase 4`).
    pub fn join_channel_with_delegation(
        &self,
        input: crate::workspaces::JoinChannelOd1cInput,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let (canonical_dev_id, signer, auth_generation) = self.require_active_enrolled_device()?;
        let cid = CanonicalUuid::parse(input.conversation_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?
            .to_string();
        let bare_seq = BareDid::parse(chat_wire::bare_sequencer_did(input.sequencer_did.trim()))
            .map_err(|e| MLSError::invalid_input(format!("invalid sequencerDid: {e}")))?
            .to_string();
        let parsed_group_did =
            crate::workspaces::channel_space_group_did(&input.channel_space_uri)?;
        let bare_group_did = crate::client::did_url::bare_did(input.group_did.trim()).to_owned();
        if parsed_group_did != bare_group_did {
            return Err(MLSError::invalid_input(format!(
                "channelSpaceUri authority `{parsed_group_did}` does not match groupDid `{bare_group_did}`"
            )));
        }

        // Record expected two-way binding so spoofed Welcomes fail closed upon admission.
        self.record_expected_channel_binding(
            &cid,
            &bare_group_did,
            &input.channel_space_uri,
            &input.channel_rkey,
            &bare_seq,
        )?;

        // Honor any active `429 Retry-After` window in SQLCipher before calling PDS or `mls-ds`
        // (never spin, never grant stale-allow on joins).
        self.enforce_channel_auth_retry_after_window(&input.channel_space_uri)?;

        // Always mint a fresh dedicated single-use delegation token for join/knock.
        let delegation_token =
            self.mint_channel_delegation_token(&input.channel_space_uri, &bare_group_did)?;

        // Mint one dedicated fresh KeyPackage and persist its private material in SQLCipher.
        let (kp_ref, kp_artifact) = self.db.write_tx(|tx| {
            let now_secs = self.hooks.now_secs();
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let scoped_id = format!("{}#{}", self.normalized_did, canonical_dev_id);
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: signer.public().into(),
            };
            let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
            let bundle = super::partridge_leaf_ext::apply_partridge_leaf_ext_to_kp_builder(
                KeyPackage::builder().key_package_lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + INVITE_JOIN_KP_LIFETIME_SECS,
                )),
                own_partridge_ext.as_ref(),
            )?
            .build(CIPHERSUITE, &provider, &signer, cred_with_key)
            .map_err(|e| MLSError::Cryptography(format!("build OD-1C channel-join KP: {e:?}")))?;
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .map_err(|e| {
                    MLSError::Internal(format!("serialize OD-1C channel-join KP: {e:?}"))
                })?;
            let kp_ref_vec = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .map_err(|e| {
                    MLSError::Cryptography(format!("OD-1C channel-join KP hash_ref: {e:?}"))
                })?
                .as_slice()
                .to_vec();
            let kp_ref: [u8; 32] = kp_ref_vec
                .try_into()
                .map_err(|_| MLSError::Cryptography("keyPackageRef must be 32 bytes".into()))?;
            let sha_b64 = STANDARD.encode(Sha256::digest(&kp_bytes));
            let artifact = json!({
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                "sha256": { "$bytes": sha_b64 },
                "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            });
            Ok((kp_ref, artifact))
        })?;

        let transition_id = self.hooks.uuid_v4().to_string();
        let recovery_request_id = self.hooks.uuid_v4().to_string();
        let signed_at = self.hooks.now_rfc3339_millis();
        let body = crate::workspaces::build_linkless_channel_redemption_body(
            &cid,
            &bare_seq,
            &transition_id,
            &self.normalized_did,
            &canonical_dev_id,
            &derive_key_id(signer.public()),
            auth_generation,
            &recovery_request_id,
            &STANDARD.encode(kp_ref),
            &signed_at,
        );
        let signed_request = chat_wire::sign_clean_chat_wrapper(
            &self.normalized_did,
            &canonical_dev_id,
            Some(auth_generation),
            CanonicalOperation::RedeemInviteLink,
            &body,
            &signer,
        )?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &signed_request,
            SignedMutationKind::InviteLinkRedemption,
            signer.public(),
        )?;

        let mut outer = serde_json::Map::new();
        outer.insert("signedRequest".to_owned(), signed_request.clone());
        outer.insert("keyPackage".to_owned(), kp_artifact);
        outer.insert("delegationToken".to_owned(), json!(delegation_token));
        if input.approval_required {
            outer.insert("approvalRequired".to_owned(), json!(true));
        }
        let wire_body = serde_json::to_vec(&Value::Object(outer)).map_err(|e| {
            MLSError::Internal(format!("serialize OD-1C redeemInviteLink body: {e}"))
        })?;

        let url = format!("{}/xrpc/blue.catbird.chat.redeemInviteLink", self.ds_base());
        let resp = self.post_json_raw(&url, wire_body)?;
        if resp.status >= 400 {
            let now_ms = self.hooks.now_ms();
            if let Some(kind) = crate::workspaces::classify_od1c_wire_error(&resp) {
                match kind {
                    crate::workspaces::ChannelDelegationErrorKind::RateLimitExceeded {
                        retry_after_seconds,
                    } => {
                        let _ = self.db.write_tx(|tx| {
                            tx.record_channel_auth_rate_limited(
                                &self.normalized_did,
                                &input.channel_space_uri,
                                &bare_group_did,
                                now_ms,
                                retry_after_seconds,
                            )
                        });
                    }
                    crate::workspaces::ChannelDelegationErrorKind::ChannelAccessDenied
                    | crate::workspaces::ChannelDelegationErrorKind::DelegationTokenRejected => {
                        let _ = self.db.write_tx(|tx| {
                            tx.invalidate_channel_delegation_lease(
                                &self.normalized_did,
                                &input.channel_space_uri,
                                &bare_group_did,
                                now_ms,
                            )
                        });
                    }
                    _ => {}
                }
                return Err(crate::workspaces::od1c_error_to_mls_error(
                    kind,
                    &input.channel_space_uri,
                    None,
                    None,
                ));
            }
            return Err(super::live_plane::chat_response_error(
                format_args!("POST {url}"),
                &resp,
            ));
        }
        let answer: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse redeemInviteLink response: {e}")))?;

        // Verified delegation join/knock populates the proactive ~4.5m Space lease in SQLCipher.
        let _ = self.record_delegation_lease(
            &input.channel_space_uri,
            &bare_group_did,
            Some(crate::workspaces::OD1C_PROACTIVE_LEASE_TTL_MS),
        );

        let outcome_str = answer["outcome"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("redeemInviteLink missing outcome".into()))?;
        match outcome_str {
            "joinedAwaitingLeaf" => {
                let seq = verify_own_answer(
                    &answer,
                    &signed_request,
                    &cid,
                    INVITE_LINK_REDEMPTION_ENTRY_KIND,
                )?;
                self.verify_control_entry_receipt(
                    &bare_seq,
                    &cid,
                    &answer["entry"],
                    seq,
                    &verified_body,
                    &request_digest,
                )?;
                let recovery_view = answer.get("recovery").ok_or_else(|| {
                    MLSError::Cryptography("joinedAwaitingLeaf answer missing recovery".into())
                })?;
                let record = chat_wire::own_leaf_recovery_record(
                    recovery_view,
                    &cid,
                    &self.normalized_did,
                    &canonical_dev_id,
                )?;
                if record["recoveryRequestId"].as_str() != Some(recovery_request_id.as_str()) {
                    return Err(MLSError::Cryptography(
                        "redeemInviteLink recovery view recoveryRequestId mismatch".into(),
                    ));
                }
                let now_ms = self.hooks.now_ms();
                self.db.write_tx(|tx| {
                    tx.put_account_meta(
                        &chat_wire::own_leaf_recovery_key(&cid),
                        &record.to_string(),
                        now_ms,
                    )
                })?;
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinedAwaitingLeaf,
                    conversation_id: cid,
                    sequencer_did: bare_seq,
                    invite_link_id: String::new(),
                    recovery_request_id: Some(recovery_request_id),
                    join_request: None,
                })
            }
            "joinRequested" => {
                let jr = parse_join_request_view(&answer["joinRequest"], true)?;
                self.notify_change(PlatformChangeEvent::JoinRequestsUpdated {
                    conversation_id: cid.clone(),
                    join_request_id: jr.join_request_id.clone(),
                    kind: "requested".to_owned(),
                });
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinRequested,
                    conversation_id: cid,
                    sequencer_did: bare_seq,
                    invite_link_id: String::new(),
                    recovery_request_id: None,
                    join_request: Some(jr),
                })
            }
            "alreadyParticipant" => Ok(RedeemInviteLinkResult {
                outcome: RedeemInviteLinkOutcomeDto::AlreadyParticipant,
                conversation_id: cid,
                sequencer_did: bare_seq,
                invite_link_id: String::new(),
                recovery_request_id: None,
                join_request: None,
            }),
            other => Err(MLSError::Cryptography(format!(
                "unknown redeemInviteLink outcome: {other}"
            ))),
        }
    }

    pub fn redeem_invite_link(
        &self,
        raw_url_or_fragment: &str,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        self.redeem_invite_link_with_channel_space(raw_url_or_fragment, None)
    }

    fn redeem_invite_link_with_channel_space(
        &self,
        raw_url_or_fragment: &str,
        channel_space: Option<(&str, &str)>,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let (canonical_dev_id, signer, auth_generation) = self.require_active_enrolled_device()?;
        let parsed = parse_url_or_fragment(raw_url_or_fragment)?;
        let preview = self.preview_invite_link(raw_url_or_fragment)?;
        if !preview.active {
            return Err(inactive_reason_to_error(preview.inactive_reason.as_deref()));
        }
        let cid = preview.conversation_id.ok_or_else(|| {
            MLSError::Cryptography("active invite link preview missing conversationId".into())
        })?;
        let keys = invite_link::derive_invite_link_keys(&parsed.invite_secret);

        // Resolve OD-1C channel `(group_did, channel_space_uri)` from caller or persisted
        // `expected_channel_binding:{cid}` so legacy `inviteLinkAccess` transitions seamlessly
        // authenticate with `delegationToken` against Wave 4 `mls-ds`.
        let resolved_channel_space: Option<(String, String)> = match channel_space {
            Some((group_did, space_uri)) => {
                let bare_group = crate::client::did_url::bare_did(group_did.trim()).to_owned();
                Some((bare_group, space_uri.trim().to_owned()))
            }
            None => self.db.read_tx(|tx| {
                Ok(tx
                    .get_account_meta(&format!("expected_channel_binding:{cid}"))?
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .and_then(|v| {
                        Some((
                            crate::client::did_url::bare_did(v.get("groupDid")?.as_str()?)
                                .to_owned(),
                            v.get("channelSpaceUri")?.as_str()?.to_owned(),
                        ))
                    }))
            })?,
        };
        if let Some((_, ref space_uri)) = resolved_channel_space {
            self.enforce_channel_auth_retry_after_window(space_uri)?;
        }

        // Mint one dedicated fresh KeyPackage and persist its private material in SQLCipher.
        let (kp_ref, kp_artifact) = self.db.write_tx(|tx| {
            let now_secs = self.hooks.now_secs();
            let storage = OpenMlsKvStorage::new(RusqliteKvBackend(tx.conn()));
            let provider = self.hooks.openmls_provider(storage);
            let scoped_id = format!("{}#{}", self.normalized_did, canonical_dev_id);
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: signer.public().into(),
            };
            let own_partridge_ext = self.own_partridge_leaf_ext_for_emission(tx)?;
            let bundle = super::partridge_leaf_ext::apply_partridge_leaf_ext_to_kp_builder(
                KeyPackage::builder().key_package_lifetime(Lifetime::init(
                    now_secs.saturating_sub(60),
                    now_secs + INVITE_JOIN_KP_LIFETIME_SECS,
                )),
                own_partridge_ext.as_ref(),
            )?
            .build(CIPHERSUITE, &provider, &signer, cred_with_key)
            .map_err(|e| MLSError::Cryptography(format!("build invite-join KP: {e:?}")))?;
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize invite-join KP: {e:?}")))?;
            let kp_ref_vec = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .map_err(|e| MLSError::Cryptography(format!("invite-join KP hash_ref: {e:?}")))?
                .as_slice()
                .to_vec();
            let kp_ref: [u8; 32] = kp_ref_vec
                .try_into()
                .map_err(|_| MLSError::Cryptography("keyPackageRef must be 32 bytes".into()))?;
            let sha_b64 = STANDARD.encode(Sha256::digest(&kp_bytes));
            let artifact = json!({
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                "sha256": { "$bytes": sha_b64 },
                "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            });
            Ok((kp_ref, artifact))
        })?;

        let transition_id = self.hooks.uuid_v4().to_string();
        let recovery_request_id = self.hooks.uuid_v4().to_string();
        let signed_at = self.hooks.now_rfc3339_millis();
        let link_proof_sig = invite_link::sign_invite_link_proof(
            &keys.signing_seed,
            &InviteLinkProofInput {
                actor_device_id: &canonical_dev_id,
                actor_did: &self.normalized_did,
                conversation_id: &cid,
                invite_link_id: &parsed.invite_link_id,
                key_package_ref: &kp_ref,
                recovery_request_id: &recovery_request_id,
                sequencer_did: &parsed.sequencer_did,
                transition_id: &transition_id,
            },
        )?;

        let body = json!({
            "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
            "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\0",
            "conversationId": cid,
            "sequencerDid": parsed.sequencer_did,
            "inviteLinkId": parsed.invite_link_id,
            "transitionId": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "recoveryRequestId": recovery_request_id,
            "keyPackageRef": STANDARD.encode(kp_ref),
            "linkProofSignature": STANDARD.encode(link_proof_sig),
            "idempotencyKey": transition_id,
            "signedAt": signed_at,
        });

        let signed_request = chat_wire::sign_clean_chat_wrapper(
            &self.normalized_did,
            &canonical_dev_id,
            Some(auth_generation),
            CanonicalOperation::RedeemInviteLink,
            &body,
            &signer,
        )?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &signed_request,
            SignedMutationKind::InviteLinkRedemption,
            signer.public(),
        )?;

        let base_wire_body = serde_json::to_vec(&json!({
            "signedRequest": signed_request,
            "keyPackage": kp_artifact,
        }))
        .map_err(|e| MLSError::Internal(format!("serialize redeemInviteLink body: {e}")))?;

        // D1: ALWAYS submit to caller's home DS.
        let url = format!("{}/xrpc/blue.catbird.chat.redeemInviteLink", self.ds_base());
        let resp = if let Some((ref group_did, ref space_uri)) = resolved_channel_space {
            let od1c_active =
                self.is_od1c_enforcement_enabled()? || self.is_channel_od1c_enabled(&cid)?;
            let mut attached_token = false;
            let req_body = if od1c_active {
                let tok = self.mint_channel_delegation_token(space_uri, group_did)?;
                attached_token = true;
                crate::workspaces::inject_delegation_token_into_request_json(&base_wire_body, &tok)?
            } else {
                base_wire_body.clone()
            };
            let mut resp = self.post_json_raw(&url, req_body)?;
            // Reactive single-retry during OD-1A -> OD-1C transition if `mls-ds` requires a
            // delegation token on a legacy `inviteLinkAccess` channel record.
            if resp.status >= 400
                && !attached_token
                && matches!(
                    crate::workspaces::classify_od1c_wire_error(&resp),
                    Some(
                        crate::workspaces::ChannelDelegationErrorKind::ChannelAuthorizationRequired
                    )
                )
            {
                let now_ms = self.hooks.now_ms();
                let _ = self.db.write_tx(|tx| {
                    tx.invalidate_channel_delegation_lease(
                        &self.normalized_did,
                        space_uri,
                        group_did,
                        now_ms,
                    )
                });
                let fresh_tok = self.mint_channel_delegation_token(space_uri, group_did)?;
                attached_token = true;
                let retry_body = crate::workspaces::inject_delegation_token_into_request_json(
                    &base_wire_body,
                    &fresh_tok,
                )?;
                resp = self.post_json_raw(&url, retry_body)?;
            }
            if resp.status >= 400 {
                let now_ms = self.hooks.now_ms();
                if let Some(kind) = crate::workspaces::classify_od1c_wire_error(&resp) {
                    match kind {
                        crate::workspaces::ChannelDelegationErrorKind::RateLimitExceeded {
                            retry_after_seconds,
                        } => {
                            let _ = self.db.write_tx(|tx| {
                                tx.record_channel_auth_rate_limited(
                                    &self.normalized_did,
                                    space_uri,
                                    group_did,
                                    now_ms,
                                    retry_after_seconds,
                                )
                            });
                        }
                        crate::workspaces::ChannelDelegationErrorKind::ChannelAccessDenied
                        | crate::workspaces::ChannelDelegationErrorKind::DelegationTokenRejected => {
                            let _ = self.db.write_tx(|tx| {
                                tx.invalidate_channel_delegation_lease(
                                    &self.normalized_did,
                                    space_uri,
                                    group_did,
                                    now_ms,
                                )
                            });
                        }
                        _ => {}
                    }
                    return Err(crate::workspaces::od1c_error_to_mls_error(
                        kind, space_uri, None, None,
                    ));
                }
                return Err(super::live_plane::chat_response_error(
                    format_args!("POST {url}"),
                    &resp,
                ));
            }
            if attached_token {
                let _ = self.record_delegation_lease(
                    space_uri,
                    group_did,
                    Some(crate::workspaces::OD1C_PROACTIVE_LEASE_TTL_MS),
                );
            }
            resp
        } else {
            self.execute_json_post(url, base_wire_body)?
        };
        let answer: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Internal(format!("parse redeemInviteLink response: {e}")))?;

        let outcome_str = answer["outcome"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("redeemInviteLink missing outcome".into()))?;
        match outcome_str {
            "joinedAwaitingLeaf" => {
                let seq = verify_own_answer(
                    &answer,
                    &signed_request,
                    &cid,
                    INVITE_LINK_REDEMPTION_ENTRY_KIND,
                )?;
                self.verify_control_entry_receipt(
                    &parsed.sequencer_did,
                    &cid,
                    &answer["entry"],
                    seq,
                    &verified_body,
                    &request_digest,
                )?;
                let recovery_view = answer.get("recovery").ok_or_else(|| {
                    MLSError::Cryptography("joinedAwaitingLeaf answer missing recovery".into())
                })?;
                let record = chat_wire::own_leaf_recovery_record(
                    recovery_view,
                    &cid,
                    &self.normalized_did,
                    &canonical_dev_id,
                )?;
                if record["recoveryRequestId"].as_str() != Some(recovery_request_id.as_str()) {
                    return Err(MLSError::Cryptography(
                        "redeemInviteLink recovery view recoveryRequestId mismatch".into(),
                    ));
                }
                let now_ms = self.hooks.now_ms();
                self.db.write_tx(|tx| {
                    tx.put_account_meta(
                        &chat_wire::own_leaf_recovery_key(&cid),
                        &record.to_string(),
                        now_ms,
                    )
                })?;
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinedAwaitingLeaf,
                    conversation_id: cid,
                    sequencer_did: parsed.sequencer_did,
                    invite_link_id: parsed.invite_link_id,
                    recovery_request_id: Some(recovery_request_id),
                    join_request: None,
                })
            }
            "joinRequested" => {
                let jr = parse_join_request_view(&answer["joinRequest"], true)?;
                self.notify_change(PlatformChangeEvent::JoinRequestsUpdated {
                    conversation_id: cid.clone(),
                    join_request_id: jr.join_request_id.clone(),
                    kind: "requested".to_owned(),
                });
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinRequested,
                    conversation_id: cid,
                    sequencer_did: parsed.sequencer_did,
                    invite_link_id: parsed.invite_link_id,
                    recovery_request_id: None,
                    join_request: Some(jr),
                })
            }
            "alreadyParticipant" => Ok(RedeemInviteLinkResult {
                outcome: RedeemInviteLinkOutcomeDto::AlreadyParticipant,
                conversation_id: cid,
                sequencer_did: parsed.sequencer_did,
                invite_link_id: parsed.invite_link_id,
                recovery_request_id: None,
                join_request: None,
            }),
            other => Err(MLSError::Cryptography(format!(
                "unknown redeemInviteLink outcome: {other}"
            ))),
        }
    }

    /// Resolve a pending `approvalRequired` join request as an active admin (`Spec §5.4`, `§5.5`).
    ///
    /// When `approve == true`:
    /// 1. Independently verifies the requester's embedded `#signedInviteLinkRedemption` (PDS
    ///    device key + `pk_inv` `linkProofSignature` + local `VerifiedInviteLinkTable` policy).
    /// 2. Signs and submits `#joinRequestApproveBody` committing `joinRequestDigest`.
    /// 3. Verifies own answer + `I13` receipt, updates local coordinates, verified roster, and
    ///    `VerifiedInviteLinkTable`.
    /// 4. Immediately invokes `fulfill_leaf_recovery` in the same operation so the approved
    ///    requester receives their MLS Welcome without waiting for a separate sync cycle.
    ///
    /// When `approve == false`, signs `#joinRequestRejectBody` off-coordinate (zero `stateVersion`
    /// bump).
    pub fn resolve_join_request(
        &self,
        conversation_id: &str,
        join_request_id: &str,
        approve: bool,
    ) -> Result<ResolveJoinRequestResult, MLSError> {
        let (canonical_dev_id, signer, auth_generation) = self.require_active_enrolled_device()?;
        let cid = conversation_id.trim();
        let jr_id = CanonicalUuid::parse(join_request_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid joinRequestId: {e}")))?
            .to_string();
        let (sequencer_did, prior, _, _, _) = self.require_active_group_for_invite_admin(cid)?;

        let transition_id = self.hooks.uuid_v4().to_string();
        let signed_at = self.hooks.now_rfc3339_millis();

        if !approve {
            let body = json!({
                "$type": "blue.catbird.chat.defs#joinRequestRejectBody",
                "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-REJECT\0",
                "conversationId": cid,
                "joinRequestId": jr_id,
                "decision": "reject",
                "transitionId": transition_id,
                "actorDid": self.normalized_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_generation,
                "idempotencyKey": transition_id,
                "signedAt": signed_at,
            });
            let answer = self.submit_signed_chat_op(
                &canonical_dev_id,
                Some(auth_generation),
                CanonicalOperation::ResolveJoinRequest,
                &body,
                &signer,
            )?;
            let jr = parse_join_request_view(&answer["joinRequest"], false)?;
            self.notify_change(PlatformChangeEvent::JoinRequestsUpdated {
                conversation_id: cid.to_owned(),
                join_request_id: jr.join_request_id.clone(),
                kind: "rejected".to_owned(),
            });
            return Ok(ResolveJoinRequestResult {
                join_request: jr,
                approved: false,
                fulfilled_welcome: false,
            });
        }

        // Approve path: fetch pending join request and independently verify requester's redemption.
        let list_resp = self.query_signed_chat_ds(
            "blue.catbird.chat.listJoinRequests",
            &[
                ("actorDeviceId", canonical_dev_id.as_str()),
                ("conversationId", cid),
            ],
            &canonical_dev_id,
            &signer,
        )?;
        let target_req = list_resp["requests"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|item| item["joinRequestId"].as_str() == Some(jr_id.as_str()))
            })
            .ok_or_else(|| MLSError::InvalidState("JoinRequestNotFound".into()))?;

        let signed_redemption = target_req.get("signedRedemption").ok_or_else(|| {
            MLSError::Cryptography("O8: joinRequestView missing signedRedemption".into())
        })?;
        let req_did = signed_redemption
            .pointer("/body/actorDid")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::Cryptography("O8: signedRedemption missing actorDid".into())
            })?;
        let req_dev = signed_redemption
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::Cryptography("O8: signedRedemption missing actorDeviceId".into())
            })?;
        let empty_keys = BTreeMap::new();
        let req_key = self.pds_device_key(req_did, req_dev, &empty_keys)?;
        let (verified_redemption, redemption_digest) =
            chat_wire::verify_signed_mutation_body_and_digest(
                signed_redemption,
                SignedMutationKind::InviteLinkRedemption,
                &req_key,
            )?;
        let view_digest =
            chat_wire::json_bytes(target_req.get("redemptionDigest").ok_or_else(|| {
                MLSError::Cryptography("joinRequestView missing redemptionDigest".into())
            })?)?;
        if view_digest.as_slice() != redemption_digest {
            return Err(MLSError::Cryptography(
                "O8: joinRequestView redemptionDigest does not match signedRedemption".into(),
            ));
        }

        let invite_link_id_opt = verified_redemption
            .get("inviteLinkId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let kp_ref = self.db.read_tx(|tx| {
            if let Some(invite_link_id) = invite_link_id_opt {
                let table = stored_invite_links(tx, cid)?;
                let link = table.active.get(invite_link_id).ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "O8: invite link {invite_link_id} is not active in local verified state"
                    ))
                })?;
                let kp_ref = invite_link::verify_redemption_proof_against_link(
                    cid,
                    &sequencer_did,
                    &verified_redemption,
                    link,
                )?;
                invite_link::verify_join_request_view_binding(
                    cid,
                    target_req,
                    &verified_redemption,
                    kp_ref,
                )?;
                let already_pending = stored_roster(tx, cid)?
                    .as_ref()
                    .and_then(|r| r.get(req_did))
                    .is_some_and(|row| row["status"] == "pending");
                let expected_mode = if already_pending {
                    None
                } else {
                    Some(InviteLinkMode::ApprovalRequired)
                };
                link.check_redemption_policy(req_did, &signed_at, expected_mode)?;
                Ok(kp_ref)
            } else {
                // Linkless OD-1C channel `approvalRequired` knock keyed by `(conversationId, requesterDid)`.
                // Strictly forbidden on non-channel conversations!
                let is_channel = tx
                    .get_account_meta(&format!("conversation_kind:{cid}"))?
                    .is_some_and(|k| k == "channel");
                if !is_channel {
                    return Err(MLSError::Cryptography(
                        "signedRedemption missing inviteLinkId on non-channel conversation".into(),
                    ));
                }
                if verified_redemption["conversationId"].as_str() != Some(cid)
                    || verified_redemption["sequencerDid"].as_str() != Some(sequencer_did.as_str())
                {
                    return Err(MLSError::Cryptography(
                        "O8: OD-1C signedRedemption conversationId/sequencerDid mismatch".into(),
                    ));
                }
                let kp_ref: [u8; 32] = chat_wire::json_bytes(
                    verified_redemption.get("keyPackageRef").ok_or_else(|| {
                        MLSError::Cryptography(
                            "OD-1C signedRedemption missing keyPackageRef".into(),
                        )
                    })?,
                )?
                .try_into()
                .map_err(|_| {
                    MLSError::Cryptography(
                        "OD-1C signedRedemption keyPackageRef must be 32 bytes".into(),
                    )
                })?;
                invite_link::verify_linkless_join_request_view_binding(
                    cid,
                    target_req,
                    &verified_redemption,
                    kp_ref,
                )?;
                Ok(kp_ref)
            }
        })?;

        let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("prior coordinate missing stateVersion".into())
        })?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior_sv + 1);
        let next_gen = next["generation"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("next coordinate missing generation".into()))?;

        let body = json!({
            "$type": "blue.catbird.chat.defs#joinRequestApproveBody",
            "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\0",
            "conversationId": cid,
            "joinRequestId": jr_id,
            "joinRequestDigest": STANDARD.encode(redemption_digest),
            "decision": "approve",
            "transitionId": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "prior": prior,
            "next": next,
            "idempotencyKey": transition_id,
            "signedAt": signed_at,
        });

        let (answer, sent) = self.submit_own_control_for_authority(
            &canonical_dev_id,
            auth_generation,
            CanonicalOperation::ResolveJoinRequest,
            &body,
            &signer,
            Some(&sequencer_did),
        )?;
        let seq = verify_own_answer(&answer, &sent, cid, JOIN_REQUEST_APPROVED_ENTRY_KIND)?;
        let received_at = invite_link::invite_entry_received_at(&answer["entry"])?;
        let authorization = answer
            .get("recovery")
            .or_else(|| answer["entry"].get("recovery"))
            .filter(|v| !v.is_null())
            .map(|recovery| {
                if invite_link_id_opt.is_some() {
                    invite_link::verified_join_add_from_entry(
                        cid,
                        &verified_redemption,
                        recovery,
                        kp_ref,
                        next_gen,
                        Some(&jr_id),
                        seq.max(0) as u64,
                    )
                } else {
                    invite_link::verified_linkless_join_add_from_entry(
                        cid,
                        &verified_redemption,
                        recovery,
                        kp_ref,
                        next_gen,
                        Some(&jr_id),
                        seq.max(0) as u64,
                    )
                }
            })
            .transpose()?;
        let recovery_request_id = authorization
            .as_ref()
            .map(|auth| auth.recovery_request_id.clone());

        let next_str = serde_json::to_string(&next)?;
        let now_ms = self.hooks.now_ms();
        let gap_convo = self.db.write_tx(|tx| {
            let Some(conversation) = invite_answer_conversation(tx, cid, seq, &prior, &next)?
            else {
                return Ok(None);
            };
            let mut table = stored_invite_links(tx, cid)?;
            if let Some(invite_link_id) = invite_link_id_opt {
                let already_pending = stored_roster(tx, cid)?
                    .as_ref()
                    .and_then(|r| r.get(req_did))
                    .is_some_and(|row| row["status"] == "pending");
                let expected_mode = if already_pending {
                    None
                } else {
                    Some(InviteLinkMode::ApprovalRequired)
                };
                table.apply_verified_redemption(
                    invite_link_id,
                    expected_mode,
                    req_did,
                    received_at,
                    authorization,
                )?;
            } else {
                table.record_linkless_join_add(authorization);
            }
            store_invite_links(tx, cid, &table, now_ms)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, now_ms)?;
            apply_verified_invite_admission(tx, cid, req_did, seq, now_ms)?;
            record_invite_answer_cursor(tx, conversation, seq, now_ms)
        })?;
        if let Some(convo) = gap_convo {
            let _ = self.sync_conversation_entries(&canonical_dev_id, &signer, &convo);
        }

        // Immediately fulfill the promoted joinAdd recovery in the same operation (`Spec §5.5`).
        let fulfilled_welcome = if let Some(recovery_request_id) = recovery_request_id.as_deref() {
            match self.fulfill_approved_invite_request(
                cid,
                &canonical_dev_id,
                &signer,
                auth_generation,
                recovery_request_id,
            ) {
                Ok(fulfilled) => fulfilled,
                Err(err) => {
                    tracing::warn!(
                        %err,
                        conversation_id = %cid,
                        join_request_id = %jr_id,
                        "immediate post-approve joinAdd fulfillment deferred to next sync"
                    );
                    false
                }
            }
        } else {
            false
        };

        self.notify_change(PlatformChangeEvent::InviteLinksUpdated {
            conversation_id: cid.to_owned(),
        });
        self.notify_change(PlatformChangeEvent::JoinRequestsUpdated {
            conversation_id: cid.to_owned(),
            join_request_id: jr_id.clone(),
            kind: "approved".to_owned(),
        });
        let jr = parse_join_request_view(&answer["joinRequest"], true)?;
        Ok(ResolveJoinRequestResult {
            join_request: jr,
            approved: true,
            fulfilled_welcome,
        })
    }

    /// Withdraw one of this account's own pending `approvalRequired` join requests (`D1`, `O13`).
    pub fn withdraw_join_request(
        &self,
        conversation_id: &str,
        sequencer_did: &str,
        join_request_id: &str,
    ) -> Result<OwnJoinRequestInfo, MLSError> {
        let (canonical_dev_id, signer, auth_generation) = self.require_active_enrolled_device()?;
        let cid = CanonicalUuid::parse(conversation_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?
            .to_string();
        let seq_did = BareDid::parse(sequencer_did.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid sequencerDid: {e}")))?
            .to_string();
        let jr_id = CanonicalUuid::parse(join_request_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid joinRequestId: {e}")))?
            .to_string();
        let transition_id = self.hooks.uuid_v4().to_string();

        let body = json!({
            "$type": "blue.catbird.chat.defs#joinRequestWithdrawBody",
            "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\0",
            "conversationId": cid,
            "sequencerDid": seq_did,
            "joinRequestId": jr_id,
            "transitionId": transition_id,
            "actorDid": self.normalized_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_generation,
            "idempotencyKey": transition_id,
            "signedAt": self.hooks.now_rfc3339_millis(),
        });

        let answer = self.submit_signed_chat_op(
            &canonical_dev_id,
            Some(auth_generation),
            CanonicalOperation::WithdrawJoinRequest,
            &body,
            &signer,
        )?;
        let out = parse_own_join_request_view(&answer["joinRequest"])?;
        self.notify_change(PlatformChangeEvent::JoinRequestsUpdated {
            conversation_id: out.conversation_id.clone(),
            join_request_id: out.join_request_id.clone(),
            kind: "withdrawn".to_owned(),
        });
        Ok(out)
    }

    /// List pending `approvalRequired` join requests for a group as an active admin (`D1`).
    ///
    /// Independently checks each request's embedded `#signedInviteLinkRedemption` against the
    /// requester's PDS device key and the local `VerifiedInviteLinkTable`'s `pk_inv` to set
    /// `verified_redemption`.
    pub fn list_join_requests(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<JoinRequestInfo>, MLSError> {
        let (canonical_dev_id, signer, _) = self.require_active_enrolled_device()?;
        let cid = CanonicalUuid::parse(conversation_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?
            .to_string();
        let sequencer_did = self
            .db
            .read_tx(|tx| tx.get_conversation(&cid))?
            .map(|c| c.sequencer_did)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.home_ds_did.clone());
        let resp = self.query_signed_chat_ds(
            "blue.catbird.chat.listJoinRequests",
            &[
                ("actorDeviceId", canonical_dev_id.as_str()),
                ("conversationId", cid.as_str()),
            ],
            &canonical_dev_id,
            &signer,
        )?;
        let requests = resp["requests"].as_array().ok_or_else(|| {
            MLSError::Cryptography("listJoinRequests missing requests array".into())
        })?;
        let (table, roster, is_channel) = self.db.read_tx(|tx| {
            Ok((
                stored_invite_links(tx, &cid)?,
                stored_roster(tx, &cid)?,
                tx.get_account_meta(&format!("conversation_kind:{cid}"))?
                    .is_some_and(|k| k == "channel"),
            ))
        })?;
        let now_rfc3339 = self.hooks.now_rfc3339_millis();
        let empty_keys = BTreeMap::new();
        let mut out = Vec::with_capacity(requests.len());
        for view in requests {
            let verified = (|| -> Result<(), MLSError> {
                let signed_redemption = view
                    .get("signedRedemption")
                    .ok_or_else(|| MLSError::Cryptography("missing signedRedemption".into()))?;
                let req_did = signed_redemption
                    .pointer("/body/actorDid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| MLSError::Cryptography("missing actorDid".into()))?;
                let req_dev = signed_redemption
                    .pointer("/body/actorDeviceId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| MLSError::Cryptography("missing actorDeviceId".into()))?;
                let req_key = self.pds_device_key(req_did, req_dev, &empty_keys)?;
                let (verified_body, digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    signed_redemption,
                    SignedMutationKind::InviteLinkRedemption,
                    &req_key,
                )?;
                let view_digest = chat_wire::json_bytes(&view["redemptionDigest"])?;
                if view_digest.as_slice() != digest {
                    return Err(MLSError::Cryptography("redemptionDigest mismatch".into()));
                }
                if let Some(link_id) = verified_body
                    .get("inviteLinkId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let link = table
                        .active
                        .get(link_id)
                        .ok_or_else(|| MLSError::Cryptography("invite link not active".into()))?;
                    let kp_ref = invite_link::verify_redemption_proof_against_link(
                        &cid,
                        &sequencer_did,
                        &verified_body,
                        link,
                    )?;
                    invite_link::verify_join_request_view_binding(
                        &cid,
                        view,
                        &verified_body,
                        kp_ref,
                    )?;
                    let already_pending = roster
                        .as_ref()
                        .and_then(|r| r.get(req_did))
                        .is_some_and(|row| row["status"] == "pending");
                    let expected_mode = if already_pending {
                        None
                    } else {
                        Some(InviteLinkMode::ApprovalRequired)
                    };
                    link.check_redemption_policy(req_did, &now_rfc3339, expected_mode)?;
                } else if is_channel {
                    if verified_body["conversationId"].as_str() != Some(cid.as_str())
                        || verified_body["sequencerDid"].as_str() != Some(sequencer_did.as_str())
                    {
                        return Err(MLSError::Cryptography(
                            "OD-1C redemption conversationId/sequencerDid mismatch".into(),
                        ));
                    }
                    let kp_ref: [u8; 32] = chat_wire::json_bytes(
                        verified_body.get("keyPackageRef").ok_or_else(|| {
                            MLSError::Cryptography("OD-1C redemption missing keyPackageRef".into())
                        })?,
                    )?
                    .try_into()
                    .map_err(|_| {
                        MLSError::Cryptography(
                            "OD-1C redemption keyPackageRef must be 32 bytes".into(),
                        )
                    })?;
                    invite_link::verify_linkless_join_request_view_binding(
                        &cid,
                        view,
                        &verified_body,
                        kp_ref,
                    )?;
                } else {
                    return Err(MLSError::Cryptography("missing inviteLinkId".into()));
                }
                Ok(())
            })()
            .is_ok();
            out.push(parse_join_request_view(view, verified)?);
        }
        Ok(out)
    }

    /// List this account's own `approvalRequired` join requests from its home DS (`D1`).
    pub fn list_own_join_requests(
        &self,
        include_resolved: bool,
    ) -> Result<Vec<OwnJoinRequestInfo>, MLSError> {
        let (canonical_dev_id, signer, _) = self.require_active_enrolled_device()?;
        let mut params = vec![("actorDeviceId", canonical_dev_id.as_str())];
        if include_resolved {
            params.push(("includeResolved", "true"));
        }
        let resp = self.query_signed_chat_ds(
            "blue.catbird.chat.listOwnJoinRequests",
            &params,
            &canonical_dev_id,
            &signer,
        )?;
        let requests = resp["requests"].as_array().ok_or_else(|| {
            MLSError::Cryptography("listOwnJoinRequests missing requests array".into())
        })?;
        requests.iter().map(parse_own_join_request_view).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inactive_reason_maps_closed_distinctly_and_preserves_unavailable_fallback() {
        assert!(matches!(
            inactive_reason_to_error(Some("closed")),
            MLSError::InvalidState(ref msg) if msg == "ConversationClosed"
        ));
        assert!(matches!(
            inactive_reason_to_error(Some("unavailable")),
            MLSError::InvalidState(ref msg) if msg == "InviteLinkNotFound"
        ));
        assert!(matches!(
            inactive_reason_to_error(None),
            MLSError::InvalidState(ref msg) if msg == "InviteLinkNotFound"
        ));
        assert!(matches!(
            inactive_reason_to_error(Some("revoked")),
            MLSError::InvalidState(ref msg) if msg == "InviteLinkRevoked"
        ));
        assert!(matches!(
            inactive_reason_to_error(Some("expired")),
            MLSError::InvalidState(ref msg) if msg == "InviteLinkExpired"
        ));
        assert!(matches!(
            inactive_reason_to_error(Some("exhausted")),
            MLSError::InvalidState(ref msg) if msg == "InviteLinkExhausted"
        ));
    }
}
