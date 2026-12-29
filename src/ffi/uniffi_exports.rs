//! UniFFI exports consumed by `CatbirdMLSCore` (iOS/macOS + NSE) and `android` (`mlsffi` 4-ABI).

// Swift fixture tests link a distinct macOS debug archive built with an explicit rustc cfg.
// No release, iOS or Android library may select the fixture transport.
#[cfg(all(
    catbird_mls_xctest_fixture,
    any(
        not(target_os = "macos"),
        not(debug_assertions),
        catbird_mls_release_profile
    )
))]
compile_error!("the XCTest fixture archive requires a macOS debug build");

// SAFETY: `CATBIRD_MLS_XCTEST_FIXTURE_ONLY` is uniquely namespaced to `catbird_mls` and emitted
// exclusively in macOS debug `catbird_mls_xctest_fixture` archives as a link-time sentinel.
#[cfg(catbird_mls_xctest_fixture)]
#[no_mangle]
pub static CATBIRD_MLS_XCTEST_FIXTURE_ONLY: u8 = 1;

use std::path::Path;
use std::sync::Arc;

use zeroize::Zeroizing;

use super::callbacks::{
    adapt_platform_keystore, adapt_platform_transport, adapt_push_fetch_transport,
    adapt_push_keystore, PlatformKeyStore, PlatformTransport, PushFetchTransport, PushKeystore,
};
#[cfg(feature = "voice")]
use crate::client::UploadedVoiceAttachment;
use crate::client::{
    account_did_hash_hex, evaluate_spaces_eligibility, parse_invite_link_url,
    wipe_pre_cutover_local_artifacts, ArchivedThreadList, CatbirdMlsClient, CatbirdMlsClientConfig,
    CreateInviteLinkInput, DeviceRevocationReport, DownloadedConversationAttachment,
    EnrollmentReceipt, GeneratedRecoveryCode, HistoryGapRecord, InviteLinkInfo,
    InviteLinkPreviewInfo, JoinRequestInfo, LabyrinthBackupStatus, LabyrinthFlushReport,
    LabyrinthRecoveryMethodInfo, LabyrinthRecoveryPresence, LabyrinthRevocationOutcome,
    LeaveConversationOutcome, MailboxReadStateRecord, OtcInitiatedPairing, OtcInitiatedSession,
    OtcPairingCompletion, OtcPairingOffer, OtcPairingPollOutcome, OutgoingImageAttachment,
    OutgoingMessagePayload, OutgoingReactionAction, OutgoingReplyReference,
    OutgoingVoiceAttachment, OwnJoinRequestInfo, ParsedInviteLinkDto, PeerRepinProposalInfo,
    PendingDirectRequestStatus, PendingGroupCreationStatus, PendingOtcSessionInfo,
    PlatformChangeObserver, PreCutoverWipeReport, QueuedLabyrinthArchivePayload,
    RedeemInviteLinkResult, RegisteredDeviceInfo, ResolveJoinRequestResult,
    SequencerEquivocationAlert, SequencerPrecedenceDecision, SignedPushGatewayRegistration,
    SpacesEligibilityInput, SpacesEligibilityStatus, UploadedConversationAttachment,
};
use crate::error::{MLSError, MlsFfiError};
use crate::groups::lifecycle::MemberRole;
use crate::groups::metadata_v1::SpaceAvatarPointer;
use crate::push::{
    process_push_notification, should_inline_push_ciphertext, NotificationPreview, PushWakePayload,
};
use crate::storage::{
    BackgroundCheckpointReport, ConversationRow, GroupMetadataRow, MessageRow, RequestRow,
};
#[cfg(feature = "voice")]
use crate::voice::VoicePrepareResult;

/// Compute `sha256(normalized_did)` (64 lowercase hex chars) for `<did_hash>.db` and Keychain keys (`I8`).
#[uniffi::export(name = "account_did_hash_hex")]
pub fn ffi_account_did_hash_hex(account_did: String) -> Result<String, MlsFfiError> {
    account_did_hash_hex(&account_did).map_err(MlsFfiError::from)
}

/// Remove pre-cutover `.sqlite`, `.lease`, and `accounts.json` artifacts from `<storage_root>` (`I8`, `Spec §9 Step 5`).
#[uniffi::export(name = "wipe_pre_cutover_local_artifacts")]
pub fn ffi_wipe_pre_cutover_local_artifacts(
    storage_root: String,
) -> Result<PreCutoverWipeReport, MlsFfiError> {
    wipe_pre_cutover_local_artifacts(Path::new(&storage_root)).map_err(MlsFfiError::from)
}

/// Parse and strictly validate a `#fragment` invite link URL or bare fragment (`Spec §5.1`).
#[uniffi::export(name = "parse_invite_link_url")]
pub fn ffi_parse_invite_link_url(
    raw_url_or_fragment: String,
) -> Result<ParsedInviteLinkDto, MlsFfiError> {
    parse_invite_link_url(&raw_url_or_fragment).map_err(MlsFfiError::from)
}

/// Pure deterministic check of `I15` Spaces capability + OAuth scopes.
#[uniffi::export(name = "evaluate_spaces_eligibility")]
pub fn ffi_evaluate_spaces_eligibility(input: SpacesEligibilityInput) -> SpacesEligibilityStatus {
    evaluate_spaces_eligibility(&input)
}

/// Returns `true` iff `ciphertext` fits within the 2,200-byte inline push ceiling (`I12`).
#[uniffi::export(name = "should_inline_push_ciphertext")]
pub fn ffi_should_inline_push_ciphertext(ciphertext: Vec<u8>) -> bool {
    should_inline_push_ciphertext(&ciphertext)
}

/// Shared synchronous push notification processor (`<= 15 MB`, zero Tokio) for iOS NSE and Android FCM (`Spec §6.2`).
#[uniffi::export(name = "process_push_notification")]
pub fn ffi_process_push_notification(
    storage_root: String,
    account_did_hash: String,
    keystore: Arc<dyn PushKeystore>,
    transport: Option<Arc<dyn PushFetchTransport>>,
    wake: PushWakePayload,
) -> Result<NotificationPreview, MlsFfiError> {
    let keystore = adapt_push_keystore(keystore);
    let transport = transport.map(adapt_push_fetch_transport);
    process_push_notification(
        Path::new(&storage_root),
        &account_did_hash,
        keystore,
        transport,
        &wake,
    )
    .map_err(MlsFfiError::from)
}

/// Verify SHA-256 integrity and decrypt a locally cached AES-256-GCM attachment blob.
#[uniffi::export(name = "decrypt_blob")]
pub fn ffi_decrypt_blob(
    ciphertext: Vec<u8>,
    key: Vec<u8>,
    iv: Vec<u8>,
    expected_sha256: String,
) -> Result<Vec<u8>, MlsFfiError> {
    let key = Zeroizing::new(key);
    crate::blob_crypto::decrypt_blob(&ciphertext, &key, &iv, &expected_sha256)
        .map_err(|e| MLSError::Cryptography(e.to_string()))
        .map_err(MlsFfiError::from)
}

/// Legacy: encode a recorded 16-bit LE mono PCM file to Opus-in-OGG, extract a 64-bar waveform,
/// and seal an AES-256-GCM blob (`FC-09`).
///
/// **Legacy note:** `VoicePrepareResult.encrypted_blob` is already encrypted and must **not** be
/// passed to `CatbirdMlsClient::upload_conversation_attachment`. Use
/// `CatbirdMlsClient::upload_voice_message` for Space-backed voice attachments.
#[cfg(feature = "voice")]
#[uniffi::export]
pub fn ffi_prepare_voice_message(
    pcm_path: String,
    sample_rate: u32,
) -> Result<VoicePrepareResult, MlsFfiError> {
    crate::voice::prepare_voice_message(&pcm_path, sample_rate).map_err(|e| {
        MlsFfiError::InvalidInput {
            message: e.to_string(),
        }
    })
}

/// Decode plaintext Opus-in-OGG bytes back to 16-bit LE mono PCM at 48 kHz (`FC-09`).
#[cfg(feature = "voice")]
#[uniffi::export]
pub fn ffi_decode_opus_to_pcm(opus_data: Vec<u8>) -> Result<Vec<u8>, MlsFfiError> {
    crate::voice::decode_opus_to_pcm(&opus_data).map_err(|e| MlsFfiError::InvalidInput {
        message: e.to_string(),
    })
}

/// Verify SHA-256 integrity, decrypt a cached AES-256-GCM voice blob, and decode Opus-in-OGG
/// back to 16-bit LE mono PCM at 48 kHz.
#[cfg(feature = "voice")]
#[uniffi::export]
pub fn ffi_decrypt_and_decode_voice_blob(
    ciphertext: Vec<u8>,
    key: Vec<u8>,
    iv: Vec<u8>,
    expected_sha256: String,
) -> Result<Vec<u8>, MlsFfiError> {
    let key = Zeroizing::new(key);
    let opus_data = crate::blob_crypto::decrypt_blob(&ciphertext, &key, &iv, &expected_sha256)
        .map_err(|e| MLSError::Cryptography(e.to_string()))
        .map_err(MlsFfiError::from)?;
    crate::voice::decode_opus_to_pcm(&opus_data).map_err(|e| MlsFfiError::InvalidInput {
        message: e.to_string(),
    })
}

#[uniffi::export]
impl CatbirdMlsClient {
    #[uniffi::constructor(name = "open")]
    pub fn ffi_open(
        config: CatbirdMlsClientConfig,
        keystore: Arc<dyn PlatformKeyStore>,
        transport: Arc<dyn PlatformTransport>,
        observer: Option<Arc<dyn PlatformChangeObserver>>,
    ) -> Result<Arc<Self>, MlsFfiError> {
        let keystore = adapt_platform_keystore(keystore);
        let transport = adapt_platform_transport(transport);
        #[cfg(catbird_mls_xctest_fixture)]
        let transport = crate::client::traits::in_memory_public_reads(transport);
        Self::open(config, keystore, transport, observer).map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "account_did")]
    pub fn ffi_account_did(&self) -> String {
        self.account_did().to_string()
    }

    #[uniffi::method(name = "account_did_hash")]
    pub fn ffi_account_did_hash(&self) -> String {
        self.account_did_hash().to_string()
    }

    #[uniffi::method(name = "pre_cutover_wipe_report")]
    pub fn ffi_pre_cutover_wipe_report(&self) -> PreCutoverWipeReport {
        self.pre_cutover_wipe_report().clone()
    }

    #[uniffi::method(name = "check_spaces_eligibility")]
    pub fn ffi_check_spaces_eligibility(
        &self,
        granted_oauth_scopes: Vec<String>,
    ) -> Result<SpacesEligibilityStatus, MlsFfiError> {
        self.check_spaces_eligibility(&granted_oauth_scopes)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "enroll_device")]
    pub fn ffi_enroll_device(
        &self,
        granted_oauth_scopes: Vec<String>,
    ) -> Result<EnrollmentReceipt, MlsFfiError> {
        self.enroll_device_checked(&granted_oauth_scopes)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "prepare_for_background")]
    pub fn ffi_prepare_for_background(&self) -> Result<BackgroundCheckpointReport, MlsFfiError> {
        self.prepare_for_background().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "resume_from_background")]
    pub fn ffi_resume_from_background(&self) -> Result<(), MlsFfiError> {
        self.resume_from_background().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "is_handle_closed")]
    pub fn ffi_is_handle_closed(&self) -> bool {
        self.is_handle_closed()
    }

    #[uniffi::method(name = "handle_darwin_push_wakeup")]
    pub fn ffi_handle_darwin_push_wakeup(&self) -> Result<(), MlsFfiError> {
        self.handle_darwin_push_wakeup().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "sign_out_and_wipe")]
    pub fn ffi_sign_out_and_wipe(&self) -> Result<(), MlsFfiError> {
        self.sign_out_and_wipe().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_conversations")]
    pub fn ffi_list_conversations(
        &self,
        before_updated_ms: Option<i64>,
        limit: u32,
    ) -> Result<Vec<ConversationRow>, MlsFfiError> {
        self.list_conversations(before_updated_ms, limit)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_messages")]
    pub fn ffi_list_messages(
        &self,
        conversation_id: String,
        before_seq: Option<i64>,
        limit: u32,
    ) -> Result<Vec<MessageRow>, MlsFfiError> {
        self.list_messages(&conversation_id, before_seq, limit)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_requests")]
    pub fn ffi_list_requests(
        &self,
        consent_filter: Option<String>,
    ) -> Result<Vec<RequestRow>, MlsFfiError> {
        self.list_requests(consent_filter.as_deref())
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_group_metadata")]
    pub fn ffi_get_group_metadata(
        &self,
        conversation_id: String,
    ) -> Result<Option<GroupMetadataRow>, MlsFfiError> {
        self.get_group_metadata(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_members")]
    pub fn ffi_list_members(&self, conversation_id: String) -> Result<Vec<String>, MlsFfiError> {
        self.list_members(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "create_group")]
    pub fn ffi_create_group(
        &self,
        conversation_id: String,
        sequencer_did: String,
        member_dids: Vec<String>,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<ConversationRow, MlsFfiError> {
        self.create_group(
            &conversation_id,
            &sequencer_did,
            member_dids,
            title,
            description,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "pending_group_creation_status")]
    pub fn ffi_pending_group_creation_status(
        &self,
        conversation_id: String,
    ) -> Result<Option<PendingGroupCreationStatus>, MlsFfiError> {
        self.pending_group_creation_status(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "pending_group_creations")]
    pub fn ffi_pending_group_creations(
        &self,
    ) -> Result<Vec<PendingGroupCreationStatus>, MlsFfiError> {
        self.pending_group_creations().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "retry_pending_group_creation")]
    pub fn ffi_retry_pending_group_creation(
        &self,
        conversation_id: String,
    ) -> Result<Option<ConversationRow>, MlsFfiError> {
        self.retry_pending_group_creation(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "cancel_pending_group_creation")]
    pub fn ffi_cancel_pending_group_creation(
        &self,
        conversation_id: String,
    ) -> Result<bool, MlsFfiError> {
        self.cancel_pending_group_creation(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "add_group_members")]
    pub fn ffi_add_group_members(
        &self,
        conversation_id: String,
        member_dids: Vec<String>,
    ) -> Result<ConversationRow, MlsFfiError> {
        self.add_group_members(&conversation_id, member_dids)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "replenish_key_packages")]
    pub fn ffi_replenish_key_packages(&self, count: u32) -> Result<u32, MlsFfiError> {
        self.replenish_key_packages(count)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "sync")]
    pub fn ffi_sync(&self) -> Result<u32, MlsFfiError> {
        self.sync().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "sync_conversation")]
    pub fn ffi_sync_conversation(&self, conversation_id: String) -> Result<u32, MlsFfiError> {
        self.sync_conversation(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "prepare_subscription_ticket")]
    pub fn ffi_prepare_subscription_ticket(&self) -> Result<String, MlsFfiError> {
        self.prepare_subscription_ticket()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "apply_realtime_event_frame")]
    pub fn ffi_apply_realtime_event_frame(&self, frame_bytes: Vec<u8>) -> Result<u32, MlsFfiError> {
        self.apply_realtime_event_frame(&frame_bytes)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "send_message")]
    pub fn ffi_send_message(
        &self,
        conversation_id: String,
        message_id: String,
        text: String,
    ) -> Result<MessageRow, MlsFfiError> {
        self.send_message(&conversation_id, &message_id, &text)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "send_payload")]
    pub fn ffi_send_payload(
        &self,
        conversation_id: String,
        message_id: String,
        payload: OutgoingMessagePayload,
    ) -> Result<MessageRow, MlsFfiError> {
        self.send_payload(&conversation_id, &message_id, payload)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "send_image_message")]
    pub fn ffi_send_image_message(
        &self,
        conversation_id: String,
        message_id: String,
        caption: Option<String>,
        image: OutgoingImageAttachment,
        reply_to: Option<OutgoingReplyReference>,
    ) -> Result<MessageRow, MlsFfiError> {
        self.send_image_message(&conversation_id, &message_id, caption, image, reply_to)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "send_voice_message")]
    pub fn ffi_send_voice_message(
        &self,
        conversation_id: String,
        message_id: String,
        caption: Option<String>,
        voice: OutgoingVoiceAttachment,
        reply_to: Option<OutgoingReplyReference>,
    ) -> Result<MessageRow, MlsFfiError> {
        self.send_voice_message(&conversation_id, &message_id, caption, voice, reply_to)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "send_reply_message")]
    pub fn ffi_send_reply_message(
        &self,
        conversation_id: String,
        message_id: String,
        text: String,
        reply_to: OutgoingReplyReference,
    ) -> Result<MessageRow, MlsFfiError> {
        self.send_reply_message(&conversation_id, &message_id, text, reply_to)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "send_reaction")]
    pub fn ffi_send_reaction(
        &self,
        conversation_id: String,
        message_id: String,
        target_message_id: String,
        emoji: String,
        action: OutgoingReactionAction,
    ) -> Result<MessageRow, MlsFfiError> {
        self.send_reaction(
            &conversation_id,
            &message_id,
            target_message_id,
            emoji,
            action,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "history_backup_enabled")]
    pub fn ffi_history_backup_enabled(&self, conversation_id: String) -> Result<bool, MlsFfiError> {
        self.history_backup_enabled(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_history_backup_enabled")]
    pub fn ffi_set_history_backup_enabled(
        &self,
        conversation_id: String,
        enabled: bool,
    ) -> Result<MessageRow, MlsFfiError> {
        self.set_history_backup_enabled(&conversation_id, enabled)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "remove_group_member")]
    pub fn ffi_remove_group_member(
        &self,
        actor_role: MemberRole,
        conversation_id: String,
        target_did: String,
    ) -> Result<(), MlsFfiError> {
        self.remove_group_member(actor_role, &conversation_id, &target_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "update_group_metadata")]
    pub fn ffi_update_group_metadata(
        &self,
        conversation_id: String,
        title: String,
        description: String,
        space_avatar: Option<SpaceAvatarPointer>,
    ) -> Result<GroupMetadataRow, MlsFfiError> {
        self.update_group_metadata(&conversation_id, title, description, space_avatar)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "create_direct_request")]
    pub fn ffi_create_direct_request(
        &self,
        conversation_id: String,
        peer_did: String,
        intro_text: String,
    ) -> Result<ConversationRow, MlsFfiError> {
        self.create_direct_request(&conversation_id, &peer_did, &intro_text)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "pending_direct_request_status")]
    pub fn ffi_pending_direct_request_status(
        &self,
        peer_did: String,
    ) -> Result<Option<PendingDirectRequestStatus>, MlsFfiError> {
        self.pending_direct_request_status(&peer_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "pending_direct_requests")]
    pub fn ffi_pending_direct_requests(
        &self,
    ) -> Result<Vec<PendingDirectRequestStatus>, MlsFfiError> {
        self.pending_direct_requests().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "retry_pending_direct_request")]
    pub fn ffi_retry_pending_direct_request(
        &self,
        peer_did: String,
    ) -> Result<Option<ConversationRow>, MlsFfiError> {
        self.retry_pending_direct_request(&peer_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "cancel_pending_direct_request")]
    pub fn ffi_cancel_pending_direct_request(&self, peer_did: String) -> Result<bool, MlsFfiError> {
        self.cancel_pending_direct_request(&peer_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "accept_direct_request")]
    pub fn ffi_accept_direct_request(&self, request_id: String) -> Result<(), MlsFfiError> {
        self.accept_direct_request(&request_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "decline_direct_request")]
    pub fn ffi_decline_direct_request(&self, request_id: String) -> Result<(), MlsFfiError> {
        self.decline_direct_request(&request_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "close_conversation")]
    pub fn ffi_close_conversation(&self, conversation_id: String) -> Result<(), MlsFfiError> {
        self.close_conversation(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    /// Resets a conversation this account administers to a successor generation, in a new MLS
    /// group that this device alone starts in; the others ask to rejoin on their next sync. A
    /// member who is not an active admin is refused with `InsufficientPermissions` and nothing is
    /// requested. While this device cannot read the conversation's entries to their end, the
    /// reset fails and requests nothing.
    #[uniffi::method(name = "reset_conversation")]
    pub fn ffi_reset_conversation(
        &self,
        conversation_id: String,
    ) -> Result<ConversationRow, MlsFfiError> {
        self.reset_conversation(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    /// Read durable ATProto non-CAS sequencer equivocation alerts recorded for
    /// `conversation_id` (`P2-5a`), in observation order.
    #[uniffi::method(name = "sequencer_equivocation_alerts")]
    pub fn ffi_sequencer_equivocation_alerts(
        &self,
        conversation_id: String,
    ) -> Result<Vec<SequencerEquivocationAlert>, MlsFfiError> {
        self.sequencer_equivocation_alerts(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    /// Read the durable `sequencer_term` persisted for `conversation_id`
    /// (defaults to `0` prior to any admin-signed sequencer migration).
    #[uniffi::method(name = "sequencer_term")]
    pub fn ffi_sequencer_term(&self, conversation_id: String) -> Result<i64, MlsFfiError> {
        self.sequencer_term(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    /// Admin-signed `generation + 1` sequencer migration to `new_sequencer_did`.
    #[uniffi::method(name = "migrate_conversation_sequencer")]
    pub fn ffi_migrate_conversation_sequencer(
        &self,
        conversation_id: String,
        new_sequencer_did: String,
        reason: Option<String>,
    ) -> Result<ConversationRow, MlsFfiError> {
        self.migrate_conversation_sequencer(&conversation_id, &new_sequencer_did, reason.as_deref())
            .map_err(MlsFfiError::from)
    }

    /// Verify and apply a single JSON-encoded admin-signed `resetActivationEntry` carrying a
    /// sequencer migration, including out-of-band competing migrations from another delivery
    /// service at the same `(generation, sequencer_term)`.
    #[uniffi::method(name = "verify_and_apply_sequencer_migration_entry")]
    pub fn ffi_verify_and_apply_sequencer_migration_entry(
        &self,
        conversation_id: String,
        entry_json: String,
    ) -> Result<SequencerPrecedenceDecision, MlsFfiError> {
        let entry: serde_json::Value = serde_json::from_str(&entry_json).map_err(|e| {
            MlsFfiError::from(MLSError::invalid_input(format!(
                "invalid resetActivationEntry JSON: {e}"
            )))
        })?;
        self.verify_and_apply_sequencer_migration_entry(&conversation_id, &entry)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "mark_conversation_read")]
    pub fn ffi_mark_conversation_read(
        &self,
        conversation_id: String,
        read_through_seq: i64,
    ) -> Result<i64, MlsFfiError> {
        self.mark_conversation_read(&conversation_id, read_through_seq)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "acknowledge_entries_up_to")]
    pub fn ffi_acknowledge_entries_up_to(
        &self,
        conversation_id: String,
        up_to_seq: i64,
    ) -> Result<(), MlsFfiError> {
        self.acknowledge_entries_up_to(&conversation_id, up_to_seq)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "build_signed_push_gateway_registration")]
    pub fn ffi_build_signed_push_gateway_registration(
        &self,
        gateway_url: String,
        app_id: String,
        push_key: String,
        enabled: bool,
    ) -> Result<SignedPushGatewayRegistration, MlsFfiError> {
        self.build_signed_push_gateway_registration(&gateway_url, &app_id, &push_key, enabled)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "labyrinth_status")]
    pub fn ffi_labyrinth_status(&self) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.labyrinth_status().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "labyrinth_recovery_presence")]
    pub fn ffi_labyrinth_recovery_presence(
        &self,
    ) -> Result<LabyrinthRecoveryPresence, MlsFfiError> {
        self.labyrinth_recovery_presence()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_recovery_methods")]
    pub fn ffi_list_recovery_methods(
        &self,
    ) -> Result<Vec<LabyrinthRecoveryMethodInfo>, MlsFfiError> {
        self.list_recovery_methods().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "remove_recovery_method")]
    pub fn ffi_remove_recovery_method(
        &self,
        vdevice_id: Vec<u8>,
    ) -> Result<LabyrinthRevocationOutcome, MlsFfiError> {
        self.remove_recovery_method(vdevice_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "acknowledge_recovery_attention")]
    pub fn ffi_acknowledge_recovery_attention(&self) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.acknowledge_recovery_attention()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "acknowledge_recovery_generation")]
    pub fn ffi_acknowledge_recovery_generation(
        &self,
        expected_generation: u64,
    ) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.acknowledge_recovery_generation(expected_generation)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "setup_recovery_code_with_receipt")]
    pub fn ffi_setup_recovery_code_with_receipt(
        &self,
    ) -> Result<GeneratedRecoveryCode, MlsFfiError> {
        self.setup_recovery_code_with_receipt()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "setup_recovery_code")]
    pub fn ffi_setup_recovery_code(&self) -> Result<String, MlsFfiError> {
        self.setup_recovery_code().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "restore_with_recovery_code")]
    pub fn ffi_restore_with_recovery_code(
        &self,
        recovery_code_input: String,
    ) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.restore_with_recovery_code(&recovery_code_input)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "register_passkey_prf")]
    pub fn ffi_register_passkey_prf(
        &self,
        credential_id: Vec<u8>,
        prf_output_32: Vec<u8>,
    ) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.register_passkey_prf(credential_id, prf_output_32)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "register_passkey_prf_with_rp_id")]
    pub fn ffi_register_passkey_prf_with_rp_id(
        &self,
        credential_id: Vec<u8>,
        prf_output_32: Vec<u8>,
        rp_id: Option<String>,
    ) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.register_passkey_prf_with_rp_id(credential_id, prf_output_32, rp_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_passkey_bundles_for_rp_id")]
    pub fn ffi_list_passkey_bundles_for_rp_id(
        &self,
        rp_id: String,
    ) -> Result<Vec<crate::client::PasskeyBundleView>, MlsFfiError> {
        self.list_passkey_bundles_for_rp_id(rp_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "initiate_otc_pairing")]
    pub fn ffi_initiate_otc_pairing(&self) -> Result<OtcPairingOffer, MlsFfiError> {
        self.initiate_otc_pairing().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "complete_otc_pairing")]
    pub fn ffi_complete_otc_pairing(
        &self,
        six_digit_code: String,
    ) -> Result<OtcPairingCompletion, MlsFfiError> {
        self.complete_otc_pairing(&six_digit_code)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "revoke_labyrinth_device")]
    pub fn ffi_revoke_labyrinth_device(
        &self,
        target_device_id: String,
    ) -> Result<LabyrinthRevocationOutcome, MlsFfiError> {
        self.revoke_labyrinth_device(&target_device_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "import_conversation_history")]
    pub fn ffi_import_conversation_history(
        &self,
        conversation_id: String,
        messages: Vec<MessageRow>,
    ) -> Result<u32, MlsFfiError> {
        self.import_conversation_history(&conversation_id, messages)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_pending_labyrinth_queue")]
    pub fn ffi_list_pending_labyrinth_queue(
        &self,
        conversation_id: Option<String>,
        limit: u32,
    ) -> Result<Vec<QueuedLabyrinthArchivePayload>, MlsFfiError> {
        self.list_pending_labyrinth_queue(conversation_id.as_deref(), limit)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "flush_labyrinth_queue")]
    pub fn ffi_flush_labyrinth_queue(&self) -> Result<u32, MlsFfiError> {
        self.flush_labyrinth_queue().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "flush_labyrinth_queue_report")]
    pub fn ffi_flush_labyrinth_queue_report(&self) -> Result<LabyrinthFlushReport, MlsFfiError> {
        self.flush_labyrinth_queue_report()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "prepare_labyrinth_archive")]
    pub fn ffi_prepare_labyrinth_archive(
        &self,
    ) -> Result<Option<LabyrinthBackupStatus>, MlsFfiError> {
        self.prepare_labyrinth_archive().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "labyrinth_backup_unavailable_reason")]
    pub fn ffi_labyrinth_backup_unavailable_reason(&self) -> Result<Option<String>, MlsFfiError> {
        self.labyrinth_backup_unavailable_reason()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "start_fresh_labyrinth_backup")]
    pub fn ffi_start_fresh_labyrinth_backup(&self) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.start_fresh_labyrinth_backup()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_archived_threads")]
    pub fn ffi_list_archived_threads(&self) -> Result<ArchivedThreadList, MlsFfiError> {
        self.list_archived_threads().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "unsend_message")]
    pub fn ffi_unsend_message(
        &self,
        conversation_id: String,
        message_id: String,
    ) -> Result<u32, MlsFfiError> {
        self.unsend_message(&conversation_id, &message_id)
            .map_err(MlsFfiError::from)
    }

    /// Delete for me: erase the message's local content on this device and queue an owner
    /// tombstone so this account's other devices erase it too. Other members keep theirs.
    #[uniffi::method(name = "delete_message_for_me")]
    pub fn ffi_delete_message_for_me(
        &self,
        conversation_id: String,
        message_id: String,
    ) -> Result<(), MlsFfiError> {
        self.delete_message_for_me(&conversation_id, &message_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "rescue_conversation_on_kick")]
    pub fn ffi_rescue_conversation_on_kick(
        &self,
        conversation_id: String,
    ) -> Result<u32, MlsFfiError> {
        self.rescue_conversation_on_kick(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "restore_conversation_from_owner_mailbox")]
    pub fn ffi_restore_conversation_from_owner_mailbox(
        &self,
        conversation_id: String,
    ) -> Result<u32, MlsFfiError> {
        self.restore_conversation_from_owner_mailbox(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "process_push_wake")]
    pub fn ffi_process_push_wake(
        &self,
        wake: PushWakePayload,
    ) -> Result<NotificationPreview, MlsFfiError> {
        self.process_push_wake(wake).map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "is_device_pending_approval")]
    pub fn ffi_is_device_pending_approval(&self) -> Result<bool, MlsFfiError> {
        self.is_device_pending_approval().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "approve_device")]
    pub fn ffi_approve_device(&self, target_device_id: String) -> Result<(), MlsFfiError> {
        self.approve_device(&target_device_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "approve_device_with_key")]
    pub fn ffi_approve_device_with_key(
        &self,
        target_device_id: String,
        target_signature_public_key: Vec<u8>,
        target_auth_generation: i64,
    ) -> Result<(), MlsFfiError> {
        self.approve_device_with_key(
            &target_device_id,
            &target_signature_public_key,
            target_auth_generation,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "sign_sibling_leaf_approval")]
    pub fn ffi_sign_sibling_leaf_approval(
        &self,
        target_device_id: String,
        target_signature_public_key: Vec<u8>,
        target_auth_generation: i64,
    ) -> Result<String, MlsFfiError> {
        self.sign_sibling_leaf_approval(
            &target_device_id,
            &target_signature_public_key,
            target_auth_generation,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "issued_sibling_leaf_approval")]
    pub fn ffi_issued_sibling_leaf_approval(
        &self,
        target_device_id: String,
    ) -> Result<Option<String>, MlsFfiError> {
        self.issued_sibling_leaf_approval(&target_device_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "store_own_admission_proof")]
    pub fn ffi_store_own_admission_proof(&self, proof_json: String) -> Result<(), MlsFfiError> {
        self.store_own_admission_proof(&proof_json)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_devices")]
    pub fn ffi_list_devices(&self) -> Result<Vec<RegisteredDeviceInfo>, MlsFfiError> {
        self.list_devices().map_err(MlsFfiError::from)
    }

    /// This device's unused key-package count, read with a signed own-device inventory request.
    #[uniffi::method(name = "available_key_package_count")]
    pub fn ffi_available_key_package_count(&self) -> Result<u64, MlsFfiError> {
        self.available_key_package_count()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "revoke_device")]
    pub fn ffi_revoke_device(
        &self,
        target_device_id: String,
    ) -> Result<DeviceRevocationReport, MlsFfiError> {
        self.revoke_device(&target_device_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "retire_current_device")]
    pub fn ffi_retire_current_device(&self) -> Result<(), MlsFfiError> {
        self.retire_current_device().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "delete_account_data_for_hosted_account")]
    pub fn ffi_delete_account_data_for_hosted_account(&self) -> Result<(), MlsFfiError> {
        self.delete_account_data_for_hosted_account()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "delete_account_data")]
    pub fn ffi_delete_account_data(&self) -> Result<(), MlsFfiError> {
        self.delete_account_data().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "export_conversation_integrity_evidence_json")]
    pub fn ffi_export_conversation_integrity_evidence_json(
        &self,
        conversation_id: String,
    ) -> Result<String, MlsFfiError> {
        self.export_conversation_integrity_evidence_json(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "start_otc_pairing")]
    pub fn ffi_start_otc_pairing(
        &self,
        six_digit_code: String,
    ) -> Result<OtcInitiatedSession, MlsFfiError> {
        self.start_otc_pairing(&six_digit_code)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "respond_otc_pairing")]
    pub fn ffi_respond_otc_pairing(
        &self,
        session_id_hex: String,
        six_digit_code: Option<String>,
    ) -> Result<(), MlsFfiError> {
        self.respond_otc_pairing(&session_id_hex, six_digit_code.as_deref())
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_pending_otc_sessions")]
    pub fn ffi_list_pending_otc_sessions(&self) -> Result<Vec<PendingOtcSessionInfo>, MlsFfiError> {
        self.list_pending_otc_sessions().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "start_otc_pairing_with_generated_code")]
    pub fn ffi_start_otc_pairing_with_generated_code(
        &self,
    ) -> Result<OtcInitiatedPairing, MlsFfiError> {
        self.start_otc_pairing_with_generated_code()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "poll_otc_pairing")]
    pub fn ffi_poll_otc_pairing(
        &self,
        six_digit_code: String,
    ) -> Result<OtcPairingPollOutcome, MlsFfiError> {
        self.poll_otc_pairing(&six_digit_code)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "cancel_otc_pairing")]
    pub fn ffi_cancel_otc_pairing(&self) -> Result<(), MlsFfiError> {
        self.cancel_otc_pairing().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "restore_with_passkey_prf")]
    pub fn ffi_restore_with_passkey_prf(
        &self,
        credential_id: Vec<u8>,
        prf_output_32: Vec<u8>,
    ) -> Result<LabyrinthBackupStatus, MlsFfiError> {
        self.restore_with_passkey_prf(credential_id, prf_output_32)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "verify_and_reindex_history")]
    pub fn ffi_verify_and_reindex_history(
        &self,
        conversation_id: String,
    ) -> Result<u32, MlsFfiError> {
        self.verify_and_reindex_history(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_history_gaps")]
    pub fn ffi_list_history_gaps(
        &self,
        conversation_id: String,
    ) -> Result<Vec<HistoryGapRecord>, MlsFfiError> {
        self.list_history_gaps(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "has_unresolved_history_gaps")]
    pub fn ffi_has_unresolved_history_gaps(&self) -> Result<bool, MlsFfiError> {
        self.has_unresolved_history_gaps()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "dismiss_history_gap")]
    pub fn ffi_dismiss_history_gap(
        &self,
        conversation_id: String,
        gap_id: String,
    ) -> Result<bool, MlsFfiError> {
        self.dismiss_history_gap(&conversation_id, &gap_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "propose_peer_repin")]
    pub fn ffi_propose_peer_repin(
        &self,
        peer_did: String,
    ) -> Result<PeerRepinProposalInfo, MlsFfiError> {
        self.propose_peer_repin(&peer_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "repin_peer")]
    pub fn ffi_repin_peer(
        &self,
        peer_did: String,
        confirmed_head: Vec<u8>,
    ) -> Result<(), MlsFfiError> {
        self.repin_peer(&peer_did, confirmed_head)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_witness_endpoint")]
    pub fn ffi_set_witness_endpoint(&self, endpoint: Option<String>) -> Result<(), MlsFfiError> {
        self.set_witness_endpoint(endpoint)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "leave_conversation")]
    pub fn ffi_leave_conversation(
        &self,
        conversation_id: String,
    ) -> Result<LeaveConversationOutcome, MlsFfiError> {
        self.leave_conversation(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "fulfill_pending_group_leaves")]
    pub fn ffi_fulfill_pending_group_leaves(&self) -> Result<u32, MlsFfiError> {
        self.fulfill_pending_group_leaves()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "upload_conversation_attachment")]
    pub fn ffi_upload_conversation_attachment(
        &self,
        conversation_id: String,
        plaintext: Vec<u8>,
        mime_type: String,
    ) -> Result<UploadedConversationAttachment, MlsFfiError> {
        self.upload_conversation_attachment(&conversation_id, plaintext, mime_type)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "download_conversation_attachment")]
    pub fn ffi_download_conversation_attachment(
        &self,
        conversation_id: String,
        author_did: String,
        rkey: String,
        symmetric_key: Vec<u8>,
        iv: Vec<u8>,
        ciphertext_sha256: Vec<u8>,
    ) -> Result<DownloadedConversationAttachment, MlsFfiError> {
        let symmetric_key = Zeroizing::new(symmetric_key);
        self.download_conversation_attachment(
            &conversation_id,
            &author_did,
            &rkey,
            &symmetric_key,
            &iv,
            &ciphertext_sha256,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_read_state")]
    pub fn ffi_get_read_state(
        &self,
        conversation_id: String,
    ) -> Result<Option<MailboxReadStateRecord>, MlsFfiError> {
        self.get_read_state(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "advance_read_state")]
    pub fn ffi_advance_read_state(
        &self,
        conversation_id: String,
        candidate_seq: u64,
    ) -> Result<MailboxReadStateRecord, MlsFfiError> {
        self.advance_read_state(&conversation_id, candidate_seq)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_read_states")]
    pub fn ffi_list_read_states(&self) -> Result<Vec<MailboxReadStateRecord>, MlsFfiError> {
        self.list_read_states().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "create_invite_link")]
    pub fn ffi_create_invite_link(
        &self,
        input: CreateInviteLinkInput,
    ) -> Result<InviteLinkInfo, MlsFfiError> {
        self.create_invite_link(input).map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "revoke_invite_link")]
    pub fn ffi_revoke_invite_link(
        &self,
        conversation_id: String,
        invite_link_id: String,
    ) -> Result<(), MlsFfiError> {
        self.revoke_invite_link(&conversation_id, &invite_link_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "preview_invite_link")]
    pub fn ffi_preview_invite_link(
        &self,
        raw_url_or_fragment: String,
    ) -> Result<InviteLinkPreviewInfo, MlsFfiError> {
        self.preview_invite_link(&raw_url_or_fragment)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_invite_links")]
    pub fn ffi_list_invite_links(
        &self,
        conversation_id: String,
        include_revoked: bool,
    ) -> Result<Vec<InviteLinkInfo>, MlsFfiError> {
        self.list_invite_links(&conversation_id, include_revoked)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "redeem_invite_link")]
    pub fn ffi_redeem_invite_link(
        &self,
        raw_url_or_fragment: String,
    ) -> Result<RedeemInviteLinkResult, MlsFfiError> {
        self.redeem_invite_link(&raw_url_or_fragment)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "resolve_join_request")]
    pub fn ffi_resolve_join_request(
        &self,
        conversation_id: String,
        join_request_id: String,
        approve: bool,
    ) -> Result<ResolveJoinRequestResult, MlsFfiError> {
        self.resolve_join_request(&conversation_id, &join_request_id, approve)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "withdraw_join_request")]
    pub fn ffi_withdraw_join_request(
        &self,
        conversation_id: String,
        sequencer_did: String,
        join_request_id: String,
    ) -> Result<OwnJoinRequestInfo, MlsFfiError> {
        self.withdraw_join_request(&conversation_id, &sequencer_did, &join_request_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_join_requests")]
    pub fn ffi_list_join_requests(
        &self,
        conversation_id: String,
    ) -> Result<Vec<JoinRequestInfo>, MlsFfiError> {
        self.list_join_requests(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_own_join_requests")]
    pub fn ffi_list_own_join_requests(
        &self,
        include_resolved: bool,
    ) -> Result<Vec<OwnJoinRequestInfo>, MlsFfiError> {
        self.list_own_join_requests(include_resolved)
            .map_err(MlsFfiError::from)
    }
}

/// Unified voice attachment upload and download+decode methods (`feature = "voice"`).
#[cfg(feature = "voice")]
#[uniffi::export]
impl CatbirdMlsClient {
    #[uniffi::method(name = "upload_voice_message")]
    pub fn ffi_upload_voice_message(
        &self,
        conversation_id: String,
        pcm_path: String,
        sample_rate: u32,
    ) -> Result<UploadedVoiceAttachment, MlsFfiError> {
        self.upload_voice_message(&conversation_id, &pcm_path, sample_rate)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "download_and_decode_voice_message")]
    pub fn ffi_download_and_decode_voice_message(
        &self,
        conversation_id: String,
        author_did: String,
        rkey: String,
        symmetric_key: Vec<u8>,
        iv: Vec<u8>,
        ciphertext_sha256: Vec<u8>,
    ) -> Result<Vec<u8>, MlsFfiError> {
        let symmetric_key = Zeroizing::new(symmetric_key);
        self.download_and_decode_voice_message(
            &conversation_id,
            &author_did,
            &rkey,
            &symmetric_key,
            &iv,
            &ciphertext_sha256,
        )
        .map_err(MlsFfiError::from)
    }
}

/// E2EE Circles (`crate::ffi::circles_ffi`): thin wrappers; no mailbox key crosses.
#[cfg(feature = "labyrinth")]
#[uniffi::export]
impl CatbirdMlsClient {
    #[uniffi::method(name = "circle_key_generate")]
    pub fn ffi_circle_key_generate(&self) -> Vec<u8> {
        self.circle_key_generate()
    }

    #[uniffi::method(name = "circle_key_wrap")]
    pub fn ffi_circle_key_wrap(
        &self,
        req: super::circles_ffi::CircleKeyWrapRequest,
        circle_key: Vec<u8>,
    ) -> Result<super::circles_ffi::CircleKeyWrapResult, super::circles_ffi::CircleFfiError> {
        self.circle_key_wrap(req, circle_key)
    }

    #[uniffi::method(name = "circle_key_open")]
    pub fn ffi_circle_key_open(
        &self,
        record_json: String,
        space_uri: String,
        owner_did: String,
    ) -> Result<Option<super::circles_ffi::CircleKeyOpenResult>, super::circles_ffi::CircleFfiError>
    {
        self.circle_key_open(record_json, space_uri, owner_did)
    }

    #[uniffi::method(name = "circle_post_seal")]
    pub fn ffi_circle_post_seal(
        &self,
        req: super::circles_ffi::CirclePostSealRequest,
    ) -> Result<String, super::circles_ffi::CircleFfiError> {
        self.circle_post_seal(req)
    }

    #[uniffi::method(name = "circle_post_open")]
    pub fn ffi_circle_post_open(
        &self,
        req: super::circles_ffi::CirclePostOpenRequest,
    ) -> Result<String, super::circles_ffi::CircleFfiError> {
        self.circle_post_open(req)
    }

    #[uniffi::method(name = "circle_post_key")]
    pub fn ffi_circle_post_key(
        &self,
        circle_key: Vec<u8>,
        circle_id: String,
        post_uri: String,
    ) -> Result<Vec<u8>, super::circles_ffi::CircleFfiError> {
        self.circle_post_key(circle_key, circle_id, post_uri)
    }

    #[uniffi::method(name = "circle_story_seal")]
    pub fn ffi_circle_story_seal(
        &self,
        req: super::circle_story_ffi::CircleStorySealRequest,
    ) -> Result<super::circle_story_ffi::CircleStorySealResult, super::circles_ffi::CircleFfiError>
    {
        self.circle_story_seal(req)
    }

    #[uniffi::method(name = "circle_story_open")]
    pub fn ffi_circle_story_open(
        &self,
        req: super::circle_story_ffi::CircleStoryOpenRequest,
    ) -> Result<
        Option<super::circle_story_ffi::CircleStoryPicture>,
        super::circles_ffi::CircleFfiError,
    > {
        self.circle_story_open(req)
    }
}

/// UniFFI handle for a New Device running P2 hybrid PQ (`ML-KEM-768 + X25519`) QR rendezvous.
#[derive(uniffi::Object)]
pub struct QrRendezvousInitiatorHandle {
    inner: std::sync::Mutex<Option<crate::client::qr_rendezvous::QrRendezvousInitiator>>,
}

#[uniffi::export]
impl QrRendezvousInitiatorHandle {
    #[uniffi::constructor]
    pub fn start(
        jkt_new: String,
        client_id: Option<String>,
        device_label: Option<String>,
    ) -> Result<Self, MlsFfiError> {
        let init = crate::client::qr_rendezvous::QrRendezvousInitiator::start(
            &jkt_new,
            client_id.as_deref(),
            device_label.as_deref(),
        )?;
        Ok(Self {
            inner: std::sync::Mutex::new(Some(init)),
        })
    }

    pub fn offer_bytes(&self) -> Result<Vec<u8>, MlsFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_initiator"))?;
        let init = guard.as_ref().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous initiator already consumed".into())
        })?;
        Ok(init.offer_bytes.clone())
    }

    pub fn qr_payload_json(&self, channel_url: String) -> Result<String, MlsFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_initiator"))?;
        let init = guard.as_ref().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous initiator already consumed".into())
        })?;
        init.qr_payload(&channel_url)?
            .to_qr_json()
            .map_err(MlsFfiError::from)
    }

    pub fn accept_kem_reply(&self, kem_accept_bytes: Vec<u8>) -> Result<String, MlsFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_initiator"))?;
        let init = guard.as_mut().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous initiator already consumed".into())
        })?;
        init.accept_kem_reply(&kem_accept_bytes)
            .map_err(MlsFfiError::from)
    }

    pub fn finish_handoff(
        &self,
        handoff_frame_bytes: Vec<u8>,
    ) -> Result<crate::client::qr_rendezvous::RendezvousHandoffBundle, MlsFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_initiator"))?;
        let init = guard.as_mut().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous initiator already consumed".into())
        })?;
        let bundle = init.finish_handoff(&handoff_frame_bytes)?;
        *guard = None;
        Ok(bundle)
    }
}

/// UniFFI handle for an Existing Device approving a New Device over P2 hybrid PQ QR rendezvous.
#[derive(uniffi::Object)]
pub struct QrRendezvousResponderHandle {
    inner: std::sync::Mutex<Option<crate::client::qr_rendezvous::QrRendezvousResponder>>,
}

#[uniffi::export]
impl QrRendezvousResponderHandle {
    #[uniffi::constructor]
    pub fn accept_offer(qr_json: String, offer_bytes: Vec<u8>) -> Result<Self, MlsFfiError> {
        let qr = crate::client::qr_rendezvous::QrRendezvousQrPayload::from_qr_json(&qr_json)?;
        let resp =
            crate::client::qr_rendezvous::QrRendezvousResponder::accept_offer(&qr, &offer_bytes)?;
        Ok(Self {
            inner: std::sync::Mutex::new(Some(resp)),
        })
    }

    pub fn kem_accept_bytes(&self) -> Result<Vec<u8>, MlsFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_responder"))?;
        let resp = guard.as_ref().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous responder already consumed".into())
        })?;
        Ok(resp.kem_accept_bytes.clone())
    }

    pub fn check_code(&self) -> Result<String, MlsFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_responder"))?;
        let resp = guard.as_ref().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous responder already consumed".into())
        })?;
        Ok(resp.check_code().to_owned())
    }

    pub fn requested_jkt(&self) -> Result<String, MlsFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_responder"))?;
        let resp = guard.as_ref().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous responder already consumed".into())
        })?;
        Ok(resp.offer.jkt_new.clone())
    }

    pub fn device_label(&self) -> Result<Option<String>, MlsFfiError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_responder"))?;
        let resp = guard.as_ref().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous responder already consumed".into())
        })?;
        Ok(resp.offer.device_label.clone())
    }

    pub fn seal_confirmed_handoff(
        &self,
        entered_check_code: String,
        bundle: crate::client::qr_rendezvous::RendezvousHandoffBundle,
    ) -> Result<Vec<u8>, MlsFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| MLSError::lock_poisoned("qr_rendezvous_responder"))?;
        let resp = guard.as_mut().ok_or_else(|| {
            MLSError::InvalidState("QR rendezvous responder already consumed".into())
        })?;
        let result = resp.seal_confirmed_handoff(&entered_check_code, &bundle);
        if result.is_ok() || resp.is_consumed() {
            *guard = None;
        }
        result.map_err(MlsFfiError::from)
    }
}

#[uniffi::export]
pub fn parse_qr_rendezvous_payload(
    qr_json: String,
) -> Result<crate::client::qr_rendezvous::QrRendezvousQrPayload, MlsFfiError> {
    crate::client::qr_rendezvous::QrRendezvousQrPayload::from_qr_json(&qr_json)
        .map_err(MlsFfiError::from)
}
