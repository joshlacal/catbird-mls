//! UniFFI exports for Atmosphere Groups Workspaces & MLS Channels (`Phase 1`, Task W1-3).
//!
//! Exposes [`WorkspaceClient`] and all Phase 1 workspace/channel methods on
//! [`CatbirdMlsClient`] to Swift (`CatbirdMLSCore`) and Kotlin (`android/Catbird/mlsffi`)
//! without breaking any existing UniFFI signatures or error discriminants.

#![forbid(unsafe_code)]

use std::sync::Arc;

use super::callbacks::{
    adapt_platform_keystore, adapt_platform_transport, PlatformKeyStore, PlatformTransport,
};
use crate::client::{
    CachedChannelArchiveToken, CatbirdMlsClient, CatbirdMlsClientConfig, ChannelArchiveFlushReport,
    ChannelArchiveIndexerConfig, ChannelD1QuarantineRecord, ChannelEraStateDto,
    ChannelHistoryVisibilityDto, ChannelNotificationMode, ChannelRosterLeaf, ChannelScrollbackPage,
    ChannelVerificationProgress, InviteLinkInfo, PaginatedRosterPage,
    PartridgeV2GoldenVectorReport, PlatformChangeObserver, RedeemInviteLinkResult,
};
use crate::error::{MLSError, MlsFfiError};
use crate::metadata::{validate_workspace_binding, WorkspaceBinding};
use crate::storage::{ConversationRow, GroupMetadataRow};
use crate::workspaces::{
    channel_space_group_did, compute_channel_auth_outage_state, delegation_token_audience,
    evaluate_delegation_refresh_slot, is_legacy_pds_spaces_unsupported,
    require_personal_mls_identity, resolve_mls_actor_identity, CategoryRecordDto,
    ChannelAuthOutageState, ChannelDelegationLeaseRecord, ChannelMessageRow,
    ChannelReconciliationOutcome, ChannelRecordDto, CreateChannelInput, CreateWorkspaceInput,
    DelegationRefreshSlotAcquisition, EnableChannelsInput, InitializeWorkspaceSpacesInput,
    InitializedWorkspaceSpaces, JoinChannelInput, JoinChannelOd1cInput, JoinedGroupWithoutChannels,
    MlsSessionRouting, PostPolicyRejectionRecord, SessionIdentityContext,
    SetWorkspaceBindingResult, UpdateChannelCategoryInput, WorkspaceClient,
    WorkspaceDiscoveryResult, WorkspaceDriftReport, WorkspaceSnapshotDto, WorkspaceSummary,
};

/// Resolve how Chat should route MLS operations for an active OAuth session (`Spec §9.2`).
#[uniffi::export(name = "resolve_mls_actor_identity")]
pub fn ffi_resolve_mls_actor_identity(
    session: SessionIdentityContext,
) -> Result<MlsSessionRouting, MlsFfiError> {
    resolve_mls_actor_identity(&session).map_err(MlsFfiError::from)
}

/// Hard guard refusing MLS enrollment / leaf operations whenever `Session.member != nil`.
#[uniffi::export(name = "require_personal_mls_identity")]
pub fn ffi_require_personal_mls_identity(
    session: SessionIdentityContext,
) -> Result<String, MlsFfiError> {
    require_personal_mls_identity(&session).map_err(MlsFfiError::from)
}

/// Validate a [`WorkspaceBinding`]'s DID, Space URI authority/type, record key, and channel mode.
#[uniffi::export(name = "validate_workspace_binding")]
pub fn ffi_validate_workspace_binding(binding: WorkspaceBinding) -> Result<(), MlsFfiError> {
    validate_workspace_binding(&binding)
        .map_err(MLSError::from)
        .map_err(MlsFfiError::from)
}

/// Cross-language verification of `labyrinth/vectors/partridge_v2_channel_eras.json` (`Wave 3`).
#[cfg(feature = "labyrinth")]
#[uniffi::export(name = "verify_partridge_v2_golden_vectors")]
pub fn ffi_verify_partridge_v2_golden_vectors(
    vectors_json: String,
) -> Result<PartridgeV2GoldenVectorReport, MlsFfiError> {
    crate::client::verify_partridge_v2_golden_vectors_json(&vectors_json).map_err(MlsFfiError::from)
}

/// Canonical OD-1C delegation token audience `"{groupDid}#atproto_pds"` (`Wave 4`).
#[uniffi::export(name = "delegation_token_audience")]
pub fn ffi_delegation_token_audience(group_did: String) -> Result<String, MlsFfiError> {
    delegation_token_audience(&group_did).map_err(MlsFfiError::from)
}

/// Extract canonical `<groupDid>` authority from a channel Space URI (`Wave 4`).
#[uniffi::export(name = "channel_space_group_did")]
pub fn ffi_channel_space_group_did(channel_space_uri: String) -> Result<String, MlsFfiError> {
    channel_space_group_did(&channel_space_uri).map_err(MlsFfiError::from)
}

/// Return `true` ONLY when a legacy third-party PDS indicates `com.atproto.space.getDelegationToken`
/// is unsupported (HTTP 404 / `MethodNotFound` / `XRPCNotSupported`). Never matches `400 InvalidRequest`.
#[uniffi::export(name = "is_legacy_pds_spaces_unsupported")]
pub fn ffi_is_legacy_pds_spaces_unsupported(status: u16, body: Vec<u8>) -> bool {
    is_legacy_pds_spaces_unsupported(status, &body)
}

/// Project a persisted [`ChannelDelegationLeaseRecord`] onto the UI-facing [`ChannelAuthOutageState`].
#[uniffi::export(name = "compute_channel_auth_outage_state")]
pub fn ffi_compute_channel_auth_outage_state(
    lease: Option<ChannelDelegationLeaseRecord>,
    now_ms: i64,
) -> ChannelAuthOutageState {
    compute_channel_auth_outage_state(lease.as_ref(), now_ms)
}

/// Evaluate multi-process cold-cache refresh-slot coordination state (`Wave 4`).
#[uniffi::export(name = "evaluate_delegation_refresh_slot")]
pub fn ffi_evaluate_delegation_refresh_slot(
    existing: Option<ChannelDelegationLeaseRecord>,
    holder_id: String,
    now_ms: i64,
    slot_ttl_ms: i64,
) -> DelegationRefreshSlotAcquisition {
    evaluate_delegation_refresh_slot(existing.as_ref(), &holder_id, now_ms, slot_ttl_ms)
}

/// Atmosphere Groups & MLS Channels methods on [`CatbirdMlsClient`].
#[uniffi::export]
impl CatbirdMlsClient {
    #[uniffi::constructor(name = "open_for_session")]
    pub fn ffi_open_for_session(
        config: CatbirdMlsClientConfig,
        approving_member_did: Option<String>,
        keystore: Arc<dyn PlatformKeyStore>,
        transport: Arc<dyn PlatformTransport>,
        observer: Option<Arc<dyn PlatformChangeObserver>>,
    ) -> Result<Arc<Self>, MlsFfiError> {
        let keystore = adapt_platform_keystore(keystore);
        let transport = adapt_platform_transport(transport);
        #[cfg(catbird_mls_xctest_fixture)]
        let transport = crate::client::traits::in_memory_public_reads(transport);
        Self::open_for_session(config, approving_member_did, keystore, transport, observer)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_session_member_did")]
    pub fn ffi_set_session_member_did(
        &self,
        approving_member_did: Option<String>,
    ) -> Result<(), MlsFfiError> {
        self.set_session_member_did(approving_member_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "approving_member_did")]
    pub fn ffi_approving_member_did(&self) -> Option<String> {
        self.approving_member_did()
    }

    #[uniffi::method(name = "is_group_session")]
    pub fn ffi_is_group_session(&self) -> bool {
        self.is_group_session()
    }

    #[uniffi::method(name = "session_mls_routing")]
    pub fn ffi_session_mls_routing(&self) -> Result<MlsSessionRouting, MlsFfiError> {
        self.session_mls_routing().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "workspace_client")]
    pub fn ffi_workspace_client(self: Arc<Self>) -> Arc<WorkspaceClient> {
        Arc::new(self.workspace_client())
    }

    #[uniffi::method(name = "create_channel_conversation")]
    pub fn ffi_create_channel_conversation(
        &self,
        conversation_id: String,
        sequencer_did: String,
        member_dids: Vec<String>,
        title: Option<String>,
        description: Option<String>,
        workspace_binding: WorkspaceBinding,
    ) -> Result<ConversationRow, MlsFfiError> {
        self.create_channel_conversation(
            &conversation_id,
            &sequencer_did,
            member_dids,
            title,
            description,
            workspace_binding,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "update_channel_workspace_binding")]
    pub fn ffi_update_channel_workspace_binding(
        &self,
        conversation_id: String,
        binding: WorkspaceBinding,
    ) -> Result<GroupMetadataRow, MlsFfiError> {
        self.update_channel_workspace_binding(&conversation_id, binding)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_local_blocked_dids")]
    pub fn ffi_set_local_blocked_dids(&self, blocked_dids: Vec<String>) -> Result<(), MlsFfiError> {
        self.set_local_blocked_dids(blocked_dids)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_local_blocked_dids")]
    pub fn ffi_list_local_blocked_dids(&self) -> Result<Vec<String>, MlsFfiError> {
        self.list_local_blocked_dids().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "is_sender_locally_blocked_in_channel")]
    pub fn ffi_is_sender_locally_blocked_in_channel(
        &self,
        conversation_id: String,
        sender_did: String,
    ) -> Result<bool, MlsFfiError> {
        self.is_sender_locally_blocked_in_channel(&conversation_id, &sender_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_channel_messages_with_block_flags")]
    pub fn ffi_list_channel_messages_with_block_flags(
        &self,
        conversation_id: String,
        before_seq: Option<i64>,
        limit: u32,
    ) -> Result<Vec<ChannelMessageRow>, MlsFfiError> {
        self.list_channel_messages_with_block_flags(&conversation_id, before_seq, limit)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_post_policy_rejections")]
    pub fn ffi_list_post_policy_rejections(
        &self,
        conversation_id: String,
    ) -> Result<Vec<PostPolicyRejectionRecord>, MlsFfiError> {
        self.list_post_policy_rejections(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "cache_workspace_host_hint")]
    pub fn ffi_cache_workspace_host_hint(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
    ) -> Result<(), MlsFfiError> {
        self.cache_workspace_host_hint(&group_did, &host_origin, &host_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_conversation_roster_page")]
    pub fn ffi_get_conversation_roster_page(
        &self,
        conversation_id: String,
        cursor: Option<String>,
        limit: Option<u32>,
        roster_version: Option<i64>,
    ) -> Result<PaginatedRosterPage, MlsFfiError> {
        self.get_conversation_roster_page(
            &conversation_id,
            cursor.as_deref(),
            limit,
            roster_version,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "fetch_complete_conversation_roster")]
    pub fn ffi_fetch_complete_conversation_roster(
        &self,
        conversation_id: String,
    ) -> Result<PaginatedRosterPage, MlsFfiError> {
        self.fetch_complete_conversation_roster(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_channel_verification_progress")]
    pub fn ffi_get_channel_verification_progress(
        &self,
        conversation_id: String,
    ) -> Result<ChannelVerificationProgress, MlsFfiError> {
        self.get_channel_verification_progress(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "advance_channel_d1_verification_backlog")]
    pub fn ffi_advance_channel_d1_verification_backlog(
        &self,
        conversation_id: String,
        max_dids: Option<u32>,
    ) -> Result<ChannelVerificationProgress, MlsFfiError> {
        self.advance_channel_d1_verification_backlog(&conversation_id, max_dids)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_channel_d1_quarantined_entries")]
    pub fn ffi_list_channel_d1_quarantined_entries(
        &self,
        conversation_id: String,
    ) -> Result<Vec<ChannelD1QuarantineRecord>, MlsFfiError> {
        self.list_channel_d1_quarantined_entries(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_channel_notification_mode")]
    pub fn ffi_get_channel_notification_mode(
        &self,
        conversation_id: String,
    ) -> Result<ChannelNotificationMode, MlsFfiError> {
        self.get_channel_notification_mode(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_channel_notification_mode")]
    pub fn ffi_set_channel_notification_mode(
        &self,
        conversation_id: String,
        mode: ChannelNotificationMode,
    ) -> Result<ChannelNotificationMode, MlsFfiError> {
        self.set_channel_notification_mode(&conversation_id, mode)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "fetch_channel_notification_mode")]
    pub fn ffi_fetch_channel_notification_mode(
        &self,
        conversation_id: String,
    ) -> Result<ChannelNotificationMode, MlsFfiError> {
        self.fetch_channel_notification_mode(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_dormant_channel_leaves")]
    pub fn ffi_list_dormant_channel_leaves(
        &self,
        conversation_id: String,
    ) -> Result<Vec<ChannelRosterLeaf>, MlsFfiError> {
        self.list_dormant_channel_leaves(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "cleanup_dormant_channel_leaves")]
    pub fn ffi_cleanup_dormant_channel_leaves(
        &self,
        conversation_id: String,
        max_removals: u32,
    ) -> Result<u32, MlsFfiError> {
        self.cleanup_dormant_channel_leaves(&conversation_id, max_removals)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "auto_rotate_channel_invite_links_if_needed")]
    pub fn ffi_auto_rotate_channel_invite_links_if_needed(
        &self,
        conversation_id: String,
    ) -> Result<Vec<InviteLinkInfo>, MlsFfiError> {
        self.auto_rotate_channel_invite_links_if_needed(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "committer_fulfillment_delay_ms")]
    pub fn ffi_committer_fulfillment_delay_ms(
        &self,
        conversation_id: String,
    ) -> Result<u64, MlsFfiError> {
        self.committer_fulfillment_delay_ms(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "get_channel_era_state")]
    pub fn ffi_get_channel_era_state(
        &self,
        conversation_id: String,
    ) -> Result<ChannelEraStateDto, MlsFfiError> {
        self.get_channel_era_state(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "set_channel_history_visibility")]
    pub fn ffi_set_channel_history_visibility(
        &self,
        conversation_id: String,
        visibility: ChannelHistoryVisibilityDto,
    ) -> Result<ChannelEraStateDto, MlsFfiError> {
        self.set_channel_history_visibility(&conversation_id, visibility)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "get_channel_history_visibility")]
    pub fn ffi_get_channel_history_visibility(
        &self,
        conversation_id: String,
    ) -> Result<ChannelHistoryVisibilityDto, MlsFfiError> {
        self.get_channel_history_visibility(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "set_channel_archive_indexer_config")]
    pub fn ffi_set_channel_archive_indexer_config(
        &self,
        conversation_id: String,
        archive_indexer_did: Option<String>,
        archive_indexer_endpoint: Option<String>,
    ) -> Result<(), MlsFfiError> {
        self.set_channel_archive_indexer_config(
            &conversation_id,
            archive_indexer_did,
            archive_indexer_endpoint,
        )
        .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "get_channel_archive_indexer_config")]
    pub fn ffi_get_channel_archive_indexer_config(
        &self,
        conversation_id: String,
    ) -> Result<ChannelArchiveIndexerConfig, MlsFfiError> {
        self.get_channel_archive_indexer_config(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "request_channel_era_roll")]
    pub fn ffi_request_channel_era_roll(
        &self,
        conversation_id: String,
    ) -> Result<ChannelEraStateDto, MlsFfiError> {
        self.request_channel_era_roll(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "get_channel_archive_token")]
    pub fn ffi_get_channel_archive_token(
        &self,
        conversation_id: String,
        generation: u64,
        archive_indexer_did: Option<String>,
    ) -> Result<CachedChannelArchiveToken, MlsFfiError> {
        self.get_channel_archive_token(&conversation_id, generation, archive_indexer_did.as_deref())
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "flush_channel_archive_v2")]
    pub fn ffi_flush_channel_archive_v2(
        &self,
        conversation_id: String,
    ) -> Result<ChannelArchiveFlushReport, MlsFfiError> {
        self.flush_channel_archive_v2(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "flush_channel_keyring_to_mailbox")]
    pub fn ffi_flush_channel_keyring_to_mailbox(
        &self,
        conversation_id: String,
        force: bool,
    ) -> Result<u32, MlsFfiError> {
        self.flush_channel_keyring_to_mailbox(&conversation_id, force)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "restore_channel_keyring_from_mailbox")]
    pub fn ffi_restore_channel_keyring_from_mailbox(
        &self,
        conversation_id: String,
    ) -> Result<u32, MlsFfiError> {
        self.restore_channel_keyring_from_mailbox(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[cfg(feature = "labyrinth")]
    #[uniffi::method(name = "fetch_channel_scrollback_page")]
    pub fn ffi_fetch_channel_scrollback_page(
        &self,
        conversation_id: String,
        before_seq: Option<u64>,
        after_seq: Option<u64>,
        era_id: Option<u64>,
        limit: Option<u32>,
    ) -> Result<ChannelScrollbackPage, MlsFfiError> {
        self.fetch_channel_scrollback_page(&conversation_id, before_seq, after_seq, era_id, limit)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_od1c_enforcement_enabled")]
    pub fn ffi_set_od1c_enforcement_enabled(&self, enabled: bool) -> Result<(), MlsFfiError> {
        self.set_od1c_enforcement_enabled(enabled)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "is_od1c_enforcement_enabled")]
    pub fn ffi_is_od1c_enforcement_enabled(&self) -> Result<bool, MlsFfiError> {
        self.is_od1c_enforcement_enabled()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_channel_od1c_enabled")]
    pub fn ffi_set_channel_od1c_enabled(
        &self,
        conversation_id: String,
        enabled: bool,
    ) -> Result<(), MlsFfiError> {
        self.set_channel_od1c_enabled(&conversation_id, enabled)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "is_channel_od1c_enabled")]
    pub fn ffi_is_channel_od1c_enabled(
        &self,
        conversation_id: String,
    ) -> Result<bool, MlsFfiError> {
        self.is_channel_od1c_enabled(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_workspace_binding")]
    pub fn ffi_set_workspace_binding(
        &self,
        conversation_id: String,
        binding: WorkspaceBinding,
    ) -> Result<SetWorkspaceBindingResult, MlsFfiError> {
        self.set_workspace_binding(&conversation_id, binding)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "join_channel_with_delegation")]
    pub fn ffi_join_channel_with_delegation(
        &self,
        input: JoinChannelOd1cInput,
    ) -> Result<RedeemInviteLinkResult, MlsFfiError> {
        self.join_channel_with_delegation(input)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "mint_channel_delegation_token")]
    pub fn ffi_mint_channel_delegation_token(
        &self,
        channel_space_uri: String,
        group_did: String,
    ) -> Result<String, MlsFfiError> {
        self.mint_channel_delegation_token(&channel_space_uri, &group_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "try_acquire_delegation_refresh_slot")]
    pub fn ffi_try_acquire_delegation_refresh_slot(
        &self,
        channel_space_uri: String,
        group_did: String,
        holder_id: String,
        slot_ttl_ms: Option<i64>,
    ) -> Result<DelegationRefreshSlotAcquisition, MlsFfiError> {
        self.try_acquire_delegation_refresh_slot(
            &channel_space_uri,
            &group_did,
            &holder_id,
            slot_ttl_ms,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "release_delegation_refresh_slot")]
    pub fn ffi_release_delegation_refresh_slot(
        &self,
        channel_space_uri: String,
        holder_id: String,
    ) -> Result<(), MlsFfiError> {
        self.release_delegation_refresh_slot(&channel_space_uri, &holder_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "record_delegation_lease")]
    pub fn ffi_record_delegation_lease(
        &self,
        channel_space_uri: String,
        group_did: String,
        lease_ttl_ms: Option<i64>,
    ) -> Result<ChannelDelegationLeaseRecord, MlsFfiError> {
        self.record_delegation_lease(&channel_space_uri, &group_did, lease_ttl_ms)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_channel_delegation_lease")]
    pub fn ffi_get_channel_delegation_lease(
        &self,
        channel_space_uri: String,
    ) -> Result<Option<ChannelDelegationLeaseRecord>, MlsFfiError> {
        self.get_channel_delegation_lease(&channel_space_uri)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_space_auth_outage_state")]
    pub fn ffi_get_space_auth_outage_state(
        &self,
        channel_space_uri: String,
    ) -> Result<ChannelAuthOutageState, MlsFfiError> {
        self.get_space_auth_outage_state(&channel_space_uri)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "get_channel_auth_outage_state")]
    pub fn ffi_get_channel_auth_outage_state(
        &self,
        conversation_id: String,
    ) -> Result<ChannelAuthOutageState, MlsFfiError> {
        self.get_channel_auth_outage_state(&conversation_id)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_active_channel_auth_outages")]
    pub fn ffi_list_active_channel_auth_outages(
        &self,
    ) -> Result<Vec<ChannelAuthOutageState>, MlsFfiError> {
        self.list_active_channel_auth_outages()
            .map_err(MlsFfiError::from)
    }
}

/// UniFFI exports for [`WorkspaceClient`].
#[uniffi::export]
impl WorkspaceClient {
    #[uniffi::constructor(name = "new")]
    pub fn ffi_new(
        transport: Arc<dyn PlatformTransport>,
        account_did: String,
        pds_endpoint: String,
    ) -> Arc<Self> {
        let transport = adapt_platform_transport(transport);
        Arc::new(Self::new(transport, account_did, pds_endpoint))
    }

    #[uniffi::constructor(name = "with_mls_client")]
    pub fn ffi_with_mls_client(mls_client: Arc<CatbirdMlsClient>) -> Arc<Self> {
        Arc::new(Self::with_mls_client(mls_client))
    }

    #[uniffi::method(name = "create_workspace")]
    pub fn ffi_create_workspace(
        &self,
        input: CreateWorkspaceInput,
    ) -> Result<WorkspaceSummary, MlsFfiError> {
        self.create_workspace(input).map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "enable_channels_for_group")]
    pub fn ffi_enable_channels_for_group(
        &self,
        input: EnableChannelsInput,
    ) -> Result<WorkspaceSummary, MlsFfiError> {
        self.enable_channels_for_group(input)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "initialize_workspace_spaces")]
    pub fn ffi_initialize_workspace_spaces(
        &self,
        input: InitializeWorkspaceSpacesInput,
    ) -> Result<InitializedWorkspaceSpaces, MlsFfiError> {
        self.initialize_workspace_spaces_with_input(input)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "discover_joined_groups_partitioned")]
    pub fn ffi_discover_joined_groups_partitioned(
        &self,
    ) -> Result<WorkspaceDiscoveryResult, MlsFfiError> {
        self.discover_joined_groups().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_workspaces")]
    pub fn ffi_list_workspaces(&self) -> Result<Vec<WorkspaceSummary>, MlsFfiError> {
        self.list_workspaces().map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "list_joined_groups_without_channels")]
    pub fn ffi_list_joined_groups_without_channels(
        &self,
    ) -> Result<Vec<JoinedGroupWithoutChannels>, MlsFfiError> {
        self.list_joined_groups_without_channels()
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "create_category")]
    pub fn ffi_create_category(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        name: String,
        order: i64,
        collapsed_by_default: bool,
    ) -> Result<CategoryRecordDto, MlsFfiError> {
        self.create_category(
            &group_did,
            &host_origin,
            &host_did,
            name,
            order,
            collapsed_by_default,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "create_channel")]
    pub fn ffi_create_channel(
        &self,
        input: CreateChannelInput,
    ) -> Result<ChannelRecordDto, MlsFfiError> {
        self.create_channel(input).map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "join_channel")]
    pub fn ffi_join_channel(
        &self,
        input: JoinChannelInput,
    ) -> Result<RedeemInviteLinkResult, MlsFfiError> {
        self.join_channel(input).map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "update_channel_category")]
    pub fn ffi_update_channel_category(
        &self,
        input: UpdateChannelCategoryInput,
    ) -> Result<ChannelRecordDto, MlsFfiError> {
        self.update_channel_category(input)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "fetch_workspace_snapshot")]
    pub fn ffi_fetch_workspace_snapshot(
        &self,
        host_origin: String,
        host_did: String,
        group_did: String,
        extra_channel_space_uris: Vec<String>,
    ) -> Result<WorkspaceSnapshotDto, MlsFfiError> {
        self.fetch_workspace_snapshot_dto(
            &host_origin,
            &host_did,
            &group_did,
            &extra_channel_space_uris,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "inspect_workspace_channel_drift")]
    pub fn ffi_inspect_workspace_channel_drift(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        channel_space_uri: String,
        channel_rkey: String,
        conversation_id: String,
    ) -> Result<WorkspaceDriftReport, MlsFfiError> {
        self.inspect_workspace_channel_drift(
            &group_did,
            &host_origin,
            &host_did,
            &channel_space_uri,
            &channel_rkey,
            &conversation_id,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "reconcile_workspace_channel")]
    pub fn ffi_reconcile_workspace_channel(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        channel_space_uri: String,
        channel_rkey: String,
        conversation_id: String,
    ) -> Result<ChannelReconciliationOutcome, MlsFfiError> {
        self.reconcile_workspace_channel(
            &group_did,
            &host_origin,
            &host_did,
            &channel_space_uri,
            &channel_rkey,
            &conversation_id,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "reconcile_workspace_ejection")]
    pub fn ffi_reconcile_workspace_ejection(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        ejected_did: String,
        ejected_prior_roles: Option<Vec<String>>,
    ) -> Result<Vec<ChannelReconciliationOutcome>, MlsFfiError> {
        self.reconcile_workspace_ejection(
            &group_did,
            &host_origin,
            &host_did,
            &ejected_did,
            ejected_prior_roles.as_deref(),
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_od1c_enforcement")]
    pub fn ffi_set_od1c_enforcement(&self, enabled: bool) {
        self.set_od1c_enforcement(enabled);
    }

    #[uniffi::method(name = "is_od1c_enforcement_enabled")]
    pub fn ffi_is_od1c_enforcement_enabled(&self) -> bool {
        self.is_od1c_enforcement_enabled()
    }

    #[uniffi::method(name = "mint_channel_delegation_token")]
    pub fn ffi_mint_channel_delegation_token(
        &self,
        channel_space_uri: String,
        group_did: String,
    ) -> Result<String, MlsFfiError> {
        self.mint_channel_delegation_token(&channel_space_uri, &group_did)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "strip_channel_invite_secret")]
    pub fn ffi_strip_channel_invite_secret(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        channel_space_uri: String,
        channel_rkey: String,
    ) -> Result<ChannelRecordDto, MlsFfiError> {
        self.strip_channel_invite_secret(
            &group_did,
            &host_origin,
            &host_did,
            &channel_space_uri,
            &channel_rkey,
        )
        .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "set_channel_workspace_binding")]
    pub fn ffi_set_channel_workspace_binding(
        &self,
        conversation_id: String,
        binding: WorkspaceBinding,
    ) -> Result<SetWorkspaceBindingResult, MlsFfiError> {
        self.set_channel_workspace_binding(&conversation_id, binding)
            .map_err(MlsFfiError::from)
    }

    #[uniffi::method(name = "join_channel_od1c")]
    pub fn ffi_join_channel_od1c(
        &self,
        input: JoinChannelOd1cInput,
    ) -> Result<RedeemInviteLinkResult, MlsFfiError> {
        self.join_channel_od1c(input).map_err(MlsFfiError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{PlatformHttpRequest, PlatformHttpResponse};
    use crate::error::PlatformCallbackError;
    use crate::metadata::{ChannelHistoryPolicy, ChannelPostPolicy};

    struct TestKeyStore;

    impl PlatformKeyStore for TestKeyStore {
        fn load_or_create_db_key(&self, _hash: String) -> Result<Vec<u8>, PlatformCallbackError> {
            Ok(vec![0x5a; 32])
        }

        fn load_signature_keypair(
            &self,
            _key_id: String,
        ) -> Result<Option<Vec<u8>>, PlatformCallbackError> {
            Ok(None)
        }

        fn store_signature_keypair(
            &self,
            _key_id: String,
            _bytes: Vec<u8>,
        ) -> Result<(), PlatformCallbackError> {
            Ok(())
        }

        fn delete_account_keys(&self, _hash: String) -> Result<(), PlatformCallbackError> {
            Ok(())
        }

        fn load_cached_chat_dpop_token(
            &self,
            _hash: String,
        ) -> Result<Option<String>, PlatformCallbackError> {
            Ok(None)
        }

        fn store_cached_chat_dpop_token(
            &self,
            _hash: String,
            _token: String,
            _expires_at_ms: i64,
        ) -> Result<(), PlatformCallbackError> {
            Ok(())
        }
    }

    struct RejectingTransport;

    impl PlatformTransport for RejectingTransport {
        fn execute_http(
            &self,
            _request: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, PlatformCallbackError> {
            Err(PlatformCallbackError::transport(
                Some(503),
                true,
                "network must not be called in unit test",
            ))
        }

        fn connect_realtime_stream(
            &self,
            _home_ds_endpoint: String,
            _cursor_seq: Option<i64>,
        ) -> Result<(), PlatformCallbackError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), PlatformCallbackError> {
            Ok(())
        }
    }

    #[test]
    fn ffi_session_routing_and_binding_helpers_enforce_invariants() {
        let personal = ffi_resolve_mls_actor_identity(SessionIdentityContext {
            session_did: "did:plc:alice123456789012345678".into(),
            approving_member_did: None,
        })
        .expect("personal session resolves");
        assert_eq!(
            personal,
            MlsSessionRouting::PersonalAccount {
                actor_did: "did:plc:alice123456789012345678".into(),
            }
        );

        let group = ffi_resolve_mls_actor_identity(SessionIdentityContext {
            session_did: "did:plc:group123456789012345678".into(),
            approving_member_did: Some("did:plc:alice123456789012345678".into()),
        })
        .expect("group session routes to approving member");
        assert_eq!(
            group,
            MlsSessionRouting::RouteToApprovingMember {
                group_did: "did:plc:group123456789012345678".into(),
                member_did: "did:plc:alice123456789012345678".into(),
            }
        );

        let denied = ffi_require_personal_mls_identity(SessionIdentityContext {
            session_did: "did:plc:group123456789012345678".into(),
            approving_member_did: Some("did:plc:alice123456789012345678".into()),
        })
        .unwrap_err();
        assert!(matches!(denied, MlsFfiError::AuthRequired { .. }));

        let valid_binding = WorkspaceBinding {
            group_did: "did:plc:group123456789012345678".into(),
            channel_space_uri:
                "at:space/did:plc:group123456789012345678/blue.catbird.chat.channels/default".into(),
            channel_rkey: "3m2a4b5c6d7e8".into(),
            channel_mode: "mls".into(),
            history_policy: ChannelHistoryPolicy::Shared,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
        };
        ffi_validate_workspace_binding(valid_binding).expect("valid binding");

        let mismatched_binding = WorkspaceBinding {
            group_did: "did:plc:group123456789012345678".into(),
            channel_space_uri:
                "at:space/did:plc:other123456789012345678/blue.catbird.chat.channels/default".into(),
            channel_rkey: "3m2a4b5c6d7e8".into(),
            channel_mode: "mls".into(),
            history_policy: ChannelHistoryPolicy::Shared,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
        };
        assert!(ffi_validate_workspace_binding(mismatched_binding).is_err());
    }

    #[test]
    fn ffi_client_session_and_block_and_workspace_handle_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = CatbirdMlsClientConfig {
            account_did: "did:plc:group123456789012345678".into(),
            device_id: "11111111-1111-4111-8111-111111111111".into(),
            storage_root: dir.path().to_string_lossy().into_owned(),
            home_ds_did: "did:web:chat.catbird.blue".into(),
            home_ds_endpoint: "https://chat.catbird.blue".into(),
            pds_endpoint: "https://pds.example".into(),
        };
        let client = CatbirdMlsClient::ffi_open_for_session(
            cfg,
            Some("did:plc:alice123456789012345678".into()),
            Arc::new(TestKeyStore),
            Arc::new(RejectingTransport),
            None,
        )
        .expect("open_for_session");

        assert!(client.ffi_is_group_session());
        assert_eq!(
            client.ffi_approving_member_did().as_deref(),
            Some("did:plc:alice123456789012345678")
        );
        assert_eq!(
            client.ffi_session_mls_routing().expect("routing"),
            MlsSessionRouting::RouteToApprovingMember {
                group_did: "did:plc:group123456789012345678".into(),
                member_did: "did:plc:alice123456789012345678".into(),
            }
        );

        // Local blocked DIDs, host hints, and rejections work cleanly through FFI wrappers.
        client
            .ffi_set_local_blocked_dids(vec!["did:plc:mallory1234567890123456".into()])
            .expect("set blocked");
        assert_eq!(
            client.ffi_list_local_blocked_dids().expect("list blocked"),
            vec!["did:plc:mallory1234567890123456".to_string()]
        );
        assert!(client
            .ffi_list_post_policy_rejections("22222222-2222-4222-8222-222222222222".into())
            .expect("rejections")
            .is_empty());
        client
            .ffi_cache_workspace_host_hint(
                "did:plc:group123456789012345678".into(),
                "https://groups.catbird.blue".into(),
                "did:web:groups.catbird.blue".into(),
            )
            .expect("host hint");

        // WorkspaceClient UniFFI constructors construct cleanly and enforce group-session guard
        // before any network traffic occurs.
        let ws = Arc::clone(&client).ffi_workspace_client();
        let err = ws
            .ffi_create_channel(CreateChannelInput {
                group_did: "did:plc:group123456789012345678".into(),
                host_origin: "https://groups.catbird.blue".into(),
                host_did: "did:web:groups.catbird.blue".into(),
                channel_space_uri: None,
                category_rkey: None,
                name: "general".into(),
                topic: None,
                order: 100,
                history_policy: ChannelHistoryPolicy::Shared,
                rolling_days: None,
                post_policy: ChannelPostPolicy::AllMembers,
                unlisted: false,
                allowed_roles: vec![],
                approval_required: None,
                sequencer_did: "did:web:chat.catbird.blue".into(),
            })
            .unwrap_err();
        assert!(matches!(err, MlsFfiError::AuthRequired { .. }));

        let standalone = WorkspaceClient::ffi_new(
            Arc::new(RejectingTransport),
            "did:plc:alice123456789012345678".into(),
            "https://pds.example".into(),
        );
        assert!(standalone
            .ffi_inspect_workspace_channel_drift(
                "did:plc:group123456789012345678".into(),
                "https://groups.catbird.blue".into(),
                "did:web:groups.catbird.blue".into(),
                "at:space/did:plc:group123456789012345678/blue.catbird.chat.channels/default"
                    .into(),
                "3m2a4b5c6d7e8".into(),
                "22222222-2222-4222-8222-222222222222".into(),
            )
            .is_err());
    }

    #[cfg(feature = "labyrinth")]
    #[test]
    fn ffi_verify_partridge_v2_golden_vectors_matches_labyrinth_fixture() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../labyrinth/vectors/partridge_v2_channel_eras.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read golden vectors {}: {e}", path.display()));
        let report = ffi_verify_partridge_v2_golden_vectors(raw.clone())
            .expect("golden vectors must pass via UniFFI helper");
        assert!(report.checks_passed >= 15);
        assert_eq!(report.schema_version, 1);

        // Negative non-vacuous check: tamper 1 hex character in shardCapability.ed25519PubkeyHex.
        let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("parse json");
        let orig = doc["shardCapability"]["ed25519PubkeyHex"]
            .as_str()
            .expect("shardCapability.ed25519PubkeyHex")
            .to_owned();
        let mut tampered = orig.into_bytes();
        tampered[0] = if tampered[0] == b'0' { b'1' } else { b'0' };
        doc["shardCapability"]["ed25519PubkeyHex"] =
            serde_json::Value::String(String::from_utf8(tampered).unwrap());
        let tampered_raw = serde_json::to_string(&doc).unwrap();
        assert!(
            ffi_verify_partridge_v2_golden_vectors(tampered_raw).is_err(),
            "tampered golden vector MUST fail closed"
        );
    }

    #[test]
    fn ffi_wave4_od1c_helpers_and_client_methods_round_trip() {
        let group_did = "did:plc:groupodtc123456789012345".to_owned();
        let space_uri =
            "at:space/did:plc:groupodtc123456789012345/blue.catbird.chat.channels/default"
                .to_owned();
        assert_eq!(
            ffi_delegation_token_audience(group_did.clone()).expect("aud"),
            "did:plc:groupodtc123456789012345#atproto_pds"
        );
        assert_eq!(
            ffi_channel_space_group_did(space_uri.clone()).expect("group_did"),
            group_did
        );
        assert!(ffi_is_legacy_pds_spaces_unsupported(
            404,
            b"{\"error\":\"NotFound\"}".to_vec()
        ));
        assert!(ffi_is_legacy_pds_spaces_unsupported(
            400,
            b"{\"error\":\"MethodNotFound\"}".to_vec()
        ));
        assert!(!ffi_is_legacy_pds_spaces_unsupported(
            400,
            b"{\"error\":\"InvalidRequest\"}".to_vec()
        ));

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = CatbirdMlsClientConfig {
            account_did: "did:plc:aliceodtc123456789012345".into(),
            device_id: "11111111-1111-4111-8111-111111111199".into(),
            storage_root: dir.path().to_string_lossy().into_owned(),
            home_ds_did: "did:web:chat.catbird.blue".into(),
            home_ds_endpoint: "https://chat.catbird.blue".into(),
            pds_endpoint: "https://pds.example".into(),
        };
        let client = CatbirdMlsClient::ffi_open_for_session(
            cfg,
            None,
            Arc::new(TestKeyStore),
            Arc::new(RejectingTransport),
            None,
        )
        .expect("open personal session");

        assert!(!client.ffi_is_od1c_enforcement_enabled().expect("od1c flag"));
        client
            .ffi_set_od1c_enforcement_enabled(true)
            .expect("enable od1c");
        assert!(client.ffi_is_od1c_enforcement_enabled().expect("od1c flag"));

        let slot = client
            .ffi_try_acquire_delegation_refresh_slot(
                space_uri.clone(),
                group_did.clone(),
                "ios-main".into(),
                Some(15_000),
            )
            .expect("acquire slot");
        assert!(slot.acquired);
        assert!(!slot.existing_lease_valid);

        let lease = client
            .ffi_record_delegation_lease(space_uri.clone(), group_did.clone(), None)
            .expect("record lease");
        assert!(lease.lease_expires_at_ms > lease.last_verified_at_ms);

        let fetched = client
            .ffi_get_channel_delegation_lease(space_uri.clone())
            .expect("get lease")
            .expect("lease exists");
        assert_eq!(fetched.channel_space_uri, space_uri);

        let evaluated = ffi_evaluate_delegation_refresh_slot(
            Some(fetched.clone()),
            "ios-share-ext".into(),
            fetched.last_verified_at_ms + 1_000,
            15_000,
        );
        assert!(evaluated.existing_lease_valid);
        assert!(!evaluated.acquired);

        let outage = client
            .ffi_get_space_auth_outage_state(space_uri.clone())
            .expect("outage state");
        assert!(!outage.active);
        let projected =
            ffi_compute_channel_auth_outage_state(Some(fetched), lease.last_verified_at_ms + 1_000);
        assert!(!projected.active);
        assert!(client
            .ffi_list_active_channel_auth_outages()
            .expect("active outages")
            .is_empty());

        let ws = Arc::clone(&client).ffi_workspace_client();
        assert!(ws.ffi_is_od1c_enforcement_enabled());
        ws.ffi_set_od1c_enforcement(false);
        assert!(!ws.ffi_is_od1c_enforcement_enabled());
    }
}
