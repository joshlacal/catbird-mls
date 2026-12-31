//! Atmosphere Groups Workspaces & MLS Channels (`catbird-mls` Phase 1).
//!
//! Owns the unified, `#![forbid(unsafe_code)]`, wasm32-compatible Atmosphere Group Space I/O,
//! policy engine, mandatory §5.5 OD-1A reconciler, group-session non-enrollment guard, and
//! FFI-ready [`WorkspaceClient`] API surface shared by Catbird (iOS/macOS), Android, Catmos
//! (GPUI desktop + SvelteKit Web WASM), and `catmos-cli`.

#![forbid(unsafe_code)]

pub mod od1c;
pub mod reconciler;
pub mod spaces;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use serde_json::json;

pub(crate) use spaces::validate_group_host_origin;

pub use od1c::{
    build_channel_join_access_for_od1c, build_linkless_channel_redemption_body,
    build_set_workspace_binding_body, channel_od1c_enabled_meta_key, channel_space_group_did,
    channel_workspace_binding_meta_key, classify_od1c_wire_error,
    compute_channel_auth_outage_state, compute_stale_grace_expires_at, delegation_token_audience,
    evaluate_delegation_refresh_slot, inject_delegation_token_into_request_json,
    is_legacy_pds_spaces_unsupported, od1c_error_to_mls_error, parse_stale_allow_signal,
    strip_static_invite_secret_from_channel_record, validate_delegation_jwt_claims,
    workspace_binding_to_wire_json, ChannelAuthOutageState, ChannelDelegationErrorKind,
    ChannelDelegationLeaseRecord, DelegationRefreshSlotAcquisition, JoinChannelOd1cInput,
    SetWorkspaceBindingResult, CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE,
    OD1C_GLOBAL_ENABLED_META_KEY, OD1C_NO_DEDUP_HEADER, OD1C_PROACTIVE_LEASE_TTL_MS,
    OD1C_REFRESH_SLOT_LEASE_MS, OD1C_STALE_ALLOW_GRACE_MS, SET_WORKSPACE_BINDING_BODY_TYPE,
    SET_WORKSPACE_BINDING_SIGNATURE_DOMAIN, SIGNED_SET_WORKSPACE_BINDING_TYPE,
    SPACES_UNSUPPORTED_BY_PDS_MESSAGE, WORKSPACE_HOST_STALE_ALLOW_FIELD,
    WORKSPACE_HOST_STALE_ALLOW_HEADER,
};

pub use reconciler::{
    channel_post_policy_rejections_key, channel_role_timeline_key, is_post_allowed,
    ChannelEjectionAction, ChannelRoleTimeline, ControlLogRoleEvent, GroupRosterReconciler,
    JoinAddAdmissionDecision, PostPolicyChangeEvent, PostPolicyCheckOutcome,
    PostPolicyRejectionRecord, ReconcilerFaultConfig, WorkspaceChannelSpaceSnapshot,
    WorkspaceDriftReport, WorkspaceEjectionPlan, WorkspaceMembersSnapshot, WorkspaceRoleUpdate,
    LOCAL_BLOCKED_DIDS_META_KEY,
};
pub use spaces::{
    build_channels_space_policy, build_workspace_space_policy, channels_space_uri,
    entry_authored_by_group, evaluate_channel_space_read_access, evaluate_roles_read_policy,
    extract_rkey_from_at_uri, generate_tid_rkey, map_atgrp_roles_to_mls_role, members_space_uri,
    now_rfc3339_millis, parse_org_atgrp_policy_json, workspace_space_uri, CategoryRecord,
    ChannelHistoryVisibilityRecord, ChannelJoinAccessRecord, ChannelRecord,
    CreateAtmosphereGroupParams, CreatedAtmosphereGroup, EphemeralDpopKey, GroupAuthGrant,
    ResolvedGroupHost, WorkspaceConfigRecord, WorkspaceHostTransport, ATGRP_DECLARATION_COLLECTION,
    ATGRP_MEMBERSHIP_COLLECTION, ATGRP_MEMBERS_SPACE_TYPE, ATGRP_ROLE_COLLECTION,
    CATEGORY_COLLECTION, CHANNEL_COLLECTION, DEFAULT_CHANNELS_SKEY, SPACE_POLICY_COLLECTION,
    WORKSPACE_CONFIG_COLLECTION, WORKSPACE_SPACE_TYPE,
};

use crate::client::traits::PlatformTransport;
use crate::error::MLSError;
use crate::groups::lifecycle::MemberRole;
use crate::metadata::{
    verify_two_way_workspace_binding, ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding,
    WorkspaceBindingStatus, WorkspaceSpaceRecordObservation, WORKSPACE_CHANNELS_SPACE_TYPE,
};

// ═══════════════════════════════════════════════════════════════════════════
// Group-Session Non-Enrollment Guard (`Catbird#570` Follow-Up, §9.2, Addendum §4.2)
// ═══════════════════════════════════════════════════════════════════════════

/// OAuth session identity context passed by host apps to enforce the personal-device-leaves-only
/// MLS boundary (`Spec §3.2`, `§9.2`, Review Focus #3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct SessionIdentityContext {
    /// Subject DID of the active OAuth session (`Session.did`).
    pub session_did: String,
    /// Optional approving personal member DID (`Session.member` when `"Acting as @group via @member"`).
    /// When `Some(_)`, this session is a group session and MUST NEVER enroll or perform MLS leaf ops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approving_member_did: Option<String>,
}

/// Result of resolving which DID owns MLS operations for an active OAuth session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum MlsSessionRouting {
    /// Personal session: `actor_did` may enroll devices and hold MLS leaves.
    PersonalAccount { actor_did: String },
    /// Group session (`Session.member != nil`): MUST NEVER enroll `group_did`; select `group_did`
    /// in the Workspace rail and route all MLS device/key/mailbox operations to `member_did`.
    RouteToApprovingMember {
        group_did: String,
        member_did: String,
    },
}

/// Determine how Chat should route MLS operations for `session` (`Spec §9.2`).
pub fn resolve_mls_actor_identity(
    session: &SessionIdentityContext,
) -> Result<MlsSessionRouting, MLSError> {
    let session_did = crate::client::config::normalize_account_did(&session.session_did)?;
    match session.approving_member_did.as_deref().map(str::trim) {
        Some(raw_member) if !raw_member.is_empty() => {
            let member_did = crate::client::config::normalize_account_did(raw_member)?;
            if member_did == session_did {
                return Err(MLSError::NotAuthorized {
                    reason: format!(
                        "GroupSessionMlsForbidden: invalid group session where member DID equals group DID `{session_did}`"
                    ),
                });
            }
            Ok(MlsSessionRouting::RouteToApprovingMember {
                group_did: session_did,
                member_did,
            })
        }
        _ => Ok(MlsSessionRouting::PersonalAccount {
            actor_did: session_did,
        }),
    }
}

/// Hard guard refusing MLS enrollment / leaf operations whenever `Session.member != nil`.
pub fn require_personal_mls_identity(session: &SessionIdentityContext) -> Result<String, MLSError> {
    match resolve_mls_actor_identity(session)? {
        MlsSessionRouting::PersonalAccount { actor_did } => Ok(actor_did),
        MlsSessionRouting::RouteToApprovingMember {
            group_did,
            member_did,
        } => Err(MLSError::NotAuthorized {
            reason: format!(
                "GroupSessionMlsForbidden: group DID `{group_did}` cannot enroll or hold MLS leaves; route MLS operations to approving member `{member_did}`"
            ),
        }),
    }
}

/// Full enrollment guard combining `Session.member != nil` check AND live `org.atgrp.declaration`
/// repository check against the target DID's PDS (`Spec §3.2`, `§9.2`, Review Focus #3).
pub fn guard_against_group_did_mls_enrollment(
    transport: &WorkspaceHostTransport,
    session: &SessionIdentityContext,
    repo_pds_override: Option<&str>,
) -> Result<MlsSessionRouting, MLSError> {
    let routing = resolve_mls_actor_identity(session)?;
    match routing {
        MlsSessionRouting::RouteToApprovingMember { .. } => Ok(routing),
        MlsSessionRouting::PersonalAccount { ref actor_did } => {
            if transport.check_did_has_atgrp_declaration(actor_did, repo_pds_override)? {
                return Err(MLSError::NotAuthorized {
                    reason: format!(
                        "GroupDidCannotEnrollInMls: `{actor_did}` publishes `org.atgrp.declaration` and cannot enroll as an MLS leaf"
                    ),
                });
            }
            Ok(routing)
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// FFI-Ready Workspace / Channel DTOs (consumed by `ffi-propagate-w1`)
// ═══════════════════════════════════════════════════════════════════════════

/// FFI-ready `blue.catbird.chat.workspaceConfig` projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceConfigDto {
    pub default_sequencer_did: String,
    pub archive_indexer_did: Option<String>,
    pub default_channel_space: String,
    pub default_channel_id: Option<String>,
    pub default_history_visibility: Option<String>,
    pub created_at: String,
}

impl From<WorkspaceConfigRecord> for WorkspaceConfigDto {
    fn from(rec: WorkspaceConfigRecord) -> Self {
        Self {
            default_sequencer_did: rec.default_sequencer_did,
            archive_indexer_did: rec.archive_indexer_did,
            default_channel_space: rec.default_channel_space,
            default_channel_id: rec.default_channel_id,
            default_history_visibility: rec.default_history_visibility,
            created_at: rec.created_at,
        }
    }
}

/// FFI-ready `blue.catbird.chat.category` projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct CategoryRecordDto {
    pub rkey: String,
    pub name: String,
    pub order: i64,
    pub collapsed_by_default: bool,
    pub created_at: String,
}

/// FFI-ready `blue.catbird.chat.channel` projection with two-way binding verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelRecordDto {
    pub rkey: String,
    pub space_uri: String,
    pub channel_mode: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    pub category_rkey: Option<String>,
    pub name: String,
    pub topic: Option<String>,
    pub order: i64,
    pub history_policy: ChannelHistoryPolicy,
    pub rolling_days: Option<u32>,
    pub post_policy: ChannelPostPolicy,
    pub invite_link_id: Option<String>,
    pub invite_secret: Option<String>,
    pub invite_mode: Option<String>,
    pub archived: bool,
    pub created_at: String,
    pub binding_status: WorkspaceBindingStatus,
}

impl ChannelRecordDto {
    pub fn from_record(
        rkey: String,
        space_uri: String,
        rec: ChannelRecord,
        binding_status: WorkspaceBindingStatus,
    ) -> Self {
        let (invite_link_id, invite_secret, invite_mode) = match rec.join_access {
            Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id,
                invite_secret,
                mode,
            }) => (Some(invite_link_id), invite_secret, mode),
            Some(ChannelJoinAccessRecord::DelegationAccess { approval_required }) => (
                None,
                None,
                approval_required.map(|a| {
                    if a {
                        "approvalRequired".to_owned()
                    } else {
                        "open".to_owned()
                    }
                }),
            ),
            None => (None, None, None),
        };
        Self {
            rkey,
            space_uri,
            channel_mode: rec.channel_mode,
            conversation_id: rec.conversation_id,
            sequencer_did: rec.sequencer_did,
            category_rkey: rec.category_rkey,
            name: rec.name,
            topic: rec.topic,
            order: rec.order,
            history_policy: rec.history_visibility.policy(),
            rolling_days: rec.history_visibility.rolling_days(),
            post_policy: rec.post_policy,
            invite_link_id,
            invite_secret,
            invite_mode,
            archived: rec.archived.unwrap_or(false),
            created_at: rec.created_at,
            binding_status,
        }
    }
}

/// FFI-ready chat-enabled Atmosphere Group Workspace summary (populated in the Workspace Rail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSummary {
    pub group_did: String,
    pub handle: String,
    pub display_name: String,
    pub description: Option<String>,
    pub host_origin: String,
    pub host_did: String,
    pub member_count: u64,
    pub viewer_roles: Vec<String>,
    pub viewer_mls_role: MemberRole,
    pub config: WorkspaceConfigDto,
    pub categories: Vec<CategoryRecordDto>,
    pub channels: Vec<ChannelRecordDto>,
}

/// FFI-ready summary of a joined Atmosphere Group that does NOT yet have
/// `blue.catbird.chat.workspace/self` initialized (shown under `+ → Enable Channels on Your Groups`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct JoinedGroupWithoutChannels {
    pub group_did: String,
    pub handle: String,
    pub display_name: String,
    pub description: Option<String>,
    pub host_origin: String,
    pub host_did: String,
    pub member_count: u64,
    pub viewer_roles: Vec<String>,
    pub viewer_is_admin: bool,
}

/// Input for [`WorkspaceClient::create_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct CreateWorkspaceInput {
    pub host_origin: String,
    pub host_did: String,
    pub handle: String,
    pub display_name: String,
    pub description: Option<String>,
    pub join_policy: Option<String>,
    pub meta_public_read: Option<bool>,
    pub stewards: Vec<String>,
    /// Optional Option 5A founder admission JWT (from `blue.catbird.chat.requestWorkspaceAdmission`).
    pub admission_token: Option<String>,
    pub default_sequencer_did: String,
    pub archive_indexer_did: Option<String>,
    pub default_history_visibility: Option<ChannelHistoryPolicy>,
    /// Rolling history window for `#general`, in days. Only valid with the shared policy; `None`
    /// shares the whole history.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = None))]
    pub default_history_rolling_days: Option<u32>,
}

/// A rolling window only means something for shared history; a channel whose members start from
/// their own join has no window to keep. An out-of-range window is left for
/// [`crate::metadata::validate_workspace_binding`] to refuse, so it never turns into sharing everything.
fn rolling_days_for_policy(policy: ChannelHistoryPolicy, days: Option<u32>) -> Option<u32> {
    match policy {
        ChannelHistoryPolicy::Shared => days,
        ChannelHistoryPolicy::FromJoin => None,
    }
}

/// Input for [`WorkspaceClient::enable_channels_for_group`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct EnableChannelsInput {
    pub group_did: String,
    pub host_origin: String,
    pub host_did: String,
    pub default_sequencer_did: String,
    pub archive_indexer_did: Option<String>,
    pub default_history_visibility: Option<ChannelHistoryPolicy>,
    /// Rolling history window for `#general`, in days. Only valid with the shared policy; `None`
    /// shares the whole history.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = None))]
    pub default_history_rolling_days: Option<u32>,
}

/// Input for [`WorkspaceClient::create_channel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct CreateChannelInput {
    pub group_did: String,
    pub host_origin: String,
    pub host_did: String,
    /// Target `blue.catbird.chat.channels/<tier>` Space URI. When `None`:
    /// - if `unlisted == false` and `allowed_roles` is empty, uses `channels/default`;
    /// - otherwise creates a fresh unlisted role-gated `channels/<tid>` Space.
    pub channel_space_uri: Option<String>,
    pub category_rkey: Option<String>,
    pub name: String,
    pub topic: Option<String>,
    pub order: i64,
    pub history_policy: ChannelHistoryPolicy,
    pub rolling_days: Option<u32>,
    pub post_policy: ChannelPostPolicy,
    pub unlisted: bool,
    /// Roles permitted to read a newly created private/role-gated channel Space (e.g. `["moderator"]`).
    pub allowed_roles: Vec<String>,
    /// Override invite link admission mode. Defaults to `true` (`approvalRequired`) for
    /// unlisted/role-gated Spaces and `false` (`open`) for `channels/default` (`OQ-3`).
    pub approval_required: Option<bool>,
    pub sequencer_did: String,
}

/// Input for [`WorkspaceClient::join_channel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct JoinChannelInput {
    pub group_did: String,
    pub host_origin: String,
    pub host_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    pub invite_link_id: String,
    pub invite_secret: String,
}

/// Input for [`WorkspaceClient::update_channel_category`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct UpdateChannelCategoryInput {
    pub group_did: String,
    pub host_origin: String,
    pub host_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub category_rkey: Option<String>,
    pub order: Option<i64>,
}

/// Outcome of reconciling a single workspace channel (MLS removals, role updates, link rotation,
/// and Space record update).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelReconciliationOutcome {
    pub conversation_id: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub removed_dids: Vec<String>,
    pub updated_roles: Vec<WorkspaceRoleUpdate>,
    pub rotated_invite_link_id: Option<String>,
    pub updated_channel_space_record: bool,
}

/// Channel message row annotated with local Bluesky block collapsing state (`Spec §6.1`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(rename_all = "camelCase")]
pub struct ChannelMessageRow {
    pub message: crate::storage::MessageRow,
    /// `true` iff `message.sender_did` is in the signed-in user's locally cached Bluesky block list
    /// and this conversation is a workspace `channel`. UI renders a collapsed placeholder with
    /// optional reveal without triggering any server-side pairwise `getRelationships` calls.
    pub collapsed_by_local_block: bool,
}

/// Partitioned result of discovering joined Atmosphere Groups (`Spec §4.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDiscoveryResult {
    pub workspaces: Vec<WorkspaceSummary>,
    pub without_channels: Vec<JoinedGroupWithoutChannels>,
}

/// FFI-ready input for [`WorkspaceClient::initialize_workspace_spaces`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct InitializeWorkspaceSpacesInput {
    pub host_origin: String,
    pub host_did: String,
    pub group_did: String,
    pub default_sequencer_did: String,
    pub archive_indexer_did: Option<String>,
    pub default_history_visibility: ChannelHistoryPolicy,
    /// Rolling history window for `#general`, in days. Only valid with the shared policy; `None`
    /// shares the whole history.
    #[serde(default)]
    #[cfg_attr(not(target_arch = "wasm32"), uniffi(default = None))]
    pub default_history_rolling_days: Option<u32>,
    pub default_channel_rkey: String,
    pub default_channel_conversation_id: String,
    pub invite_link_id: Option<String>,
    pub invite_secret: Option<String>,
    pub invite_mode: Option<String>,
}

/// FFI-ready result of [`WorkspaceClient::initialize_workspace_spaces`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct InitializedWorkspaceSpaces {
    pub config: WorkspaceConfigDto,
    pub category: CategoryRecordDto,
    pub channel: ChannelRecordDto,
}

/// FFI-ready member entry in a workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMemberEntryDto {
    pub did: String,
    pub roles: Vec<String>,
    pub mapped_mls_role: MemberRole,
}

/// FFI-ready channel Space entry in a workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceChannelSpaceDto {
    pub space_uri: String,
    pub channels: Vec<ChannelRecordDto>,
}

/// FFI-ready projection of [`WorkspaceMembersSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSnapshotDto {
    pub group_did: String,
    pub members: Vec<WorkspaceMemberEntryDto>,
    pub channel_spaces: Vec<WorkspaceChannelSpaceDto>,
}

/// Verified MLS metadata snapshot input for two-way binding checks on discovered channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalChannelBindingInfo {
    pub workspace_binding: Option<WorkspaceBinding>,
    pub role_at_origin: Option<String>,
    pub sequencer_did: String,
}

// ═══════════════════════════════════════════════════════════════════════════
// Unified `WorkspaceClient` (WASM32 Space/Policy Engine + Native Full-Stack MLS)
// ═══════════════════════════════════════════════════════════════════════════

/// Unified, FFI-ready Workspace & Channel client built over [`WorkspaceHostTransport`] and
/// [`GroupRosterReconciler`].
///
/// Works on both WASM32 (via [`WorkspaceClient::new`]) and native platforms (via
/// [`WorkspaceClient::with_mls_client`] or forwarding methods on [`crate::client::CatbirdMlsClient`]).
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Object))]
pub struct WorkspaceClient {
    host_transport: WorkspaceHostTransport,
    reconciler: GroupRosterReconciler,
    od1c_enabled: AtomicBool,
    #[cfg(not(target_arch = "wasm32"))]
    mls_client: Option<Arc<crate::client::CatbirdMlsClient>>,
}

impl std::fmt::Debug for WorkspaceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceClient")
            .field("host_transport", &self.host_transport)
            .field("reconciler", &self.reconciler)
            .field("od1c_enabled", &self.od1c_enabled.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WorkspaceClient {
    /// Construct a standalone Space/policy [`WorkspaceClient`] over [`PlatformTransport`]
    /// (works identically on WASM32 and native).
    pub fn new(
        transport: Arc<dyn PlatformTransport>,
        account_did: impl Into<String>,
        pds_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            host_transport: WorkspaceHostTransport::new(transport, account_did, pds_endpoint),
            reconciler: GroupRosterReconciler::new(),
            od1c_enabled: AtomicBool::new(false),
            #[cfg(not(target_arch = "wasm32"))]
            mls_client: None,
        }
    }

    /// Construct a native full-stack [`WorkspaceClient`] bound to a [`crate::client::CatbirdMlsClient`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_mls_client(mls_client: Arc<crate::client::CatbirdMlsClient>) -> Self {
        let host_transport = WorkspaceHostTransport::new(
            Arc::clone(mls_client.transport_handle()),
            mls_client.account_did().to_owned(),
            mls_client.pds_base(),
        );
        let initial_od1c = mls_client.is_od1c_enforcement_enabled().unwrap_or(false);
        Self {
            host_transport,
            reconciler: GroupRosterReconciler::new(),
            od1c_enabled: AtomicBool::new(initial_od1c),
            mls_client: Some(mls_client),
        }
    }

    pub fn with_reconciler_faults(mut self, faults: ReconcilerFaultConfig) -> Self {
        self.reconciler = GroupRosterReconciler::with_faults(faults);
        self
    }

    /// Enable or disable Wave 4 OD-1C delegation-token mode (`inviteSecret`-free channel records
    /// and server-side `workspaceBinding` registration).
    pub fn with_od1c_enforcement(self, enabled: bool) -> Self {
        self.set_od1c_enforcement(enabled);
        self
    }

    /// Toggle Wave 4 OD-1C delegation-token mode on this [`WorkspaceClient`] (and synchronize to
    /// the attached native [`crate::client::CatbirdMlsClient`] when present).
    pub fn set_od1c_enforcement(&self, enabled: bool) {
        self.od1c_enabled.store(enabled, Ordering::Relaxed);
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref client) = self.mls_client {
            let _ = client.set_od1c_enforcement_enabled(enabled);
        }
    }

    /// Whether Wave 4 OD-1C delegation-token mode is enabled on this client.
    pub fn is_od1c_enforcement_enabled(&self) -> bool {
        if self.od1c_enabled.load(Ordering::Relaxed) {
            return true;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref client) = self.mls_client {
            if client.is_od1c_enforcement_enabled().unwrap_or(false) {
                return true;
            }
        }
        false
    }

    /// Mint a fresh dedicated single-use `atproto-space-delegation+jwt` from the user's PDS
    /// (`GET /xrpc/com.atproto.space.getDelegationToken?space=<channelSpaceUri>`).
    ///
    /// Never deduplicates or caches tokens across concurrent or retried calls. Surfaces
    /// [`MLSError::SpacesUnsupportedByPds`] ONLY on HTTP 404 / `MethodNotFound` / `XRPCNotSupported`.
    pub fn mint_channel_delegation_token(
        &self,
        channel_space_uri: &str,
        group_did: &str,
    ) -> Result<String, MLSError> {
        let parsed_group = channel_space_group_did(channel_space_uri)?;
        let bare_group = crate::client::did_url::bare_did(group_did.trim());
        if parsed_group != bare_group {
            return Err(MLSError::invalid_input(format!(
                "channelSpaceUri authority `{parsed_group}` does not match groupDid `{bare_group}`"
            )));
        }
        let expected_aud = delegation_token_audience(bare_group)?;
        self.host_transport
            .mint_delegation_token(channel_space_uri, &expected_aud)
    }

    /// Strip any legacy static `inviteSecret` from a `blue.catbird.chat.channel` Space record
    /// under OD-1C, migrating its `joinAccess` to `blue.catbird.chat.channel#delegationAccess`
    /// while preserving `approvalRequired` semantics.
    pub fn strip_channel_invite_secret(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
    ) -> Result<ChannelRecordDto, MLSError> {
        let mut rec = self
            .host_transport
            .read_channels_in_space(host_origin, host_did, group_did, channel_space_uri)?
            .into_iter()
            .find(|(rk, _)| rk == channel_rkey)
            .map(|(_, r)| r)
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "channel `{channel_rkey}` not found in `{channel_space_uri}`"
                ))
            })?;
        if strip_static_invite_secret_from_channel_record(&mut rec, true) {
            let grant = self.host_transport.get_group_auth(
                host_origin,
                host_did,
                group_did,
                channel_space_uri,
            )?;
            let _ = self.host_transport.put_space_record_as_group(
                &grant,
                channel_space_uri,
                CHANNEL_COLLECTION,
                channel_rkey,
                &serde_json::to_value(&rec)?,
            )?;
        }
        Ok(ChannelRecordDto::from_record(
            channel_rkey.to_owned(),
            channel_space_uri.to_owned(),
            rec,
            WorkspaceBindingStatus::Verified,
        ))
    }

    pub fn host_transport(&self) -> &WorkspaceHostTransport {
        &self.host_transport
    }

    pub fn reconciler(&self) -> &GroupRosterReconciler {
        &self.reconciler
    }

    /// Initialize `blue.catbird.chat.workspace/self` + `blue.catbird.chat.channels/default` +
    /// `workspaceConfig` + default `General` category + initial `#general` channel record in an
    /// Atmosphere Group's Spaces via short-lived DPoP `org.atgrp.internal.getGroupAuth`.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_workspace_spaces(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        default_sequencer_did: &str,
        archive_indexer_did: Option<String>,
        default_history_visibility: ChannelHistoryPolicy,
        default_history_rolling_days: Option<u32>,
        default_channel_rkey: &str,
        default_channel_conversation_id: &str,
        default_channel_join_access: Option<ChannelJoinAccessRecord>,
    ) -> Result<(WorkspaceConfigDto, CategoryRecordDto, ChannelRecordDto), MLSError> {
        let ws_uri = workspace_space_uri(group_did);
        let default_ch_uri = channels_space_uri(group_did, DEFAULT_CHANNELS_SKEY);
        let now = now_rfc3339_millis();

        // 1. Acquire getGroupAuth for workspace Space, create it, and write config + General category.
        let ws_grant =
            self.host_transport
                .get_group_auth(host_origin, host_did, group_did, &ws_uri)?;
        let ws_policy = build_workspace_space_policy()?;
        let _ = self.host_transport.create_space_as_group(
            &ws_grant,
            WORKSPACE_SPACE_TYPE,
            "self",
            &ws_policy,
        )?;
        // Refresh grant for record writes in the newly created workspace Space.
        let ws_write_grant =
            self.host_transport
                .get_group_auth(host_origin, host_did, group_did, &ws_uri)?;

        let general_cat_rkey = generate_tid_rkey();
        let general_cat = CategoryRecord {
            record_type: CATEGORY_COLLECTION.to_owned(),
            name: "General".to_owned(),
            order: 100,
            collapsed_by_default: Some(false),
            created_at: now.clone(),
        };
        let _ = self.host_transport.put_space_record_as_group(
            &ws_write_grant,
            &ws_uri,
            CATEGORY_COLLECTION,
            &general_cat_rkey,
            &serde_json::to_value(&general_cat)?,
        )?;

        let config = WorkspaceConfigRecord {
            record_type: WORKSPACE_CONFIG_COLLECTION.to_owned(),
            default_sequencer_did: default_sequencer_did.to_owned(),
            archive_indexer_did,
            default_channel_space: default_ch_uri.clone(),
            default_channel_id: Some(default_channel_conversation_id.to_owned()),
            default_history_visibility: Some(default_history_visibility.as_wire_str().to_owned()),
            created_at: now.clone(),
        };
        let _ = self.host_transport.put_space_record_as_group(
            &ws_write_grant,
            &ws_uri,
            WORKSPACE_CONFIG_COLLECTION,
            "self",
            &serde_json::to_value(&config)?,
        )?;

        // 2. Acquire getGroupAuth for channels/default Space, create it, and write #general record.
        let ch_grant = self.host_transport.get_group_auth(
            host_origin,
            host_did,
            group_did,
            &default_ch_uri,
        )?;
        let ch_policy =
            build_channels_space_policy(DEFAULT_CHANNELS_SKEY, false, &["member".to_owned()], &[])?;
        let _ = self.host_transport.create_space_as_group(
            &ch_grant,
            WORKSPACE_CHANNELS_SPACE_TYPE,
            DEFAULT_CHANNELS_SKEY,
            &ch_policy,
        )?;
        let ch_write_grant = self.host_transport.get_group_auth(
            host_origin,
            host_did,
            group_did,
            &default_ch_uri,
        )?;

        let general_channel = ChannelRecord {
            record_type: CHANNEL_COLLECTION.to_owned(),
            channel_mode: "mls".to_owned(),
            conversation_id: default_channel_conversation_id.to_owned(),
            sequencer_did: default_sequencer_did.to_owned(),
            category_rkey: Some(general_cat_rkey.clone()),
            name: "general".to_owned(),
            topic: Some("General workspace chat".to_owned()),
            order: 100,
            history_visibility: ChannelHistoryVisibilityRecord::from_policy(
                default_history_visibility,
                rolling_days_for_policy(default_history_visibility, default_history_rolling_days),
            ),
            post_policy: ChannelPostPolicy::AllMembers,
            join_access: default_channel_join_access,
            archived: Some(false),
            created_at: now.clone(),
        };
        let _ = self.host_transport.put_space_record_as_group(
            &ch_write_grant,
            &default_ch_uri,
            CHANNEL_COLLECTION,
            default_channel_rkey,
            &serde_json::to_value(&general_channel)?,
        )?;

        Ok((
            WorkspaceConfigDto::from(config),
            CategoryRecordDto {
                rkey: general_cat_rkey,
                name: general_cat.name,
                order: general_cat.order,
                collapsed_by_default: general_cat.collapsed_by_default.unwrap_or(false),
                created_at: general_cat.created_at,
            },
            ChannelRecordDto::from_record(
                default_channel_rkey.to_owned(),
                default_ch_uri,
                general_channel,
                WorkspaceBindingStatus::Verified,
            ),
        ))
    }

    /// Discover all joined Atmosphere Groups via `org.atgrp.authParticipate`, separating
    /// chat-enabled workspaces (with `blue.catbird.chat.workspace/self`) from joined groups
    /// without channels (`Spec §4.2`).
    pub fn discover_joined_groups_partitioned(
        &self,
        local_channel_bindings: &BTreeMap<String, LocalChannelBindingInfo>,
    ) -> Result<(Vec<WorkspaceSummary>, Vec<JoinedGroupWithoutChannels>), MLSError> {
        let group_dids = self.host_transport.discover_joined_group_dids()?;
        let mut workspaces = Vec::new();
        let mut without_channels = Vec::new();

        for group_did in group_dids {
            let Ok(resolved) = self.host_transport.resolve_group_host(&group_did) else {
                continue;
            };
            let Ok(group_resp) = self.host_transport.get_group(
                &resolved.host_origin,
                &resolved.host_did,
                &group_did,
            ) else {
                continue;
            };
            let viewer_roles: Vec<String> = group_resp
                .group
                .viewer
                .as_ref()
                .map(|v| v.roles.iter().map(|r| r.role.clone()).collect())
                .unwrap_or_default();
            let role_defs = self
                .host_transport
                .fetch_group_role_definitions(&resolved.host_origin, &resolved.host_did, &group_did)
                .unwrap_or_default();
            let viewer_mls_role = map_atgrp_roles_to_mls_role(&viewer_roles, &role_defs);
            let display_name = group_resp
                .group
                .display_name
                .clone()
                .unwrap_or_else(|| group_resp.group.handle.as_str().to_owned());
            let member_count = group_resp.group.member_count.unwrap_or(0).max(0) as u64;

            let maybe_config = self
                .host_transport
                .read_workspace_config(&resolved.host_origin, &resolved.host_did, &group_did)
                .ok()
                .flatten();

            if let Some(config) = maybe_config {
                let categories = self
                    .host_transport
                    .read_categories(&resolved.host_origin, &resolved.host_did, &group_did)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(rkey, c)| CategoryRecordDto {
                        rkey,
                        name: c.name,
                        order: c.order,
                        collapsed_by_default: c.collapsed_by_default.unwrap_or(false),
                        created_at: c.created_at,
                    })
                    .collect();

                let mut channel_spaces: BTreeSet<String> = BTreeSet::new();
                channel_spaces.insert(config.default_channel_space.clone());
                for sp in group_resp.spaces.unwrap_or_default() {
                    if sp.space_type.as_str() == WORKSPACE_CHANNELS_SPACE_TYPE {
                        channel_spaces.insert(sp.uri.as_str().to_owned());
                    }
                }

                let mut channels = Vec::new();
                for space_uri in channel_spaces {
                    let Ok(recs) = self.host_transport.read_channels_in_space(
                        &resolved.host_origin,
                        &resolved.host_did,
                        &group_did,
                        &space_uri,
                    ) else {
                        continue;
                    };
                    for (rkey, rec) in recs {
                        let status = match local_channel_bindings.get(&rec.conversation_id) {
                            Some(local) => verify_two_way_workspace_binding(
                                &rec.conversation_id,
                                &local.sequencer_did,
                                local.workspace_binding.as_ref(),
                                local.role_at_origin.as_deref(),
                                WorkspaceSpaceRecordObservation::Found {
                                    group_did: &group_did,
                                    channel_space_uri: &space_uri,
                                    channel_rkey: &rkey,
                                    record_conversation_id: &rec.conversation_id,
                                    record_sequencer_did: &rec.sequencer_did,
                                },
                            ),
                            None => WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                                reason: "channel not yet joined locally; two-way binding will be verified upon join".into(),
                            },
                        };
                        channels.push(ChannelRecordDto::from_record(
                            rkey,
                            space_uri.clone(),
                            rec,
                            status,
                        ));
                    }
                }
                channels.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));

                workspaces.push(WorkspaceSummary {
                    group_did: group_did.clone(),
                    handle: group_resp.group.handle.as_str().to_owned(),
                    display_name,
                    description: group_resp.group.description,
                    host_origin: resolved.host_origin,
                    host_did: resolved.host_did,
                    member_count,
                    viewer_roles,
                    viewer_mls_role,
                    config: WorkspaceConfigDto::from(config),
                    categories,
                    channels,
                });
            } else {
                without_channels.push(JoinedGroupWithoutChannels {
                    group_did,
                    handle: group_resp.group.handle.as_str().to_owned(),
                    display_name,
                    description: group_resp.group.description,
                    host_origin: resolved.host_origin,
                    host_did: resolved.host_did,
                    member_count,
                    viewer_is_admin: viewer_mls_role == MemberRole::Admin,
                    viewer_roles,
                });
            }
        }

        Ok((workspaces, without_channels))
    }

    /// List chat-enabled Atmosphere Group workspaces the signed-in user belongs to.
    pub fn list_workspaces(&self) -> Result<Vec<WorkspaceSummary>, MLSError> {
        let local_bindings = self.collect_local_channel_bindings();
        let (workspaces, _) = self.discover_joined_groups_partitioned(&local_bindings)?;
        Ok(workspaces)
    }

    /// List joined Atmosphere Groups that do NOT yet have `blue.catbird.chat.workspace/self`.
    pub fn list_joined_groups_without_channels(
        &self,
    ) -> Result<Vec<JoinedGroupWithoutChannels>, MLSError> {
        let local_bindings = self.collect_local_channel_bindings();
        let (_, without) = self.discover_joined_groups_partitioned(&local_bindings)?;
        Ok(without)
    }

    /// Single-pass partitioned discovery returning both chat-enabled workspaces and joined
    /// Atmosphere Groups without channels (`Spec §4.2`).
    pub fn discover_joined_groups(&self) -> Result<WorkspaceDiscoveryResult, MLSError> {
        let local_bindings = self.collect_local_channel_bindings();
        let (workspaces, without_channels) =
            self.discover_joined_groups_partitioned(&local_bindings)?;
        Ok(WorkspaceDiscoveryResult {
            workspaces,
            without_channels,
        })
    }

    /// FFI-ready wrapper over [`WorkspaceClient::initialize_workspace_spaces`].
    pub fn initialize_workspace_spaces_with_input(
        &self,
        input: InitializeWorkspaceSpacesInput,
    ) -> Result<InitializedWorkspaceSpaces, MLSError> {
        let join_access =
            input
                .invite_link_id
                .map(|invite_link_id| ChannelJoinAccessRecord::InviteLinkAccess {
                    invite_link_id,
                    invite_secret: input.invite_secret,
                    mode: input.invite_mode,
                });
        let (config, category, channel) = self.initialize_workspace_spaces(
            &input.host_origin,
            &input.host_did,
            &input.group_did,
            &input.default_sequencer_did,
            input.archive_indexer_did,
            input.default_history_visibility,
            input.default_history_rolling_days,
            &input.default_channel_rkey,
            &input.default_channel_conversation_id,
            join_access,
        )?;
        Ok(InitializedWorkspaceSpaces {
            config,
            category,
            channel,
        })
    }

    /// Fetch an FFI-ready [`WorkspaceSnapshotDto`] with mapped MLS roles and two-way binding status.
    pub fn fetch_workspace_snapshot_dto(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        extra_channel_space_uris: &[String],
    ) -> Result<WorkspaceSnapshotDto, MLSError> {
        let snapshot = self.fetch_workspace_snapshot(
            host_origin,
            host_did,
            group_did,
            extra_channel_space_uris,
        )?;
        let local_bindings = self.collect_local_channel_bindings();
        let members = snapshot
            .members
            .iter()
            .map(|(did, roles)| WorkspaceMemberEntryDto {
                did: did.clone(),
                mapped_mls_role: map_atgrp_roles_to_mls_role(roles, &snapshot.role_definitions),
                roles: roles.clone(),
            })
            .collect();
        let channel_spaces = snapshot
            .channel_spaces
            .into_iter()
            .map(|space| {
                let space_uri = space.space_uri;
                let channels = space
                    .channels
                    .into_iter()
                    .map(|(rkey, rec)| {
                        let status = match local_bindings.get(&rec.conversation_id) {
                            Some(local) => verify_two_way_workspace_binding(
                                &rec.conversation_id,
                                &local.sequencer_did,
                                local.workspace_binding.as_ref(),
                                local.role_at_origin.as_deref(),
                                WorkspaceSpaceRecordObservation::Found {
                                    group_did: &snapshot.group_did,
                                    channel_space_uri: &space_uri,
                                    channel_rkey: &rkey,
                                    record_conversation_id: &rec.conversation_id,
                                    record_sequencer_did: &rec.sequencer_did,
                                },
                            ),
                            None => WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                                reason: "channel not yet joined locally; two-way binding will be verified upon join".into(),
                            },
                        };
                        ChannelRecordDto::from_record(rkey, space_uri.clone(), rec, status)
                    })
                    .collect();
                WorkspaceChannelSpaceDto {
                    space_uri,
                    channels,
                }
            })
            .collect();
        Ok(WorkspaceSnapshotDto {
            group_did: snapshot.group_did,
            members,
            channel_spaces,
        })
    }

    /// Create a new sidebar `blue.catbird.chat.category` record in `workspace/self`.
    pub fn create_category(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        name: String,
        order: i64,
        collapsed_by_default: bool,
    ) -> Result<CategoryRecordDto, MLSError> {
        if name.trim().is_empty() {
            return Err(MLSError::invalid_input("category name must not be empty"));
        }
        let ws_uri = workspace_space_uri(group_did);
        let grant =
            self.host_transport
                .get_group_auth(host_origin, host_did, group_did, &ws_uri)?;
        let rkey = generate_tid_rkey();
        let created_at = now_rfc3339_millis();
        let rec = CategoryRecord {
            record_type: CATEGORY_COLLECTION.to_owned(),
            name: name.clone(),
            order,
            collapsed_by_default: Some(collapsed_by_default),
            created_at: created_at.clone(),
        };
        let _ = self.host_transport.put_space_record_as_group(
            &grant,
            &ws_uri,
            CATEGORY_COLLECTION,
            &rkey,
            &serde_json::to_value(&rec)?,
        )?;
        Ok(CategoryRecordDto {
            rkey,
            name,
            order,
            collapsed_by_default,
            created_at,
        })
    }

    /// Update a channel's category assignment (`categoryRkey`) and/or sort `order` in its
    /// `blue.catbird.chat.channel` Space record via `getGroupAuth`.
    pub fn update_channel_category(
        &self,
        input: UpdateChannelCategoryInput,
    ) -> Result<ChannelRecordDto, MLSError> {
        let existing = self
            .host_transport
            .read_channels_in_space(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &input.channel_space_uri,
            )?
            .into_iter()
            .find(|(rkey, _)| rkey == &input.channel_rkey)
            .map(|(_, rec)| rec)
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "channel `{}` not found in `{}`",
                    input.channel_rkey, input.channel_space_uri
                ))
            })?;

        let mut updated = existing;
        updated.category_rkey = input.category_rkey;
        if let Some(order) = input.order {
            updated.order = order;
        }
        let strip_od1c = self.is_od1c_enforcement_enabled() || {
            #[cfg(not(target_arch = "wasm32"))]
            {
                self.mls_client.as_ref().is_some_and(|c| {
                    c.is_channel_od1c_enabled(&updated.conversation_id)
                        .unwrap_or(false)
                })
            }
            #[cfg(target_arch = "wasm32")]
            {
                false
            }
        };
        let _ = strip_static_invite_secret_from_channel_record(&mut updated, strip_od1c);
        let grant = self.host_transport.get_group_auth(
            &input.host_origin,
            &input.host_did,
            &input.group_did,
            &input.channel_space_uri,
        )?;
        let _ = self.host_transport.put_space_record_as_group(
            &grant,
            &input.channel_space_uri,
            CHANNEL_COLLECTION,
            &input.channel_rkey,
            &serde_json::to_value(&updated)?,
        )?;
        Ok(ChannelRecordDto::from_record(
            input.channel_rkey,
            input.channel_space_uri,
            updated,
            WorkspaceBindingStatus::Verified,
        ))
    }

    /// Fetch a complete [`WorkspaceMembersSnapshot`] (members, role definitions, and all readable
    /// `blue.catbird.chat.channels/*` Spaces with policies and channel records) from `group-host`.
    pub fn fetch_workspace_snapshot(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        extra_channel_space_uris: &[String],
    ) -> Result<WorkspaceMembersSnapshot, MLSError> {
        let members_list = self
            .host_transport
            .list_members(host_origin, host_did, group_did)?;
        let members = members_list
            .into_iter()
            .map(|m| {
                let did = m.actor.did.as_str().to_owned();
                let roles = m.roles.into_iter().map(|r| r.role).collect();
                (did, roles)
            })
            .collect();
        let role_definitions =
            self.host_transport
                .fetch_group_role_definitions(host_origin, host_did, group_did)?;

        let mut space_uris = BTreeSet::new();
        let mut preloaded_policies = BTreeMap::new();
        for sp in self
            .host_transport
            .list_channel_spaces(host_origin, host_did, group_did)?
        {
            let uri = sp.uri.as_str().to_owned();
            space_uris.insert(uri.clone());
            if let Some(pol) = sp.policy {
                preloaded_policies.insert(uri, *pol);
            }
        }
        for extra in extra_channel_space_uris {
            space_uris.insert(extra.clone());
        }

        let mut channel_spaces = Vec::with_capacity(space_uris.len());
        for space_uri in space_uris {
            let policy = match preloaded_policies.remove(&space_uri) {
                Some(p) => p,
                None => self.host_transport.fetch_space_policy(
                    host_origin,
                    host_did,
                    group_did,
                    &space_uri,
                )?,
            };
            let channels = self.host_transport.read_channels_in_space(
                host_origin,
                host_did,
                group_did,
                &space_uri,
            )?;
            channel_spaces.push(WorkspaceChannelSpaceSnapshot {
                space_uri,
                policy,
                channels,
            });
        }

        Ok(WorkspaceMembersSnapshot {
            group_did: group_did.to_owned(),
            members,
            role_definitions,
            channel_spaces,
        })
    }

    fn collect_local_channel_bindings(&self) -> BTreeMap<String, LocalChannelBindingInfo> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref client) = self.mls_client {
            return client.collect_local_channel_bindings();
        }
        BTreeMap::new()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl WorkspaceClient {
    fn require_mls_client(&self) -> Result<&Arc<crate::client::CatbirdMlsClient>, MLSError> {
        self.mls_client.as_ref().ok_or_else(|| {
            MLSError::InvalidState("WorkspaceClient has no attached CatbirdMlsClient".into())
        })
    }

    /// 1-tap Workspace Creation (`Spec §4.2`, `§9.4`):
    /// 1. Optional Option 5A `redeemAdmission` + `org.atgrp.internal.createGroup` directly against `host_origin`;
    /// 2. Creates `#general` MLS `channel` conversation with admin-signed two-way `WorkspaceBinding`;
    /// 3. Creates an unbounded `open` channel invite link for `#general`;
    /// 4. Initializes `workspace/self` (`workspaceConfig` + `General` category) and `channels/default`
    ///    (`#general` channel record) via short-lived DPoP `org.atgrp.internal.getGroupAuth`.
    pub fn create_workspace(
        &self,
        input: CreateWorkspaceInput,
    ) -> Result<WorkspaceSummary, MLSError> {
        let client = self.require_mls_client()?;
        client.require_personal_session_for_mls_ops()?;

        let created = self.host_transport.create_group(
            &input.host_origin,
            &input.host_did,
            &CreateAtmosphereGroupParams {
                handle: input.handle.clone(),
                display_name: input.display_name.clone(),
                description: input.description.clone(),
                join_policy: input.join_policy.clone(),
                meta_public_read: input.meta_public_read,
                stewards: input.stewards.clone(),
                admission_token: input.admission_token.clone(),
            },
        )?;

        let history_policy = input
            .default_history_visibility
            .unwrap_or(ChannelHistoryPolicy::Shared);
        let history_rolling_days =
            rolling_days_for_policy(history_policy, input.default_history_rolling_days);
        let default_ch_space = channels_space_uri(&created.did, DEFAULT_CHANNELS_SKEY);
        let general_rkey = generate_tid_rkey();
        let general_convo_id = uuid::Uuid::new_v4().hyphenated().to_string();

        let binding = WorkspaceBinding {
            group_did: created.did.clone(),
            channel_space_uri: default_ch_space,
            channel_rkey: general_rkey.clone(),
            channel_mode: "mls".to_owned(),
            history_policy,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
            history_rolling_days,
        };
        let od1c_enabled = self.is_od1c_enforcement_enabled();
        let (config, category, channel) = if od1c_enabled {
            // Wave 4 OD-1C: Create `workspace/self` + `channels/default` (`publicRead: false`)
            // BEFORE `createConversation` so `mls-ds`'s pre-tx `authorizeSpaceSync` probe observes
            // the live private Space, and NEVER populate static `inviteSecret`.
            let spaces_out = self.initialize_workspace_spaces(
                &input.host_origin,
                &input.host_did,
                &created.did,
                &input.default_sequencer_did,
                input.archive_indexer_did,
                history_policy,
                history_rolling_days,
                &general_rkey,
                &general_convo_id,
                Some(build_channel_join_access_for_od1c(false)),
            )?;
            let _ = client.create_channel_conversation(
                &general_convo_id,
                &input.default_sequencer_did,
                Vec::new(),
                Some("general".to_owned()),
                Some("General workspace chat".to_owned()),
                binding,
            )?;
            spaces_out
        } else {
            let _ = client.create_channel_conversation(
                &general_convo_id,
                &input.default_sequencer_did,
                Vec::new(),
                Some("general".to_owned()),
                Some("General workspace chat".to_owned()),
                binding,
            )?;
            let (link_info, raw_secret_b64) = client.create_channel_invite_link_raw(
                &general_convo_id,
                crate::client::InviteLinkModeDto::Open,
                None,
                Some("general".to_owned()),
                Some("General workspace chat".to_owned()),
            )?;
            let join_access = Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: link_info.invite_link_id,
                invite_secret: Some(raw_secret_b64),
                mode: Some("open".to_owned()),
            });
            self.initialize_workspace_spaces(
                &input.host_origin,
                &input.host_did,
                &created.did,
                &input.default_sequencer_did,
                input.archive_indexer_did,
                history_policy,
                history_rolling_days,
                &general_rkey,
                &general_convo_id,
                join_access,
            )?
        };

        Ok(WorkspaceSummary {
            group_did: created.did,
            handle: input.handle,
            display_name: input.display_name,
            description: input.description,
            host_origin: input.host_origin,
            host_did: input.host_did,
            member_count: 1 + input.stewards.len() as u64,
            viewer_roles: vec!["member".to_owned(), "admin".to_owned()],
            viewer_mls_role: MemberRole::Admin,
            config,
            categories: vec![category],
            channels: vec![channel],
        })
    }

    /// Enable Catbird MLS Channels on an existing joined Atmosphere Group (e.g. from Tidder or
    /// ATProtoDrive) where the viewer is an admin (`Spec §4.2`).
    pub fn enable_channels_for_group(
        &self,
        input: EnableChannelsInput,
    ) -> Result<WorkspaceSummary, MLSError> {
        let client = self.require_mls_client()?;
        client.require_personal_session_for_mls_ops()?;

        let group_resp =
            self.host_transport
                .get_group(&input.host_origin, &input.host_did, &input.group_did)?;
        let viewer_roles: Vec<String> = group_resp
            .group
            .viewer
            .as_ref()
            .map(|v| v.roles.iter().map(|r| r.role.clone()).collect())
            .unwrap_or_default();
        let role_defs = self
            .host_transport
            .fetch_group_role_definitions(&input.host_origin, &input.host_did, &input.group_did)
            .unwrap_or_default();
        let viewer_mls_role = map_atgrp_roles_to_mls_role(&viewer_roles, &role_defs);
        if viewer_mls_role != MemberRole::Admin {
            return Err(MLSError::insufficient_permissions(
                "only a workspace admin may enable channels on an Atmosphere Group",
            ));
        }

        let history_policy = input
            .default_history_visibility
            .unwrap_or(ChannelHistoryPolicy::Shared);
        let history_rolling_days =
            rolling_days_for_policy(history_policy, input.default_history_rolling_days);
        let default_ch_space = channels_space_uri(&input.group_did, DEFAULT_CHANNELS_SKEY);
        let general_rkey = generate_tid_rkey();
        let general_convo_id = uuid::Uuid::new_v4().hyphenated().to_string();

        let binding = WorkspaceBinding {
            group_did: input.group_did.clone(),
            channel_space_uri: default_ch_space,
            channel_rkey: general_rkey.clone(),
            channel_mode: "mls".to_owned(),
            history_policy,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
            history_rolling_days,
        };
        let od1c_enabled = self.is_od1c_enforcement_enabled();
        let (config, category, channel) = if od1c_enabled {
            // Wave 4 OD-1C: Create `workspace/self` + `channels/default` (`publicRead: false`)
            // BEFORE `createConversation` so `mls-ds` probes a real live private Space.
            let spaces_out = self.initialize_workspace_spaces(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &input.default_sequencer_did,
                input.archive_indexer_did,
                history_policy,
                history_rolling_days,
                &general_rkey,
                &general_convo_id,
                Some(build_channel_join_access_for_od1c(false)),
            )?;
            let _ = client.create_channel_conversation(
                &general_convo_id,
                &input.default_sequencer_did,
                Vec::new(),
                Some("general".to_owned()),
                Some("General workspace chat".to_owned()),
                binding,
            )?;
            spaces_out
        } else {
            let _ = client.create_channel_conversation(
                &general_convo_id,
                &input.default_sequencer_did,
                Vec::new(),
                Some("general".to_owned()),
                Some("General workspace chat".to_owned()),
                binding,
            )?;
            let (link_info, raw_secret_b64) = client.create_channel_invite_link_raw(
                &general_convo_id,
                crate::client::InviteLinkModeDto::Open,
                None,
                Some("general".to_owned()),
                Some("General workspace chat".to_owned()),
            )?;
            let join_access = Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: link_info.invite_link_id,
                invite_secret: Some(raw_secret_b64),
                mode: Some("open".to_owned()),
            });
            self.initialize_workspace_spaces(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &input.default_sequencer_did,
                input.archive_indexer_did,
                history_policy,
                history_rolling_days,
                &general_rkey,
                &general_convo_id,
                join_access,
            )?
        };

        Ok(WorkspaceSummary {
            group_did: input.group_did,
            handle: group_resp.group.handle.as_str().to_owned(),
            display_name: group_resp
                .group
                .display_name
                .unwrap_or_else(|| group_resp.group.handle.as_str().to_owned()),
            description: group_resp.group.description,
            host_origin: input.host_origin,
            host_did: input.host_did,
            member_count: group_resp.group.member_count.unwrap_or(1).max(1) as u64,
            viewer_roles,
            viewer_mls_role,
            config,
            categories: vec![category],
            channels: vec![channel],
        })
    }

    /// Create a new encrypted `#channel` in a workspace (creating an unlisted role-gated
    /// `blue.catbird.chat.channels/<tid>` Space when `unlisted == true` or custom `allowed_roles`
    /// are requested, sealing two-way `WorkspaceBinding`, creating an unbounded invite link, and
    /// writing the `blue.catbird.chat.channel` Space record).
    pub fn create_channel(&self, input: CreateChannelInput) -> Result<ChannelRecordDto, MLSError> {
        let client = self.require_mls_client()?;
        client.require_personal_session_for_mls_ops()?;
        if input.name.trim().is_empty() {
            return Err(MLSError::invalid_input("channel name must not be empty"));
        }

        let is_private_tier = input.unlisted || !input.allowed_roles.is_empty();
        let target_space_uri = match input.channel_space_uri {
            Some(uri) => uri,
            None if !is_private_tier => channels_space_uri(&input.group_did, DEFAULT_CHANNELS_SKEY),
            None => {
                let tier_skey = generate_tid_rkey();
                let uri = channels_space_uri(&input.group_did, &tier_skey);
                let grant = self.host_transport.get_group_auth(
                    &input.host_origin,
                    &input.host_did,
                    &input.group_did,
                    &uri,
                )?;
                let policy =
                    build_channels_space_policy(&tier_skey, true, &input.allowed_roles, &[])?;
                let _ = self.host_transport.create_space_as_group(
                    &grant,
                    WORKSPACE_CHANNELS_SPACE_TYPE,
                    &tier_skey,
                    &policy,
                )?;
                uri
            }
        };

        let rkey = generate_tid_rkey();
        let conversation_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let binding = WorkspaceBinding {
            group_did: input.group_did.clone(),
            channel_space_uri: target_space_uri.clone(),
            channel_rkey: rkey.clone(),
            channel_mode: "mls".to_owned(),
            history_policy: input.history_policy,
            post_policy: input.post_policy,
            predecessor_conversation_id: None,
            history_rolling_days: rolling_days_for_policy(input.history_policy, input.rolling_days),
        };

        let _ = client.create_channel_conversation(
            &conversation_id,
            &input.sequencer_did,
            Vec::new(),
            Some(input.name.clone()),
            input.topic.clone(),
            binding,
        )?;
        #[cfg(feature = "labyrinth")]
        {
            if let Ok(Some(ws_cfg)) = self.host_transport.read_workspace_config(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
            ) {
                if ws_cfg.archive_indexer_did.is_some() {
                    let _ = client.set_channel_archive_indexer_config(
                        &conversation_id,
                        ws_cfg.archive_indexer_did,
                        None,
                    );
                }
            }
        }

        // Per OQ-3: unlisted/role-gated Spaces default to `approvalRequired`, `channels/default` to `open`.
        let approval_required = input.approval_required.unwrap_or(is_private_tier);
        let od1c_enabled = self.is_od1c_enforcement_enabled();
        let join_access = if od1c_enabled {
            // Wave 4 OD-1C: NEVER populate static `inviteSecret` on new channel records.
            Some(build_channel_join_access_for_od1c(approval_required))
        } else {
            let link_mode = if approval_required {
                crate::client::InviteLinkModeDto::ApprovalRequired
            } else {
                crate::client::InviteLinkModeDto::Open
            };
            let (link_info, raw_secret_b64) = client.create_channel_invite_link_raw(
                &conversation_id,
                link_mode,
                None,
                Some(input.name.clone()),
                input.topic.clone(),
            )?;
            Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: link_info.invite_link_id,
                invite_secret: Some(raw_secret_b64),
                mode: Some(if approval_required {
                    "approvalRequired".to_owned()
                } else {
                    "open".to_owned()
                }),
            })
        };

        let created_at = now_rfc3339_millis();
        let rec = ChannelRecord {
            record_type: CHANNEL_COLLECTION.to_owned(),
            channel_mode: "mls".to_owned(),
            conversation_id,
            sequencer_did: input.sequencer_did,
            category_rkey: input.category_rkey,
            name: input.name,
            topic: input.topic,
            order: input.order,
            history_visibility: ChannelHistoryVisibilityRecord::from_policy(
                input.history_policy,
                rolling_days_for_policy(input.history_policy, input.rolling_days),
            ),
            post_policy: input.post_policy,
            join_access,
            archived: Some(false),
            created_at,
        };

        let grant = self.host_transport.get_group_auth(
            &input.host_origin,
            &input.host_did,
            &input.group_did,
            &target_space_uri,
        )?;
        let _ = self.host_transport.put_space_record_as_group(
            &grant,
            &target_space_uri,
            CHANNEL_COLLECTION,
            &rkey,
            &serde_json::to_value(&rec)?,
        )?;

        Ok(ChannelRecordDto::from_record(
            rkey,
            target_space_uri,
            rec,
            WorkspaceBindingStatus::Verified,
        ))
    }

    /// Join a workspace channel using raw `{ inviteLinkId, inviteSecret }` from its
    /// `blue.catbird.chat.channel` Space record (never requiring a `#fragment` URL, `Spec §5.2`),
    /// or via OD-1C delegation token when `invite_link_id` and `invite_secret` are empty,
    /// enforcing the group-session guard and recording the expected workspace binding so spoofed
    /// rooms fail closed on Welcome join.
    pub fn join_channel(
        &self,
        input: JoinChannelInput,
    ) -> Result<crate::client::RedeemInviteLinkResult, MLSError> {
        if input.invite_link_id.trim().is_empty() && input.invite_secret.trim().is_empty() {
            // Inspect the channel Space record (best-effort) so `approvalRequired: true` on
            // `channels/default` OD-1C channels is respected automatically; callers that already
            // know `approval_required` may invoke `join_channel_od1c` directly without a Space read.
            let approval_required = self
                .host_transport
                .read_channels_in_space(
                    &input.host_origin,
                    &input.host_did,
                    &input.group_did,
                    &input.channel_space_uri,
                )
                .ok()
                .and_then(|recs| {
                    recs.into_iter()
                        .find(|(rk, _)| rk == &input.channel_rkey)
                        .and_then(|(_, rec)| match rec.join_access {
                            Some(ChannelJoinAccessRecord::DelegationAccess {
                                approval_required,
                            }) => approval_required,
                            Some(ChannelJoinAccessRecord::InviteLinkAccess { mode, .. }) => {
                                Some(mode.as_deref() == Some("approvalRequired"))
                            }
                            None => None,
                        })
                })
                .unwrap_or(false);
            return self.join_channel_od1c(JoinChannelOd1cInput {
                group_did: input.group_did,
                host_origin: input.host_origin,
                host_did: input.host_did,
                channel_space_uri: input.channel_space_uri,
                channel_rkey: input.channel_rkey,
                conversation_id: input.conversation_id,
                sequencer_did: input.sequencer_did,
                approval_required,
            });
        }
        let client = self.require_mls_client()?;
        client.require_personal_session_for_mls_ops()?;
        client.record_expected_channel_binding(
            &input.conversation_id,
            &input.group_did,
            &input.channel_space_uri,
            &input.channel_rkey,
            &input.sequencer_did,
        )?;
        client.redeem_channel_invite_secret(
            &input.invite_link_id,
            &input.invite_secret,
            &input.sequencer_did,
            Some((&input.group_did, &input.channel_space_uri)),
        )
    }

    /// Join an OD-1C workspace channel (or submit an `approvalRequired` knock keyed by
    /// `(conversationId, requesterDid)` without requiring `inviteLinkId` or `inviteSecret`).
    pub fn join_channel_od1c(
        &self,
        input: JoinChannelOd1cInput,
    ) -> Result<crate::client::RedeemInviteLinkResult, MLSError> {
        let client = self.require_mls_client()?;
        client.join_channel_with_delegation(input)
    }

    /// Admin-signed `setWorkspaceBinding` (`blue.catbird.chat.submitTransition`) registering or
    /// updating `mls-ds`'s server-side `workspaceBinding` for a channel (`Spec §5.2`, `§11 Phase 4`).
    pub fn set_channel_workspace_binding(
        &self,
        conversation_id: &str,
        binding: WorkspaceBinding,
    ) -> Result<SetWorkspaceBindingResult, MLSError> {
        let client = self.require_mls_client()?;
        client.set_workspace_binding(conversation_id, binding)
    }

    /// Read-only drift inspection for one workspace channel (`org.atgrp.members` +
    /// `org.atgrp.policy` vs current MLS roster). Drives admin/moderator drift banners without
    /// mutating MLS state or channel Space records (`Spec §5.5`).
    pub fn inspect_workspace_channel_drift(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
        conversation_id: &str,
    ) -> Result<WorkspaceDriftReport, MLSError> {
        let client = self.require_mls_client()?;
        let snapshot = self.fetch_workspace_snapshot(
            host_origin,
            host_did,
            group_did,
            &[channel_space_uri.to_owned()],
        )?;
        let (binding, role_at_origin, sequencer_did) =
            client.load_channel_binding_and_sequencer(conversation_id)?;
        let binding = binding.ok_or_else(|| {
            MLSError::InvalidState(
                "UnverifiedWorkspaceBinding: conversation carries no workspaceBinding".into(),
            )
        })?;
        if binding.group_did != group_did
            || binding.channel_space_uri != channel_space_uri
            || binding.channel_rkey != channel_rkey
        {
            return Err(MLSError::InvalidState(format!(
                "UnverifiedWorkspaceBinding: caller channel coordinates ({group_did}, {channel_space_uri}, {channel_rkey}) do not match MLS binding ({}, {}, {})",
                binding.group_did, binding.channel_space_uri, binding.channel_rkey
            )));
        }
        let mls_roster = client.active_mls_role_map(conversation_id)?;
        let mut report = self.reconciler.diff_channel(
            &snapshot,
            &binding,
            role_at_origin.as_deref(),
            conversation_id,
            &sequencer_did,
            &mls_roster,
        )?;
        if !report.members_to_remove.is_empty() {
            let mut joined_rosters: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for sp in &snapshot.channel_spaces {
                for (_, rec) in &sp.channels {
                    if let Ok(roster) = client.active_mls_role_map(&rec.conversation_id) {
                        joined_rosters
                            .insert(rec.conversation_id.clone(), roster.into_keys().collect());
                    }
                }
            }
            let mut unjoined = BTreeSet::new();
            for removed_did in &report.members_to_remove {
                let plan = self.reconciler.plan_workspace_ejection(
                    &snapshot,
                    removed_did,
                    None,
                    &joined_rosters,
                );
                for action in plan.channel_actions {
                    if !action.remove_from_mls_roster && action.conversation_id != conversation_id {
                        unjoined.insert(action.conversation_id);
                    }
                }
            }
            report.affected_unjoined_channels = unjoined.into_iter().collect();
        }
        Ok(report)
    }

    /// Reconcile one workspace channel against `org.atgrp.members` + `org.atgrp.policy`:
    /// removes drifted MLS members, applies role updates (when caller is admin), rotates the
    /// channel's invite link (`replaceInviteLinkId`), and updates its `blue.catbird.chat.channel`
    /// Space record via `getGroupAuth`.
    pub fn reconcile_workspace_channel(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
        conversation_id: &str,
    ) -> Result<ChannelReconciliationOutcome, MLSError> {
        let client = self.require_mls_client()?;
        client.require_personal_session_for_mls_ops()?;

        let snapshot = self.fetch_workspace_snapshot(
            host_origin,
            host_did,
            group_did,
            &[channel_space_uri.to_owned()],
        )?;
        let (binding, role_at_origin, sequencer_did) =
            client.load_channel_binding_and_sequencer(conversation_id)?;
        let binding = binding.ok_or_else(|| {
            MLSError::InvalidState(
                "UnverifiedWorkspaceBinding: conversation carries no workspaceBinding".into(),
            )
        })?;
        if binding.group_did != group_did
            || binding.channel_space_uri != channel_space_uri
            || binding.channel_rkey != channel_rkey
        {
            return Err(MLSError::InvalidState(format!(
                "UnverifiedWorkspaceBinding: caller channel coordinates ({group_did}, {channel_space_uri}, {channel_rkey}) do not match MLS binding ({}, {}, {})",
                binding.group_did, binding.channel_space_uri, binding.channel_rkey
            )));
        }
        // Everyone missing from the member list is about to be removed. A list without the caller,
        // who is acting as a member of this workspace, is incomplete or not ours to act on.
        if !snapshot.members.contains_key(client.account_did()) {
            return Err(MLSError::InvalidState(format!(
                "WorkspaceMemberListIncomplete: `{group_did}` member list does not include the caller"
            )));
        }
        let mls_roster = client.active_mls_role_map(conversation_id)?;
        let drift = self.reconciler.diff_channel(
            &snapshot,
            &binding,
            role_at_origin.as_deref(),
            conversation_id,
            &sequencer_did,
            &mls_roster,
        )?;

        let local_role = mls_roster
            .get(client.account_did())
            .copied()
            .unwrap_or(MemberRole::Member);

        let rotation_pending = client.is_invite_link_rotation_pending(conversation_id)?;
        let needs_rotation = drift.invite_link_rotation_needed || rotation_pending;
        if needs_rotation {
            // Persist pending rotation before removing members so a transient Space write error
            // is deterministically retried on the next reconcile even with zero remaining drift.
            client.mark_invite_link_rotation_pending(conversation_id)?;
        }

        // One refused change (a moderator cannot remove an admin, for example) must not leave the
        // other ejected members in the channel or their invite link in place.
        let mut first_error: Option<MLSError> = None;
        let mut removed_dids = Vec::new();
        for target_did in &drift.members_to_remove {
            if target_did == client.account_did() {
                continue;
            }
            match client.remove_group_member(local_role, conversation_id, target_did) {
                Ok(()) => removed_dids.push(target_did.clone()),
                Err(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }

        let mut updated_roles = Vec::new();
        if local_role == MemberRole::Admin {
            for upd in &drift.role_updates {
                if upd.user_did == client.account_did() {
                    continue;
                }
                match client.change_participant_role(
                    conversation_id,
                    &upd.user_did,
                    upd.desired_mls_role,
                ) {
                    Ok(()) => updated_roles.push(upd.clone()),
                    Err(err) => {
                        first_error.get_or_insert(err);
                    }
                }
            }
        }

        let mut rotated_invite_link_id = None;
        let mut updated_space_record = false;
        if needs_rotation {
            let (new_id, updated) = self.rotate_channel_link_and_space_record(
                client,
                host_origin,
                host_did,
                group_did,
                channel_space_uri,
                channel_rkey,
                conversation_id,
            )?;
            client.clear_invite_link_rotation_pending(conversation_id)?;
            rotated_invite_link_id = Some(new_id);
            updated_space_record = updated;
        }
        if let Some(err) = first_error {
            return Err(err);
        }

        Ok(ChannelReconciliationOutcome {
            conversation_id: conversation_id.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            channel_rkey: channel_rkey.to_owned(),
            removed_dids,
            updated_roles,
            rotated_invite_link_id,
            updated_channel_space_record: updated_space_record,
        })
    }

    /// Execute §5.5 Check (b) across an entire workspace when `ejected_did` is kicked/banned:
    /// removes `ejected_did` from every joined channel AND rotates open invite links + updates
    /// `blue.catbird.chat.channel` Space records across EVERY channel Space `ejected_did` could
    /// read (including unjoined channels like `#engineering`).
    pub fn reconcile_workspace_ejection(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        ejected_did: &str,
        ejected_prior_roles: Option<&[String]>,
    ) -> Result<Vec<ChannelReconciliationOutcome>, MLSError> {
        let client = self.require_mls_client()?;
        client.require_personal_session_for_mls_ops()?;

        let snapshot = self.fetch_workspace_snapshot(host_origin, host_did, group_did, &[])?;
        let mut joined_rosters: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for sp in &snapshot.channel_spaces {
            for (_, rec) in &sp.channels {
                if let Ok(roster) = client.active_mls_role_map(&rec.conversation_id) {
                    joined_rosters
                        .insert(rec.conversation_id.clone(), roster.into_keys().collect());
                }
            }
        }
        let plan = self.reconciler.plan_workspace_ejection(
            &snapshot,
            ejected_did,
            ejected_prior_roles,
            &joined_rosters,
        );

        let mut outcomes = Vec::with_capacity(plan.channel_actions.len());
        let mut first_error: Option<MLSError> = None;
        for action in plan.channel_actions {
            // Mandatory two-way binding verification (`Spec §5.3`): never remove members or rotate
            // invite links on a local conversation unless its admin-authored `GroupMetadataV1`
            // `workspaceBinding` matches this exact `(group_did, channel_space_uri, channel_rkey,
            // conversation_id, sequencer_did)`. Unjoined channels must never abort processing of
            // remaining joined channels.
            let record_seq_did = snapshot
                .channel_spaces
                .iter()
                .find(|sp| sp.space_uri == action.channel_space_uri)
                .and_then(|sp| {
                    sp.channels
                        .iter()
                        .find(|(rk, _)| rk == &action.channel_rkey)
                        .map(|(_, rec)| rec.sequencer_did.as_str())
                });
            let Some(record_seq_did) = record_seq_did else {
                let err = MLSError::NotAuthorized {
                    reason: format!(
                        "UnverifiedWorkspaceBinding: channel record `{}` missing from `{}` during ejection reconciliation",
                        action.channel_rkey, action.channel_space_uri
                    ),
                };
                if first_error.is_none() {
                    first_error = Some(err);
                }
                continue;
            };
            let is_joined = joined_rosters.contains_key(&action.conversation_id);
            let (local_binding, role_at_origin, local_sequencer_did) = match client
                .load_channel_binding_and_sequencer(&action.conversation_id)
            {
                Ok(info) => info,
                Err(err) => {
                    if !is_joined && !action.remove_from_mls_roster {
                        if self.is_od1c_enforcement_enabled() && action.rotate_invite_link {
                            match self.rotate_channel_link_and_space_record(
                                client,
                                host_origin,
                                host_did,
                                group_did,
                                &action.channel_space_uri,
                                &action.channel_rkey,
                                &action.conversation_id,
                            ) {
                                Ok((id, upd)) => outcomes.push(ChannelReconciliationOutcome {
                                    conversation_id: action.conversation_id,
                                    channel_space_uri: action.channel_space_uri,
                                    channel_rkey: action.channel_rkey,
                                    removed_dids: Vec::new(),
                                    updated_roles: Vec::new(),
                                    rotated_invite_link_id: Some(id),
                                    updated_channel_space_record: upd,
                                }),
                                // The ejected member may still hold the old link, so the caller
                                // has to know that it was not replaced.
                                Err(err) => {
                                    first_error.get_or_insert(err);
                                }
                            }
                        } else {
                            tracing::warn!(
                                conversation_id = %action.conversation_id,
                                channel_space_uri = %action.channel_space_uri,
                                channel_rkey = %action.channel_rkey,
                                %err,
                                "skipping unjoined channel during workspace ejection reconciliation"
                            );
                        }
                        continue;
                    }
                    let wrap = MLSError::NotAuthorized {
                            reason: format!(
                                "UnverifiedWorkspaceBinding: cannot verify local workspaceBinding for `{}`: {err}",
                                action.conversation_id
                            ),
                        };
                    if first_error.is_none() {
                        first_error = Some(wrap);
                    }
                    continue;
                }
            };
            let binding_status = verify_two_way_workspace_binding(
                &action.conversation_id,
                &local_sequencer_did,
                local_binding.as_ref(),
                role_at_origin.as_deref(),
                WorkspaceSpaceRecordObservation::Found {
                    group_did,
                    channel_space_uri: &action.channel_space_uri,
                    channel_rkey: &action.channel_rkey,
                    record_conversation_id: &action.conversation_id,
                    record_sequencer_did: record_seq_did,
                },
            );
            if binding_status != WorkspaceBindingStatus::Verified {
                let err = MLSError::NotAuthorized {
                    reason: format!(
                        "UnverifiedWorkspaceBinding: refusing workspace ejection mutation on `{}`: {binding_status:?}",
                        action.conversation_id
                    ),
                };
                if first_error.is_none() {
                    first_error = Some(err);
                }
                continue;
            }

            if action.rotate_invite_link {
                if let Err(err) = client.mark_invite_link_rotation_pending(&action.conversation_id)
                {
                    first_error.get_or_insert(err);
                }
            }
            let mut removed_dids = Vec::new();
            if action.remove_from_mls_roster && ejected_did != client.account_did() {
                match client
                    .active_mls_role_map(&action.conversation_id)
                    .and_then(|mls_roster| {
                        let local_role = mls_roster
                            .get(client.account_did())
                            .copied()
                            .unwrap_or(MemberRole::Member);
                        client.remove_group_member(local_role, &action.conversation_id, ejected_did)
                    }) {
                    Ok(()) => removed_dids.push(ejected_did.to_owned()),
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
            let (rotated_id, updated_space) = if action.rotate_invite_link {
                match self.rotate_channel_link_and_space_record(
                    client,
                    host_origin,
                    host_did,
                    group_did,
                    &action.channel_space_uri,
                    &action.channel_rkey,
                    &action.conversation_id,
                ) {
                    Ok((id, upd)) => {
                        if let Err(err) =
                            client.clear_invite_link_rotation_pending(&action.conversation_id)
                        {
                            first_error.get_or_insert(err);
                        }
                        (Some(id), upd)
                    }
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                        (None, false)
                    }
                }
            } else {
                (None, false)
            };
            outcomes.push(ChannelReconciliationOutcome {
                conversation_id: action.conversation_id,
                channel_space_uri: action.channel_space_uri,
                channel_rkey: action.channel_rkey,
                removed_dids,
                updated_roles: Vec::new(),
                rotated_invite_link_id: rotated_id,
                updated_channel_space_record: updated_space,
            });
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(outcomes)
    }

    #[allow(clippy::too_many_arguments)]
    fn rotate_channel_link_and_space_record(
        &self,
        client: &Arc<crate::client::CatbirdMlsClient>,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
        conversation_id: &str,
    ) -> Result<(String, bool), MLSError> {
        let existing = self
            .host_transport
            .read_channels_in_space(host_origin, host_did, group_did, channel_space_uri)?
            .into_iter()
            .find(|(rk, _)| rk == channel_rkey)
            .map(|(_, rec)| rec)
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "channel `{channel_rkey}` missing from `{channel_space_uri}`"
                ))
            })?;

        let od1c_channel = self.is_od1c_enforcement_enabled()
            || client
                .is_channel_od1c_enabled(conversation_id)
                .unwrap_or(false);
        if od1c_channel {
            let mut updated = existing;
            let changed = strip_static_invite_secret_from_channel_record(&mut updated, true);
            if changed {
                let grant = self.host_transport.get_group_auth(
                    host_origin,
                    host_did,
                    group_did,
                    channel_space_uri,
                )?;
                let _ = self.host_transport.put_space_record_as_group(
                    &grant,
                    channel_space_uri,
                    CHANNEL_COLLECTION,
                    channel_rkey,
                    &json!(updated),
                )?;
            }
            return Ok((String::new(), changed));
        }

        let (replace_id, mode_dto, mode_str) = match existing.join_access.as_ref() {
            Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id,
                mode,
                ..
            }) => {
                let m_str = mode.as_deref().unwrap_or("open").to_owned();
                let m_dto = if m_str == "approvalRequired" {
                    crate::client::InviteLinkModeDto::ApprovalRequired
                } else {
                    crate::client::InviteLinkModeDto::Open
                };
                (Some(invite_link_id.clone()), m_dto, m_str)
            }
            _ => (
                None,
                crate::client::InviteLinkModeDto::Open,
                "open".to_owned(),
            ),
        };

        let (new_link, new_secret_b64) = client.create_channel_invite_link_raw(
            conversation_id,
            mode_dto,
            replace_id,
            Some(existing.name.clone()),
            existing.topic.clone(),
        )?;

        let mut updated = existing;
        updated.join_access = Some(ChannelJoinAccessRecord::InviteLinkAccess {
            invite_link_id: new_link.invite_link_id.clone(),
            invite_secret: Some(new_secret_b64),
            mode: Some(mode_str),
        });

        let grant = self.host_transport.get_group_auth(
            host_origin,
            host_did,
            group_did,
            channel_space_uri,
        )?;
        let _ = self.host_transport.put_space_record_as_group(
            &grant,
            channel_space_uri,
            CHANNEL_COLLECTION,
            channel_rkey,
            &json!(updated),
        )?;
        Ok((new_link.invite_link_id, true))
    }
}
